//! Static ZeroTier ad hoc networks with direct links to private planet roots.
//! The peer table is pinned to the local world, with no mutable trust state.
mod identity;
mod wire;
use crate::ip_stack::{Link, Stack};
use futures::StreamExt;
use identity::Identity;
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use std::{
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, OnceCell};
use wire::{Recent, ECHO, FRAME, HELLO, OK};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid ZeroTier identity, ad hoc network or private planet",
    )
}
// Full-port-range IPv6-only ad hoc network. Networks with narrower
// inbound ACLs require separate rule enforcement.
const SIXPLANE: u64 = 0xff00_00ff_ff00_0000;

fn addresses(network: u64, id: &Identity) -> [IpAddr; 2] {
    let mut v6 = [0; 16];
    v6[0] = 0xfc;
    v6[1..5].copy_from_slice(&((network ^ (network >> 32)) as u32).to_be_bytes());
    v6[5..10].copy_from_slice(&id[..5]);
    v6[15] = 1;
    [
        IpAddr::from([(network >> 48) as u8, id[2], id[3], id[4]]),
        IpAddr::from(v6),
    ]
}
struct Peer {
    id: Identity,
    world: [u8; 16],
    local: Identity,
    ips: [IpAddr; 2],
    endpoints: Vec<SocketAddr>,
    network: u64,
    session_key: [u8; 32],
}
impl Peer {
    async fn run(
        &self,
        mut link: Link,
        endpoint: SocketAddr,
        ready: tokio::sync::oneshot::Sender<()>,
    ) -> io::Result<()> {
        let udp = rill_common::bind_udp(if endpoint.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        udp.connect(endpoint).await?;
        let mut rx = vec![0; 4096];
        let mut scratch = vec![0; 4096];
        let mut tx = Vec::with_capacity(1536);
        let mut recent = Recent::default();
        let mut ready = Some(ready);
        let mut challenge = self.hello(&mut tx, endpoint);
        udp.send(&tx).await?;
        let mut delay = Duration::from_secs(1);
        let timer = tokio::time::sleep(delay);
        tokio::pin!(timer);
        loop {
            let len = tokio::select! {
                () = &mut timer => {
                    challenge = self.hello(&mut tx, endpoint);
                    udp.send(&tx).await?;
                    timer.as_mut().reset(tokio::time::Instant::now() + delay);
                    continue;
                }
                data = link.outgoing.next(), if ready.is_none() => {
                    let Some(data) = data else { return Ok(()) };
                    if crate::ip_stack::destination(&data).is_some_and(|ip| self.ips.contains(&ip)) {
                        self.encode(&mut tx, FRAME, &data);
                        udp.send(&tx).await?;
                    }
                    continue;
                }
                length = udp.recv(&mut rx) => length?,
            };
            let Some(p) = self.decode(&mut rx[..len], &mut scratch, &mut recent) else {
                continue;
            };
            match p.verb {
                HELLO | ECHO => {
                    self.reply(&mut tx, &p, endpoint);
                    udp.send(&tx).await?;
                }
                OK if p.payload.len() >= 22
                    && p.payload[0] == HELLO
                    && p.payload[1..17] == challenge
                    && p.payload[17] >= 4 =>
                {
                    if let Some(notify) = ready.take() {
                        let _ = notify.send(());
                    }
                    delay = Duration::from_secs(20);
                    timer.as_mut().reset(tokio::time::Instant::now() + delay);
                }
                FRAME if ready.is_none() => {
                    if let Some(ip) = self.frame(p.payload) {
                        link.incoming.receive(ip);
                    }
                }
                _ => {}
            }
        }
    }

    async fn connect(self: &Arc<Self>, mtu: usize, cache: &SessionCache) -> io::Result<Arc<Stack>> {
        let slot = Arc::clone(&cache.lock());
        let mut guard = slot.lock().await;
        if let Some(stack) = guard.as_ref().filter(|s| s.running()) {
            return Ok(Arc::clone(stack));
        }
        let sources = addresses(self.network, &self.local);
        let first = usize::from(self.network == SIXPLANE);
        for &endpoint in &self.endpoints {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let peer = Arc::clone(self);
            let stack = Stack::new(&sources[first..], mtu, move |link| async move {
                peer.run(link, endpoint, tx).await
            });
            if matches!(
                tokio::time::timeout(Duration::from_secs(3), rx).await,
                Ok(Ok(()))
            ) {
                *guard = Some(Arc::clone(&stack));
                return Ok(stack);
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}
type SessionCache = parking_lot::Mutex<Arc<Mutex<Option<Arc<Stack>>>>>;
pub struct ZeroTier {
    sessions: Vec<SessionCache>,
    name: String,
    network: String,
    peers: Arc<Vec<Arc<Peer>>>,
    valid: OnceCell<bool>,
    mtu: usize,
    udp: bool,
    health: ProxyHealth,
}
impl ZeroTier {
    pub fn new(
        name: &str,
        network: &str,
        secret: &str,
        planet: &str,
        mtu: usize,
        udp: bool,
    ) -> io::Result<Self> {
        let net = u64::from_str_radix(network, 16).map_err(|_| invalid())?;
        if network.len() != 16
            || (net != SIXPLANE && net & 0xff00_ffff_ffff_ffff != 0xff00_0000_0000_0001)
            || !(1280..=1400).contains(&mtu)
            || Path::new(planet).is_absolute()
        {
            return Err(invalid());
        }
        let (local, key) = identity::parse(secret)?;
        let home = rill_common::resolved_home_dir()
            .canonicalize()
            .map_err(|_| invalid())?;
        let path = home.join(planet).canonicalize().map_err(|_| invalid())?;
        if !path.starts_with(home) || !path.is_file() {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|_| invalid())?
            .take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() > 65536 {
            return Err(invalid());
        }
        let peers = identity::planet(&bytes, &local, &key, net)?;
        Ok(Self {
            name: name.into(),
            network: network.into(),
            sessions: (0..peers.len()).map(|_| SessionCache::default()).collect(),
            peers: Arc::new(peers.into_iter().map(Arc::new).collect()),
            mtu,
            valid: OnceCell::new(),
            udp,
            health: ProxyHealth::new(),
        })
    }
    async fn stack(&self, m: &Metadata) -> io::Result<(Arc<Stack>, SocketAddr)> {
        let addr = match m.dst_ip {
            Some(ip) => SocketAddr::new(ip, m.dst_port),
            None => rill_common::resolve_host(&m.host, m.dst_port).await?,
        };
        let (index, peer) = self
            .peers
            .iter()
            .enumerate()
            .find(|(_, p)| (p.network != SIXPLANE || addr.is_ipv6()) && p.ips.contains(&addr.ip()))
            .ok_or(io::ErrorKind::NetworkUnreachable)?;
        if !*self
            .valid
            .get_or_init(|| async {
                let peers = Arc::clone(&self.peers);
                tokio::task::spawn_blocking(move || {
                    identity::validate(&peers[0].local, &peers).is_ok()
                })
                .await
                .unwrap_or(false)
            })
            .await
        {
            return Err(invalid());
        }
        let stack = tokio::time::timeout(
            Duration::from_secs(15),
            peer.connect(self.mtu, &self.sessions[index]),
        )
        .await
        .map_err(io::Error::from)??;
        Ok((stack, addr))
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for ZeroTier {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.network
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::ZeroTier
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn reset_sessions(&self) {
        for cache in &self.sessions {
            *cache.lock() = Default::default();
        }
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let (stack, addr) = self.stack(m).await?;
        stack.tcp(addr).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.udp {
            return Err(RillError::UdpNotSupported);
        }
        let (stack, addr) = self.stack(m).await?;
        stack.udp(addr.ip()).await
    }
}
