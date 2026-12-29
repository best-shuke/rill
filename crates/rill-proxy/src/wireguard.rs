//! WireGuard with one protected UDP socket per active peer. The same longest-
//! prefix lookup selects an outbound peer and validates inner source addresses.
use crate::ip_stack::{Link, Stack};
use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use futures::StreamExt;
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::UdpSocket, sync::Mutex};

pub struct Options {
    pub ips: Vec<IpAddr>,
    pub private: [u8; 32],
    pub keepalive: Option<u16>,
    pub mtu: usize,
    pub udp: bool,
    pub peers: Vec<Peer>,
}
pub struct Peer {
    pub public: [u8; 32],
    pub psk: Option<[u8; 32]>,
    pub reserved: [u8; 3],
    pub allowed: Vec<ipnet::IpNet>,
    pub server: String,
    pub port: u16,
}
struct Network {
    options: Options,
    routes: Vec<(ipnet::IpNet, usize)>,
}
impl Network {
    fn owner(&self, addr: IpAddr) -> Option<usize> {
        if self.routes.is_empty() {
            return Some(0);
        }
        self.routes
            .iter()
            .find(|(net, _)| net.contains(&addr))
            .map(|(_, i)| *i)
    }

    async fn socket(&self, index: usize) -> io::Result<(UdpSocket, IpAddr)> {
        let peer = &self.options.peers[index];
        let addr = rill_common::resolve_host(&peer.server, peer.port).await?;
        let socket = rill_common::bind_udp(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(addr).await?;
        Ok((socket, addr.ip()))
    }

    // Multi-peer traffic shares one virtual IP interface. Connect lazily
    // so a peer with an unavailable endpoint cannot block other routes.
    async fn dispatch(self: Arc<Self>, mut link: Link) -> io::Result<()> {
        let mut tasks = tokio::task::JoinSet::new();
        let mut senders =
            std::collections::HashMap::<usize, futures::channel::mpsc::Sender<Vec<u8>>>::new();
        loop {
            let packet = tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                packet = link.outgoing.next() => {
                    let Some(packet) = packet else { return Ok(()) };
                    packet
                }
            };
            let Some(index) = Tunn::dst_address(&packet).and_then(|ip| self.owner(ip)) else {
                continue;
            };
            let sender = senders.entry(index).or_insert_with(|| {
                let (tx, outgoing) = futures::channel::mpsc::channel(128);
                let incoming = link.incoming.clone();
                let network = Arc::clone(&self);
                tasks.spawn(async move {
                    let result = async {
                        let (socket, ip) = network.socket(index).await?;
                        run(Link { incoming, outgoing }, socket, ip, &network, index).await
                    }
                    .await;
                    if let Err(error) = result {
                        tracing::debug!(index,%error,"WireGuard peer stopped");
                    }
                });
                tx
            });
            if let Err(e) = sender.try_send(packet) {
                if e.is_disconnected() {
                    senders.remove(&index);
                }
            }
        }
    }
}
pub struct WireGuard {
    name: String,
    addr: String,
    network: Arc<Network>,
    health: ProxyHealth,
    slot: parking_lot::Mutex<Arc<Mutex<Option<Arc<Stack>>>>>,
}
impl WireGuard {
    pub fn new(name: &str, options: Options) -> Result<Self> {
        if options.peers.is_empty()
            || options.peers.iter().any(|p| {
                p.public == [0; 32]
                    || p.server.is_empty()
                    || p.port == 0
                    || (options.peers.len() > 1 && p.allowed.is_empty())
            })
            || options.private == [0; 32]
            || options.ips.is_empty()
            || options
                .ips
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
            || !(1280..=9000).contains(&options.mtu)
        {
            return Err(RillError::Config(
                "invalid WireGuard endpoint, keys, IP or MTU".into(),
            ));
        }
        let mut routes = Vec::new();
        let mut prefixes = std::collections::HashSet::new();
        let mut keys = std::collections::HashSet::new();
        for (index, peer) in options.peers.iter().enumerate() {
            if !keys.insert(peer.public) {
                return Err(RillError::Config("wireguard: duplicate peer key".into()));
            }
            for net in &peer.allowed {
                let net = net.trunc();
                if !prefixes.insert(net) {
                    return Err(RillError::Config("wireguard: ambiguous allowed-ips".into()));
                }
                routes.push((net, index));
            }
        }
        routes.sort_unstable_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));
        let first = &options.peers[0];
        Ok(Self {
            name: name.into(),
            addr: format!("{}:{}", first.server, first.port),
            network: Arc::new(Network { options, routes }),
            health: ProxyHealth::new(),
            slot: Default::default(),
        })
    }
    async fn stack(&self) -> io::Result<Arc<Stack>> {
        let slot = Arc::clone(&self.slot.lock());
        let mut current = slot.lock().await;
        if let Some(stack) = current.as_ref().filter(|s| s.running()) {
            return Ok(Arc::clone(stack));
        }
        let network = Arc::clone(&self.network);
        let o = &self.network.options;
        let stack = if o.peers.len() == 1 {
            let (socket, ip) = network.socket(0).await?;
            Stack::new(&o.ips, o.mtu, move |link| async move {
                run(link, socket, ip, &network, 0).await
            })
        } else {
            Stack::new(&o.ips, o.mtu, move |link| network.dispatch(link))
        };
        *current = Some(Arc::clone(&stack));
        Ok(stack)
    }
    async fn destination(&self, m: &Metadata) -> io::Result<SocketAddr> {
        let addr = if let Some(ip) = m.dst_ip {
            SocketAddr::new(ip, m.dst_port)
        } else {
            rill_common::resolve_host(&m.host, m.dst_port).await?
        };
        if self.network.owner(addr.ip()).is_none() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(addr)
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for WireGuard {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::WireGuard
    }
    fn support_udp(&self) -> bool {
        self.network.options.udp
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn reset_sessions(&self) {
        *self.slot.lock() = Default::default();
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let addr = self.destination(m).await?;
        self.stack().await?.tcp(addr).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(RillError::UdpNotSupported);
        }
        let addr = self.destination(m).await?;
        self.stack().await?.udp(addr.ip()).await
    }
}

async fn run(
    mut link: Link,
    socket: UdpSocket,
    peer: IpAddr,
    network: &Network,
    index: usize,
) -> io::Result<()> {
    let o = &network.options;
    let endpoint = &o.peers[index];
    let mut tunnel = Tunn::new(
        StaticSecret::from(o.private),
        PublicKey::from(endpoint.public),
        endpoint.psk,
        o.keepalive,
        rand::random::<u32>() & 0xffffff,
        None,
    );
    let reserved = endpoint.reserved;
    let mut input = vec![0; 65536];
    let mut out = vec![0; 65536 + 256];
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let mut result = tokio::select! {
            res = socket.recv(&mut input) => {
                let n = res?;
                if n < 4 { continue }
                input[1..4].fill(0);
                tunnel.decapsulate(Some(peer), &input[..n], &mut out)
            }
            packet = link.outgoing.next() => {
                let Some(packet) = packet else { return Ok(()) };
                if o.peers.len() == 1 && Tunn::dst_address(&packet).and_then(|ip| network.owner(ip)) != Some(index) {
                    continue
                }
                tunnel.encapsulate(&packet, &mut out)
            }
            _ = timer.tick() => tunnel.update_timers(&mut out),
        };
        loop {
            match result {
                TunnResult::WriteToNetwork(packet) => {
                    packet[1..4].copy_from_slice(&reserved);
                    socket.send(packet).await?;
                    result = tunnel.decapsulate(None, &[], &mut out);
                }
                TunnResult::WriteToTunnelV4(packet, ip) => {
                    if network.owner(ip.into()) == Some(index) {
                        link.incoming.receive(packet);
                    }
                    break;
                }
                TunnResult::WriteToTunnelV6(packet, ip) => {
                    if network.owner(ip.into()) == Some(index) {
                        link.incoming.receive(packet);
                    }
                    break;
                }
                TunnResult::Done | TunnResult::Err(_) => break,
            }
        }
    }
}
