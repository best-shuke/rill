//! EasyTier native core, without WASM, host TUN configuration or a daemon.
//! IP packets are exchanged directly with the adapter's private smoltcp stack.
mod host;
use crate::ip_stack::Stack;
use easycore::{
    config::toml::TomlConfig,
    host::packet::HostPacket,
    instance::{CoreHostAdapters, CoreInstance},
    process_runtime::CoreProcessRuntime,
};
use futures::StreamExt;
use host::Host;
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use std::{
    fmt::Write,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

pub struct Options {
    pub network: String,
    pub secret: String,
    pub hostname: String,
    pub ipv4: String,
    pub peers: Vec<String>,
    pub listeners: Vec<String>,
    pub mtu: usize,
    pub udp: bool,
    pub private: bool,
}
struct Session {
    core: Arc<CoreInstance<Host>>,
    stack: Arc<Stack>,
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let core = Arc::clone(&self.core);
            runtime.spawn(async move {
                core.stop().await;
            });
        }
    }
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid EasyTier configuration",
    )
}
pub struct EasyTier {
    name: String,
    network: String,
    host: Arc<Host>,
    config: String,
    ip: IpAddr,
    mtu: usize,
    udp: bool,
    health: ProxyHealth,
    slot: parking_lot::Mutex<Arc<Mutex<Option<Arc<Session>>>>>,
}
impl EasyTier {
    pub fn new(name: &str, opts: &Options) -> io::Result<Self> {
        if opts.network.is_empty()
            || opts.secret.is_empty()
            || !(1280..=1500).contains(&opts.mtu)
            || (opts.peers.is_empty() && opts.listeners.is_empty())
        {
            return Err(invalid());
        }
        let ip: IpAddr = opts
            .ipv4
            .split('/')
            .next()
            .unwrap_or("")
            .parse()
            .map_err(|_| invalid())?;
        if !ip.is_ipv4() || ip.is_unspecified() || ip.is_multicast() {
            return Err(invalid());
        }
        let url = |uri: &str| -> io::Result<url::Url> {
            let parsed = url::Url::parse(uri).map_err(|_| invalid())?;
            if !matches!(parsed.scheme(), "tcp" | "udp")
                || parsed.host_str().is_none()
                || !parsed.port().is_some_and(|p| p > 0)
                || parsed.query().is_some()
                || parsed.fragment().is_some()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || !parsed.path().is_empty()
            {
                return Err(invalid());
            }
            Ok(parsed)
        };
        let listeners = opts
            .listeners
            .iter()
            .map(|uri| {
                let addr = url(uri)?;
                addr[url::Position::BeforeHost..]
                    .parse()
                    .map_err(|_| invalid())
            })
            .collect::<io::Result<Vec<SocketAddr>>>()?;
        let quote = |s: &str| serde_json::to_string(s).expect("string serialization");
        let mut config = format!(
            "instance_name = {}
hostname = {}
ipv4 = {}
dhcp = false
listeners = {}
stun_servers = []
stun_servers_v6 = []
tcp_stun_servers = []
[network_identity]
network_name = {}
network_secret = {}
",
            quote(name),
            quote(&opts.hostname),
            quote(&opts.ipv4),
            serde_json::to_string(&opts.listeners).map_err(|_| invalid())?,
            quote(&opts.network),
            quote(&opts.secret),
        );
        let mut peer_names = Vec::new();
        for uri in &opts.peers {
            let parsed = url(uri)?;
            peer_names.push(parsed.host_str().ok_or_else(invalid)?.to_owned());
            writeln!(config, "[[peer]]\nuri = {}", quote(uri)).unwrap();
        }
        // The host packet plane acts as the NIC. No OS TUN is opened.
        writeln!(
            config,
            "[flags]
no_tun = false
bind_device = false
enable_encryption = true
private_mode = {}
disable_p2p = true
disable_udp_hole_punching = true
disable_tcp_hole_punching = true",
            opts.private
        )
        .unwrap();
        TomlConfig::new_from_str(&config).map_err(|_| invalid())?;
        Ok(Self {
            name: name.into(),
            network: opts.network.clone(),
            host: Arc::new(Host {
                listeners,
                peer_names,
            }),
            config,
            ip,
            mtu: opts.mtu,
            udp: opts.udp,
            health: ProxyHealth::new(),
            slot: Default::default(),
        })
    }
    async fn start(&self) -> io::Result<Session> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
        let mut adapters = CoreHostAdapters::new(
            Arc::clone(&self.host),
            Arc::<Host>::clone(&self.host),
            Arc::new(tx),
            CoreProcessRuntime::new(),
        );
        // rill handles all virtual IP traffic through its own stack.
        adapters.config.ignore_unsupported_config = true;
        adapters.config.endpoint_protocols = vec!["tcp".into(), "udp".into()];
        adapters.config.proxy_enabled = false;
        adapters.config.gateway_enabled = false;
        adapters.config.vpn_portal_enabled = false;
        adapters.config.kcp_enabled = false;
        adapters.config.quic_enabled = false;
        adapters.config.magic_dns_enabled = false;
        adapters.config.upnp_enabled = false;
        adapters.config.tcp_hole_punching_enabled = false;
        adapters.config.udp_broadcast_enabled = false;
        let config = TomlConfig::new_from_str(&self.config).map_err(|_| invalid())?;
        let core = CoreInstance::from_toml(config, adapters).map_err(|_| invalid())?;
        core.start().await.map_err(io::Error::other)?;
        let plane = core.packet_plane();
        let stack = Stack::new(&[self.ip], self.mtu, move |mut link| async move {
            loop {
                tokio::select! {
                    packet = link.outgoing.next() => {
                        let Some(packet) = packet else {return Ok(())};
                        if let Err(e) = plane.send_local_ip_packet(HostPacket::copy_from_payload(&packet)).await {
                            tracing::debug!("EasyTier send failed: {e}");
                        }
                    }
                    packet = rx.recv() => {
                        let Some(packet) = packet else {return Ok(())};
                        link.incoming.receive(&packet);
                    }
                }
            }
        });
        Ok(Session { core, stack })
    }
    async fn stack(&self, ip: IpAddr) -> io::Result<Arc<Stack>> {
        if ip.is_ipv6() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let slot = Arc::clone(&self.slot.lock());
        let session = {
            let mut guard = slot.lock().await;
            if guard.as_ref().is_none_or(|s| !s.stack.running()) {
                *guard = Some(Arc::new(self.start().await?));
            }
            Arc::clone(guard.as_ref().unwrap())
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            while session
                .core
                .peer_manager()
                .get_msg_dst_peer(&ip)
                .await
                .0
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(io::Error::from)?;
        Ok(Arc::clone(&session.stack))
    }
}
async fn target(m: &Metadata) -> io::Result<SocketAddr> {
    if let Some(ip) = m.dst_ip {
        Ok(SocketAddr::new(ip, m.dst_port))
    } else {
        rill_common::resolve_host(&m.host, m.dst_port).await
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for EasyTier {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.network
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::EasyTier
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn reset_sessions(&self) {
        *self.slot.lock() = Default::default();
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let addr = target(m).await?;
        self.stack(addr.ip()).await?.tcp(addr).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(RillError::UdpNotSupported);
        }
        let addr = target(m).await?;
        self.stack(addr.ip()).await?.udp(addr.ip()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn node(name: &str, ip: &str, peers: Vec<String>, listeners: Vec<String>) -> EasyTier {
        EasyTier::new(
            name,
            &Options {
                network: "rill-test".into(),
                secret: "loopback-only".into(),
                hostname: name.into(),
                ipv4: ip.into(),
                peers,
                listeners,
                mtu: 1380,
                udp: true,
                private: true,
            },
        )
        .unwrap()
    }

    async fn exercise(scheme: &str) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let endpoint = format!("{scheme}://127.0.0.1:{port}");
        let left = node("left", "10.31.5.1/24", vec![], vec![endpoint.clone()])
            .start()
            .await
            .unwrap();
        let right = node("right", "10.31.5.2/24", vec![endpoint], vec![]);
        let target: SocketAddr = "10.31.5.1:8080".parse().unwrap();
        let meta = Metadata {
            dst_ip: Some(target.ip()),
            dst_port: target.port(),
            ..Default::default()
        };
        let mut listener = left.stack.test_net().tcp_bind(target).await.unwrap();
        let udp = left.stack.test_net().udp_bind(target).await.unwrap();
        let (outbound, accepted) = tokio::join!(right.dial_tcp(&meta), listener.accept());
        let mut client = outbound.unwrap();
        let (mut peer, addr) = accepted.unwrap();
        assert_eq!(addr.ip(), right.ip);
        client.write_all(b"hello").await.unwrap();
        let mut data = [0; 5];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"hello");
        peer.write_all(b"world").await.unwrap();
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"world");
        let socket = right.dial_udp(&meta).await.unwrap();
        socket.write_packet(b"first", &target).await.unwrap();
        let (size, from) = udp.recv_from(&mut data).await.unwrap();
        assert_eq!((size, data), (5, *b"first"));
        assert_eq!(from.ip(), right.ip);
        udp.send_to(b"reply", from).await.unwrap();
        assert_eq!(socket.read_packet(&mut data).await.unwrap(), (5, target));
        assert_eq!(&data, b"reply");
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn encrypted_loopback_mesh() {
        for transport in ["tcp", "udp"] {
            tokio::time::timeout(Duration::from_secs(24), exercise(transport))
                .await
                .expect(transport);
        }
    }
}
