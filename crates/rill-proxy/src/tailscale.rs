//! Experimental in-process tailnet client. One lazy Device per adapter.
//! Never resolve a peer's private name through the system resolver.
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tailscale::{netstack, AuthState, Config, Device};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::OnceCell,
};

pub struct Options {
    pub hostname: Option<String>,
    pub auth: String,
    pub control: Option<String>,
    pub tags: Vec<String>,
    pub udp: bool,
}
// Streams retain a session through adapter resets. Request an orderly
// runtime shutdown only when the final connection releases it.
struct Session(Device);

impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let device = self.0.clone();
            runtime.spawn(async move {
                device.force_shutdown(Some(Duration::from_secs(3))).await;
            });
        }
    }
}

pub struct Tailscale {
    name: String,
    options: Options,
    config: Config,
    health: ProxyHealth,
    slot: parking_lot::Mutex<Arc<OnceCell<Arc<Session>>>>,
}
impl Tailscale {
    pub fn new(name: &str, options: Options) -> Result<Self> {
        if options.auth.is_empty() {
            return Err(RillError::Config("tailscale: missing auth-key".into()));
        }
        let mut config = Config {
            ephemeral: true,
            client_name: Some("rill".into()),
            requested_hostname: options.hostname.clone(),
            requested_tags: options.tags.clone(),
            ..Config::default()
        };
        if let Some(url) = &options.control {
            let invalid = || RillError::Config("tailscale: invalid control-url".into());
            config.control_server_url = url.parse().map_err(|_| invalid())?;
            let url = &config.control_server_url;
            if url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err(invalid());
            }
        }
        Ok(Self {
            name: name.into(),
            options,
            config,
            health: ProxyHealth::new(),
            slot: Default::default(),
        })
    }
    async fn device(&self) -> io::Result<Arc<Session>> {
        // The upstream runtime owns underlay sockets and cannot yet take
        // rill's socket protector or physical interface binding.
        if rill_common::outbound_interface().is_some() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        #[cfg(target_os = "android")]
        if rill_common::socket_protector().is_some() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let slot = Arc::clone(&self.slot.lock());
        slot.get_or_try_init(|| async {
            let device = Device::new(&self.config, Some(self.options.auth.clone()))
                .await
                .map_err(io::Error::other)?;
            if !matches!(
                device.is_authorized().await.map_err(io::Error::other)?,
                AuthState::Authorized
            ) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok::<_, io::Error>(Arc::new(Session(device)))
        })
        .await
        .cloned()
    }
    async fn connect(&self, m: &Metadata) -> io::Result<Tcp> {
        let session = self.device().await?;
        let device = &session.0;
        let ip = match m.dst_ip {
            Some(ip) => ip,
            None => device
                .peer_by_name(&m.host)
                .await
                .map_err(io::Error::other)?
                .ok_or(io::ErrorKind::NotFound)?
                .tailnet_address
                .ipv4
                .addr()
                .into(),
        };
        let socket = device
            .tcp_connect(SocketAddr::new(ip, m.dst_port))
            .await
            .map_err(io::Error::other)?;
        Ok(Tcp {
            socket,
            _session: session,
        })
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for Tailscale {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        self.config.control_server_url.as_str()
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Tailscale
    }
    fn support_udp(&self) -> bool {
        self.options.udp
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn reset_sessions(&self) {
        *self.slot.lock() = Default::default();
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        Ok(Box::new(
            tokio::time::timeout(Duration::from_secs(30), self.connect(m))
                .await
                .map_err(io::Error::from)??,
        ))
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(RillError::UdpNotSupported);
        }
        let session = tokio::time::timeout(Duration::from_secs(30), self.device())
            .await
            .map_err(io::Error::from)??;
        let device = &session.0;
        let ip = if m.dst_ip.is_some_and(|ip| ip.is_ipv6()) {
            device.ipv6_addr().await.map_err(io::Error::other)?.into()
        } else {
            device.ipv4_addr().await.map_err(io::Error::other)?.into()
        };
        let local = SocketAddr::new(ip, rand::random_range(49152..=65535));
        let socket = device.udp_bind(local).await.map_err(io::Error::other)?;
        Ok(Box::new(Udp {
            socket,
            local,
            _session: session,
        }))
    }
}
struct Tcp {
    socket: netstack::TcpStream,
    _session: Arc<Session>,
}
impl ProxyConn for Tcp {}
impl AsyncRead for Tcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
struct Udp {
    socket: netstack::UdpSocket,
    local: SocketAddr,
    _session: Arc<Session>,
}
#[async_trait::async_trait]
impl ProxyPacketConn for Udp {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let (addr, n) = self.socket.recv_from(buf).await.map_err(io::Error::other)?;
        Ok((n, addr))
    }
    async fn write_packet(&self, data: &[u8], addr: &SocketAddr) -> Result<usize> {
        self.socket
            .send_to(*addr, data)
            .await
            .map_err(io::Error::other)?;
        Ok(data.len())
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}
