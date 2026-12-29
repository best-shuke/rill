//! ShadowQUIC, using the Rust JLS implementation for the authenticated
//! TLS transcript. No application data is released on plain TLS.
#[cfg(target_os = "macos")]
mod bound;
mod packets;
use crate::mux::address::encode_address;
pub use packets::Packets;
use packets::Router;
use quinn_jls::{
    self as quinn,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    rustls, Connection, Endpoint, RecvStream, SendStream,
};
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
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UdpSocket,
    sync::Mutex,
    time::timeout,
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn alpn(names: &[String]) -> Vec<Vec<u8>> {
    if names.is_empty() {
        return vec![b"h3".to_vec()];
    }
    names.iter().map(|s| s.as_bytes().to_vec()).collect()
}
fn transport() -> Arc<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();
    cfg.keep_alive_interval(Some(Duration::from_secs(12)));
    cfg.datagram_receive_buffer_size(Some(1024 * 1024));
    cfg.datagram_send_buffer_size(1024 * 1024);
    Arc::new(cfg)
}
pub struct Options {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub username: String,
    pub password: String,
    pub alpn: Vec<String>,
    pub stream: bool,
    pub udp: bool,
}
pub struct ShadowQuic {
    name: String,
    addr: String,
    o: Options,
    health: ProxyHealth,
    config: quinn::ClientConfig,
    session: parking_lot::Mutex<Arc<Mutex<Option<Arc<Peer>>>>>,
}
impl ShadowQuic {
    pub fn new(name: &str, o: Options) -> Result<Self> {
        if o.server.is_empty()
            || o.sni.is_empty()
            || o.username.is_empty()
            || o.password.is_empty()
            || o.alpn.iter().any(|s| s.is_empty() || s.len() > 255)
        {
            return Err(RillError::Config(
                "invalid shadowquic server, user or alpn".into(),
            ));
        }
        let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        crypto.jls_config = rustls::jls::JlsClientConfig::new(&o.password, &o.username);
        crypto.alpn_protocols = alpn(&o.alpn);
        let mut config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(crypto).map_err(err)?));
        config.transport_config(transport());
        Ok(Self {
            name: name.into(),
            addr: format!("{}:{}", o.server, o.port),
            o,
            config,
            health: ProxyHealth::new(),
            session: Default::default(),
        })
    }
    async fn peer(&self) -> io::Result<Arc<Peer>> {
        let slot = Arc::clone(&self.session.lock());
        let mut live = slot.lock().await;
        if let Some(peer) = live.as_ref().filter(|p| p.conn.close_reason().is_none()) {
            return Ok(Arc::clone(peer));
        }
        let addr = rill_common::resolve_host(&self.o.server, self.o.port).await?;
        let socket = rill_common::bind_udp(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        let endpoint = Endpoint::new(
            Default::default(),
            None,
            socket.into_std()?,
            Arc::new(quinn::TokioRuntime),
        )?;
        let handshake = endpoint
            .connect_with(self.config.clone(), addr, &self.o.sni)
            .map_err(err)?;
        let conn = timeout(Duration::from_secs(8), handshake)
            .await?
            .map_err(err)?;
        let peer = Peer::new(conn, endpoint)?;
        *live = Some(Arc::clone(&peer));
        Ok(peer)
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for ShadowQuic {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::ShadowQuic
    }
    fn support_udp(&self) -> bool {
        self.o.udp
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn reset_sessions(&self) {
        *self.session.lock() = Default::default();
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let peer = self.peer().await?;
        let (mut send, recv) = peer.conn.open_bi().await.map_err(err)?;
        let host = if m.host.is_empty() {
            m.dst_ip.ok_or_else(invalid)?.to_string()
        } else {
            m.host.to_string()
        };
        let mut request = vec![1];
        request.extend_from_slice(&encode_address(&host, m.dst_port)?);
        send.write_all(&request).await.map_err(err)?;
        Ok(Box::new(Duplex {
            send,
            recv,
            _peer: peer,
        }))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(RillError::UdpNotSupported);
        }
        let peer = self.peer().await?;
        let (mut send, recv) = peer.conn.open_bi().await.map_err(err)?;
        send.write_all(&[if self.o.stream { 4 } else { 3 }, 1, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(err)?;
        Ok(Box::new(Packets::new(peer, send, recv, self.o.stream)))
    }
}
pub struct Server(Endpoint);
impl Server {
    pub fn new(
        socket: UdpSocket,
        users: &[(String, String)],
        sni: &str,
        protocols: &[String],
    ) -> io::Result<Self> {
        if users.is_empty() {
            return Err(invalid());
        }
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).map_err(err)?;
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .map_err(err)?;
        let mut jls = rustls::jls::JlsServerConfig::default().enable(true);
        for (user, pass) in users {
            jls = jls.add_user(pass.clone(), user.clone());
        }
        if !sni.is_empty() {
            jls = jls.with_server_name(sni.to_owned());
        }
        tls.jls_config = jls.into();
        tls.alpn_protocols = alpn(protocols);
        let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls).map_err(err)?,
        ));
        cfg.transport_config(transport());
        let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        let socket = runtime.wrap_udp_socket(socket.into_std()?)?;
        #[cfg(target_os = "macos")]
        let socket = bound::wrap(socket)?;
        Ok(Self(Endpoint::new_with_abstract_socket(
            Default::default(),
            Some(cfg),
            socket,
            runtime,
        )?))
    }
    pub async fn accept(
        &self,
    ) -> Option<impl std::future::Future<Output = io::Result<Arc<Peer>>> + Send + 'static> {
        let incoming = self.0.accept().await?;
        let endpoint = self.0.clone();
        Some(async move { Peer::new(incoming.await.map_err(err)?, endpoint) })
    }
}
pub struct Peer {
    conn: Connection,
    endpoint: Endpoint,
    router: Router,
}
impl Peer {
    fn new(conn: Connection, endpoint: Endpoint) -> io::Result<Arc<Self>> {
        if conn.is_jls() != Some(true) {
            conn.close(0u8.into(), b"");
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let router = Router::start(conn.clone());
        Ok(Arc::new(Self {
            conn,
            endpoint,
            router,
        }))
    }
    pub fn user(&self) -> Option<String> {
        self.conn.jls_chosen_user()
    }
    pub fn remote(&self) -> SocketAddr {
        self.conn.remote_address()
    }
    pub async fn accept(self: &Arc<Self>) -> io::Result<Duplex> {
        let (send, recv) = self.conn.accept_bi().await.map_err(err)?;
        Ok(Duplex {
            send,
            recv,
            _peer: Arc::clone(self),
        })
    }
}
pub struct Duplex {
    send: SendStream,
    recv: RecvStream,
    _peer: Arc<Peer>,
}
impl Duplex {
    pub fn packets(self, stream: bool) -> Packets {
        Packets::new(self._peer, self.send, self.recv, stream)
    }
}
impl ProxyConn for Duplex {}
impl AsyncRead for Duplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}
impl AsyncWrite for Duplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
