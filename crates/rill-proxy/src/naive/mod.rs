//! NaiveProxy over TLS and HTTP/2 CONNECT.
mod padding;
use crate::dialer::TcpDialer;
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http::{HeaderValue, Method, Request};
pub use padding::Padded;
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use rill_transport::{
    h2_common::{self, H2Stream, RecvState},
    tls::{TlsConfig, TlsLayer},
    Stream,
};
use std::sync::Arc;

type Sender = h2::client::SendRequest<Bytes>;

/// Serialize only cold starts. Existing streams keep their original
/// connection after a session flush.
#[derive(Default)]
struct Session {
    ready: parking_lot::Mutex<Option<Sender>>,
    init: tokio::sync::Mutex<()>,
}

pub struct Naive {
    name: String,
    addr: String,
    host: String,
    port: u16,
    tls: TlsLayer,
    auth: Option<HeaderValue>,
    health: ProxyHealth,
    uot: Option<u8>,
    dialer: Arc<dyn TcpDialer>,
    pool: parking_lot::Mutex<[Arc<Session>; 2]>,
}

pub fn padding_header() -> String {
    let mut value = String::with_capacity(62);
    for byte in rand::random::<[u8; 16]>() {
        value.push(b"!#$()+<>?@[]^\x60{}"[usize::from(byte & 15)] as char);
    }
    value.extend(std::iter::repeat_n('~', rand::random_range(14..=46)));
    value
}

fn proxy_err(e: impl std::fmt::Display) -> RillError {
    RillError::Proxy(format!("naive: {e}"))
}

pub struct Options<'a> {
    pub server: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub password: &'a str,
    pub sni: &'a str,
    pub ca: &'a str,
    pub uot: Option<u8>,
}

impl Naive {
    pub fn new(name: &str, o: &Options<'_>, dialer: Arc<dyn TcpDialer>) -> Result<Self> {
        if o.server.is_empty()
            || o.port == 0
            || o.username.contains(':')
            || (o.username.is_empty() && !o.password.is_empty())
        {
            return Err(RillError::Config(
                "invalid naive server, port or username".into(),
            ));
        }
        let mut config = TlsConfig::new(if o.sni.is_empty() { o.server } else { o.sni });
        config.alpn.push("h2".into());
        if !o.ca.is_empty() {
            let certs = boring::x509::X509::stack_from_pem(o.ca.as_bytes()).map_err(proxy_err)?;
            if certs.is_empty() {
                return Err(proxy_err("expected inline PEM ca"));
            }
            for cert in certs {
                config
                    .additional_roots
                    .push(cert.to_der().map_err(proxy_err)?);
            }
        }
        let tls = TlsLayer::new(&config).map_err(proxy_err)?;
        let auth = if o.username.is_empty() {
            None
        } else {
            let basic = STANDARD.encode(format!("{}:{}", o.username, o.password));
            let mut value = HeaderValue::from_str(&format!("Basic {basic}")).map_err(proxy_err)?;
            value.set_sensitive(true);
            Some(value)
        };
        let addr = rill_common::metadata_ip_literal(o.server).map_or_else(
            || format!("{}:{}", o.server, o.port),
            |ip| std::net::SocketAddr::new(ip, o.port).to_string(),
        );
        Ok(Self {
            name: name.into(),
            addr,
            host: o.server.into(),
            port: o.port,
            tls,
            auth,
            health: ProxyHealth::new(),
            uot: o.uot,
            dialer,
            pool: Default::default(),
        })
    }

    async fn handshake(&self, raw: Box<dyn Stream>) -> Result<Sender> {
        let tls = self
            .tls
            .connect_typed(raw)
            .await
            .map_err(|e| proxy_err(e.into_transport()))?;
        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
            return Err(proxy_err("server did not negotiate h2"));
        }
        let (send, driver) = h2_common::client_handshake(Box::new(tls))
            .await
            .map_err(proxy_err)?;
        tokio::spawn(driver);
        Ok(send)
    }

    async fn sender(&self, internal: bool) -> Result<Sender> {
        let session = Arc::clone(&self.pool.lock()[usize::from(internal)]);
        let ready = session.ready.lock().clone();
        if let Some(sender) = ready {
            if let Ok(send) = sender.ready().await {
                return Ok(send);
            }
        }
        let _guard = session.init.lock().await;
        let cached = session.ready.lock().clone();
        if let Some(sender) = cached {
            if let Ok(send) = sender.ready().await {
                return Ok(send);
            }
        }
        let raw = self.dialer.dial(&self.host, self.port, internal).await?;
        let send = self
            .handshake(raw)
            .await?
            .ready()
            .await
            .map_err(proxy_err)?;
        *session.ready.lock() = Some(send.clone());
        Ok(send)
    }

    async fn open(&self, mut sender: Sender, target: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri(target.remote_address().to_string())
            .version(http::Version::HTTP_2)
            .header("padding-type-request", "1")
            .header("padding", padding_header());
        if let Some(auth) = &self.auth {
            request = request.header("proxy-authorization", auth);
        }
        let request = request.body(()).map_err(proxy_err)?;
        let (head, send) = sender.send_request(request, false).map_err(proxy_err)?;
        let response = head.await.map_err(proxy_err)?;
        if !response.status().is_success() {
            return Err(proxy_err(response.status()));
        }
        let padded = match response
            .headers()
            .get("padding-type-reply")
            .map(HeaderValue::as_bytes)
        {
            Some(b"1") => true,
            Some(b"0") => false,
            None => response.headers().contains_key("padding"),
            _ => return Err(proxy_err("invalid padding negotiation")),
        };
        let stream = H2Stream::new(send, RecvState::ready(response.into_body()));
        Ok(Box::new(Padded::new(stream, padded)))
    }
}

impl ProxyConn for Padded<H2Stream> {}

#[async_trait]
impl ProxyAdapter for Naive {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Naive
    }
    fn support_udp(&self) -> bool {
        self.uot.is_some()
    }
    fn reset_sessions(&self) {
        *self.pool.lock() = Default::default();
    }
    async fn dial_tcp(&self, target: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.open(self.sender(target.is_internal()).await?, target)
            .await
    }
    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        target: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        self.open(
            self.handshake(Box::new(stream))
                .await?
                .ready()
                .await
                .map_err(proxy_err)?,
            target,
        )
        .await
    }
    async fn dial_udp(&self, target: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        use tokio::io::AsyncWriteExt;
        let version = self.uot.ok_or(RillError::UdpNotSupported)?;
        let ip = target.dst_ip.ok_or_else(|| {
            RillError::NotSupported("naive UDP requires a resolved target".into())
        })?;
        let magic = Metadata {
            internal: target.is_internal(),
            host: if version == 2 {
                "sp.v2.udp-over-tcp.arpa"
            } else {
                "sp.udp-over-tcp.arpa"
            }
            .into(),
            dst_port: 0,
            ..Default::default()
        };
        let mut stream = self.dial_tcp(&magic).await?;
        if version == 2 {
            let mut request = Vec::with_capacity(20);
            request.push(0); // non-connect mode, destination on every datagram
            match ip {
                std::net::IpAddr::V4(ip) => {
                    request.push(1);
                    request.extend_from_slice(&ip.octets());
                }
                std::net::IpAddr::V6(ip) => {
                    request.push(4);
                    request.extend_from_slice(&ip.octets());
                }
            }
            request.extend_from_slice(&target.dst_port.to_be_bytes());
            stream.write_all(&request).await?;
        }
        Ok(Box::new(crate::uot_packet::UotPacketConn::new(Box::new(
            stream,
        ))))
    }
}
