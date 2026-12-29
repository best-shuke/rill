//! MASQUE CONNECT-IP. HTTP/2 uses unprefixed IP capsules. HTTP/3
//! datagrams include a quarter stream ID and a context ID.
use crate::{
    dialer::TcpDialer,
    hysteria2::proto::put_varint,
    ip_stack::{Link, Stack},
    quic_session::{self, Event, Session, Stream},
    tuic::wire::varint,
};
use boring::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::EcKey,
    hash::MessageDigest,
    pkey::{PKey, Private, Public},
    ssl::{SslConnector, SslContextBuilder, SslMethod, SslVerifyMode},
    x509::{X509Name, X509},
};
use futures::StreamExt;
use quiche::h3::{qpack, Header, NameValue};
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use rill_transport::h2_common::{self, H2Stream, RecvState};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::timeout,
};

pub struct Options {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub uri: http::Uri,
    pub ips: Vec<IpAddr>,
    pub mtu: usize,
    pub udp: bool,
    pub h2: bool,
    pub insecure: bool,
    pub timeout: Duration,
}
struct Identity {
    cert: X509,
    key: PKey<Private>,
    pin: PKey<Public>,
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
impl Identity {
    fn new(private: &[u8], public: &[u8]) -> std::result::Result<Self, boring::error::ErrorStack> {
        let key = PKey::from_ec_key(EcKey::private_key_from_der(private)?)?;
        let pin = PKey::public_key_from_der(public)?;
        pin.ec_key()?.check_key()?;
        key.ec_key()?.check_key()?;
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
        cert.set_serial_number(&serial)?;
        let name = X509Name::builder()?.build();
        cert.set_subject_name(&name)?;
        cert.set_issuer_name(&name)?;
        cert.set_pubkey(&key)?;
        let start = Asn1Time::days_from_now(0)?;
        let end = Asn1Time::days_from_now(1)?;
        cert.set_not_before(&start)?;
        cert.set_not_after(&end)?;
        cert.sign(&key, MessageDigest::sha256())?;
        Ok(Self {
            cert: cert.build(),
            key,
            pin,
        })
    }
    fn configure(&self, ssl: &mut SslContextBuilder, insecure: bool) -> io::Result<()> {
        ssl.set_certificate(&self.cert).map_err(err)?;
        ssl.set_private_key(&self.key).map_err(err)?;
        ssl.check_private_key().map_err(err)?;
        if insecure {
            ssl.set_verify(SslVerifyMode::NONE);
        } else {
            let pin = self.pin.clone();
            ssl.set_verify_callback(SslVerifyMode::PEER, move |_, ctx| {
                ctx.error_depth() > 0
                    || ctx
                        .current_cert()
                        .and_then(|c| c.public_key().ok())
                        .is_some_and(|key| key.public_eq(&pin))
            });
        }
        Ok(())
    }
}
pub struct Masque {
    name: String,
    addr: String,
    options: Options,
    identity: Identity,
    dialer: Arc<dyn TcpDialer>,
    health: ProxyHealth,
    slot: parking_lot::Mutex<Arc<Mutex<Option<Arc<Stack>>>>>,
}
impl Masque {
    pub fn new(
        name: &str,
        o: Options,
        private: &[u8],
        public: &[u8],
        dialer: Arc<dyn TcpDialer>,
    ) -> Result<Self> {
        if o.ips.is_empty()
            || o.ips
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
            || o.server.is_empty()
            || o.sni.is_empty()
            || o.uri.scheme_str() != Some("https")
            || o.uri.authority().is_none()
            || !(1280..=if o.h2 { 9000 } else { 1280 }).contains(&o.mtu)
        {
            return Err(RillError::Config(
                "invalid MASQUE endpoint, IP, URI or MTU".into(),
            ));
        }
        let identity = Identity::new(private, public)
            .map_err(|_| RillError::Config("invalid MASQUE ECDSA keys".into()))?;
        Ok(Self {
            name: name.into(),
            addr: format!("{}:{}", o.server, o.port),
            options: o,
            identity,
            dialer,
            health: ProxyHealth::new(),
            slot: Default::default(),
        })
    }
    async fn h2(&self, internal: bool) -> io::Result<H2Stream> {
        let o = &self.options;
        let raw = self.dialer.dial(&o.server, o.port, internal).await?;
        let mut ssl = SslConnector::builder(SslMethod::tls()).map_err(err)?;
        self.identity.configure(&mut ssl, o.insecure)?;
        ssl.set_alpn_protos(b"\x02h2").map_err(err)?;
        let mut config = ssl.build().configure().map_err(err)?;
        config.set_verify_hostname(false);
        let tls = tokio_boring::connect(config, &o.sni, raw)
            .await
            .map_err(err)?;
        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
            return Err(invalid());
        }
        let (sender, driver) = h2_common::client_handshake(Box::new(tls))
            .await
            .map_err(err)?;
        let task = tokio::spawn(async move {
            let _ = driver.await;
        });
        let mut sender = sender.ready().await.map_err(err)?;
        let mut authority = o.uri.authority().ok_or_else(invalid)?.to_string();
        if o.uri.port().is_none() {
            authority.push_str(":443");
        }
        let request = http::Request::connect(authority)
            .header("cf-connect-proto", "cf-connect-ip")
            .header("pq-enabled", "false")
            .header("user-agent", "")
            .body(())
            .map_err(err)?;
        let (response, send) = sender.send_request(request, false).map_err(err)?;
        let response = response.await.map_err(err)?;
        if response.status() != 200 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(H2Stream::new(send, RecvState::ready(response.into_body())).with_conn_driver(task))
    }
    async fn h3(&self) -> io::Result<H3> {
        let o = &self.options;
        let peer = rill_common::resolve_host(&o.server, o.port).await?;
        let mut ssl = SslContextBuilder::new(SslMethod::tls()).map_err(err)?;
        self.identity.configure(&mut ssl, o.insecure)?;
        let session =
            quic_session::connect_with_tls(peer, &o.sni, ssl, &[], Arc::from([]), "").await?;
        let mut control = session.open(true)?;
        control
            .write_all(&[0, 4, 5, 0x33, 1, 0x42, 0x76, 1])
            .await?;
        let mut streams = vec![control];
        loop {
            let Event::Stream(mut peer) = session.event().await? else {
                continue;
            };
            if peer.id & 2 == 0 || streams.len() > 3 {
                return Err(invalid());
            }
            if varint(&mut peer).await? != 0 {
                streams.push(peer);
                continue;
            }
            if varint(&mut peer).await? != 4 {
                return Err(invalid());
            }
            let n = varint(&mut peer).await?;
            if n > 65536 {
                return Err(invalid());
            }
            let mut settings = (&mut peer).take(n);
            let mut datagrams = false;
            while settings.limit() > 0 {
                let id = varint(&mut settings).await?;
                let value = varint(&mut settings).await?;
                if id == 0x33 && value == 1 {
                    datagrams = true;
                }
            }
            if !datagrams {
                return Err(invalid());
            }
            streams.push(peer);
            break;
        }
        let mut request = session.open(false)?;
        let mut encoded = vec![0; 8192];
        let n = qpack::Encoder::new()
            .encode(
                &[
                    Header::new(b":method", b"CONNECT"),
                    Header::new(b":protocol", b"cf-connect-ip"),
                    Header::new(b":scheme", b"https"),
                    Header::new(
                        b":authority",
                        o.uri.authority().ok_or_else(invalid)?.as_str().as_bytes(),
                    ),
                    Header::new(
                        b":path",
                        o.uri
                            .path_and_query()
                            .map_or("/", |p| p.as_str())
                            .as_bytes(),
                    ),
                    Header::new(b"capsule-protocol", b"?1"),
                    Header::new(b"user-agent", b""),
                ],
                &mut encoded,
            )
            .map_err(|_| invalid())?;
        let mut buf = vec![1];
        put_varint(n as u64, &mut buf).map_err(err)?;
        buf.extend_from_slice(&encoded[..n]);
        request.write_all(&buf).await?;
        if varint(&mut request).await? != 1 {
            return Err(invalid());
        }
        let len = varint(&mut request).await?;
        if len > 65536 {
            return Err(invalid());
        }
        encoded.resize(len as usize, 0);
        request.read_exact(&mut encoded).await?;
        let headers = qpack::Decoder::new()
            .decode(&encoded, 65536)
            .map_err(|_| invalid())?;
        if !headers
            .iter()
            .any(|h| h.name() == b":status" && h.value() == b"200")
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        // ROUTE_ADVERTISEMENT inside an HTTP/3 DATA frame, both address families.
        let mut routes = vec![0, 46, 3, 44, 4];
        routes.extend_from_slice(&[0; 4]);
        routes.extend_from_slice(&[255; 4]);
        routes.extend_from_slice(&[0, 6]);
        routes.extend_from_slice(&[0; 16]);
        routes.extend_from_slice(&[255; 16]);
        routes.push(0);
        request.write_all(&routes).await?;
        Ok(H3 {
            session,
            streams,
            request,
        })
    }
    async fn stack(&self, internal: bool) -> io::Result<Arc<Stack>> {
        let slot = Arc::clone(&self.slot.lock());
        let mut current = slot.lock().await;
        if let Some(stack) = current.as_ref().filter(|s| s.running()) {
            return Ok(Arc::clone(stack));
        }
        let o = &self.options;
        let stack = if o.h2 {
            let stream = timeout(o.timeout, self.h2(internal)).await??;
            Stack::new(&o.ips, o.mtu, move |link| drive_h2(link, stream))
        } else {
            let h3 = timeout(o.timeout, self.h3()).await??;
            Stack::new(&o.ips, o.mtu, move |link| h3.drive(link))
        };
        *current = Some(Arc::clone(&stack));
        Ok(stack)
    }
}
struct H3 {
    session: Arc<Session>,
    streams: Vec<Stream>,
    request: Stream,
}
impl H3 {
    async fn drive(mut self, mut link: Link) -> io::Result<()> {
        let mut buf = [0; 2048];
        let mut data = Vec::with_capacity(1282);
        loop {
            tokio::select! {
            event=self.session.event()=>match event?{
            Event::Packet(packet)=>{if let Some(inner)=packet.strip_prefix(&[0,0]){link.incoming.receive(inner);}}
            Event::Stream(s)=>{if s.id&2==0||self.streams.len()>=4{return Err(invalid())} self.streams.push(s);}
            },
            res=self.request.read(&mut buf)=>if res?==0{return Ok(())},
            packet=link.outgoing.next()=>{
            let Some(packet)=packet else{return Ok(())};
            data.clear();data.extend_from_slice(&[0,0]);data.extend_from_slice(&packet);
            self.session.send_packet(&data)?;
            }
            }
        }
    }
}
async fn drive_h2(mut link: Link, stream: H2Stream) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(stream);
    let outgoing = link.outgoing.by_ref();
    let send = async {
        let mut buf = Vec::new();
        while let Some(packet) = outgoing.next().await {
            buf.clear();
            buf.push(0);
            put_varint(packet.len() as u64, &mut buf).map_err(err)?;
            buf.extend_from_slice(&packet);
            write.write_all(&buf).await?;
        }
        Ok(())
    };
    let recv = async {
        let mut packet = Vec::new();
        loop {
            let ty = varint(&mut read).await?;
            let n = varint(&mut read).await?;
            if n > 65535 {
                return Err(invalid());
            }
            packet.resize(n as usize, 0);
            read.read_exact(&mut packet).await?;
            if ty == 0 {
                link.incoming.receive(&packet);
            }
        }
    };
    tokio::select! {result=send=>result,result=recv=>result}
}
async fn target(m: &Metadata) -> io::Result<SocketAddr> {
    if let Some(ip) = m.dst_ip {
        Ok(SocketAddr::new(ip, m.dst_port))
    } else {
        rill_common::resolve_host(&m.host, m.dst_port).await
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for Masque {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Masque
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
        let addr = target(m).await?;
        self.stack(m.is_internal()).await?.tcp(addr).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(RillError::UdpNotSupported);
        }
        let addr = target(m).await?;
        self.stack(m.is_internal()).await?.udp(addr.ip()).await
    }
}
