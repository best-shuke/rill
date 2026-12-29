//! Named TCP/UDP forwarding and authenticated stream inbounds.
mod anytls;
mod connect;
mod quic;
mod realm;
mod segmented;
#[cfg(feature = "shadowquic")]
mod shadowquic;
mod snell;
mod udp;

use crate::{set_inbound_nodelay, DEFAULT_HANDSHAKE_TIMEOUT};
use boring::ssl::SslAcceptor;
use rill_common::{
    inbound::{Protocol, Server},
    ConnType, Metadata, Network,
};
use rill_tunnel::{route_inbound_tcp_with_socket, Tunnel, TunnelInner};
use sha2::{Digest, Sha224};
use smol_str::SmolStr;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    time::timeout,
};

#[derive(Clone, PartialEq, Eq, Hash)]
struct Target {
    host: SmolStr,
    ip: Option<IpAddr>,
    port: u16,
}

impl Target {
    fn new(name: &str, port: u16) -> Self {
        let ip = rill_common::metadata_ip_literal(name);
        let host = if ip.is_some() {
            SmolStr::default()
        } else if name.bytes().any(|b| b.is_ascii_uppercase()) {
            name.to_ascii_lowercase().into()
        } else {
            name.into()
        };
        Self { host, ip, port }
    }

    fn apply(&self, meta: &mut Metadata) {
        meta.host = self.host.clone();
        meta.dst_ip = self.ip;
        meta.dst_port = self.port;
    }
}

enum Handler {
    Sudoku(rill_proxy::sudoku::Settings),
    Mieru(rill_proxy::mieru::Server),
    Realm(Arc<realm::Registry>),
    Quic(ConnType),
    Fixed(Target),
    Snell(snell::Settings),
    Vmess(rill_proxy::vmess::server::Server),
    Vless(Vec<(SmolStr, [u8; 16])>),
    AnyTls(Vec<(SmolStr, [u8; 32])>),
    Connect {
        users: Vec<(SmolStr, String)>,
        trust: bool,
    },
    Trojan(Vec<(SmolStr, [u8; 56])>),
}

struct Listener {
    inner: Arc<TunnelInner>,
    name: SmolStr,
    port: u16,
    handler: Handler,
    tls: Option<SslAcceptor>,
    idle: Duration,
    max: usize,
    flow_limit: Option<Arc<Semaphore>>,
    stream_limit: Option<Arc<Semaphore>>,
}

fn limit(max: usize) -> Option<Arc<Semaphore>> {
    (max != 0).then(|| Arc::new(Semaphore::new(max.min(Semaphore::MAX_PERMITS))))
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid proxy request")
}

async fn bind_inbound_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind(addr).await
}

/// Bind all required sockets before starting either accept loop.
pub async fn start(
    tunnel: Tunnel,
    name: &str,
    addr: SocketAddr,
    config: &Server,
    max: usize,
) -> io::Result<SocketAddr> {
    if matches!(
        config.protocol,
        Protocol::Tuic { .. } | Protocol::Hysteria2 { .. }
    ) {
        let socket = bind_inbound_udp(addr).await?;
        return quic::start(&tunnel, name, socket, config, max);
    }
    if matches!(config.protocol, Protocol::ShadowQuic { .. }) {
        #[cfg(feature = "shadowquic")]
        return shadowquic::start(&tunnel, name, bind_inbound_udp(addr).await?, config, max);
        #[cfg(not(feature = "shadowquic"))]
        return Err(io::ErrorKind::Unsupported.into());
    }
    let tls = config
        .identity
        .as_ref()
        .map(|(cert, key)| {
            rill_transport::tls::server::build_http(
                cert,
                key,
                matches!(
                    config.protocol,
                    Protocol::Naive(_) | Protocol::TrustTunnel(_)
                ),
                matches!(config.protocol, Protocol::Realm { .. }),
            )
        })
        .transpose()?;
    let (handler, tcp, udp) = match &config.protocol {
        Protocol::Sudoku {
            key,
            ascii,
            aes,
            http,
        } => (
            Handler::Sudoku(rill_proxy::sudoku::Settings::new(key, *ascii, *aes, *http)?),
            true,
            false,
        ),
        Protocol::Mieru { users, mandatory } => (
            Handler::Mieru(rill_proxy::mieru::Server::new(users, *mandatory)),
            true,
            false,
        ),
        Protocol::Realm {
            token,
            pattern,
            max,
            per_ip,
            proxy_header,
        } => (
            Handler::Realm(realm::Registry::new(
                token,
                pattern,
                *max,
                *per_ip,
                proxy_header,
            )?),
            true,
            false,
        ),
        Protocol::ShadowQuic { .. } | Protocol::Tuic { .. } | Protocol::Hysteria2 { .. } => {
            unreachable!()
        }
        Protocol::Tunnel {
            host,
            port,
            tcp,
            udp,
        } => (Handler::Fixed(Target::new(host, *port)), *tcp, *udp),
        Protocol::AnyTls(users) => (
            Handler::AnyTls(
                users
                    .iter()
                    .map(|(name, password)| (name.into(), anytls_rs::hash_password(password)))
                    .collect(),
            ),
            true,
            false,
        ),
        Protocol::Naive(users) | Protocol::TrustTunnel(users) => {
            use base64::{engine::general_purpose::STANDARD, Engine};
            if tls.is_none() {
                return Err(invalid());
            }
            (
                Handler::Connect {
                    trust: matches!(config.protocol, Protocol::TrustTunnel(_)),
                    users: users
                        .iter()
                        .map(|(name, password)| {
                            let basic = STANDARD.encode(format!("{name}:{password}"));
                            (name.into(), format!("Basic {basic}"))
                        })
                        .collect(),
                },
                true,
                false,
            )
        }
        Protocol::Snell {
            psk,
            version,
            udp,
            unshaped,
        } => (
            Handler::Snell(snell::Settings::new(psk, *version, *udp, *unshaped)),
            true,
            false,
        ),
        Protocol::Vmess(users) => (
            Handler::Vmess(rill_proxy::vmess::server::Server::new(users)),
            true,
            false,
        ),
        Protocol::Vless(users) => (
            Handler::Vless(users.iter().map(|(name, id)| (name.into(), *id)).collect()),
            true,
            false,
        ),
        Protocol::Trojan(users) => (
            Handler::Trojan(
                users
                    .iter()
                    .map(|(name, password)| {
                        let mut digest = [0; 56];
                        hex::encode_to_slice(Sha224::digest(password.as_bytes()), &mut digest)
                            .expect("SHA224 hex length");
                        (name.into(), digest)
                    })
                    .collect(),
            ),
            true,
            false,
        ),
    };
    let mut bound = addr;
    let tcp = if tcp {
        let socket = TcpListener::bind(addr).await?;
        bound = socket.local_addr()?;
        Some(socket)
    } else {
        None
    };
    let udp = if udp {
        let socket = bind_inbound_udp(bound).await?;
        bound = socket.local_addr()?;
        Some(socket)
    } else {
        None
    };
    let listener = Arc::new(Listener {
        inner: Arc::clone(tunnel.inner()),
        name: name.into(),
        port: bound.port(),
        handler,
        tls,
        idle: Duration::from_secs(config.udp_timeout),
        max,
        flow_limit: limit(max),
        stream_limit: limit(max),
    });
    if let Some(socket) = udp {
        tokio::spawn(udp::forward(Arc::clone(&listener), socket));
    }
    if let Some(socket) = tcp {
        tokio::spawn(listener.accept(socket));
    }
    Ok(bound)
}

impl Listener {
    fn metadata(&self, peer: SocketAddr) -> Metadata {
        Metadata {
            conn_type: match self.handler {
                Handler::Realm(_) => unreachable!(),
                Handler::Sudoku(_) => ConnType::Sudoku,
                Handler::Mieru(_) => ConnType::Mieru,
                Handler::Quic(kind) => kind,
                Handler::Fixed(_) => ConnType::PortForward,
                Handler::Snell(_) => ConnType::Snell,
                Handler::AnyTls(_) => ConnType::AnyTls,
                Handler::Connect { trust: true, .. } => ConnType::TrustTunnel,
                Handler::Connect { trust: false, .. } => ConnType::Naive,
                Handler::Vmess(_) => ConnType::Vmess,
                Handler::Vless(_) => ConnType::Vless,
                Handler::Trojan(_) => ConnType::Trojan,
            },
            src_ip: Some(peer.ip()),
            src_port: peer.port(),
            in_name: self.name.clone(),
            in_port: self.port,
            ..Default::default()
        }
    }

    async fn accept(self: Arc<Self>, socket: TcpListener) {
        let limit = limit(self.max);
        loop {
            let permit = if let Some(sem) = &limit {
                Arc::clone(sem).acquire_owned().await.ok()
            } else {
                None
            };
            let (stream, peer) = match socket.accept().await {
                Ok(pair) => pair,
                Err(e) => {
                    tracing::warn!("{} accept: {e}", self.name);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            set_inbound_nodelay(&stream);
            let listener = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                let result = if let Handler::Realm(registry) = &listener.handler {
                    if let Some(tls) = &listener.tls {
                        let Ok(Ok(stream)) =
                            timeout(DEFAULT_HANDSHAKE_TIMEOUT, tokio_boring::accept(tls, stream))
                                .await
                        else {
                            return;
                        };
                        registry.serve(stream, peer.ip()).await
                    } else {
                        registry.serve(stream, peer.ip()).await
                    }
                } else if let Some(tls) = &listener.tls {
                    let stream = rill_transport::tls::ReadAhead::new(stream);
                    match timeout(DEFAULT_HANDSHAKE_TIMEOUT, tokio_boring::accept(tls, stream))
                        .await
                    {
                        Ok(Ok(stream)) if matches!(listener.handler, Handler::Connect { .. }) => {
                            if stream.ssl().selected_alpn_protocol() != Some(b"h2") {
                                return;
                            }
                            listener.connect_h2(stream, peer).await
                        }
                        Ok(Ok(stream)) if matches!(listener.handler, Handler::AnyTls(_)) => {
                            listener.anytls(stream, peer).await
                        }
                        Ok(Ok(mut stream)) => {
                            stream.get_mut().set_enabled(true);
                            listener.serve(stream, peer, |_| None).await
                        }
                        _ => return,
                    }
                } else if let Handler::Mieru(server) = &listener.handler {
                    segmented::mieru(&listener, server, stream, peer).await
                } else if let Handler::Sudoku(server) = &listener.handler {
                    segmented::sudoku(&listener, server, stream, peer).await
                } else if let Handler::Snell(options) = &listener.handler {
                    options.accept(&listener, stream, peer).await
                } else if matches!(listener.handler, Handler::AnyTls(_)) {
                    listener.anytls(stream, peer).await
                } else {
                    listener.serve(stream, peer, |s| Some(s)).await
                };
                if let Err(e) = result {
                    tracing::debug!("{} inbound {peer}: {e}", listener.name);
                }
            });
        }
    }

    async fn serve<S: rill_transport::Stream>(
        &self,
        mut stream: S,
        peer: SocketAddr,
        tcp: fn(&S) -> Option<&TcpStream>,
    ) -> io::Result<()> {
        let mut meta = self.metadata(peer);
        if let Handler::Vmess(server) = &self.handler {
            let mut request =
                timeout(DEFAULT_HANDSHAKE_TIMEOUT, server.accept(Box::new(stream))).await??;
            meta.in_user = request.user;
            if request.command == 3 {
                meta.network = Network::Udp;
                return udp::stream(self, request.stream, meta, None).await;
            }
            let mut address = request.destination.as_slice();
            let port = address.read_u16().await?;
            let target = read_target(&mut address, Some(port)).await?;
            if !address.is_empty() || target.port == 0 {
                return Err(invalid());
            }
            if request.command == 2 {
                meta.network = Network::Udp;
                return udp::stream(self, request.stream, meta, Some(target)).await;
            }
            target.apply(&mut meta);
            meta.network = Network::Tcp;
            rill_tunnel::route_inbound_tcp(&self.inner, &mut request.stream, meta, &[]).await;
            return Ok(());
        }
        let target = timeout(
            DEFAULT_HANDSHAKE_TIMEOUT,
            self.handler.handshake(&mut stream, &mut meta),
        )
        .await??;
        if meta.network == Network::Udp {
            return udp::stream(self, stream, meta, target).await;
        }
        let target = target.ok_or_else(invalid)?;
        if target.port == 0 {
            return Err(invalid());
        }
        target.apply(&mut meta);
        route_inbound_tcp_with_socket(&self.inner, &mut stream, meta, &[], tcp).await;
        Ok(())
    }
}

fn authenticate<const N: usize>(
    users: &[(SmolStr, [u8; N])],
    key: &[u8],
) -> io::Result<Option<SmolStr>> {
    let (name, _) = users
        .iter()
        .find(|(_, v)| bool::from(v.ct_eq(key)))
        .ok_or_else(invalid)?;
    Ok((!name.is_empty()).then(|| name.clone()))
}

impl Handler {
    async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        meta: &mut Metadata,
    ) -> io::Result<Option<Target>> {
        meta.network = Network::Tcp;
        match self {
            Self::Realm(_)
            | Self::Sudoku(_)
            | Self::Mieru(_)
            | Self::Quic(_)
            | Self::Vmess(_)
            | Self::Snell(_)
            | Self::AnyTls(_)
            | Self::Connect { .. } => Err(invalid()),
            Self::Fixed(target) => Ok(Some(target.clone())),
            Self::Vless(users) => {
                // CommandMux carries its own destination inside each frame.
                let mut header = [0; 19];
                stream.read_exact(&mut header).await?;
                if header[0] != 0 || header[17] != 0 {
                    return Err(invalid());
                }
                meta.in_user = authenticate(users, &header[1..17])?;
                match header[18] {
                    1 => (),
                    2 => meta.network = Network::Udp,
                    3 => {
                        meta.network = Network::Udp;
                        stream.write_all(&[0, 0]).await?;
                        return Ok(None);
                    }
                    _ => return Err(invalid()),
                }
                let port = stream.read_u16().await?;
                let target = read_target(stream, Some(port)).await?;
                stream.write_all(&[0, 0]).await?;
                Ok(Some(target))
            }
            Self::Trojan(users) => {
                let mut header = [0; 59];
                stream.read_exact(&mut header).await?;
                if &header[56..58] != b"\r\n" {
                    return Err(invalid());
                }
                meta.in_user = authenticate(users, &header[..56])?;
                match header[58] {
                    1 => (),
                    3 => meta.network = Network::Udp,
                    _ => return Err(invalid()),
                }
                let target = read_target(stream, None).await?;
                if stream.read_u16().await? != 0x0d0a {
                    return Err(invalid());
                }
                Ok(Some(target))
            }
        }
    }
}

async fn read_target<R: AsyncRead + Unpin>(
    reader: &mut R,
    vless_port: Option<u16>,
) -> io::Result<Target> {
    let atyp = reader.read_u8().await?;
    read_address(reader, atyp, vless_port).await
}

async fn read_address<R: AsyncRead + Unpin>(
    reader: &mut R,
    atyp: u8,
    vless_port: Option<u16>,
) -> io::Result<Target> {
    let ip = match (atyp, vless_port.is_some()) {
        (1, _) => Some(IpAddr::from(reader.read_u32().await?.to_be_bytes())),
        (3, true) | (4, false) => Some(IpAddr::from(reader.read_u128().await?.to_be_bytes())),
        (2, true) | (3, false) => None,
        _ => return Err(invalid()),
    };
    let mut target = if let Some(ip) = ip {
        Target {
            ip: Some(ip),
            host: SmolStr::default(),
            port: 0,
        }
    } else {
        let n = reader.read_u8().await? as usize;
        let mut buf = [0; 255];
        reader.read_exact(&mut buf[..n]).await?;
        let host = std::str::from_utf8(&buf[..n]).map_err(|_| invalid())?;
        if host.is_empty()
            || host.chars().any(|c| c.is_control() || c.is_whitespace())
            || host.contains([':', '/', '[', ']'])
        {
            return Err(invalid());
        }
        Target::new(host, 0)
    };
    target.port = match vless_port {
        Some(p) => p,
        None => reader.read_u16().await?,
    };
    if target.port == 0 && !is_uot(&target.host) {
        return Err(invalid());
    }
    Ok(target)
}

fn is_uot(host: &str) -> bool {
    matches!(host, "sp.udp-over-tcp.arpa" | "sp.v2.udp-over-tcp.arpa")
}

impl Listener {
    /// Both AnyTLS and Naive multiplex TCP and sing UoT on the same session.
    async fn route_stream<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        mut stream: S,
        mut meta: Metadata,
    ) {
        if meta.dst_port != 0 {
            rill_tunnel::route_inbound_tcp(&self.inner, &mut stream, meta, &[]).await;
            return;
        }
        if !is_uot(&meta.host) {
            return;
        }
        if meta.host == "sp.v2.udp-over-tcp.arpa" {
            let request = async {
                if stream.read_u8().await? != 0 {
                    return Err(invalid());
                }
                read_target(&mut stream, None).await
            };
            if !matches!(timeout(DEFAULT_HANDSHAKE_TIMEOUT, request).await, Ok(Ok(_))) {
                return;
            }
        }
        meta.network = Network::Udp;
        let _ = udp::stream(self, stream, meta, None).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct() -> Tunnel {
        let resolver = Arc::new(rill_dns::Resolver::new(
            vec![],
            vec![],
            rill_common::DnsMode::Normal,
            rill_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        tunnel.set_mode(rill_common::TunnelMode::Direct);
        tunnel
    }

    #[tokio::test]
    async fn trusttunnel_udp_separates_sources_and_bounds_frames() {
        use rill_proxy::trusttunnel_wire::{address, put_address};
        let tunnel = direct();
        let server = Listener {
            inner: Arc::clone(tunnel.inner()),
            name: "tt".into(),
            port: 443,
            handler: Handler::Connect {
                users: Vec::new(),
                trust: true,
            },
            tls: None,
            idle: Duration::from_secs(3),
            max: 2,
            flow_limit: limit(2),
            stream_limit: limit(2),
        };
        let meta = server.metadata("127.0.0.1:3210".parse().unwrap());
        assert_eq!(meta.conn_type, ConnType::TrustTunnel);
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = echo.local_addr().unwrap();
        let (mut client, io) = tokio::io::duplex(256);
        let job = tokio::spawn(async move { udp::trusttunnel(&server, io, meta).await });
        let mut peers = Vec::new();
        for source in ["0.0.0.0:1234", "[::1]:1234"] {
            let source = source.parse().unwrap();
            let mut request = vec![0, 0, 0, 41];
            put_address(&mut request, source);
            put_address(&mut request, remote);
            request.extend_from_slice(b"\x03app!");
            client.write_all(&request).await.unwrap();
            let mut data = [0; 8];
            let (n, peer) = timeout(Duration::from_secs(2), echo.recv_from(&mut data))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&data[..n], b"!");
            peers.push((source, peer));
        }
        assert_ne!(peers[0].1, peers[1].1);
        for (source, peer) in peers.into_iter().rev() {
            echo.send_to(b"ok", peer).await.unwrap();
            let mut response = [0u8; 42];
            timeout(Duration::from_secs(2), client.read_exact(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response[..4], [0, 0, 0, 38]);
            assert_eq!(address(response[4..22].try_into().unwrap()), remote);
            assert_eq!(address(response[22..40].try_into().unwrap()), source);
            assert_eq!(&response[40..], b"ok");
        }
        client.write_u32(u32::MAX).await.unwrap();
        assert_eq!(
            job.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn server_udp_only_respects_limit_and_expires() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = Server {
            protocol: Protocol::Tunnel {
                host: "127.0.0.1".into(),
                port: echo.local_addr().unwrap().port(),
                tcp: false,
                udp: true,
            },
            identity: None,
            udp_timeout: 1,
        };
        let bound = start(direct(), "fixed", "127.0.0.1:0".parse().unwrap(), &cfg, 1)
            .await
            .unwrap();
        let _tcp = TcpListener::bind(bound).await.unwrap();
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0; 1];
        a.send_to(b"a", bound).await.unwrap();
        timeout(Duration::from_secs(2), echo.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"a");
        b.send_to(b"b", bound).await.unwrap();
        assert!(
            timeout(Duration::from_millis(100), echo.recv_from(&mut buf))
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(1050)).await;
        b.send_to(b"c", bound).await.unwrap();
        timeout(Duration::from_secs(2), echo.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"c");
    }

    #[tokio::test]
    async fn server_vless_udp_keeps_first_packet_after_handshake() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = Server {
            protocol: Protocol::Vless(vec![("bob".into(), [5; 16])]),
            identity: None,
            udp_timeout: 5,
        };
        let bound = start(direct(), "v", "127.0.0.1:0".parse().unwrap(), &cfg, 3)
            .await
            .unwrap();
        let mut socket = TcpStream::connect(bound).await.unwrap();
        let mut req = vec![0];
        req.extend_from_slice(&[5; 16]);
        req.extend_from_slice(&[0, 2]);
        req.extend_from_slice(&echo.local_addr().unwrap().port().to_be_bytes());
        req.extend_from_slice(&[1, 127, 0, 0, 1, 0, 1, 7]);
        socket.write_all(&req).await.unwrap();
        let mut packet = [0; 1];
        let (_, addr) = timeout(Duration::from_secs(2), echo.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet, [7]);
        echo.send_to(&[9], addr).await.unwrap();
        let mut response = [0; 5];
        timeout(Duration::from_secs(2), socket.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response, [0, 0, 0, 1, 9]);
    }

    #[tokio::test]
    async fn trojan_session_routes_and_labels_each_udp_target() {
        let cfg = Server {
            protocol: Protocol::Trojan(vec![("alice".into(), "pass".into())]),
            identity: None,
            udp_timeout: 5,
        };
        let bound = start(direct(), "test", "127.0.0.1:0".parse().unwrap(), &cfg, 3)
            .await
            .unwrap();
        let mut client = TcpStream::connect(bound).await.unwrap();
        let mut req = hex::encode(Sha224::digest(b"pass")).into_bytes();
        req.extend_from_slice(b"\r\n\x03\x01\x7f\0\0\x01\0\x01\r\n");
        let mut peers = Vec::new();
        for i in 1..=2 {
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut frame = vec![1, 127, 0, 0, 1];
            frame.extend_from_slice(&echo.local_addr().unwrap().port().to_be_bytes());
            frame.extend_from_slice(&[0, 1, 13, 10, i]);
            req.extend_from_slice(&frame);
            peers.push((echo, frame));
        }
        client.write_all(&req).await.unwrap();
        for (echo, frame) in peers.into_iter().rev() {
            let mut packet = [0; 1];
            let (_, src) = timeout(Duration::from_secs(2), echo.recv_from(&mut packet))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(packet, [frame[11]]);
            echo.send_to(&packet, src).await.unwrap();
            let mut response = [0; 12];
            timeout(Duration::from_secs(2), client.read_exact(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response[..], frame);
        }
    }
}
