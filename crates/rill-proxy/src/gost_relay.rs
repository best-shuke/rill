//! GOST relay v1 CONNECT, optionally over TLS, WebSocket and smux v1.
//! GOST can delay its reply until the destination writes back. Waiting for
//! the reply during dial would deadlock client-first protocols.
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};

use async_trait::async_trait;
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use rill_transport::Stream;
use smallvec::SmallVec;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{dialer::TcpDialer, framed_udp::FramedUdp, mux::smux, TransportChain};

pub struct GostRelay {
    name: String,
    server: String,
    port: u16,
    addr: String,
    auth: Vec<u8>,
    udp: bool,
    forward: bool,
    mux: bool,
    transport: TransportChain,
    dialer: Arc<dyn TcpDialer>,
    health: ProxyHealth,
}

pub struct Options<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub udp: bool,
    pub forward: bool,
    pub mux: bool,
}

type Request = SmallVec<[u8; 128]>;

impl GostRelay {
    pub fn new(
        name: &str,
        server: &str,
        port: u16,
        options: &Options<'_>,
        transport: TransportChain,
        dialer: Arc<dyn TcpDialer>,
    ) -> Result<Self> {
        if server.is_empty() || port == 0 {
            return Err(RillError::Config(
                "gost-relay requires server and port".into(),
            ));
        }
        let mut auth = Vec::new();
        let (user, pass) = (options.username.as_bytes(), options.password.as_bytes());
        if !user.is_empty() || !pass.is_empty() {
            if user.len() > 255 || pass.len() > 255 {
                return Err(RillError::Config(
                    "gost-relay credentials exceed 255 bytes".into(),
                ));
            }
            auth.reserve(5 + user.len() + pass.len());
            auth.push(1);
            auth.extend_from_slice(&((2 + user.len() + pass.len()) as u16).to_be_bytes());
            auth.push(user.len() as u8);
            auth.extend_from_slice(user);
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass);
        }
        let addr = match server.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, port).to_string(),
            Err(_) => format!("{server}:{port}"),
        };
        Ok(Self {
            name: name.into(),
            server: server.into(),
            port,
            addr,
            auth,
            udp: options.udp,
            forward: options.forward,
            mux: options.mux,
            transport,
            dialer,
            health: ProxyHealth::new(),
        })
    }

    fn request(&self, target: &Metadata, udp: bool) -> Result<Request> {
        let mut req = Request::new();
        req.extend_from_slice(&[1, if udp { 0x81 } else { 1 }, 0, 0]);
        req.extend_from_slice(&self.auth);
        if !self.forward {
            let start = req.len();
            req.extend_from_slice(&[2, 0, 0]);
            let ip = if udp || target.host.is_empty() {
                target.dst_ip
            } else {
                target.host.parse().ok()
            };
            match ip.map(|ip| ip.to_canonical()) {
                Some(IpAddr::V4(ip)) => {
                    req.push(1);
                    req.extend_from_slice(&ip.octets());
                }
                Some(IpAddr::V6(ip)) => {
                    req.push(4);
                    req.extend_from_slice(&ip.octets());
                }
                None if !target.host.is_empty() && target.host.len() <= 255 => {
                    req.extend_from_slice(&[3, target.host.len() as u8]);
                    req.extend_from_slice(target.host.as_bytes());
                }
                None => {
                    return Err(RillError::Proxy(
                        "gost-relay: missing or invalid target".into(),
                    ))
                }
            }
            req.extend_from_slice(&target.dst_port.to_be_bytes());
            let len = (req.len() - start - 3) as u16;
            req[start + 1..start + 3].copy_from_slice(&len.to_be_bytes());
        }
        req.extend_from_slice(&[4, 0, 2, 0, u8::from(udp)]);
        let len = (req.len() - 4) as u16;
        req[2..4].copy_from_slice(&len.to_be_bytes());
        Ok(req)
    }

    async fn connect(
        &self,
        raw: Box<dyn Stream>,
        target: &Metadata,
        udp: bool,
    ) -> Result<RelayStream> {
        let request = self.request(target, udp)?;
        let mut stream = self.transport.connect(raw).await?;
        if self.mux {
            let session = Arc::new(smux::Session::client_with_stream_buffer(
                stream,
                smux::MAX_RECEIVE_BUFFER,
            )?);
            stream = Box::new(session.open_stream().await?);
        }
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(RelayStream {
            stream,
            header: [0; 4],
            pos: Some(0),
        })
    }

    async fn dial(&self, target: &Metadata, udp: bool) -> Result<RelayStream> {
        let stream = self
            .dialer
            .dial(&self.server, self.port, target.is_internal())
            .await?;
        self.connect(stream, target, udp).await
    }
}

#[async_trait]
impl ProxyAdapter for GostRelay {
    fn name(&self) -> &str {
        &self.name
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::GostRelay
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn support_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, target: &Metadata) -> Result<Box<dyn ProxyConn>> {
        Ok(Box::new(self.dial(target, false).await?))
    }

    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        target: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        Ok(Box::new(
            self.connect(Box::new(stream), target, false).await?,
        ))
    }

    async fn dial_udp(&self, target: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.udp {
            return Err(RillError::UdpNotSupported);
        }
        let ip = target.dst_ip.ok_or_else(|| {
            RillError::NotSupported("gost-relay UDP requires a resolved target".into())
        })?;
        let peer = SocketAddr::new(ip, target.dst_port);
        Ok(Box::new(FramedUdp::from_stream(
            self.dial(target, true).await?,
            Some(peer),
        )))
    }
}

struct RelayStream {
    stream: Box<dyn Stream>,
    header: [u8; 4],
    // Includes discarded feature bytes. None after the successful response.
    pos: Option<usize>,
}

impl ProxyConn for RelayStream {}

impl AsyncRead for RelayStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(pos) = &mut this.pos {
            while *pos < 4 {
                let mut header = ReadBuf::new(&mut this.header[*pos..]);
                ready!(Pin::new(&mut this.stream).poll_read(cx, &mut header))?;
                if header.filled().is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                *pos += header.filled().len();
            }
            let [version, status, hi, lo] = this.header;
            if version != 1 || status != 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("gost-relay: response version {version}, status {status}"),
                )));
            }
            let end = 4 + usize::from(u16::from_be_bytes([hi, lo]));
            while *pos < end {
                // Borrow caller storage for the discard, without advancing
                // its filled cursor or allocating a peer-sized buffer.
                let n = (end - *pos).min(buf.remaining());
                let mut skip = ReadBuf::new(buf.initialize_unfilled_to(n));
                ready!(Pin::new(&mut this.stream).poll_read(cx, &mut skip))?;
                if skip.filled().is_empty() {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                *pos += skip.filled().len();
            }
            this.pos = None;
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Parse a SHA-256 certificate fingerprint, distinct from client-fingerprint.
pub fn certificate_pin(value: &str) -> Result<[u8; 32]> {
    crate::cert_pin::parse_cert_pin(value, "gost-relay")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::DirectDialer;
    use tokio::io::{duplex, AsyncReadExt};

    fn adapter(forward: bool) -> GostRelay {
        GostRelay::new(
            "test",
            "::1",
            443,
            &Options {
                username: "u",
                password: "p",
                udp: true,
                mux: false,
                forward,
            },
            TransportChain::empty(),
            Arc::new(DirectDialer),
        )
        .unwrap()
    }

    #[test]
    fn request_features_and_forwarding() {
        let proxy = adapter(false);
        assert_eq!(proxy.addr(), "[::1]:443");
        let mut dst = Metadata {
            host: "abc".into(),
            dst_ip: Some([1, 2, 3, 4].into()),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(
            &proxy.request(&dst, false).unwrap()[..],
            &[
                1, 1, 0, 22, 1, 0, 4, 1, b'u', 1, b'p', 2, 0, 7, 3, 3, b'a', b'b', b'c', 1, 187, 4,
                0, 2, 0, 0
            ]
        );
        assert_eq!(
            &proxy.request(&dst, true).unwrap()[..],
            &[
                1, 129, 0, 22, 1, 0, 4, 1, b'u', 1, b'p', 2, 0, 7, 1, 1, 2, 3, 4, 1, 187, 4, 0, 2,
                0, 1
            ]
        );
        assert_eq!(
            &adapter(true).request(&dst, false).unwrap()[..],
            &[1, 1, 0, 12, 1, 0, 4, 1, b'u', 1, b'p', 4, 0, 2, 0, 0]
        );
        dst.host = "x".repeat(256).into();
        assert!(proxy.request(&dst, false).is_err());
        dst.host = "::1".into();
        assert_eq!(&proxy.request(&dst, false).unwrap()[11..15], &[2, 0, 19, 4]);
    }

    #[tokio::test]
    async fn fragmented_response_survives_cancel_and_does_not_consume_payload() {
        let (client, mut server) = duplex(128);
        let mut stream = adapter(true)
            .connect(Box::new(client), &Metadata::default(), false)
            .await
            .unwrap();
        let mut out = [0; 2];
        for part in [&[1u8][..], &[0, 0, 5, 1, 2, 3]] {
            server.write_all(part).await.unwrap();
            assert!(futures::poll!(Box::pin(stream.read(&mut out))).is_pending());
        }
        server.write_all(&[4, 5, b'o', b'k']).await.unwrap();
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ok");
    }

    #[tokio::test]
    async fn invalid_response_never_exposes_following_bytes() {
        for header in [[1, 2, 0, 0], [2, 0, 0, 0], [1, 0, 0, 99]] {
            let (client, mut server) = duplex(128);
            let mut stream = adapter(true)
                .connect(Box::new(client), &Metadata::default(), false)
                .await
                .unwrap();
            server.write_all(&header).await.unwrap();
            server.write_all(b"data").await.unwrap();
            server.shutdown().await.unwrap();
            for _ in 0..2 {
                assert!(stream.read_u8().await.is_err());
            }
        }
    }
}
