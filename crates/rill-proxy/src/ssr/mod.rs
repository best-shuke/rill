//! Native ShadowsocksR. Protocol framing sits inside the encrypted stream,
//! with the optional HTTP header outside it. UDP always uses fresh IVs.
mod auth;
use crate::dialer::{TcpDialer, UdpTarget};
use async_trait::async_trait;
use auth::{Auth, Mode};
use bytes::{Buf, BytesMut};
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use rill_transport::Stream;
use shadowsocks::crypto::{
    v1::{openssl_bytes_to_key, Cipher},
    CipherKind,
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub struct Options<'a> {
    pub server: &'a str,
    pub port: u16,
    pub cipher: &'a str,
    pub password: &'a str,
    pub protocol: &'a str,
    pub param: &'a str,
    pub obfs: &'a str,
    pub host: &'a str,
    pub udp: bool,
}
pub struct Ssr {
    name: String,
    addr: String,
    server: String,
    port: u16,
    udp: bool,
    kind: CipherKind,
    auth: Arc<Auth>,
    http: Option<(&'static str, String)>,
    dialer: Arc<dyn TcpDialer>,
    health: ProxyHealth,
}
fn address(out: &mut Vec<u8>, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}
fn iv(kind: CipherKind) -> Vec<u8> {
    use rand::RngCore;
    let mut iv = vec![0; kind.iv_len()];
    rand::rng().fill_bytes(&mut iv);
    iv
}
impl Ssr {
    pub fn new(name: &str, o: &Options<'_>, dialer: Arc<dyn TcpDialer>) -> Result<Self> {
        if o.server.is_empty() || o.password.is_empty() {
            return Err(RillError::Config("ssr requires server and password".into()));
        }
        let kind = o
            .cipher
            .parse::<CipherKind>()
            .ok()
            .filter(|kind| {
                kind.is_stream() && kind.key_len() > 0 && kind.key_len() <= 32 && kind.iv_len() > 0
            })
            .ok_or_else(|| RillError::Config("ssr requires a stream cipher with an IV".into()))?;
        let mode = match o.protocol {
            "origin" => Mode::Origin,
            "auth_sha1_v4" => Mode::Sha1V4,
            "auth_aes128_md5" => Mode::AesMd5,
            "auth_aes128_sha1" => Mode::AesSha1,
            _ => return Err(RillError::Config("unsupported SSR protocol".into())),
        };
        let http = match o.obfs {
            "plain" if o.host.is_empty() => None,
            "http_simple" | "http_post" => {
                let host = if o.host.is_empty() { o.server } else { o.host };
                if host.len() > 1024
                    || host.contains('#')
                    || host.chars().any(|c| c.is_whitespace() || c.is_control())
                    || host.split(',').any(str::is_empty)
                {
                    return Err(RillError::Config("invalid SSR HTTP host".into()));
                }
                Some((
                    if o.obfs == "http_post" { "POST" } else { "GET" },
                    host.to_owned(),
                ))
            }
            _ => return Err(RillError::Config("unsupported SSR obfs".into())),
        };
        let mut key = vec![0; kind.key_len()];
        openssl_bytes_to_key(o.password.as_bytes(), &mut key);
        let auth = Auth::new(mode, key, o.param)
            .map_err(|_| RillError::Config("invalid SSR protocol-param".into()))?;
        Ok(Self {
            name: name.into(),
            addr: format!("{}:{}", o.server, o.port),
            server: o.server.into(),
            port: o.port,
            udp: o.udp,
            kind,
            auth: Arc::new(auth),
            http,
            dialer,
            health: ProxyHealth::new(),
        })
    }
    async fn connect(
        &self,
        mut inner: Box<dyn Stream>,
        meta: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        let mut dst = Vec::new();
        if meta.host.is_empty() {
            address(
                &mut dst,
                SocketAddr::new(meta.dst_ip.ok_or_else(invalid)?, meta.dst_port),
            );
        } else {
            dst.extend_from_slice(&[3, meta.host.len().try_into().map_err(|_| invalid())?]);
            dst.extend_from_slice(meta.host.as_bytes());
            dst.extend_from_slice(&meta.dst_port.to_be_bytes());
        }
        let mut wire = iv(self.kind);
        let mut encoder = Box::new(Cipher::new(self.kind, &self.auth.key, &wire));
        let n = wire.len();
        wire.extend_from_slice(&self.auth.first(&wire, &dst));
        encoder.encrypt_packet(&mut wire[n..]);
        if let Some((method, hosts)) = &self.http {
            use rand::seq::IteratorRandom;
            use std::fmt::Write;
            let host = hosts
                .split(',')
                .choose(&mut rand::rng())
                .ok_or_else(invalid)?;
            let mut head = format!("{method} /");
            let size = wire.len().min(n + 64);
            for b in &wire[..size] {
                write!(head, "%{b:02x}").unwrap();
            }
            write!(head, " HTTP/1.1\r\nHost: {host}").unwrap();
            if self.port != 80 {
                write!(head, ":{}", self.port).unwrap();
            }
            head.push_str(
                "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
            );
            let mut buf = head.into_bytes();
            buf.extend_from_slice(&wire[size..]);
            wire = buf;
        }
        inner.write_all(&wire).await?;
        inner.flush().await?;
        Ok(Box::new(Conn {
            inner,
            kind: self.kind,
            auth: Arc::clone(&self.auth),
            header: self.http.is_some(),
            encoder,
            decoder: None,
            write: Vec::new(),
            sent: 0,
            input: BytesMut::new(),
            available: 0,
            tx: 1,
            rx: 1,
        }))
    }
}
#[async_trait]
impl ProxyAdapter for Ssr {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::ShadowsocksR
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn support_udp(&self) -> bool {
        self.udp && self.dialer.supports_udp()
    }
    async fn dial_tcp(&self, meta: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let io = self
            .dialer
            .dial(&self.server, self.port, meta.is_internal())
            .await?;
        self.connect(io, meta).await
    }
    async fn connect_over(
        &self,
        io: Box<dyn ProxyConn>,
        meta: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        self.connect(Box::new(io), meta).await
    }
    async fn dial_udp(&self, meta: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(RillError::UdpNotSupported);
        }
        let peer = rill_common::resolve_host(&self.server, self.port).await?;
        let io = self
            .dialer
            .dial_udp_conn(UdpTarget::Addr(peer), meta.is_internal())
            .await?;
        Ok(Box::new(Packets {
            peer,
            io,
            kind: self.kind,
            auth: Arc::clone(&self.auth),
            input: Default::default(),
        }))
    }
}
struct Conn {
    inner: Box<dyn Stream>,
    kind: CipherKind,
    auth: Arc<Auth>,
    header: bool,
    encoder: Box<Cipher>,
    decoder: Option<Box<Cipher>>,
    write: Vec<u8>,
    sent: usize,
    input: BytesMut,
    available: usize,
    tx: u32,
    rx: u32,
}
impl ProxyConn for Conn {}
impl Conn {
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.write.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.write.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
    fn unpack(&mut self) -> io::Result<()> {
        if self.header {
            let Some(end) = self.input.windows(4).position(|b| b == b"\r\n\r\n") else {
                if self.input.len() > 16384 {
                    return Err(invalid());
                }
                return Ok(());
            };
            self.input.advance(end + 4);
            self.header = false;
        }
        if self.decoder.is_none() {
            let n = self.kind.iv_len();
            if self.input.len() < n {
                return Ok(());
            }
            let mut cipher = Box::new(Cipher::new(self.kind, &self.auth.key, &self.input[..n]));
            self.input.advance(n);
            if !cipher.decrypt_packet(&mut self.input) {
                return Err(invalid());
            }
            self.decoder = Some(cipher);
        }
        if self.auth.mode == Mode::Origin {
            self.available = self.input.len();
            return Ok(());
        }
        while let Some((start, n)) = self.auth.parse(self.rx, &self.input)? {
            self.rx = self.rx.checked_add(1).ok_or_else(invalid)?;
            self.input.advance(start);
            self.available = n - start - 4;
            if self.available != 0 {
                break;
            }
            self.input.advance(4);
        }
        Ok(())
    }
}
impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let c = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Poll::Ready(result) = c.drain(cx) {
            result?;
        }
        loop {
            if c.available == 0 {
                c.unpack()?;
            }
            if c.available > 0 {
                let n = c.available.min(buf.remaining());
                buf.put_slice(&c.input[..n]);
                c.input.advance(n);
                c.available -= n;
                if c.available == 0 && c.auth.mode != Mode::Origin {
                    c.input.advance(4);
                }
                return Poll::Ready(Ok(()));
            }
            let start = c.input.len();
            ready!(tokio_util::io::poll_read_buf(
                Pin::new(&mut c.inner),
                cx,
                &mut c.input
            ))?;
            if c.input.len() == start {
                return Poll::Ready(if start == 0 {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            if let Some(cipher) = &mut c.decoder {
                if !cipher.decrypt_packet(&mut c.input[start..]) {
                    return Poll::Ready(Err(invalid()));
                }
            }
        }
    }
}
impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let c = &mut *self;
        ready!(c.drain(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = data.len().min(8100);
        c.auth.frame(c.tx, &data[..n], &mut c.write);
        c.tx = c.tx.checked_add(1).ok_or_else(invalid)?;
        c.encoder.encrypt_packet(&mut c.write);
        if let Poll::Ready(result) = c.drain(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
struct Packets {
    peer: SocketAddr,
    io: Arc<dyn ProxyPacketConn>,
    kind: CipherKind,
    auth: Arc<Auth>,
    input: tokio::sync::Mutex<Vec<u8>>,
}
#[async_trait]
impl ProxyPacketConn for Packets {
    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        let mut wire = iv(self.kind);
        let mut cipher = Cipher::new(self.kind, &self.auth.key, &wire);
        let mut plain = Vec::with_capacity(27 + buf.len());
        address(&mut plain, *addr);
        plain.extend_from_slice(buf);
        self.auth.packet(&mut plain);
        cipher.encrypt_packet(&mut plain);
        wire.extend_from_slice(&plain);
        self.io.write_packet(&wire, &self.peer).await?;
        Ok(buf.len())
    }
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut input = self.input.lock().await;
        input.resize(65535, 0);
        loop {
            let (n, src) = self.io.read_packet(&mut input).await?;
            if !src.ip().is_unspecified() && src != self.peer || n <= self.kind.iv_len() {
                continue;
            }
            let (iv, data) = input[..n].split_at_mut(self.kind.iv_len());
            if !Cipher::new(self.kind, &self.auth.key, iv).decrypt_packet(data) {
                continue;
            }
            let Ok(mut packet) = self.auth.unpacket(data) else {
                continue;
            };
            let ip = match packet.first() {
                Some(1) if packet.len() >= 7 => {
                    packet.advance(1);
                    IpAddr::from(packet.get_u32().to_be_bytes())
                }
                Some(4) if packet.len() >= 19 => {
                    packet.advance(1);
                    IpAddr::from(packet.get_u128().to_be_bytes())
                }
                _ => continue,
            };
            let addr = SocketAddr::new(ip, packet.get_u16());
            let n = packet.len().min(buf.len());
            buf[..n].copy_from_slice(&packet[..n]);
            return Ok((n, addr));
        }
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        self.io.local_addr()
    }
    fn close(&self) -> Result<()> {
        self.io.close()
    }
}
