//! Sudoku v1, PSK tables, pure downlink and KIP over authenticated records.
mod record;
mod seed;
mod table;

use crate::{
    dialer::TcpDialer,
    framed_io::{self, FramedIo},
    mux::address::encode_address,
};
use bytes::{Buf, BytesMut};
use record::Codec;
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use rill_transport::Stream;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use table::Table;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

pub type Conn = FramedIo<Codec>;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn write_kip(conn: &mut Conn, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(6 + payload.len());
    frame.extend_from_slice(b"kip");
    frame.push(kind);
    frame.extend(
        u16::try_from(payload.len())
            .map_err(|_| invalid())?
            .to_be_bytes(),
    );
    frame.extend_from_slice(payload);
    conn.write_all(&frame).await?;
    conn.flush().await
}
async fn read_kip(conn: &mut Conn) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0; 6];
    conn.read_exact(&mut hdr).await?;
    let n = usize::from(u16::from_be_bytes([hdr[4], hdr[5]]));
    if hdr[..3] != *b"kip" || n > 259 {
        return Err(invalid());
    }
    let mut data = vec![0; n];
    conn.read_exact(&mut data).await?;
    Ok((hdr[3], data))
}

pub struct Settings {
    psk: [u8; 32],
    hash: [u8; 8],
    table: Arc<Table>,
    aes: bool,
    http: bool,
    seen: parking_lot::Mutex<HashMap<[u8; 16], u64>>,
}
impl Settings {
    pub fn new(key: &str, ascii: bool, aes: bool, http: bool) -> io::Result<Self> {
        let key = key.trim();
        let decoded = hex::decode(key).ok();
        if key.is_empty() || decoded.as_ref().is_some_and(|b| matches!(b.len(), 32 | 64)) {
            return Err(invalid());
        }
        let hash = Sha256::digest(decoded.as_deref().unwrap_or(key.as_bytes()))[..8]
            .try_into()
            .unwrap();
        Ok(Self {
            psk: Sha256::digest(key).into(),
            hash,
            table: Arc::new(Table::new(key, ascii)),
            aes,
            http,
            seen: Default::default(),
        })
    }
    fn codec(&self, server: bool) -> Codec {
        Codec::new(Arc::clone(&self.table), &self.psk, server, self.aes)
    }
    fn upgrade(
        &self,
        conn: &mut Conn,
        secret: &StaticSecret,
        peer: &[u8],
        nonce: &[u8],
    ) -> io::Result<()> {
        let public: [u8; 32] = peer.try_into().map_err(|_| invalid())?;
        let shared = secret.diffie_hellman(&PublicKey::from(public));
        if !shared.was_contributory() {
            return Err(invalid());
        }
        conn.codec().rekey(&self.psk, shared.as_bytes(), nonce);
        Ok(())
    }
    async fn client(&self, mut io: Box<dyn Stream>, addr: &str) -> io::Result<Conn> {
        if self.http {
            io.write_all(
                format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: keep-alive\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        }
        let mut conn = Conn::new(io, self.codec(false));
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let nonce = rand::random::<[u8; 16]>();
        let mut hello = Vec::with_capacity(68);
        hello.extend(now().to_be_bytes());
        hello.extend(self.hash);
        hello.extend(nonce);
        hello.extend(PublicKey::from(&secret).to_bytes());
        hello.extend(5u32.to_be_bytes());
        write_kip(&mut conn, 1, &hello).await?;
        let (kind, reply) = read_kip(&mut conn).await?;
        if kind != 2 || reply.len() != 52 || reply[..16] != nonce {
            return Err(invalid());
        }
        self.upgrade(&mut conn, &secret, &reply[16..48], &nonce)?;
        Ok(conn)
    }
    pub async fn accept(&self, mut io: Box<dyn Stream>) -> io::Result<(Conn, Option<Vec<u8>>)> {
        if self.http {
            let mut tail = 0u32;
            for _ in 0..8192 {
                tail = (tail << 8) | u32::from(io.read_u8().await?);
                if tail == 0x0d0a0d0a {
                    break;
                }
            }
            if tail != 0x0d0a0d0a {
                return Err(invalid());
            }
        }
        let mut conn = Conn::new(io, self.codec(true));
        let (kind, hello) = read_kip(&mut conn).await?;
        if kind != 1 || !matches!(hello.len(), 68 | 72) || hello[8..16] != self.hash {
            return Err(invalid());
        }
        let timestamp = u64::from_be_bytes(hello[..8].try_into().unwrap());
        let nonce: [u8; 16] = hello[16..32].try_into().unwrap();
        let time = now();
        if time.abs_diff(timestamp) > 60 {
            return Err(invalid());
        }
        {
            let mut seen = self.seen.lock();
            if seen.len() >= 16384 {
                seen.retain(|_, expiry| *expiry >= time);
            }
            if seen.len() >= 16384 || seen.insert(nonce, timestamp + 60).is_some() {
                return Err(invalid());
            }
        }
        let features = u32::from_be_bytes(hello[64..68].try_into().unwrap()) & 5;
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let mut reply = Vec::with_capacity(52);
        reply.extend(nonce);
        reply.extend(PublicKey::from(&secret).to_bytes());
        reply.extend(features.to_be_bytes());
        write_kip(&mut conn, 2, &reply).await?;
        self.upgrade(&mut conn, &secret, &hello[32..64], &nonce)?;
        let (command, target) = read_kip(&mut conn).await?;
        match command {
            16 if !target.is_empty() => Ok((conn, Some(target))),
            18 if target.is_empty() => Ok((conn, None)),
            _ => Err(invalid()),
        }
    }
}
pub struct Sudoku {
    name: String,
    server: String,
    addr: String,
    port: u16,
    udp: bool,
    settings: Settings,
    dialer: Arc<dyn TcpDialer>,
    health: ProxyHealth,
}
impl Sudoku {
    pub fn new(
        name: &str,
        server: &str,
        port: u16,
        udp: bool,
        settings: Settings,
        dialer: Arc<dyn TcpDialer>,
    ) -> io::Result<Self> {
        if server.is_empty()
            || server.chars().any(|c| c.is_control() || c.is_whitespace())
            || port == 0
        {
            return Err(invalid());
        }
        Ok(Self {
            name: name.into(),
            server: server.into(),
            addr: format!("{server}:{port}"),
            port,
            udp,
            settings,
            dialer,
            health: ProxyHealth::new(),
        })
    }
    async fn connect(&self, meta: &Metadata) -> io::Result<Conn> {
        let io = self
            .dialer
            .dial(&self.server, self.port, meta.is_internal())
            .await?;
        self.settings.client(io, &self.addr).await
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for Sudoku {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Sudoku
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let target = if m.host.is_empty() {
            encode_address(&m.dst_ip.ok_or_else(invalid)?.to_string(), m.dst_port)?
        } else {
            encode_address(&m.host, m.dst_port)?
        };
        let mut conn = self.connect(m).await?;
        write_kip(&mut conn, 16, &target).await?;
        Ok(Box::new(conn))
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.udp {
            return Err(RillError::UdpNotSupported);
        }
        let mut conn = self.connect(m).await?;
        write_kip(&mut conn, 18, &[]).await?;
        Ok(framed_io::packets(conn, framed_io::Format::Sudoku))
    }
}
pub fn packet(addr: SocketAddr, data: &[u8]) -> io::Result<Vec<u8>> {
    let address = encode_address(&addr.ip().to_string(), addr.port())?;
    let mut out = Vec::with_capacity(4 + address.len() + data.len());
    out.extend((address.len() as u16).to_be_bytes());
    out.extend(
        u16::try_from(data.len())
            .map_err(|_| invalid())?
            .to_be_bytes(),
    );
    out.extend(address);
    out.extend_from_slice(data);
    Ok(out)
}
pub async fn read_packet<R: AsyncRead + Unpin>(
    read: &mut R,
    buf: &mut BytesMut,
) -> io::Result<BytesMut> {
    loop {
        if buf.len() >= 4 {
            let addr = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
            let n = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
            if !(5..=259).contains(&addr) {
                return Err(invalid());
            }
            let size = 4 + addr + n;
            if buf.len() >= size {
                if !matches!((buf[4], addr), (1, 7) | (4, 19))
                    && !(buf[4] == 3 && usize::from(buf[5]) + 4 == addr)
                {
                    return Err(invalid());
                }
                let mut data = buf.split_to(size);
                data.advance(4);
                return Ok(data);
            }
            buf.reserve(size - buf.len());
        }
        if read.read_buf(buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}
