//! A single v3 session per TCP underlay, with SOCKS requests and UDP
//! associate packets carried inside authenticated segments.
mod wire;
use crate::{dialer::TcpDialer, mux::address::encode_address};
use bytes::{Buf, BytesMut};
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use rill_transport::Stream;
use std::{io, net::SocketAddr, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
pub use wire::Server;
use wire::{Account, Codec};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub type Conn = crate::framed_io::FramedIo<Codec>;
impl Server {
    pub async fn accept(&self, mut io: Box<dyn Stream>) -> io::Result<(String, Conn)> {
        let (user, codec) = self.handshake(&mut io).await?;
        Ok((user, Conn::new(io, codec)))
    }
}

pub struct Mieru {
    name: String,
    addr: String,
    server: String,
    port: u16,
    account: Account,
    udp: bool,
    health: ProxyHealth,
    dialer: Arc<dyn TcpDialer>,
}
impl Mieru {
    pub fn new(
        name: &str,
        server: &str,
        port: u16,
        user: &str,
        password: &str,
        udp: bool,
        dialer: Arc<dyn TcpDialer>,
    ) -> io::Result<Self> {
        if server.is_empty()
            || user.is_empty()
            || user.len() > 64
            || password.is_empty()
            || port == 0
        {
            return Err(invalid());
        }
        Ok(Self {
            name: name.into(),
            addr: format!("{server}:{port}"),
            server: server.into(),
            port,
            account: Account::new(user, password),
            udp,
            health: ProxyHealth::new(),
            dialer,
        })
    }
    async fn request(&self, meta: &Metadata, cmd: u8) -> io::Result<Conn> {
        let stream = self
            .dialer
            .dial(&self.server, self.port, meta.is_internal())
            .await?;
        let mut conn = Conn::new(stream, Codec::client(&self.account)?);
        let mut request = vec![5, cmd, 0];
        if !meta.host.is_empty() {
            request.extend(encode_address(&meta.host, meta.dst_port)?);
        } else if let Some(ip) = meta.dst_ip {
            request.extend(encode_address(&ip.to_string(), meta.dst_port)?);
        } else if cmd == 3 {
            request.extend([1, 0, 0, 0, 0, 0, 0]);
        } else {
            return Err(invalid());
        }
        conn.write_all(&request).await?;
        conn.flush().await?;
        let mut reply = [0; 4];
        conn.read_exact(&mut reply).await?;
        if reply[..3] != [5, 0, 0] {
            return Err(invalid());
        }
        let n = match reply[3] {
            1 => 4,
            4 => 16,
            3 => usize::from(conn.read_u8().await?),
            _ => return Err(invalid()),
        };
        let mut bound = [0; 257];
        conn.read_exact(&mut bound[..n + 2]).await?;
        Ok(conn)
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for Mieru {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Mieru
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        Ok(Box::new(self.request(m, 1).await?))
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.udp {
            return Err(RillError::UdpNotSupported);
        }
        Ok(crate::framed_io::packets(
            self.request(m, 3).await?,
            crate::framed_io::Format::Mieru,
        ))
    }
}
pub fn packet(addr: SocketAddr, data: &[u8]) -> io::Result<Vec<u8>> {
    let address = encode_address(&addr.ip().to_string(), addr.port())?;
    let n = u16::try_from(address.len() + 3 + data.len()).map_err(|_| invalid())?;
    let mut out = Vec::with_capacity(usize::from(n) + 4);
    out.push(0);
    out.extend(n.to_be_bytes());
    out.extend([0, 0, 0]);
    out.extend(address);
    out.extend_from_slice(data);
    out.push(255);
    Ok(out)
}
/// Keep incomplete input across cancelled reads in the UDP select loop.
pub async fn read_packet<R: AsyncRead + Unpin>(
    read: &mut R,
    buf: &mut BytesMut,
) -> io::Result<BytesMut> {
    loop {
        if buf.len() >= 3 {
            let n = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
            if n < 10 || buf[0] != 0 {
                return Err(invalid());
            }
            if buf.len() >= n + 4 {
                if buf[n + 3] != 255 || buf[3..6] != [0, 0, 0] {
                    return Err(invalid());
                }
                let mut data = buf.split_to(n + 4);
                data.truncate(n + 3);
                data.advance(6);
                return Ok(data);
            }
            buf.reserve(n + 4 - buf.len());
        }
        if read.read_buf(buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}
