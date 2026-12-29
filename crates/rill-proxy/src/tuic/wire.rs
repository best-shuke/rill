//! TUIC v4/v5 and Hysteria2 share association routing and bounded datagram reassembly.
use crate::{
    hysteria2::proto,
    quic_session::{Event, Session, Stream},
};
use futures::{future::BoxFuture, stream::FuturesUnordered, StreamExt};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

pub(super) fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum Wire {
    Hy1,
    V4,
    V5,
    Hy2,
}

impl Wire {
    pub fn version(self) -> u8 {
        match self {
            Self::V4 => 4,
            Self::V5 => 5,
            Self::Hy2 => 2,
            Self::Hy1 => 3,
        }
    }
    pub async fn request(self, stream: &mut Stream) -> io::Result<(String, u16)> {
        if self == Self::Hy2 {
            if varint(stream).await? != proto::FRAME_TYPE_TCP_REQUEST {
                return Err(invalid());
            }
            let n = varint(stream).await?;
            if n == 0 || n > proto::MAX_ADDRESS_LENGTH as u64 {
                return Err(invalid());
            }
            let mut addr = vec![0; n as usize];
            stream.read_exact(&mut addr).await?;
            let pad = varint(stream).await?;
            if pad > proto::MAX_PADDING_LENGTH as u64 {
                return Err(invalid());
            }
            if pad > 0 {
                stream.read_exact(&mut vec![0; pad as usize]).await?;
            }
            let raw = std::str::from_utf8(&addr).map_err(|_| invalid())?;
            let (host, port) = raw.rsplit_once(':').ok_or_else(invalid)?;
            return Ok((host.to_owned(), port.parse().map_err(|_| invalid())?));
        }
        if stream.read_u8().await? != self.version() || stream.read_u8().await? != 1 {
            return Err(invalid());
        }
        let host = match stream.read_u8().await? {
            0 => {
                let len = usize::from(stream.read_u8().await?);
                let mut domain = vec![0; len];
                stream.read_exact(&mut domain).await?;
                String::from_utf8(domain).map_err(|_| invalid())?
            }
            1 => IpAddr::from(stream.read_u32().await?.to_be_bytes()).to_string(),
            2 => IpAddr::from(stream.read_u128().await?.to_be_bytes()).to_string(),
            _ => return Err(invalid()),
        };
        Ok((host, stream.read_u16().await?))
    }

    pub async fn respond(self, stream: &mut Stream) -> io::Result<()> {
        match self {
            Self::V4 => stream.write_all(&[4, 255, 0]).await,
            Self::V5 => Ok(()),
            Self::Hy1 => Err(invalid()),
            Self::Hy2 => stream.write_all(&[0, 0, 0]).await,
        }
    }
}

pub(crate) async fn varint<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<u64> {
    let first = stream.read_u8().await?;
    let len = 1usize << (first >> 6);
    let mut bytes = [0; 8];
    bytes[8 - len] = first & 63;
    stream.read_exact(&mut bytes[9 - len..]).await?;
    Ok(u64::from_be_bytes(bytes))
}

pub(super) fn put_ip(bytes: &mut Vec<u8>, addr: IpAddr) {
    match addr {
        IpAddr::V4(ip) => {
            bytes.push(1);
            bytes.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes.push(2);
            bytes.extend_from_slice(&ip.octets());
        }
    }
}

#[derive(Clone, Copy)]
pub struct Association {
    pub wire: Wire,
    pub id: u32,
    pub stream: bool,
}
impl Association {
    pub async fn send(
        self,
        session: &Arc<Session>,
        addr: SocketAddr,
        data: &[u8],
    ) -> io::Result<()> {
        if data.len() > 65507 {
            return Err(invalid());
        }
        let chunk = if self.stream || self.wire == Wire::V4 {
            65507
        } else {
            1100
        };
        let count = data.len().max(1).div_ceil(chunk);
        let packet = rand::random::<u16>();
        let mut bytes = Vec::with_capacity(data.len().min(chunk) + 48);
        for i in 0..count {
            let part = &data[i * chunk..data.len().min((i + 1) * chunk)];
            bytes.clear();
            match self.wire {
                Wire::Hy1 => {
                    let host = addr.ip().to_string();
                    bytes.extend_from_slice(&self.id.to_be_bytes());
                    bytes.extend_from_slice(&(host.len() as u16).to_be_bytes());
                    bytes.extend_from_slice(host.as_bytes());
                    bytes.extend_from_slice(&addr.port().to_be_bytes());
                    bytes.extend_from_slice(&packet.max(1).to_be_bytes());
                    bytes.extend_from_slice(&[i as u8, count as u8]);
                    bytes.extend_from_slice(&(part.len() as u16).to_be_bytes());
                    bytes.extend_from_slice(part);
                }
                Wire::Hy2 => {
                    let msg = proto::UdpMessage {
                        session_id: self.id,
                        packet_id: packet,
                        frag_id: i as u8,
                        frag_count: count as u8,
                        addr: addr.to_string(),
                        data: part.to_vec(),
                    };
                    bytes = proto::encode_udp_message(&msg).map_err(io::Error::other)?;
                }
                wire => {
                    bytes.extend_from_slice(&[wire.version(), 2]);
                    if wire == Wire::V4 {
                        bytes.extend_from_slice(&self.id.to_be_bytes());
                    } else {
                        bytes.extend_from_slice(&(self.id as u16).to_be_bytes());
                        bytes.extend_from_slice(&packet.to_be_bytes());
                        bytes.extend_from_slice(&[count as u8, i as u8]);
                    }
                    bytes.extend_from_slice(&(part.len() as u16).to_be_bytes());
                    if i == 0 {
                        put_ip(&mut bytes, addr.ip());
                        bytes.extend_from_slice(&addr.port().to_be_bytes());
                    } else {
                        bytes.push(255);
                    }
                    bytes.extend_from_slice(part);
                }
            }
            if self.stream {
                let mut stream = session.open(true)?;
                stream.write_all(&bytes).await?;
                stream.shutdown().await?;
            } else {
                session.send_packet(&bytes)?;
            }
        }
        Ok(())
    }
}

pub enum Incoming {
    Tcp(Stream),
    Udp(Association, SocketAddr, Vec<u8>),
    Dissociate(u32),
}
struct Parts {
    at: Instant,
    address: Option<SocketAddr>,
    pieces: Vec<Option<Vec<u8>>>,
    size: usize,
    remaining: u8,
}

#[derive(Default)]
pub struct Receiver {
    early: std::collections::VecDeque<Event>,
    controls: Vec<Stream>,
    parts: HashMap<(u32, u16), Parts>,
    streams: FuturesUnordered<BoxFuture<'static, io::Result<Vec<u8>>>>,
}

impl Receiver {
    pub fn queue_early(&mut self, event: Event) -> io::Result<()> {
        if self.early.len() >= 64 {
            return Err(invalid());
        }
        self.early.push_back(event);
        Ok(())
    }
    pub async fn next(&mut self, session: &Arc<Session>, wire: Wire) -> io::Result<Incoming> {
        loop {
            let (frame, stream) = tokio::select! {
                received=async { if let Some(event)=self.early.pop_front(){Ok(event)}else{session.event().await} }=>match received?{
                    Event::Stream(stream) if stream.id&2==0=>return Ok(Incoming::Tcp(stream)),
                    Event::Stream(stream)=>{
                        if wire==Wire::Hy2 {if self.controls.len()<3{self.controls.push(stream);}}else if self.streams.len()<128{
                            self.streams.push(Box::pin(async move{
                                let mut frame=Vec::new();
                                tokio::time::timeout(Duration::from_secs(8),stream.take(65568).read_to_end(&mut frame)).await??;
                                Ok(frame)
                            }));
                        }
                        continue;
                    }
                    Event::Packet(bytes)=>(bytes,false)
                },
                Some(res)=self.streams.next(),if !self.streams.is_empty()=>(res?,true),
            };
            if let Some(packet) = self.decode(wire, frame, stream)? {
                return Ok(packet);
            }
        }
    }

    fn decode(
        &mut self,
        wire: Wire,
        mut bytes: Vec<u8>,
        stream: bool,
    ) -> io::Result<Option<Incoming>> {
        let (id, pkt, total, index, addr, data) = if wire == Wire::Hy1 {
            use bytes::Buf;
            let mut b = &bytes[..];
            if b.len() < 14 {
                return Err(invalid());
            }
            let id = b.get_u32();
            let size = usize::from(b.get_u16());
            if b.len() < size + 8 {
                return Err(invalid());
            }
            let ip = std::str::from_utf8(&b[..size])
                .map_err(|_| invalid())?
                .parse()
                .map_err(|_| invalid())?;
            b.advance(size);
            let addr = SocketAddr::new(ip, b.get_u16());
            let packet = b.get_u16();
            let index = b.get_u8();
            let total = b.get_u8();
            let len = usize::from(b.get_u16());
            if len != b.len() {
                return Err(invalid());
            }
            bytes.copy_within(size + 14.., 0);
            bytes.truncate(len);
            (id, packet, total, index, Some(addr), bytes)
        } else if wire == Wire::Hy2 {
            let msg = proto::decode_udp_message(&bytes).map_err(|_| invalid())?;
            let Ok(addr) = msg.addr.parse::<SocketAddr>() else {
                return Ok(None);
            };
            (
                msg.session_id,
                msg.packet_id,
                msg.frag_count,
                msg.frag_id,
                Some(addr),
                msg.data,
            )
        } else {
            use bytes::Buf;
            if bytes.len() < 2 || bytes[0] != wire.version() {
                return Err(invalid());
            }
            if bytes[1] == 4 {
                return Ok(None);
            }
            let mut b = &bytes[2..];
            if b.len() < if wire == Wire::V4 { 4 } else { 2 } {
                return Err(invalid());
            }
            let id = if wire == Wire::V4 {
                b.get_u32()
            } else {
                u32::from(b.get_u16())
            };
            if bytes[1] == 3 && b.is_empty() {
                return Ok(Some(Incoming::Dissociate(id)));
            }
            if bytes[1] != 2 || b.len() < if wire == Wire::V4 { 3 } else { 7 } {
                return Err(invalid());
            }
            let (pkt, total, index) = if wire == Wire::V4 {
                (0, 1, 0)
            } else {
                (b.get_u16(), b.get_u8(), b.get_u8())
            };
            let len = usize::from(b.get_u16());
            let addr = match b.get_u8() {
                1 if b.len() >= 6 => Some(SocketAddr::new(
                    IpAddr::from(b.get_u32().to_be_bytes()),
                    b.get_u16(),
                )),
                2 if b.len() >= 18 => Some(SocketAddr::new(
                    IpAddr::from(b.get_u128().to_be_bytes()),
                    b.get_u16(),
                )),
                255 if index > 0 => None,
                _ => return Err(invalid()),
            };
            if len != b.len() {
                return Err(invalid());
            }
            let start = bytes.len() - len;
            bytes.copy_within(start.., 0);
            bytes.truncate(len);
            (id, pkt, total, index, addr, bytes)
        };
        let assoc = Association { wire, id, stream };
        if index >= total || data.len() > 65507 {
            return Err(invalid());
        }
        if total == 1 {
            return Ok(Some(Incoming::Udp(assoc, addr.ok_or_else(invalid)?, data)));
        }
        self.parts
            .retain(|_, p| p.at.elapsed() < Duration::from_secs(5));
        let key = (id, pkt);
        if self.parts.len() >= 64 && !self.parts.contains_key(&key) {
            return Ok(None);
        }
        let parts = self.parts.entry(key).or_insert_with(|| Parts {
            at: Instant::now(),
            address: None,
            pieces: vec![None; usize::from(total)],
            size: 0,
            remaining: total,
        });
        if parts.pieces.len() != usize::from(total)
            || parts.size + data.len() > 65507
            || matches!((parts.address,addr),(Some(x),Some(y)) if x!=y)
        {
            self.parts.remove(&key);
            return Err(invalid());
        }
        let slot = &mut parts.pieces[usize::from(index)];
        if slot.is_some() {
            return Ok(None);
        }
        if addr.is_some() {
            parts.address = addr;
        }
        parts.size += data.len();
        *slot = Some(data);
        parts.remaining -= 1;
        if parts.remaining != 0 {
            return Ok(None);
        }
        let parts = self.parts.remove(&key).unwrap();
        let mut packet = Vec::with_capacity(parts.size);
        for piece in parts.pieces.into_iter().flatten() {
            packet.extend_from_slice(&piece);
        }
        Ok(Some(Incoming::Udp(
            assoc,
            parts.address.ok_or_else(invalid)?,
            packet,
        )))
    }
}
