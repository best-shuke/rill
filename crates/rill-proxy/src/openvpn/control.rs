//! Reliable control messages share a socket with authenticated IP packets.
//! The TLS handshake uses a bounded duplex stream into this pump.
use super::{data::Channel, invalid, Options};
use crate::ip_stack::Link;
use bytes::{Buf, BytesMut};
use futures::StreamExt;
use std::{collections::BTreeMap, io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpStream, UdpSocket},
    sync::oneshot,
    time::{timeout, Instant},
};

type Id = [u8; 8];
const PING: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];
enum Socket {
    Tcp(TcpStream, BytesMut),
    Udp(UdpSocket),
}
impl Socket {
    async fn connect(opts: &Options) -> io::Result<Self> {
        if opts.tcp {
            let s = rill_common::connect_tcp_host(&opts.host, opts.port).await?;
            s.set_nodelay(true)?;
            Ok(Self::Tcp(s, BytesMut::new()))
        } else {
            let addr = rill_common::resolve_host(&opts.host, opts.port).await?;
            let socket = rill_common::bind_udp(if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await?;
            socket.connect(addr).await?;
            Ok(Self::Udp(socket))
        }
    }
    async fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp(socket) => {
                socket.send(data).await?;
            }
            Self::Tcp(stream, _) => {
                let mut buf = Vec::with_capacity(data.len() + 2);
                buf.extend(
                    u16::try_from(data.len())
                        .map_err(|_| invalid())?
                        .to_be_bytes(),
                );
                buf.extend_from_slice(data);
                stream.write_all(&buf).await?;
            }
        }
        Ok(())
    }
    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Udp(socket) => socket.recv(buf).await,
            Self::Tcp(stream, input) => loop {
                if input.len() >= 2 {
                    let n = usize::from(u16::from_be_bytes([input[0], input[1]]));
                    if input.len() >= n + 2 {
                        input.advance(2);
                        input.copy_to_slice(&mut buf[..n]);
                        return Ok(n);
                    }
                    input.reserve(n + 2 - input.len());
                }
                if stream.read_buf(input).await? == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            },
        }
    }
}
fn message(op: u8, id: Id, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(14 + body.len());
    buf.push(op << 3);
    buf.extend(id);
    buf.push(0);
    buf.extend(seq.to_be_bytes());
    buf.extend_from_slice(body);
    buf
}
pub(super) struct Control {
    pub local: Id,
    pub peer: Id,
    socket: Socket,
    pending: BTreeMap<u32, (Instant, Vec<u8>)>,
    ordered: BTreeMap<u32, Vec<u8>>,
    send: u32,
    recv: u32,
    ping: Duration,
    restart: Duration,
}
impl Control {
    pub async fn connect(opts: &Options) -> io::Result<Self> {
        let mut socket = Socket::connect(opts).await?;
        let local = rand::random();
        let reset = message(7, local, 0, &[]);
        socket.send(&reset).await?;
        let mut buf = vec![0; 65535];
        let peer = loop {
            let n = match timeout(Duration::from_secs(1), socket.recv(&mut buf)).await {
                Ok(n) => n?,
                Err(_) => {
                    if !opts.tcp {
                        socket.send(&reset).await?;
                    }
                    continue;
                }
            };
            if n < 14 || buf[0] != 8 << 3 {
                continue;
            }
            let acks = usize::from(buf[9]);
            let off = 10 + 4 * acks;
            if acks > 0 && (n < off + 12 || buf[off..off + 8] != local) {
                continue;
            }
            let id = if acks > 0 { off + 8 } else { off };
            if buf[id..id + 4] == [0; 4] {
                break buf[1..9].try_into().unwrap();
            }
        };
        let mut control = Self {
            local,
            peer,
            socket,
            pending: BTreeMap::new(),
            ordered: BTreeMap::new(),
            send: 1,
            recv: 1,
            ping: opts.ping,
            restart: opts.restart,
        };
        control.ack(0).await?;
        Ok(control)
    }
    async fn ack(&mut self, seq: u32) -> io::Result<()> {
        let mut packet = vec![5 << 3];
        packet.extend(self.local);
        packet.push(1);
        packet.extend(seq.to_be_bytes());
        packet.extend(self.peer);
        self.socket.send(&packet).await
    }
    async fn incoming(&mut self, packet: &[u8], tls: &mut DuplexStream) -> io::Result<()> {
        if packet.len() < 10 || packet[1..9] != self.peer || packet[0] & 7 != 0 {
            return Ok(());
        }
        let op = packet[0] >> 3;
        if !matches!(op, 4 | 5 | 8) {
            return Ok(());
        }
        let n = usize::from(packet[9]);
        let mut data = &packet[10..];
        if n != 0 {
            if data.len() < n * 4 + 8 || data[n * 4..n * 4 + 8] != self.local {
                return Ok(());
            }
            for _ in 0..n {
                self.pending.remove(&data.get_u32());
            }
            data.advance(8);
        }
        if op == 5 || data.len() < 4 {
            return Ok(());
        }
        let seq = data.get_u32();
        if seq >= self.recv.saturating_add(64) {
            return Ok(());
        }
        self.ack(seq).await?;
        if seq < self.recv || op != 4 {
            return Ok(());
        }
        self.ordered.entry(seq).or_insert_with(|| data.to_vec());
        while let Some(fragment) = self.ordered.remove(&self.recv) {
            tls.write_all(&fragment).await?;
            self.recv = self.recv.checked_add(1).ok_or_else(invalid)?;
        }
        Ok(())
    }
    pub async fn run(
        mut self,
        mut tls: DuplexStream,
        mut ready: oneshot::Receiver<(Link, Channel)>,
    ) -> io::Result<()> {
        let mut packet = vec![0; 65535];
        let mut control = [0; 1100];
        let mut active: Option<(Link, Channel)> = None;
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_sent = Instant::now();
        let mut last_seen = last_sent;
        loop {
            tokio::select! {
                data = &mut ready, if active.is_none() => {
                    active = Some(data.map_err(|_| invalid())?);
                }
                res = tls.read(&mut control), if self.pending.len()<32 => {
                    let n = res?;
                    if n == 0 { return Ok(()); }
                    let frame = message(4,self.local,self.send,&control[..n]);
                    self.socket.send(&frame).await?;
                    if matches!(self.socket, Socket::Udp(_)) {
                        self.pending.insert(self.send,(Instant::now(),frame));
                    }
                    self.send = self.send.checked_add(1).ok_or_else(invalid)?;
                }
                res = self.socket.recv(&mut packet) => {
                    let n = res?;
                    if n == 0 { continue; }
                    if matches!(packet[0]>>3,6|9) {
                        if let Some((link,channel)) = &mut active {
                            if let Some(plain) = channel.open(&packet[..n]) {
                                last_seen = Instant::now();
                                if plain != PING {link.incoming.receive(&plain);}
                            }
                        }
                    } else {
                        self.incoming(&packet[..n], &mut tls).await?;
                    }
                }
                data = async {active.as_mut().unwrap().0.outgoing.next().await}, if active.is_some() => {
                    let Some(data) = data else {return Ok(())};
                    let frame = active.as_mut().unwrap().1.seal(&data)?;
                    self.socket.send(&frame).await?;
                    last_sent = Instant::now();
                }
                _ = timer.tick() => {
                    for (time,frame) in self.pending.values_mut() {
                        if time.elapsed() >= Duration::from_secs(1) {
                            self.socket.send(frame).await?;
                            *time = Instant::now();
                        }
                    }
                    if let Some((_,channel)) = &mut active {
                        if !self.restart.is_zero() && last_seen.elapsed() >= self.restart {
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                        if !self.ping.is_zero() && last_sent.elapsed() >= self.ping {
                            self.socket.send(&channel.seal(&PING)?).await?;
                            last_sent = Instant::now();
                        }
                    }
                }
            }
        }
    }
}
