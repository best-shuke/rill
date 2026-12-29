//! Length-prefixed UDP shared by VLESS and GOST relay. The inner stream
//! consumes its own protocol response lazily, including across cancellation.
use std::{
    io,
    net::SocketAddr,
    sync::{atomic::AtomicBool, OnceLock},
};

use rill_common::{ProxyPacketConn, Result, RillError};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};

use crate::{check_not_desynced, PoisonOnIncomplete};

pub(crate) struct FramedUdp<S> {
    // A pending receive must never block the next send on the same flow.
    reader: Mutex<Reader<S>>,
    writer: Mutex<Writer<S>>,
    poisoned: AtomicBool,
    peer: OnceLock<SocketAddr>,
    truncate: bool,
}

struct Reader<S> {
    stream: ReadHalf<S>,
    length: [u8; 2],
    length_pos: usize,
    payload: Vec<u8>,
    payload_pos: usize,
}

struct Writer<S> {
    stream: WriteHalf<S>,
    frame: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite> FramedUdp<S> {
    pub(crate) fn from_stream(stream: S, peer: Option<SocketAddr>) -> Self {
        let (rx, tx) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(Reader {
                stream: rx,
                length: [0; 2],
                length_pos: 0,
                payload: Vec::new(),
                payload_pos: 0,
            }),
            writer: Mutex::new(Writer {
                stream: tx,
                frame: Vec::new(),
            }),
            poisoned: AtomicBool::new(false),
            peer: peer.map_or_else(OnceLock::new, OnceLock::from),
            truncate: peer.is_some(),
        }
    }
}

// read_exact loses progress if the caller cancels between fragments.
async fn fill(
    stream: &mut (impl AsyncRead + Unpin),
    dst: &mut [u8],
    pos: &mut usize,
) -> io::Result<()> {
    while *pos < dst.len() {
        let n = stream.read(&mut dst[*pos..]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        *pos += n;
    }
    Ok(())
}

#[async_trait::async_trait]
impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync> ProxyPacketConn for FramedUdp<S> {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        check_not_desynced(&self.poisoned)?;
        let mut reader = self.reader.lock().await;
        let Reader {
            stream,
            length,
            length_pos,
            payload,
            payload_pos,
        } = &mut *reader;
        fill(stream, length, length_pos).await?;
        let n = usize::from(u16::from_be_bytes(*length));
        if payload.len() < n {
            payload.resize(n, 0);
        }
        fill(stream, &mut payload[..n], payload_pos).await?;
        *length_pos = 0;
        *payload_pos = 0;
        // Drain the entire frame even when the receive buffer is too small.
        if n > buf.len() && !self.truncate {
            return Err(RillError::Proxy(format!(
                "vless: UDP packet ({n} bytes) exceeds read buffer ({} bytes)",
                buf.len()
            )));
        }
        let copied = n.min(buf.len());
        buf[..copied].copy_from_slice(&payload[..copied]);
        Ok((
            copied,
            self.peer
                .get()
                .copied()
                .unwrap_or_else(|| SocketAddr::from(([0; 4], 0))),
        ))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        check_not_desynced(&self.poisoned)?;
        let n = u16::try_from(buf.len()).map_err(|_| {
            RillError::Proxy(format!(
                "udp-over-tcp: datagram {}B exceeds u16 frame limit",
                buf.len()
            ))
        })?;
        // VLESS frames carry no address. A domain can be resolved by the
        // remote end, so remember the first writer's local reply tuple
        // even when the request header contained no IP. GOST sets it
        // when opening the stream. Both streams have one fixed peer.
        if self.peer.get_or_init(|| *addr) != addr {
            return Err(RillError::Proxy(
                "udp-over-tcp: UDP association target changed".into(),
            ));
        }
        let mut writer = self.writer.lock().await;
        check_not_desynced(&self.poisoned)?;
        let Writer { stream, frame } = &mut *writer;
        // Keep a reusable buffer for ordinary MTUs. A rare jumbo packet
        // should not pin another 64 KiB for the rest of the association.
        frame.clear();
        frame.reserve(2 + buf.len());
        frame.extend_from_slice(&n.to_be_bytes());
        frame.extend_from_slice(buf);
        let mut guard = PoisonOnIncomplete::new(&self.poisoned);
        stream.write_all(frame).await?;
        guard.complete = true;
        if frame.capacity() > 4096 {
            *frame = Vec::new();
        }
        stream.flush().await?;
        Ok(buf.len())
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        Err(RillError::NotSupported(
            "UDP-over-TCP has no local UDP address".into(),
        ))
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn small_frames_reuse_storage_and_jumbo_does_not_stay_resident() {
        let (client, mut server) = duplex(8192);
        let peer = SocketAddr::from(([127, 0, 0, 1], 53));
        let conn = FramedUdp::from_stream(client, Some(peer));
        assert_eq!(conn.writer.lock().await.frame.capacity(), 0);
        assert!(conn.write_packet(&vec![0; 65536], &peer).await.is_err());
        conn.write_packet(&[1; 1200], &peer).await.unwrap();
        let ptr = conn.writer.lock().await.frame.as_ptr();
        conn.write_packet(&[2; 700], &peer).await.unwrap();
        assert_eq!(ptr, conn.writer.lock().await.frame.as_ptr());
        conn.write_packet(&[3; 5000], &peer).await.unwrap();
        assert_eq!(conn.writer.lock().await.frame.capacity(), 0);
        for (len, byte) in [(1200, 1), (700, 2), (5000, 3)] {
            assert_eq!(server.read_u16().await.unwrap(), len);
            let mut data = vec![0; usize::from(len)];
            server.read_exact(&mut data).await.unwrap();
            assert!(data.iter().all(|b| *b == byte));
        }
    }

    #[tokio::test]
    async fn first_valid_write_pins_the_vless_reply_address() {
        let (client, mut server) = duplex(64);
        let conn = FramedUdp::from_stream(client, None);
        let other = SocketAddr::from(([127, 0, 0, 1], 53));
        let peer = SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], 123));
        assert!(conn.write_packet(&vec![0; 65536], &other).await.is_err());
        conn.write_packet(b"ping", &peer).await.unwrap();
        assert!(conn.write_packet(b"wrong", &other).await.is_err());
        server.write_all(b"\x00\x04pong").await.unwrap();
        let mut buf = [0; 4];
        assert_eq!(conn.read_packet(&mut buf).await.unwrap(), (4, peer));
        assert_eq!(&buf, b"pong");
    }

    #[tokio::test]
    async fn short_buffer_drains_and_keeps_next_datagram_aligned() {
        for peer in [None, Some(SocketAddr::from(([127, 0, 0, 1], 53)))] {
            let (client, mut server) = duplex(64);
            let conn = FramedUdp::from_stream(client, peer);
            server.write_all(&[0, 3, 1, 2, 3, 0, 1, 4]).await.unwrap();
            let mut buf = [0; 2];
            let first = conn.read_packet(&mut buf).await;
            if let Some(addr) = peer {
                assert_eq!(first.unwrap(), (2, addr));
                assert_eq!(buf, [1, 2]);
            } else {
                assert!(first.is_err());
            }
            assert_eq!(conn.read_packet(&mut buf).await.unwrap().0, 1);
            assert_eq!(buf[0], 4);
        }
    }
}
