use crate::uot::{encode_uot_addr, read_uot_addr};
use async_trait::async_trait;
use rill_common::{ProxyPacketConn, Result, RillError};
use rill_transport::Stream;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

type WriteState = (WriteHalf<Box<dyn Stream>>, Vec<u8>);

/// A `ProxyPacketConn` speaking UDP-over-TCP framing on an open stream.
/// Callers write the initial request for v2 before handing off the stream.
/// Datagram layout per packet, both directions:
///
/// ```text
/// | ATYP | Address | Port  | Length | Payload |
/// | u8   | var     | u16be | u16be  | var     |   ← uot.AddrParser bytes
/// ```
///
/// Split halves behind mutexes because `ProxyPacketConn` takes `&self`:
/// a blocked `read_packet` must never hold up `write_packet`.
pub(crate) struct UotPacketConn {
    reader: tokio::sync::Mutex<ReadHalf<Box<dyn Stream>>>,
    writer: tokio::sync::Mutex<WriteState>,
    /// Set once any frame op is torn by cancellation — after a partial
    /// read or write the stream's framing is unrecoverable, so every
    /// later packet op must fail fast rather than misdeliver (issue #514).
    poisoned: std::sync::atomic::AtomicBool,
}

impl UotPacketConn {
    pub(crate) fn new(stream: Box<dyn Stream>) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new((writer, Vec::new())),
            poisoned: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl ProxyPacketConn for UotPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        crate::check_not_desynced(&self.poisoned)?;
        let mut reader = self.reader.lock().await;
        // Re-check post-lock: a read parked behind a cancelled mid-frame
        // read must not consume the torn remainder.
        crate::check_not_desynced(&self.poisoned)?;
        let mut guard = crate::PoisonOnIncomplete::new(&self.poisoned);
        let addr = read_uot_addr(&mut *reader).await?;
        let mut lenb = [0u8; 2];
        reader.read_exact(&mut lenb).await.map_err(RillError::Io)?;
        let len = u16::from_be_bytes(lenb) as usize;
        if len <= buf.len() {
            reader
                .read_exact(&mut buf[..len])
                .await
                .map_err(RillError::Io)?;
            guard.complete = true;
            return Ok((len, addr));
        }
        // Datagram truncation semantics: read the whole frame (bounded by
        // the u16 length) so the stream stays aligned, serve what fits,
        // drop the rest.
        let mut pkt = vec![0u8; len];
        reader.read_exact(&mut pkt).await.map_err(RillError::Io)?;
        buf.copy_from_slice(&pkt[..buf.len()]);
        guard.complete = true;
        Ok((buf.len(), addr))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        crate::check_not_desynced(&self.poisoned)?;
        if buf.len() > u16::MAX as usize {
            return Err(RillError::Proxy(format!(
                "uot: datagram too large ({})",
                buf.len()
            )));
        }
        let mut lock = self.writer.lock().await;
        let (writer, frame) = &mut *lock;
        frame.clear();
        frame.reserve(buf.len() + 21);
        encode_uot_addr(frame, addr);
        frame.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        frame.extend_from_slice(buf);
        crate::check_not_desynced(&self.poisoned)?;
        let mut guard = crate::PoisonOnIncomplete::new(&self.poisoned);
        writer.write_all(frame).await.map_err(RillError::Io)?;
        if frame.capacity() > 8192 {
            *frame = Vec::new();
        }
        // The whole frame has been accepted before flush.
        guard.complete = true;
        writer.flush().await.map_err(RillError::Io)?;
        Ok(buf.len())
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        // Tunneled — no meaningful local UDP address exists.
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }

    fn close(&self) -> Result<()> {
        // UoT framing has no close handshake — upstream
        // `uot.LazyConn.Close` likewise just releases the stream.
        // Dropping the halves closes the smux stream, which queues a FIN
        // and releases the session's stream entry.
        Ok(())
    }
}
