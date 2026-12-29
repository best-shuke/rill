//! AsyncRead and AsyncWrite over authenticated records. Keep partially
//! written ciphertext until the transport can accept it.
use bytes::{Buf, BytesMut};
use futures::StreamExt;
use rill_common::{ProxyConn, ProxyPacketConn, Result};
use rill_transport::Stream;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::Mutex,
};
use tokio_util::codec::{Decoder, Encoder, FramedRead};
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub trait Segment:
    Decoder<Item = BytesMut, Error = io::Error>
    + for<'a> Encoder<&'a [u8], Error = io::Error>
    + Send
    + Sync
    + Unpin
    + Sized
{
    fn prepare_write(_reader: &mut FramedRead<Box<dyn Stream>, Self>, len: usize) -> usize {
        len.min(32768)
    }

    fn poll_frame(
        reader: &mut FramedRead<Box<dyn Stream>, Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<BytesMut>>> {
        reader.poll_next_unpin(cx)
    }
}
pub struct FramedIo<C> {
    reader: FramedRead<Box<dyn Stream>, C>,
    tail: BytesMut,
    eof: bool,
    output: BytesMut,
}
impl<C: Segment> FramedIo<C> {
    pub(crate) fn new(stream: Box<dyn Stream>, codec: C) -> Self {
        Self {
            reader: FramedRead::new(stream, codec),
            tail: BytesMut::new(),
            eof: false,
            output: BytesMut::new(),
        }
    }
    #[cfg(feature = "sudoku")]
    pub(crate) fn codec(&mut self) -> &mut C {
        self.reader.decoder_mut()
    }
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let io = self.reader.get_mut();
        while !self.output.is_empty() {
            let n = ready!(Pin::new(&mut *io).poll_write(cx, &self.output))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            if n == self.output.len() {
                self.output.clear();
                break;
            }
            self.output.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}
impl<C: Segment> ProxyConn for FramedIo<C> {}
impl<C: Segment> AsyncRead for FramedIo<C> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Poll::Ready(Err(e)) = self.drain(cx) {
            return Poll::Ready(Err(e));
        }
        if buf.remaining() == 0 || self.eof {
            return Poll::Ready(Ok(()));
        }

        // A decoded frame can share the receive allocation with FramedRead.
        // Drop a consumed frame *before* polling the next one, so the codec
        // can reclaim that space instead of allocating while it is shared.
        let mut frame = std::mem::take(&mut self.tail);
        while frame.is_empty() {
            let Some(next) = ready!(C::poll_frame(&mut self.reader, cx)) else {
                self.eof = true;
                return Poll::Ready(Ok(()));
            };
            frame = next?;
        }
        let n = frame.len().min(buf.remaining());
        buf.put_slice(&frame[..n]);
        if n < frame.len() {
            frame.advance(n);
            self.tail = frame;
        }
        Poll::Ready(Ok(()))
    }
}
impl<C: Segment> AsyncWrite for FramedIo<C> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        let this = self.get_mut();
        let n = C::prepare_write(&mut this.reader, buf.len());
        this.reader
            .decoder_mut()
            .encode(&buf[..n], &mut this.output)?;
        if let Poll::Ready(Err(e)) = this.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(self.reader.get_mut()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(self.reader.get_mut()).poll_shutdown(cx)
    }
}

pub(crate) enum Format {
    #[cfg(feature = "mieru")]
    Mieru,
    #[cfg(feature = "sudoku")]
    Sudoku,
}
pub(crate) fn packets<S: Stream>(stream: S, format: Format) -> Box<dyn ProxyPacketConn> {
    let (read, write) = tokio::io::split(stream);
    Box::new(Packets {
        format,
        read: Mutex::new((read, BytesMut::new())),
        write: Mutex::new(write),
    })
}
struct Packets<S> {
    format: Format,
    read: Mutex<(tokio::io::ReadHalf<S>, BytesMut)>,
    write: Mutex<tokio::io::WriteHalf<S>>,
}
#[async_trait::async_trait]
impl<S: Stream> ProxyPacketConn for Packets<S> {
    async fn write_packet(&self, data: &[u8], addr: &SocketAddr) -> Result<usize> {
        let mut writer = self.write.lock().await;
        let frame = match self.format {
            #[cfg(feature = "mieru")]
            Format::Mieru => crate::mieru::packet(*addr, data)?,
            #[cfg(feature = "sudoku")]
            Format::Sudoku => crate::sudoku::packet(*addr, data)?,
        };
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(data.len())
    }
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut input = self.read.lock().await;
        let (io, pending) = &mut *input;
        let mut data = match self.format {
            #[cfg(feature = "mieru")]
            Format::Mieru => crate::mieru::read_packet(io, pending).await?,
            #[cfg(feature = "sudoku")]
            Format::Sudoku => crate::sudoku::read_packet(io, pending).await?,
        };
        let ip = match data.get_u8() {
            1 if data.len() >= 6 => IpAddr::from(data.get_u32().to_be_bytes()),
            4 if data.len() >= 18 => IpAddr::from(data.get_u128().to_be_bytes()),
            _ => return Err(invalid().into()),
        };
        let addr = SocketAddr::new(ip, data.get_u16());
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, addr))
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::from(([0; 4], 0)))
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt};

    struct Records;
    impl Segment for Records {}
    impl Decoder for Records {
        type Item = BytesMut;
        type Error = io::Error;
        fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
            Ok((src.len() >= 4096).then(|| src.split_to(4096)))
        }
    }
    impl Encoder<&[u8]> for Records {
        type Error = io::Error;
        fn encode(&mut self, data: &[u8], out: &mut BytesMut) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }
    }

    #[tokio::test]
    async fn partial_consumption_releases_receive_storage_on_the_last_byte() {
        let (io, mut peer) = duplex(4096);
        let mut framed = FramedIo::new(Box::new(io), Records);
        let initial = framed.reader.read_buffer().capacity();
        for value in [1, 2] {
            peer.write_all(&[value; 4096]).await.unwrap();
            let mut data = [0; 4096];
            framed.read_exact(&mut data[..7]).await.unwrap();
            assert!(!framed.reader.read_buffer_mut().try_reclaim(initial));
            framed.read_exact(&mut data[7..]).await.unwrap();
            assert_eq!(data, [value; 4096]);
            assert!(framed.reader.read_buffer_mut().try_reclaim(initial));
        }
        peer.shutdown().await.unwrap();
        for _ in 0..2 {
            assert_eq!(framed.read(&mut [0; 1]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn backpressure_preserves_the_tail_across_writes_and_shutdown() {
        let (io, mut peer) = duplex(7);
        let mut framed = FramedIo::new(Box::new(io), Records);
        let mut received = Vec::new();
        let send = async {
            framed.write_all(&[1; 23]).await.unwrap();
            framed.write_all(&[2; 11]).await.unwrap();
            framed.shutdown().await.unwrap();
        };
        let (_, result) = tokio::join!(send, peer.read_to_end(&mut received));
        assert_eq!(result.unwrap(), 34);
        assert_eq!(received[..23], [1; 23]);
        assert_eq!(received[23..], [2; 11]);
    }
}
