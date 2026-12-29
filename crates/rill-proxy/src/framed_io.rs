//! AsyncRead and AsyncWrite over authenticated records. Keep partially
//! written ciphertext until the transport can accept it.
use bytes::{Buf, BytesMut};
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
use tokio_util::{
    codec::{Decoder, Encoder, FramedRead},
    io::StreamReader,
};
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub trait Segment:
    Decoder<Item = BytesMut, Error = io::Error>
    + for<'a> Encoder<&'a [u8], Error = io::Error>
    + Send
    + Sync
    + Unpin
{
}
pub struct FramedIo<C> {
    reader: StreamReader<FramedRead<Box<dyn Stream>, C>, BytesMut>,
    output: BytesMut,
}
impl<C: Segment> FramedIo<C> {
    pub(crate) fn new(stream: Box<dyn Stream>, codec: C) -> Self {
        Self {
            reader: StreamReader::new(FramedRead::new(stream, codec)),
            output: BytesMut::new(),
        }
    }
    #[cfg(feature = "sudoku")]
    pub(crate) fn codec(&mut self) -> &mut C {
        self.reader.get_mut().decoder_mut()
    }
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let io = self.reader.get_mut().get_mut();
        while !self.output.is_empty() {
            let n = ready!(Pin::new(&mut *io).poll_write(cx, &self.output))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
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
        Pin::new(&mut self.reader).poll_read(cx, buf)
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
        let n = buf.len().min(32768);
        this.reader
            .get_mut()
            .decoder_mut()
            .encode(&buf[..n], &mut this.output)?;
        if let Poll::Ready(Err(e)) = this.drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(self.reader.get_mut().get_mut()).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(self.reader.get_mut().get_mut()).poll_shutdown(cx)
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
