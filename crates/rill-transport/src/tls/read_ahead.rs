//! BoringSSL asks its BIO for a five-byte header, then for the exact
//! ciphertext length. Fetch both in one transport read when possible.
//! Keep surplus bytes below the BIO so Vision can also read them after
//! switching to raw mode. Never wait for a full batch.
use std::{
    cell::Cell,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CAPACITY: usize = 32 * 1024;

thread_local! {
    // Only keep one spare per worker, shared by client and server. Take it
    // out before polling: nested TLS (e.g. a relay chain) may re-enter.
    static SPARE: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

/// A transport for a BoringSSL BIO. Enable read-ahead after the handshake
/// to avoid holding a buffer for each incomplete handshake.
pub struct ReadAhead<S> {
    inner: S,
    enabled: bool,
    pending: Option<Box<[u8]>>,
    pos: usize,
    end: usize,
}

impl<S> ReadAhead<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            enabled: false,
            pending: None,
            pos: 0,
            end: 0,
        }
    }

    /// Disabling prefetch preserves any unread bytes for the next read.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadAhead<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let buf = if let Some(buf) = this.pending.take() {
            buf
        } else {
            if !this.enabled || dst.remaining() >= CAPACITY {
                return Pin::new(&mut this.inner).poll_read(cx, dst);
            }
            let mut buf = SPARE
                .take()
                .unwrap_or_else(|| vec![0; CAPACITY].into_boxed_slice());
            let mut input = ReadBuf::new(&mut buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut input) {
                Poll::Ready(Ok(())) => {
                    this.pos = 0;
                    this.end = input.filled().len();
                }
                result => {
                    SPARE.set(Some(buf));
                    return result;
                }
            }
            buf
        };
        let n = dst.remaining().min(this.end - this.pos);
        dst.put_slice(&buf[this.pos..this.pos + n]);
        this.pos += n;
        if this.pos == this.end {
            SPARE.set(Some(buf));
        } else {
            this.pending = Some(buf);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ReadAhead<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn one_read_serves_header_and_body_then_preserves_raw_suffix() {
        let mut io = ReadAhead::new(&b"hello12345bodyraw"[..]);
        let mut header = [0; 5];
        io.read_exact(&mut header).await.unwrap();
        assert_eq!(&header, b"hello");
        assert_eq!(io.inner.len(), 12);
        io.set_enabled(true);
        io.read_exact(&mut header).await.unwrap();
        assert_eq!(&header, b"12345");
        assert!(io.inner.is_empty());
        // Another stream on this thread must not overwrite pending data.
        let mut other = ReadAhead::new(&b"other"[..]);
        other.set_enabled(true);
        other.read_exact(&mut header).await.unwrap();
        assert_eq!(&header, b"other");
        let mut body = [0; 4];
        io.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"body");
        io.set_enabled(false);
        let mut tail = Vec::new();
        io.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"raw");
        assert!(io.pending.is_none());
    }

    #[tokio::test]
    async fn buffered_prefix_precedes_a_large_read_across_nested_streams() {
        let payload: Vec<_> = (0..2 * CAPACITY + 5).map(|i| i as u8).collect();
        let mut inner = ReadAhead::new(payload.as_slice());
        inner.set_enabled(true);
        let mut outer = ReadAhead::new(inner);
        outer.set_enabled(true);
        let mut out = vec![0; payload.len()];
        outer.read_exact(&mut out[..5]).await.unwrap();
        assert_eq!(outer.read(&mut []).await.unwrap(), 0);
        outer.read_exact(&mut out[5..]).await.unwrap();
        assert_eq!(out, payload);
        assert!(outer.pending.is_none());
        assert!(outer.inner.pending.is_none());
    }

    #[tokio::test]
    async fn partial_reads_and_pending_return_scratch_to_worker() {
        let (mut writer, reader) = tokio::io::duplex(16);
        let mut stream = ReadAhead::new(reader);
        stream.set_enabled(true);
        let mut bytes = [0; 5];
        std::future::poll_fn(|cx| {
            let mut dst = ReadBuf::new(&mut bytes);
            assert!(Pin::new(&mut stream).poll_read(cx, &mut dst).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(stream.pending.is_none());
        let spare = SPARE.take().unwrap();
        let ptr = spare.as_ptr();
        SPARE.set(Some(spare));
        writer.write_all(b"ab").await.unwrap();
        assert_eq!(stream.read(&mut bytes).await.unwrap(), 2);
        assert_eq!(&bytes[..2], b"ab");
        assert!(stream.pending.is_none());
        let recycled = SPARE.take().unwrap();
        assert_eq!(recycled.as_ptr(), ptr);
        writer.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut bytes).await.unwrap(), 0);
        assert!(stream.pending.is_none());
    }
}
