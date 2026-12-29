//! Naive variant 1. The two directions independently transition to raw
//! streaming after eight length-delimited frames.
use std::{
    io,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct Padded<S> {
    io: S,
    header: [u8; 3],
    pos: usize,
    data: usize,
    skip: usize,
    reads: u8,
    writes: u8,
    frame: Vec<u8>,
    sent: usize,
}

impl<S> Padded<S> {
    pub fn new(io: S, enabled: bool) -> Self {
        let count = if enabled { 8 } else { 0 };
        Self {
            io,
            header: [0; 3],
            pos: 0,
            data: 0,
            skip: 0,
            reads: count,
            writes: count,
            frame: Vec::new(),
            sent: 0,
        }
    }
}

fn short() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "short Naive frame")
}

impl<S: AsyncRead + Unpin> AsyncRead for Padded<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while s.reads > 0 {
            if s.pos < 3 {
                let mut buf = ReadBuf::new(&mut s.header[s.pos..]);
                ready!(Pin::new(&mut s.io).poll_read(cx, &mut buf))?;
                let n = buf.filled().len();
                if n == 0 {
                    return if s.pos == 0 {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Ready(Err(short()))
                    };
                }
                s.pos += n;
                if s.pos < 3 {
                    continue;
                }
                s.data = u16::from_be_bytes([s.header[0], s.header[1]]) as usize;
                s.skip = s.header[2] as usize;
            }
            if s.data != 0 {
                let cap = out.remaining().min(s.data);
                let mut buf = ReadBuf::new(out.initialize_unfilled_to(cap));
                ready!(Pin::new(&mut s.io).poll_read(cx, &mut buf))?;
                let n = buf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(short()));
                }
                out.advance(n);
                s.data -= n;
                return Poll::Ready(Ok(()));
            }
            while s.skip > 0 {
                let mut tmp = [0; 255];
                let mut buf = ReadBuf::new(&mut tmp[..s.skip]);
                ready!(Pin::new(&mut s.io).poll_read(cx, &mut buf))?;
                let n = buf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(short()));
                }
                s.skip -= n;
            }
            s.pos = 0;
            s.reads -= 1;
        }
        Pin::new(&mut s.io).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Padded<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.writes == 0 || data.is_empty() {
            return Pin::new(&mut s.io).poll_write(cx, data);
        }
        let retry = !s.frame.is_empty();
        if !retry {
            let n = data.len().min(16 * 1024 - 258);
            let pad = rand::random::<u8>();
            s.frame.reserve(3 + n + usize::from(pad));
            s.frame.extend_from_slice(&(n as u16).to_be_bytes());
            s.frame.push(pad);
            s.frame.extend_from_slice(&data[..n]);
            s.frame.resize(3 + n + usize::from(pad), 0);
        }
        let n = u16::from_be_bytes([s.frame[0], s.frame[1]]) as usize;
        if retry && !data.starts_with(&s.frame[3..3 + n]) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Naive write changed during partial frame",
            )));
        }
        while s.sent < s.frame.len() {
            let m = ready!(Pin::new(&mut s.io).poll_write(cx, &s.frame[s.sent..]))?;
            if m == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            s.sent += m;
        }
        s.writes -= 1;
        s.sent = 0;
        if s.writes == 0 {
            s.frame = Vec::new();
        } else {
            s.frame.clear();
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn segmented_padding_switches_to_raw_after_eight_frames() {
        let (wire, mut peer) = tokio::io::duplex(5);
        let mut stream = Padded::new(wire, true);
        let sender = async {
            for _ in 0..9 {
                stream.write_all(b"ab").await.unwrap();
            }
            stream.shutdown().await.unwrap();
        };
        let receiver = async {
            for _ in 0..8 {
                assert_eq!(peer.read_u16().await.unwrap(), 2);
                let pad = peer.read_u8().await.unwrap();
                assert_eq!(peer.read_u16().await.unwrap(), 0x6162);
                peer.read_exact(&mut vec![0; pad as usize]).await.unwrap();
            }
            let mut raw = Vec::new();
            peer.read_to_end(&mut raw).await.unwrap();
            assert_eq!(raw, b"ab");
        };
        tokio::join!(sender, receiver);
    }

    #[tokio::test]
    async fn read_padding_handles_empty_and_truncated_frames() {
        let mut wire = [0, 0, 1, 123, 0, 2, 2, 65, 66, 0, 0].to_vec();
        wire.extend_from_slice(&[0; 18]);
        wire.extend_from_slice(b"raw");
        let mut stream = Padded::new(&wire[..], true);
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"ABraw");
        for short in [&[0u8][..], &[0, 1, 0], &[0, 0, 1]] {
            assert!(Padded::new(short, true)
                .read_to_end(&mut Vec::new())
                .await
                .is_err());
        }
    }
}
