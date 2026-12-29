//! AnyTLS server on the same TLS acceptor as the other listeners. Use
//! the vendored wire codec with bounded queues and tunnel-owned routing.
use super::*;
use anytls_rs::{Command, Frame, FrameCodec, StringMap};
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::{io::ReadBuf, sync::mpsc, task::JoinSet};
use tokio_util::{
    codec::{FramedRead, FramedWrite},
    sync::PollSender,
};

struct Channel {
    id: u32,
    rx: mpsc::Receiver<Bytes>,
    data: Bytes,
    tx: PollSender<Frame>,
}

impl AsyncRead for Channel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.data.is_empty() {
            let Some(data) = ready!(self.rx.poll_recv(cx)) else {
                return Poll::Ready(Ok(()));
            };
            self.data = data;
        }
        let n = self.data.len().min(buf.remaining());
        buf.put_slice(&self.data.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Channel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.tx.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let id = self.id;
        let n = data.len().min(u16::MAX as usize);
        self.tx
            .send_item(Frame::data(id, Bytes::copy_from_slice(&data[..n])))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Listener {
    pub(super) async fn anytls<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        mut socket: S,
        peer: SocketAddr,
    ) -> io::Result<()> {
        let Handler::AnyTls(users) = &self.handler else {
            return Err(invalid());
        };
        let auth = async {
            let mut header = [0; 34];
            socket.read_exact(&mut header).await?;
            let user = authenticate(users, &header[..32])?;
            let n = u16::from_be_bytes([header[32], header[33]]);
            let mut padding = (&mut socket).take(u64::from(n));
            if tokio::io::copy(&mut padding, &mut tokio::io::sink()).await? != u64::from(n) {
                return Err(invalid());
            }
            Ok(user)
        };
        let user = timeout(DEFAULT_HANDSHAKE_TIMEOUT, auth).await??;
        let (read, write) = tokio::io::split(socket);
        let mut frames = FramedRead::new(read, FrameCodec);
        let mut output = FramedWrite::new(write, FrameCodec);
        let (tx, mut rx) = mpsc::channel::<Frame>(32);
        let writer = async {
            while let Some(frame) = rx.recv().await {
                output.send(frame).await?;
            }
            Ok(())
        };
        let reader = async {
            let mut tasks = JoinSet::new();
            let mut channels = HashMap::<u32, Option<mpsc::Sender<Bytes>>>::new();
            let mut version = None;
            loop {
                let frame = tokio::select! {
                    item=frames.next()=>match item{Some(f)=>f?,None=>return Ok(())},
                    Some(res)=tasks.join_next(),if !tasks.is_empty()=>{
                        let id=res.map_err(io::Error::other)?;
                        channels.remove(&id);
                        tx.send(Frame::control(Command::Fin,id)).await.map_err(io::Error::other)?;
                        continue;
                    }
                };
                let id = frame.stream_id;
                match frame.cmd {
                    Command::Settings if version.is_none() && id == 0 => {
                        let settings = StringMap::from_bytes(&frame.data);
                        let v = settings
                            .get("v")
                            .and_then(|s| s.parse::<u8>().ok())
                            .unwrap_or(1);
                        version = Some(v);
                        if v >= 2 {
                            tx.send(Frame::with_data(
                                Command::ServerSettings,
                                0,
                                Bytes::from_static(b"v=2"),
                            ))
                            .await
                            .map_err(io::Error::other)?;
                        }
                    }
                    Command::Syn => {
                        if channels.contains_key(&id) {
                            return Err(invalid());
                        }
                        let v = version.ok_or_else(invalid)?;
                        let permit = if let Some(limit) = &self.stream_limit {
                            let Ok(p) = Arc::clone(limit).try_acquire_owned() else {
                                tx.send(Frame::control(Command::Fin, id))
                                    .await
                                    .map_err(io::Error::other)?;
                                continue;
                            };
                            Some(p)
                        } else {
                            None
                        };
                        let (send, rx) = mpsc::channel(8);
                        channels.insert(id, Some(send));
                        let mut stream = Channel {
                            id,
                            rx,
                            data: Bytes::new(),
                            tx: PollSender::new(tx.clone()),
                        };
                        let mut meta = self.metadata(peer);
                        meta.in_user = user.clone();
                        meta.network = Network::Tcp;
                        let listener = Arc::clone(self);
                        let ack = tx.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            if let Ok(Ok(dest)) =
                                timeout(DEFAULT_HANDSHAKE_TIMEOUT, read_target(&mut stream, None))
                                    .await
                            {
                                dest.apply(&mut meta);
                                if v >= 2
                                    && ack.send(Frame::control(Command::SynAck, id)).await.is_err()
                                {
                                    return id;
                                }
                                listener.route_stream(stream, meta).await;
                            }
                            id
                        });
                    }
                    Command::Push => {
                        if let Some(Some(ch)) = channels.get(&id) {
                            // This protocol has no per-stream flow control.
                            // Backpressure the session instead of buffering without limit.
                            let _ = timeout(self.idle, ch.send(frame.data)).await?;
                        }
                    }
                    Command::Fin => {
                        // Keep the ID reserved until the task has stopped writing.
                        if let Some(channel) = channels.get_mut(&id) {
                            *channel = None;
                        }
                    }
                    Command::HeartRequest => {
                        tx.send(Frame::control(Command::HeartResponse, id))
                            .await
                            .map_err(io::Error::other)?;
                    }
                    Command::Waste | Command::HeartResponse => (),
                    _ => return Err(invalid()),
                }
            }
        };
        tokio::select! {res=reader=>res,res=writer=>res}
    }
}
