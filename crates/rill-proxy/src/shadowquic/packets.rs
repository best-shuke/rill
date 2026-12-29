//! Address bindings are sent on the control stream. Data can arrive first,
//! so queue a bounded number of packets until their binding is known.
use super::*;
use bytes::{Buf, Bytes};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};
use tokio::sync::mpsc;

type Delivery = (SocketAddr, Bytes);
#[derive(Default)]
struct State {
    routes: HashMap<u16, (SocketAddr, mpsc::Sender<Delivery>)>,
    early: VecDeque<(u16, Bytes)>,
}
impl State {
    fn deliver(&mut self, id: u16, data: Bytes) {
        if let Some((addr, tx)) = self.routes.get(&id) {
            let _ = tx.try_send((*addr, data));
        } else {
            if self.early.len() >= 32 {
                self.early.pop_front();
            }
            self.early.push_back((id, data));
        }
    }
    fn register(
        &mut self,
        id: u16,
        addr: SocketAddr,
        tx: &mpsc::Sender<Delivery>,
    ) -> io::Result<()> {
        if self.routes.contains_key(&id) {
            return Err(invalid());
        }
        self.routes.insert(id, (addr, tx.clone()));
        self.early.retain(|(pending, packet)| {
            if *pending != id {
                return true;
            }
            let _ = tx.try_send((addr, packet.clone()));
            false
        });
        Ok(())
    }
}
type Shared = Arc<parking_lot::Mutex<State>>;
pub(super) struct Router {
    state: Shared,
    next: AtomicU32,
    driver: tokio::task::AbortHandle,
}
impl Drop for Router {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
impl Router {
    pub fn start(conn: Connection) -> Self {
        let state = Shared::default();
        let router = Arc::clone(&state);
        let driver = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    packet = conn.read_datagram() => {
                        let Ok(mut data) = packet else { break };
                        if data.len() >= 2 {
                            let id = data.get_u16();
                            router.lock().deliver(id, data);
                        }
                    }
                    stream = conn.accept_uni() => {
                        let Ok(mut stream) = stream else { break };
                        if tasks.len() >= 128 { continue }
                        let map = Arc::clone(&router);
                        tasks.spawn(async move {
                            let id = stream.read_u16().await?;
                            while let Ok(len) = stream.read_u16().await {
                                let mut packet = vec![0; usize::from(len)];
                                AsyncReadExt::read_exact(&mut stream, &mut packet).await?;
                                map.lock().deliver(id, packet.into());
                            }
                            Ok::<(), io::Error>(())
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => ()
                }
            }
            router.lock().routes.clear();
        })
        .abort_handle();
        Self {
            state,
            next: AtomicU32::new(0),
            driver,
        }
    }
}
struct Writer {
    control: SendStream,
    ids: HashMap<SocketAddr, (u16, Option<SendStream>)>,
}
pub struct Packets {
    peer: Arc<Peer>,
    stream: bool,
    read: Mutex<mpsc::Receiver<Delivery>>,
    write: Mutex<Writer>,
    task: tokio::task::AbortHandle,
    closed: AtomicBool,
}
struct Bindings {
    state: Shared,
    ids: Vec<u16>,
}
impl Drop for Bindings {
    fn drop(&mut self) {
        let mut state = self.state.lock();
        for id in &self.ids {
            state.routes.remove(id);
        }
    }
}
impl Packets {
    pub(super) fn new(
        peer: Arc<Peer>,
        control: SendStream,
        mut input: RecvStream,
        stream: bool,
    ) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let mut bindings = Bindings {
            state: Arc::clone(&peer.router.state),
            ids: Vec::new(),
        };
        let task = tokio::spawn(async move {
            while let Ok((addr, id)) = binding(&mut input).await {
                if bindings.ids.len() >= 512
                    || bindings.state.lock().register(id, addr, &tx).is_err()
                {
                    break;
                }
                bindings.ids.push(id);
            }
            drop(bindings);
        })
        .abort_handle();
        Self {
            peer,
            stream,
            read: Mutex::new(rx),
            write: Mutex::new(Writer {
                control,
                ids: HashMap::new(),
            }),
            task,
            closed: AtomicBool::new(false),
        }
    }
}
async fn binding(input: &mut RecvStream) -> io::Result<(SocketAddr, u16)> {
    let ip = match input.read_u8().await? {
        1 => IpAddr::from(input.read_u32().await?.to_be_bytes()),
        4 => IpAddr::from(input.read_u128().await?.to_be_bytes()),
        _ => return Err(invalid()),
    };
    let port = input.read_u16().await?;
    if port == 0 || ip.is_unspecified() {
        return Err(invalid());
    }
    Ok((SocketAddr::new(ip, port), input.read_u16().await?))
}
impl Drop for Packets {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[async_trait::async_trait]
impl ProxyPacketConn for Packets {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let (addr, packet) = self
            .read
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let n = buf.len().min(packet.len());
        buf[..n].copy_from_slice(&packet[..n]);
        Ok((n, addr))
    }
    async fn write_packet(&self, data: &[u8], addr: &SocketAddr) -> Result<usize> {
        if data.len() > 65507 || self.closed.load(Ordering::Acquire) {
            return Err(invalid().into());
        }
        let mut writer = self.write.lock().await;
        if !writer.ids.contains_key(addr) {
            if writer.ids.len() >= 512 {
                return Err(invalid().into());
            }
            let id = self.peer.router.next.fetch_add(1, Ordering::Relaxed);
            let Ok(id) = u16::try_from(id) else {
                self.peer.conn.close(0u8.into(), b"");
                return Err(invalid().into());
            };
            let mut record = encode_address(&addr.ip().to_string(), addr.port())?;
            record.extend_from_slice(&id.to_be_bytes());
            writer.control.write_all(&record).await.map_err(err)?;
            let stream = if self.stream {
                let mut s = self.peer.conn.open_uni().await.map_err(err)?;
                s.write_u16(id).await?;
                Some(s)
            } else {
                None
            };
            writer.ids.insert(*addr, (id, stream));
        }
        let (id, stream) = writer.ids.get_mut(addr).ok_or_else(invalid)?;
        if let Some(stream) = stream {
            stream.write_u16(data.len() as u16).await?;
            stream.write_all(data).await.map_err(err)?;
        } else {
            let mut packet = Vec::with_capacity(data.len() + 2);
            packet.extend_from_slice(&id.to_be_bytes());
            packet.extend_from_slice(data);
            self.peer.conn.send_datagram(packet.into()).map_err(err)?;
        }
        Ok(data.len())
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.peer.endpoint.local_addr()?)
    }
    fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        self.task.abort();
        Ok(())
    }
}
