//! TUIC client and shared QUIC proxy framing.
pub mod hysteria;
mod server;
pub(crate) mod wire;
use crate::quic_session::{self, Session, User};
use async_trait::async_trait;
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
pub use server::{authenticate, authorize_hysteria};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, Mutex},
    time::timeout,
};
use wire::invalid;
pub use wire::{Association, Incoming, Receiver, Wire};

pub fn token_hash(value: &str) -> [u8; 32] {
    *blake3::hash(value.as_bytes()).as_bytes()
}
pub struct Options {
    pub server: String,
    pub port: u16,
    pub sni: String,
    pub pin: String,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub credential: Credential,
    pub udp: bool,
    pub stream: bool,

    pub timeout: Duration,
}
pub enum Credential {
    Hysteria(hysteria::Hello),
    V4(String),
    V5(User),
}

type Routes = parking_lot::Mutex<HashMap<u32, mpsc::Sender<(SocketAddr, Vec<u8>)>>>;
struct Live {
    session: Arc<Session>,
    _control: Option<quic_session::Stream>,
    routes: Arc<Routes>,
    reader: tokio::task::AbortHandle,
}
impl Drop for Live {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

pub struct Tuic {
    name: String,
    addr: String,
    options: Options,
    health: ProxyHealth,
    slot: parking_lot::Mutex<Arc<Mutex<Option<Arc<Live>>>>>,
}

impl Tuic {
    pub fn new(name: &str, options: Options) -> Result<Self> {
        let _ = crate::hysteria2::tls::client_context(options.insecure, &options.pin)
            .map_err(|e| RillError::Config(e.to_string()))?;
        Ok(Self {
            name: name.into(),
            addr: format!("{}:{}", options.server, options.port),
            health: ProxyHealth::new(),
            options,
            slot: Default::default(),
        })
    }

    fn wire(&self) -> Wire {
        match self.options.credential {
            Credential::Hysteria(_) => Wire::Hy1,
            Credential::V4(_) => Wire::V4,
            Credential::V5(_) => Wire::V5,
        }
    }

    async fn live(&self) -> io::Result<Arc<Live>> {
        let slot = Arc::clone(&self.slot.lock());
        let mut cached = slot.lock().await;
        if let Some(live) = cached
            .as_ref()
            .filter(|l| !l.session.is_closed() && !l.reader.is_finished())
        {
            return Ok(Arc::clone(live));
        }
        let o = &self.options;
        let peer = rill_common::resolve_host(&o.server, o.port).await?;
        let users: Arc<[User]> = match &o.credential {
            Credential::Hysteria(_) | Credential::V4(_) => Arc::from([]),
            Credential::V5(user) => Arc::from([user.clone()]),
        };
        let obfs = if let Credential::Hysteria(h) = &o.credential {
            h.obfs.as_str()
        } else {
            ""
        };
        let session =
            quic_session::connect(peer, &o.sni, o.insecure, &o.pin, &o.alpn, users, obfs).await?;
        let wire = self.wire();
        let control = if let Credential::Hysteria(h) = &o.credential {
            Some(h.login(&session).await?)
        } else {
            let mut auth = session.open(true)?;
            let mut request = vec![wire.version(), 0];
            match &o.credential {
                Credential::Hysteria(_) => unreachable!(),
                Credential::V4(token) => {
                    request.extend_from_slice(&token_hash(token));
                }
                Credential::V5((id, _)) => {
                    request.extend_from_slice(id);
                    request.extend_from_slice(&session.token(0)?);
                }
            }
            auth.write_all(&request).await?;
            auth.shutdown().await?;
            None
        };
        let routes = Arc::new(Routes::default());
        let table = Arc::clone(&routes);
        let input = Arc::clone(&session);
        let reader = tokio::spawn(async move {
            let mut rx = Receiver::default();
            while let Ok(event) = rx.next(&input, wire).await {
                match event {
                    Incoming::Udp(assoc, source, bytes) => {
                        if let Some(tx) = table.lock().get(&assoc.id) {
                            let _ = tx.try_send((source, bytes));
                        }
                    }
                    Incoming::Dissociate(id) => {
                        table.lock().remove(&id);
                    }
                    Incoming::Tcp(_) => break,
                }
            }
            table.lock().clear();
            input.close();
        })
        .abort_handle();
        let live = Arc::new(Live {
            _control: control,
            session,
            routes,
            reader,
        });
        *cached = Some(Arc::clone(&live));
        Ok(live)
    }

    async fn tcp(&self, meta: &Metadata) -> io::Result<quic_session::Stream> {
        let wire = self.wire();
        if wire == Wire::Hy1 {
            return Ok(hysteria::open(&self.live().await?.session, Some(meta))
                .await?
                .0);
        }
        let mut request = vec![wire.version(), 1];
        if meta.host.is_empty() {
            wire::put_ip(&mut request, meta.dst_ip.ok_or_else(invalid)?);
        } else {
            request.push(0);
            request.push(meta.host.len().try_into().map_err(|_| invalid())?);
            request.extend_from_slice(meta.host.as_bytes());
        }
        request.extend_from_slice(&meta.dst_port.to_be_bytes());
        let live = self.live().await?;
        let mut stream = live.session.open(false)?;
        stream.write_all(&request).await?;
        if wire == Wire::V4 {
            let mut buf = [0; 3];
            stream.read_exact(&mut buf).await?;
            if buf != [4, 255, 0] {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
        }
        Ok(stream)
    }
}

#[async_trait]
impl ProxyAdapter for Tuic {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn adapter_type(&self) -> AdapterType {
        if self.wire() == Wire::Hy1 {
            AdapterType::Hysteria
        } else {
            AdapterType::Tuic
        }
    }
    fn support_udp(&self) -> bool {
        self.options.udp
    }
    fn reset_sessions(&self) {
        *self.slot.lock() = Default::default();
    }
    async fn dial_tcp(&self, target: &Metadata) -> Result<Box<dyn ProxyConn>> {
        Ok(Box::new(
            timeout(self.options.timeout, self.tcp(target))
                .await
                .map_err(io::Error::from)??,
        ))
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(RillError::UdpNotSupported);
        }
        let live = timeout(self.options.timeout, self.live())
            .await
            .map_err(io::Error::from)??;
        let (tx, rx) = mpsc::channel(32);
        let wire = self.wire();
        let control = if wire == Wire::Hy1 {
            Some(
                timeout(self.options.timeout, hysteria::open(&live.session, None))
                    .await
                    .map_err(io::Error::from)??,
            )
        } else {
            None
        };
        let id = {
            let mut routes = live.routes.lock();
            if live.session.is_closed() {
                return Err(io::Error::from(io::ErrorKind::ConnectionAborted).into());
            }
            let id = if let Some((_, id)) = &control {
                *id
            } else {
                let mut id = u32::from(rand::random::<u16>());
                for _ in 0..=u16::MAX {
                    if !routes.contains_key(&id) {
                        break;
                    }
                    id = (id + 1) & 65535;
                }
                id
            };
            if routes.contains_key(&id) {
                return Err(RillError::Proxy("TUIC associations exhausted".into()));
            }
            routes.insert(id, tx);
            id
        };
        Ok(Box::new(Packets {
            control: parking_lot::Mutex::new(control.map(|c| c.0)),
            assoc: Association {
                wire,
                id,
                stream: self.options.stream,
            },
            live,
            rx: Mutex::new(rx),
            closed: AtomicBool::new(false),
        }))
    }
}

struct Packets {
    control: parking_lot::Mutex<Option<quic_session::Stream>>,
    assoc: Association,
    live: Arc<Live>,
    rx: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    closed: AtomicBool,
}
impl Packets {
    fn stop(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.live.routes.lock().remove(&self.assoc.id);
        if self.control.lock().take().is_some() {
            return;
        }
        let mut frame = vec![self.assoc.wire.version(), 3];
        let id = self.assoc.id.to_be_bytes();
        frame.extend_from_slice(if self.assoc.wire == Wire::V4 {
            &id[..]
        } else {
            &id[2..]
        });
        if let Ok(mut stream) = self.live.session.open(true) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = timeout(Duration::from_secs(1), stream.write_all(&frame)).await;
                });
            }
        }
    }
}
impl Drop for Packets {
    fn drop(&mut self) {
        self.stop();
    }
}
#[async_trait]
impl ProxyPacketConn for Packets {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let (addr, bytes) = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let n = buf.len().min(bytes.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok((n, addr))
    }
    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe).into());
        }
        self.assoc.send(&self.live.session, *addr, buf).await?;
        Ok(buf.len())
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.live.session.local)
    }
    fn close(&self) -> Result<()> {
        self.stop();
        Ok(())
    }
}
