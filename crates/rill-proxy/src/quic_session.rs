//! Shared QUIC transport for proxy listeners and clients. Each connection
//! has a single packet pump. Application streams use quiche's own flow
//! control directly, with no intermediate duplex buffers or per-stream tasks.
use crate::hysteria2::{obfs::Salamander, tls};
use boring::{
    pkey::{PKey, Private},
    ssl::{SslContextBuilder, SslInfoCallbackMode, SslMethod, SslVerifyMode},
    x509::X509,
};
use bytes::BytesMut;
use foreign_types::ForeignTypeRef;
use parking_lot::Mutex;
use quiche::{Connection, ConnectionId, RecvInfo, Shutdown};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::{mpsc, Notify},
    time::timeout,
};

pub type User = ([u8; 16], String);
type Tokens = Arc<OnceLock<Vec<[u8; 32]>>>;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn closed() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

fn config(
    mut ssl: SslContextBuilder,
    alpn: &[String],
    users: Arc<[User]>,
) -> io::Result<(quiche::Config, Tokens)> {
    let tokens = Tokens::default();
    if !users.is_empty() {
        let output = Arc::clone(&tokens);
        ssl.set_info_callback(move |ssl, mode, _| {
            if mode != SslInfoCallbackMode::HANDSHAKE_DONE {
                return;
            }
            let mut values = Vec::with_capacity(users.len());
            for (uuid, password) in users.iter() {
                let mut token = [0; 32];
                // TUIC v5 uses a binary UUID as the TLS exporter label.
                // SAFETY: boring's safe wrapper only accepts UTF-8. All four
                // buffers live through the call, with explicit byte lengths.
                let ok = unsafe {
                    boring_sys::SSL_export_keying_material(
                        ssl.as_ptr(),
                        token.as_mut_ptr(),
                        token.len(),
                        uuid.as_ptr().cast(),
                        uuid.len(),
                        password.as_ptr(),
                        password.len(),
                        1,
                    )
                };
                if ok != 1 {
                    return;
                }
                values.push(token);
            }
            let _ = output.set(values);
        });
    }
    let mut cfg = tls::quic_config(ssl).map_err(io::Error::other)?;
    if !alpn.is_empty() {
        cfg.set_application_protos(&alpn.iter().map(String::as_bytes).collect::<Vec<_>>())
            .map_err(io::Error::other)?;
    }
    cfg.set_initial_max_streams_uni(256);
    cfg.set_initial_max_streams_bidi(256);
    cfg.set_initial_max_stream_data_uni(128 * 1024);
    cfg.set_max_recv_udp_payload_size(65527);
    cfg.set_disable_active_migration(true);
    cfg.enable_dgram(true, 128, 128);
    Ok((cfg, tokens))
}

enum Obfs {
    Salamander(Salamander),
    XPlus(Vec<u8>),
}
impl Obfs {
    fn apply(key: &[u8], salt: &[u8], data: &mut [u8]) {
        let mut hash = boring::sha::Sha256::new();
        hash.update(key);
        hash.update(salt);
        let mask = hash.finish();
        for (i, byte) in data.iter_mut().enumerate() {
            *byte ^= mask[i % 32];
        }
    }
    fn encode(&self, plain: &[u8]) -> Vec<u8> {
        match self {
            Self::Salamander(s) => s.encode(plain),
            Self::XPlus(key) => {
                let salt = rand::random::<[u8; 16]>();
                let mut out = Vec::with_capacity(16 + plain.len());
                out.extend_from_slice(&salt);
                out.extend_from_slice(plain);
                Self::apply(key, &salt, &mut out[16..]);
                out
            }
        }
    }
    fn decode<'a>(&self, frame: &'a mut [u8]) -> Option<&'a mut [u8]> {
        match self {
            Self::Salamander(s) => s.decode(frame),
            Self::XPlus(key) => {
                let (salt, body) = frame.split_at_mut_checked(16)?;
                Self::apply(key, salt, body);
                Some(body)
            }
        }
    }
}
pub struct Endpoint {
    certs: Vec<X509>,
    key: PKey<Private>,
    alpn: Vec<String>,
    users: Arc<[User]>,
    obfs: Option<Arc<Obfs>>,
}

impl Endpoint {
    pub fn new(
        cert: &str,
        key: &str,
        alpn: Vec<String>,
        users: Arc<[User]>,
        obfs: &str,
    ) -> io::Result<Self> {
        let certs = X509::stack_from_pem(cert.as_bytes()).map_err(|_| invalid())?;
        let key =
            PKey::private_key_from_pem_passphrase(key.as_bytes(), b"").map_err(|_| invalid())?;
        let obfs = (!obfs.is_empty())
            .then(|| Arc::new(Obfs::Salamander(Salamander::new(obfs.as_bytes()))));
        let ep = Self {
            certs,
            key,
            alpn,
            users,
            obfs,
        };
        ep.parameters()?;
        Ok(ep)
    }
    fn parameters(&self) -> io::Result<(quiche::Config, Tokens)> {
        let mut ssl = SslContextBuilder::new(SslMethod::tls()).map_err(io::Error::other)?;
        ssl.set_verify(SslVerifyMode::NONE);
        let (leaf, chain) = self.certs.split_first().ok_or_else(invalid)?;
        ssl.set_certificate(leaf).map_err(io::Error::other)?;
        for cert in chain {
            ssl.add_extra_chain_cert(cert.clone())
                .map_err(io::Error::other)?;
        }
        ssl.set_private_key(&self.key).map_err(io::Error::other)?;
        ssl.check_private_key().map_err(io::Error::other)?;
        config(ssl, &self.alpn, Arc::clone(&self.users))
    }

    /// The caller binds the inbound socket and owns the admission policy.
    pub async fn listen(
        self,
        socket: UdpSocket,
        max: usize,
        mut accept: impl FnMut(Arc<Session>),
    ) -> io::Result<()> {
        let local = socket.local_addr()?;
        let socket = Arc::new(socket);
        let mut peers = HashMap::<SocketAddr, mpsc::Sender<BytesMut>>::new();
        let mut sweep = tokio::time::interval(Duration::from_secs(1));
        // Split a slab into disjoint received datagrams. The unconsumed
        // tail always has room for the largest UDP packet, so recv_buf_from
        // cannot silently truncate the next packet at a slab boundary.
        let mut buf = BytesMut::with_capacity(128 * 1024);
        let mut burst = 0;
        loop {
            buf.clear();
            if buf.capacity() < 65535 {
                buf.reserve(128 * 1024);
            }
            // One stream write can arrive as several UDP datagrams. Drain
            // ready packets without polling a timer per datagram. Match the
            // pump's receive budget and let it run before its queue fills.
            if burst == 32 {
                burst = 0;
                tokio::task::yield_now().await;
            }
            if burst == 0 {
                tokio::select! {
                    biased;
                    _ = sweep.tick() => {
                        peers.retain(|_, tx| !tx.is_closed());
                        continue;
                    }
                    res = socket.readable() => res?,
                }
            }
            let (n, from) = match socket.try_recv_buf_from(&mut buf) {
                Ok(packet) => packet,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    burst = 0;
                    continue;
                }
                Err(e) => return Err(e),
            };
            burst += 1;
            let mut packet = buf.split();
            if let Some(obfs) = &self.obfs {
                let Some(body) = obfs.decode(&mut packet) else {
                    continue;
                };
                let prefix = n - body.len();
                packet = packet.split_off(prefix);
            }
            if let Some(tx) = peers.get(&from).filter(|tx| !tx.is_closed()) {
                let _ = tx.try_send(packet);
                continue;
            }
            peers.remove(&from);
            if packet.len() < 1200 {
                continue;
            }
            let Ok(header) = quiche::Header::from_slice(&mut packet, 16) else {
                continue;
            };
            if header.ty != quiche::Type::Initial || !quiche::version_is_supported(header.version) {
                continue;
            }
            if max != 0 && peers.len() >= max {
                peers.retain(|_, tx| !tx.is_closed());
                if peers.len() >= max {
                    continue;
                }
            }
            let cid = rand::random::<[u8; 16]>();
            let (mut cfg, tokens) = self.parameters()?;
            let Ok(mut conn) =
                quiche::accept(&ConnectionId::from_ref(&cid), None, local, from, &mut cfg)
            else {
                continue;
            };
            if conn
                .recv(&mut packet, RecvInfo { from, to: local })
                .is_err()
            {
                continue;
            }
            let (tx, rx) = mpsc::channel(128);
            peers.insert(from, tx);
            let session = Session::start(
                conn,
                Arc::clone(&socket),
                Some(rx),
                from,
                tokens,
                self.obfs.clone(),
            );
            accept(session);
        }
    }
}

pub async fn connect(
    peer: SocketAddr,
    sni: &str,
    insecure: bool,
    pin: &str,
    alpn: &[String],
    users: Arc<[User]>,
    xplus: &str,
) -> io::Result<Arc<Session>> {
    let ssl = tls::client_context(insecure, pin).map_err(io::Error::other)?;
    connect_with_tls(peer, sni, ssl, alpn, users, xplus).await
}
pub(crate) async fn connect_with_tls(
    peer: SocketAddr,
    sni: &str,
    ssl: SslContextBuilder,
    alpn: &[String],
    users: Arc<[User]>,
    xplus: &str,
) -> io::Result<Arc<Session>> {
    let (mut cfg, tokens) = config(ssl, alpn, users)?;
    let socket = rill_common::bind_udp(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(peer).await?;
    let cid = rand::random::<[u8; 16]>();
    let conn = quiche::connect(
        Some(sni),
        &ConnectionId::from_ref(&cid),
        socket.local_addr()?,
        peer,
        &mut cfg,
    )
    .map_err(io::Error::other)?;
    let session = Session::start(
        conn,
        Arc::new(socket),
        None,
        peer,
        tokens,
        (!xplus.is_empty()).then(|| Arc::new(Obfs::XPlus(xplus.as_bytes().into()))),
    );
    session.established().await?;
    Ok(session)
}

struct State {
    conn: Connection,
    closed: bool,
    next: [u64; 2],
    known: HashSet<u64>,
    readers: HashMap<u64, Waker>,
    writers: HashMap<u64, Waker>,
    events: Option<Waker>,
    consumed: usize,
}
struct Core {
    state: Mutex<State>,
    send: Notify,
    handshake: Notify,
}

pub struct Session {
    core: Arc<Core>,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    server: bool,
    tokens: Tokens,
}
pub enum Event {
    Stream(Stream),
    Packet(Vec<u8>),
}

impl Session {
    fn start(
        conn: Connection,
        socket: Arc<UdpSocket>,
        input: Option<mpsc::Receiver<BytesMut>>,
        peer: SocketAddr,
        tokens: Tokens,
        obfs: Option<Arc<Obfs>>,
    ) -> Arc<Self> {
        let local = socket.local_addr().expect("bound udp socket");
        let server = input.is_some();
        let first = u64::from(server);
        let core = Arc::new(Core {
            state: Mutex::new(State {
                conn,
                closed: false,
                next: [first, first + 2],
                known: HashSet::new(),
                readers: HashMap::new(),
                writers: HashMap::new(),
                events: None,
                consumed: 0,
            }),
            send: Notify::new(),
            handshake: Notify::new(),
        });
        let driver = Arc::clone(&core);
        tokio::spawn(async move {
            if let Err(err) = pump(&driver, &socket, input, local, peer, obfs.as_deref()).await {
                tracing::debug!("QUIC packet driver: {err}");
            }
            let mut s = driver.state.lock();
            s.closed = true;
            for (_, w) in s.readers.drain() {
                w.wake();
            }
            for (_, w) in s.writers.drain() {
                w.wake();
            }
            if let Some(w) = s.events.take() {
                w.wake();
            }
            driver.handshake.notify_one();
        });
        Arc::new(Self {
            core,
            peer,
            local,
            server,
            tokens,
        })
    }

    pub fn token(&self, index: usize) -> io::Result<[u8; 32]> {
        self.tokens
            .get()
            .and_then(|t| t.get(index))
            .copied()
            .ok_or_else(invalid)
    }
    pub async fn established(&self) -> io::Result<()> {
        timeout(Duration::from_secs(8), async {
            loop {
                {
                    let s = self.core.state.lock();
                    if s.closed {
                        return Err(closed());
                    }
                    if s.conn.is_established() {
                        return Ok(());
                    }
                }
                self.core.handshake.notified().await;
            }
        })
        .await?
    }
    pub fn is_closed(&self) -> bool {
        self.core.state.lock().closed
    }
    pub fn close(&self) {
        let mut state = self.core.state.lock();
        let _ = state.conn.close(true, 0, b"");
        state.closed = true;
        self.core.send.notify_one();
    }
    pub fn open(self: &Arc<Self>, uni: bool) -> io::Result<Stream> {
        let mut state = self.core.state.lock();
        if state.closed {
            return Err(closed());
        }
        let slot = &mut state.next[usize::from(uni)];
        let id = *slot;
        *slot += 4;
        Ok(Stream::new(self, id))
    }
    pub fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
        let mut state = self.core.state.lock();
        if state.closed {
            return Err(closed());
        }
        state.conn.dgram_send(packet).map_err(io::Error::other)?;
        self.core.send.notify_one();
        Ok(())
    }

    /// Single consumer per connection. Reading a stream remains independent.
    pub async fn event(self: &Arc<Self>) -> io::Result<Event> {
        std::future::poll_fn(|cx| {
            let mut state = self.core.state.lock();
            if state.closed {
                return Poll::Ready(Err(closed()));
            }
            let id = state
                .conn
                .readable()
                .find(|id| (*id & 1 == 0) == self.server && !state.known.contains(id));
            if let Some(id) = id {
                state.known.insert(id);
                return Poll::Ready(Ok(Event::Stream(Stream::new(self, id))));
            }
            if let Ok(data) = state.conn.dgram_recv_buf() {
                return Poll::Ready(Ok(Event::Packet(data)));
            }
            state.events = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

async fn pump(
    core: &Core,
    socket: &UdpSocket,
    mut input: Option<mpsc::Receiver<BytesMut>>,
    local: SocketAddr,
    peer: SocketAddr,
    obfs: Option<&Obfs>,
) -> io::Result<()> {
    let mut out = [0; 1500];
    let mut receive = if input.is_some() {
        BytesMut::new()
    } else {
        BytesMut::zeroed(65535)
    };
    let mut established = false;
    let mut defer_send = false;
    let mut ping = tokio::time::interval(Duration::from_secs(10));
    loop {
        // On short request/response streams let the reader run first so
        // quiche can include its ACK in the reply. A write or the very next
        // receive resumes sending, even if that receive is also short.
        let deferred = std::mem::take(&mut defer_send);
        let send_budget = if deferred { 0 } else { 64 };
        for index in 0..send_budget {
            let res = core.state.lock().conn.send(&mut out);
            let n = match res {
                Ok((n, _)) => n,
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(io::Error::other(e)),
            };
            let encoded;
            let payload = if let Some(o) = obfs {
                encoded = o.encode(&out[..n]);
                &encoded[..]
            } else {
                &out[..n]
            };
            let sent = if input.is_some() {
                socket.try_send_to(payload, peer)
            } else {
                socket.try_send(payload)
            };
            if let Err(err) = sent {
                if err.kind() != io::ErrorKind::WouldBlock {
                    return Err(err);
                }
                if input.is_some() {
                    socket.send_to(payload, peer).await?;
                } else {
                    socket.send(payload).await?;
                }
            }
            if index == 63 {
                core.send.notify_one();
            }
        }
        let delay = {
            let mut s = core.state.lock();
            let State {
                conn,
                closed,
                events,
                known,
                readers,
                writers,
                ..
            } = &mut *s;
            if *closed && deferred {
                // Give a concurrent close a chance to send CONNECTION_CLOSE.
                continue;
            }
            if *closed || conn.is_closed() || conn.is_draining() {
                return Ok(());
            }
            if !established && conn.is_established() {
                established = true;
                core.handshake.notify_one();
            }
            // Iterate quiche's ready list once. Looking up every parked
            // stream on every datagram makes one active stream pay for all
            // idle siblings. FIN-only records and resets are readable too.
            if events.is_some() || !readers.is_empty() {
                let mut incoming = conn.dgram_recv_queue_len() > 0;
                for id in conn.readable() {
                    if let Some(w) = readers.remove(&id) {
                        w.wake();
                    } else if (id & 1 == 0) == input.is_some() && !known.contains(&id) {
                        incoming = true;
                    }
                }
                if incoming {
                    if let Some(w) = events.take() {
                        w.wake();
                    }
                }
            }
            writers.retain(|id, w| {
                if matches!(
                    conn.stream_writable(*id, 1),
                    Ok(false) | Err(quiche::Error::Done)
                ) {
                    true
                } else {
                    w.wake_by_ref();
                    false
                }
            });
            conn.timeout().unwrap_or(Duration::from_secs(30))
        };
        let wait = if deferred {
            delay.min(Duration::from_millis(1))
        } else {
            delay
        };
        tokio::select! {
            _ = core.send.notified() => (),
            _ = tokio::time::sleep(wait) => {
                if wait == delay {
                    core.state.lock().conn.on_timeout();
                }
            }
            _ = ping.tick(), if established && input.is_none() => {
                let _ = core.state.lock().conn.send_ack_eliciting();
            }
            data = async {
                if let Some(rx) = &mut input {
                    receive = rx.recv().await.ok_or_else(closed)?;
                    Ok::<usize, io::Error>(receive.len())
                } else {
                    socket.recv(&mut receive).await
                }
            } => {
                // Drain a bounded burst before generating ACKs and waking
                // readers. Do not hold the connection lock across an await.
                let mut n = data?;
                let mut packets = 0;
                let mut state = core.state.lock();
                for index in 0..32 {
                    packets += 1;
                    let packet = if let (None, Some(o)) = (&input, obfs) {
                        o.decode(&mut receive[..n])
                    } else {
                        Some(&mut receive[..n])
                    };
                    if let Some(packet) = packet {
                        let _ = state.conn.recv(packet, RecvInfo { from: peer, to: local });
                    }
                    if index == 31 { break; }
                    if let Some(rx) = &mut input {
                        let Ok(packet) = rx.try_recv() else { break };
                        receive = packet;
                        n = receive.len();
                    } else {
                        match socket.try_recv(&mut receive) {
                            Ok(size) => n = size,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                }
                // The last processed server datagram is a slice of the
                // shared receive slab. Do not pin it on an idle session.
                if input.is_some() {
                    receive = BytesMut::new();
                    defer_send = !deferred
                        && established
                        && packets <= 3
                        && !state.readers.is_empty()
                        && state.writers.is_empty()
                        && state.conn.is_readable()
                        && state.conn.dgram_recv_queue_len() == 0
                        && state.conn.dgram_send_queue_len() == 0;
                }
            }
        }
    }
}

pub struct Stream {
    session: Arc<Session>,
    pub id: u64,
    eof: bool,
    fin: bool,
}
impl Stream {
    fn new(session: &Arc<Session>, id: u64) -> Self {
        let own = (id & 1 == 1) == session.server;
        Self {
            session: Arc::clone(session),
            id,
            eof: own && id & 2 != 0,
            fin: !own && id & 2 != 0,
        }
    }
    fn send(&self, cx: &mut Context<'_>, data: &[u8], fin: bool) -> Poll<io::Result<usize>> {
        let core = &self.session.core;
        let mut state = core.state.lock();
        if self.fin || state.closed {
            return Poll::Ready(Err(closed()));
        }
        match state.conn.stream_send(self.id, data, fin) {
            // quiche also returns Done for a stream already collected after
            // STOP_SENDING + FIN. Parking it would wake the relay on every
            // packet until the half-close timer expires. Only a live stream
            // can regain send capacity. StreamLimit, in contrast, can refer
            // to a locally opened stream that does not exist yet.
            Err(quiche::Error::Done)
                if matches!(
                    state.conn.stream_capacity(self.id),
                    Err(quiche::Error::InvalidStreamState(_))
                ) =>
            {
                state.writers.remove(&self.id);
                Poll::Ready(Err(closed()))
            }
            Err(quiche::Error::Done | quiche::Error::StreamLimit) => {
                state.writers.insert(self.id, cx.waker().clone());
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
            Ok(n) => {
                drop(state);
                core.send.notify_one();
                Poll::Ready(Ok(n))
            }
        }
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let core = &this.session.core;
        let mut state = core.state.lock();
        match state.conn.stream_recv(this.id, buf.initialize_unfilled()) {
            Ok((n, fin)) => {
                buf.advance(n);
                this.eof = fin;
                // Reading can release flow-control credit, but waking
                // the driver on every short read races the next write.
                // The smallest receive window is 128 KiB. Notify at
                // most half a window later, or immediately at EOF.
                state.consumed += n;
                if fin || state.consumed >= 64 * 1024 {
                    state.consumed = 0;
                    core.send.notify_one();
                }
                Poll::Ready(Ok(()))
            }
            Err(quiche::Error::Done) if !state.closed => {
                state.readers.insert(this.id, cx.waker().clone());
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(io::Error::other(e))),
        }
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.send(cx, data, false)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.fin {
            std::task::ready!(self.send(cx, &[], true))?;
            self.fin = true;
        }
        Poll::Ready(Ok(()))
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        let core = &self.session.core;
        let mut state = core.state.lock();
        state.known.remove(&self.id);
        state.writers.remove(&self.id);
        state.readers.remove(&self.id);
        if !self.eof {
            let _ = state.conn.stream_shutdown(self.id, Shutdown::Read, 0);
        }
        if !self.fin {
            let _ = state.conn.stream_send(self.id, &[], true);
        }
        core.send.notify_one();
    }
}
impl rill_common::ProxyConn for Stream {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn pair() -> (
        Arc<Session>,
        Arc<Session>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let alpn = vec!["h3".to_owned()];
        let endpoint = Endpoint::new(
            &key.cert.pem(),
            &key.key_pair.serialize_pem(),
            alpn.clone(),
            Arc::from([]),
            "",
        )
        .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let listener = tokio::spawn(async move {
            endpoint
                .listen(socket, 1, |session| tx.try_send(session).unwrap())
                .await
        });
        let client = connect(addr, "localhost", true, "", &alpn, Arc::from([]), "")
            .await
            .unwrap();
        let server = rx.recv().await.unwrap();
        server.established().await.unwrap();
        (client, server, listener)
    }

    #[tokio::test]
    async fn collected_stream_cannot_park_a_writer() {
        timeout(Duration::from_secs(5), async {
            let (client, server, listener) = pair().await;
            let mut request = client.open(false).unwrap();
            request.write_all(b"x").await.unwrap();
            let Event::Stream(mut peer) = server.event().await.unwrap() else {
                panic!("expected a stream")
            };
            assert_eq!(peer.read_u8().await.unwrap(), b'x');
            peer.write_all(b"y").await.unwrap();
            assert_eq!(request.read_u8().await.unwrap(), b'y');
            // Drop sends STOP_SENDING and FIN together, as a proxy closing
            // both halves after the last response would do.
            drop(request);
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            while !matches!(
                server.core.state.lock().conn.stream_capacity(peer.id),
                Err(quiche::Error::InvalidStreamState(_))
            ) {
                tokio::task::yield_now().await;
            }
            assert!(matches!(
                futures::poll!(std::pin::pin!(peer.write(b"late"))),
                Poll::Ready(Err(_))
            ));
            assert!(futures::poll!(std::pin::pin!(peer.shutdown())).is_ready());
            assert!(server.core.state.lock().writers.is_empty());
            listener.abort();
        })
        .await
        .expect("stream reclamation timed out");
    }

    #[tokio::test]
    async fn parked_readers_receive_data_fin_reset_and_connection_close() {
        timeout(Duration::from_secs(10), async {
            let (client, server, listener) = pair().await;
            let mut streams = Vec::new();
            for i in 0..48u8 {
                let mut stream = client.open(false).unwrap();
                stream.write_all(&[i]).await.unwrap();
                let Event::Stream(mut peer) = server.event().await.unwrap() else {
                    panic!("expected a stream")
                };
                assert_eq!(peer.read_u8().await.unwrap(), i);
                let reader = tokio::spawn(async move {
                    let mut data = [0; 1];
                    peer.read(&mut data).await.map(|n| (n, data[0]))
                });
                streams.push((stream, reader));
            }
            while server.core.state.lock().readers.len() != streams.len() {
                tokio::task::yield_now().await;
            }
            let (mut stream, ready) = streams.swap_remove(23);
            stream.write_all(b"x").await.unwrap();
            assert_eq!(ready.await.unwrap().unwrap(), (1, b'x'));
            let (mut stream, finished) = streams.swap_remove(4);
            stream.shutdown().await.unwrap();
            assert_eq!(finished.await.unwrap().unwrap().0, 0);
            let (stream, reset) = streams.swap_remove(12);
            client
                .core
                .state
                .lock()
                .conn
                .stream_shutdown(stream.id, Shutdown::Write, 42)
                .unwrap();
            client.core.send.notify_one();
            assert!(reset.await.unwrap().is_err());
            assert!(streams.iter().all(|(_, task)| !task.is_finished()));
            client.send_packet(b"ping").unwrap();
            assert!(
                matches!(server.event().await.unwrap(), Event::Packet(data) if data == b"ping")
            );
            server.close();
            for (_, task) in streams {
                assert!(task.await.unwrap().is_err());
            }
            listener.abort();
        })
        .await
        .expect("QUIC reader failed to wake");
    }
}
