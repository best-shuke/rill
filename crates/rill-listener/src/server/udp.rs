//! Bounded, independently routed flows. Never cancel a partial frame read to
//! write a reply. Only connection teardown cancels either half of a stream.
use super::*;
use rill_tunnel::PreHandleVerdict;
use std::collections::HashMap;
use tokio::{sync::mpsc, task::AbortHandle, time::Instant};

// Both directions run on one task. One timer per association, rearmed
// only when it fires, with no target-specific 64-bit atomic requirement.
struct Activity(parking_lot::Mutex<Instant>);

impl Activity {
    fn new() -> Self {
        Self(parking_lot::Mutex::new(Instant::now()))
    }
    fn touch(&self) {
        *self.0.lock() = Instant::now();
    }
    async fn expired(&self, idle: Duration) {
        loop {
            let deadline = *self.0.lock() + idle;
            if deadline <= Instant::now() {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

#[derive(Clone)]
pub(super) enum Sink {
    Socket(Arc<UdpSocket>),
    Quic(
        mpsc::Sender<super::quic::Reply>,
        rill_proxy::tuic::Association,
    ),
    TrustTunnel(mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>),
    Stream(mpsc::Sender<(SocketAddr, Vec<u8>)>),
}

struct Flow {
    tx: mpsc::Sender<Vec<u8>>,
    task: AbortHandle,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
pub(super) struct Table(HashMap<(SocketAddr, Target), Flow>);

impl Table {
    pub(super) fn dissociate(&mut self, id: u32) {
        self.0
            .retain(|(peer, _), _| peer.ip() != IpAddr::V4(id.into()));
    }
    pub(super) fn dispatch(
        &mut self,
        listener: &Listener,
        peer: SocketAddr,
        target: Target,
        meta: &Metadata,
        sink: &Sink,
        packet: Vec<u8>,
    ) {
        let key = (peer, target);
        if let Some(flow) = self.0.get(&key) {
            if !flow.tx.is_closed() {
                let _ = flow.tx.try_send(packet);
                return;
            }
            self.0.remove(&key);
        }
        let permit = if let Some(sem) = &listener.flow_limit {
            let Ok(permit) = Arc::clone(sem).try_acquire_owned() else {
                return;
            };
            Some(permit)
        } else {
            None
        };
        // Stream sessions have no periodic table sweep. Amortize cleanup
        // when a client cycles through destinations, including unlimited mode.
        if self.0.len() >= 256 && self.0.len().is_multiple_of(128) {
            self.reap();
        }
        let mut meta = meta.clone();
        meta.network = Network::Udp;
        key.1.apply(&mut meta);
        let (tx, rx) = mpsc::channel(16);
        let _ = tx.try_send(packet);
        let run = serve(
            Arc::clone(&listener.inner),
            peer,
            meta,
            rx,
            sink.clone(),
            listener.idle,
        );
        let task = tokio::spawn(async move {
            let _permit = permit;
            run.await;
        })
        .abort_handle();
        self.0.insert(key, Flow { tx, task });
    }

    fn reap(&mut self) {
        self.0.retain(|_, f| !f.tx.is_closed());
    }
}

pub(super) async fn forward(listener: Arc<Listener>, socket: UdpSocket) {
    let Handler::Fixed(target) = &listener.handler else {
        return;
    };
    let socket = Arc::new(socket);
    let sink = Sink::Socket(Arc::clone(&socket));
    let mut table = Table::default();
    let mut buf = vec![0; 65535];
    let mut reap = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            res=socket.recv_from(&mut buf)=>match res {
                Ok((n,peer))=>table.dispatch(&listener,peer,target.clone(),&listener.metadata(peer),&sink,buf[..n].to_vec()),
                Err(e)=>{tracing::warn!("{} recv: {e}",listener.name);tokio::time::sleep(Duration::from_millis(100)).await;}
            },
            _=reap.tick()=>table.reap(),
        }
    }
}

// TrustTunnel multiplexes multiple local sockets on a single H2 stream.
// A claimed source identifies an association within this stream only. The
// routing metadata always uses the actual authenticated transport peer.
pub(super) async fn trusttunnel<S: AsyncRead + AsyncWrite + Unpin>(
    listener: &Listener,
    stream: S,
    meta: Metadata,
) -> io::Result<()> {
    use rill_proxy::trusttunnel_wire::{address, put_address};
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel(16);
    let sink = Sink::TrustTunnel(tx);
    let mut table = Table::default();
    let activity = Activity::new();
    let input = async {
        loop {
            let len = reader.read_u32().await? as usize;
            if !(37..=65471).contains(&len) {
                return Err(invalid());
            }
            let mut src = [0; 18];
            let mut dst = [0; 18];
            reader.read_exact(&mut src).await?;
            reader.read_exact(&mut dst).await?;
            let source = address(&src);
            let dest = address(&dst);
            let app_len = usize::from(reader.read_u8().await?);
            if 37 + app_len > len || dest.port() == 0 || dest.ip().is_unspecified() {
                return Err(invalid());
            }
            if app_len != 0 {
                let mut app = [0; 255];
                reader.read_exact(&mut app[..app_len]).await?;
            }
            let mut payload = vec![0; len - 37 - app_len];
            reader.read_exact(&mut payload).await?;
            let target = Target {
                ip: Some(dest.ip()),
                port: dest.port(),
                host: SmolStr::default(),
            };
            activity.touch();
            table.dispatch(listener, source, target, &meta, &sink, payload);
        }
    };
    let output = async {
        let mut frame = Vec::new();
        while let Some((src, dst, payload)) = rx.recv().await {
            frame.clear();
            frame.reserve(40 + payload.len());
            frame.extend_from_slice(&((36 + payload.len()) as u32).to_be_bytes());
            put_address(&mut frame, src);
            put_address(&mut frame, dst);
            frame.extend_from_slice(&payload);
            timeout(listener.idle, writer.write_all(&frame)).await??;
            activity.touch();
        }
        Ok(())
    };
    tokio::select! {
        res=input=>res,
        res=output=>res,
        ()=activity.expired(listener.idle)=>Ok(()),
    }
}

pub(super) async fn stream<S: AsyncRead + AsyncWrite + Unpin>(
    listener: &Listener,
    stream: S,
    meta: Metadata,
    target: Option<Target>,
) -> io::Result<()> {
    let peer = SocketAddr::new(meta.src_ip.ok_or_else(invalid)?, meta.src_port);
    let trojan = meta.conn_type == ConnType::Trojan;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel(16);
    let sink = Sink::Stream(tx);
    let mut table = Table::default();
    let uot = matches!(meta.conn_type, ConnType::Naive | ConnType::AnyTls);
    let xudp = target.is_none() && !uot;
    let vmess_packet = meta.conn_type == ConnType::Vmess && target.is_some();
    let activity = Activity::new();
    let input = async {
        // CommandUDP carries exactly one datagram per VMess record. The
        // codec disables TCP coalescing for this command only.
        if vmess_packet {
            let mut buffer = vec![0; 65535];
            let addr = target.as_ref().ok_or_else(invalid)?;
            loop {
                let n = reader.read(&mut buffer).await?;
                if n == 0 {
                    return Ok(());
                }
                activity.touch();
                table.dispatch(
                    listener,
                    peer,
                    addr.clone(),
                    &meta,
                    &sink,
                    buffer[..n].to_vec(),
                );
            }
        }
        let mut first = true;
        loop {
            let (addr, payload) =
                read_packet(&mut reader, meta.conn_type, target.as_ref(), first).await?;
            activity.touch();
            first = false;
            table.dispatch(listener, peer, addr, &meta, &sink, payload);
        }
    };
    let output = async {
        let mut frame = Vec::new();
        while let Some((addr, payload)) = rx.recv().await {
            if vmess_packet {
                timeout(listener.idle, writer.write_all(&payload)).await??;
                timeout(listener.idle, writer.flush()).await??;
                activity.touch();
                continue;
            }
            frame.clear();
            if xudp {
                // sing-vmess XUDP uses a single session (0), Keep + Data.
                frame.extend_from_slice(&[0, if addr.is_ipv4() { 12 } else { 24 }, 0, 0, 2, 1, 2]);
                frame.extend_from_slice(&addr.port().to_be_bytes());
                match addr.ip() {
                    IpAddr::V4(ip) => {
                        frame.push(1);
                        frame.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        frame.push(3);
                        frame.extend_from_slice(&ip.octets());
                    }
                }
            }
            if trojan || uot {
                match addr.ip() {
                    IpAddr::V4(ip) => {
                        frame.push(if uot { 0 } else { 1 });
                        frame.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        frame.push(if uot { 1 } else { 4 });
                        frame.extend_from_slice(&ip.octets());
                    }
                }
                frame.extend_from_slice(&addr.port().to_be_bytes());
            }
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            if trojan {
                frame.extend_from_slice(b"\r\n");
            }
            frame.extend_from_slice(&payload);
            timeout(listener.idle, writer.write_all(&frame)).await??;
            if meta.conn_type == ConnType::Vmess {
                timeout(listener.idle, writer.flush()).await??;
            }
            activity.touch();
        }
        Ok(())
    };
    tokio::select! {
        res = input => res,
        res = output => res,
        () = activity.expired(listener.idle) => Ok(()),
    }
}

async fn read_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    kind: ConnType,
    target: Option<&Target>,
    first: bool,
) -> io::Result<(Target, Vec<u8>)> {
    let trojan = kind == ConnType::Trojan;
    let addr = if matches!(kind, ConnType::Naive | ConnType::AnyTls) {
        let atyp = match reader.read_u8().await? {
            0 => 1,
            1 => 4,
            2 => 3,
            _ => return Err(invalid()),
        };
        read_address(reader, atyp, None).await?
    } else if trojan {
        read_target(reader, None).await?
    } else if let Some(target) = target {
        target.clone()
    } else {
        // Session 0 only. Limit metadata before reading an optional GlobalID.
        let n = reader.read_u16().await? as usize;
        let mut header = [0; 272];
        if !(9..=header.len()).contains(&n) {
            return Err(invalid());
        }
        reader.read_exact(&mut header[..n]).await?;
        if header[..5] != [0, 0, if first { 1 } else { 2 }, 1, 2] {
            return Err(invalid());
        }
        let port = u16::from_be_bytes([header[5], header[6]]);
        let mut tail = &header[7..n];
        let dest = read_target(&mut tail, Some(port)).await?;
        if !(tail.is_empty() || first && tail.len() == 8) {
            return Err(invalid());
        }
        dest
    };
    if addr.port == 0 {
        return Err(invalid());
    }
    let len = reader.read_u16().await? as usize;
    if trojan && reader.read_u16().await? != 0x0d0a {
        return Err(invalid());
    }
    let mut payload = vec![0; len];
    reader.read_exact(&mut payload).await?;
    Ok((addr, payload))
}

async fn serve(
    inner: Arc<TunnelInner>,
    peer: SocketAddr,
    mut meta: Metadata,
    mut rx: mpsc::Receiver<Vec<u8>>,
    sink: Sink,
    idle: Duration,
) {
    let mut flush = inner.udp_flush_watch();
    let dial = async {
        if matches!(inner.pre_handle_metadata(&mut meta), PreHandleVerdict::Drop) {
            return None;
        }
        inner.pre_resolve(&mut meta).await;
        if meta.dst_ip.is_none() && !meta.host.is_empty() {
            meta.dst_ip = inner.resolver().resolve_ip_real(&meta.host).await;
        }
        let dst = SocketAddr::new(meta.dst_ip?, meta.dst_port);
        let route = inner.resolve_proxy(&meta).await?;
        let conn = inner.dial_udp(route.adapter.as_ref(), &meta).await.ok()?;
        Some((conn, dst))
    };
    let (conn, dst) = tokio::select! {
        res=timeout(idle,dial)=>match res {Ok(Some(pair))=>pair,_=>return},
        ()=flush.flushed()=>return,

    };
    let activity = Activity::new();
    let write = async {
        while let Some(data) = rx.recv().await {
            if conn.write_packet(&data, &dst).await.is_err() {
                break;
            }
            activity.touch();
        }
    };
    let read = async {
        let mut buf = vec![0; 65535];
        while let Ok((n, src)) = conn.read_packet(&mut buf).await {
            if !src.ip().is_unspecified() && src != dst {
                continue;
            }
            match &sink {
                Sink::Quic(tx, assoc) => {
                    if tx.send((*assoc, dst, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Sink::Socket(socket) => {
                    if socket.send_to(&buf[..n], peer).await.is_err() {
                        break;
                    }
                }
                Sink::TrustTunnel(tx) => {
                    if tx.send((dst, peer, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Sink::Stream(tx) => {
                    if tx.send((dst, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
            activity.touch();
        }
    };
    tokio::select! {
        () = write => (),
        () = read => (),
        () = activity.expired(idle) => (),
        () = flush.flushed() => (),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn xudp_checks_frame_size_session_state_and_truncation() {
        let mut wire = vec![0, 20, 0, 0, 1, 1, 2, 0, 53, 1, 127, 0, 0, 1];
        wire.extend_from_slice(&[8; 8]);
        wire.extend_from_slice(&[0, 2, 4, 5]);
        let (dest, data) = read_packet(&mut &wire[..], ConnType::Vless, None, true)
            .await
            .unwrap();
        assert_eq!(dest.port, 53);
        assert_eq!(data, [4, 5]);
        for n in 0..wire.len() {
            assert!(read_packet(&mut &wire[..n], ConnType::Vless, None, true)
                .await
                .is_err());
        }
        assert!(read_packet(&mut &wire[..], ConnType::Vless, None, false)
            .await
            .is_err());
        wire[3] = 1;
        assert!(read_packet(&mut &wire[..], ConnType::Vless, None, true)
            .await
            .is_err());
        assert!(
            read_packet(&mut &[255, 255][..], ConnType::Vless, None, true)
                .await
                .is_err()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_deadline_moves_with_activity() {
        let idle = Activity::new();
        let period = Duration::from_secs(10);
        let expired = idle.expired(period);
        tokio::pin!(expired);
        assert!(timeout(Duration::from_secs(7), &mut expired).await.is_err());
        idle.touch();
        assert!(timeout(Duration::from_secs(7), &mut expired).await.is_err());
        timeout(Duration::from_secs(4), expired).await.unwrap();
    }
}
