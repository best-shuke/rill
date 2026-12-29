use super::*;
use rill_common::ProxyPacketConn;
use rill_proxy::shadowquic::{Duplex, Peer, Server as Endpoint};

pub(super) fn start(
    tunnel: &Tunnel,
    name: &str,
    socket: UdpSocket,
    config: &Server,
    max: usize,
) -> io::Result<SocketAddr> {
    let bound = socket.local_addr()?;
    let Protocol::ShadowQuic { users, sni, alpn } = &config.protocol else {
        return Err(invalid());
    };
    let endpoint = Endpoint::new(socket, users, sni, alpn)?;
    let listener = Arc::new(Listener {
        inner: Arc::clone(tunnel.inner()),
        name: name.into(),
        port: bound.port(),
        handler: Handler::Quic(ConnType::ShadowQuic),
        tls: None,
        idle: Duration::from_secs(config.udp_timeout),
        max,
        flow_limit: limit(max),
        stream_limit: limit(max),
    });
    let cap = limit(max);
    tokio::spawn(async move {
        while let Some(handshake) = endpoint.accept().await {
            let permit = if let Some(cap) = &cap {
                let Ok(p) = Arc::clone(cap).try_acquire_owned() else {
                    continue;
                };
                Some(p)
            } else {
                None
            };
            let service = Arc::clone(&listener);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(Ok(peer)) = timeout(DEFAULT_HANDSHAKE_TIMEOUT, handshake).await {
                    accept(service, &peer).await;
                }
            });
        }
    });
    Ok(bound)
}

async fn accept(service: Arc<Listener>, peer: &Arc<Peer>) {
    let Some(user) = peer.user() else { return };
    let mut meta = service.metadata(peer.remote());
    meta.in_user = Some(user.into());
    while let Ok(stream) = peer.accept().await {
        let permit = if let Some(cap) = &service.stream_limit {
            let Ok(p) = Arc::clone(cap).try_acquire_owned() else {
                continue;
            };
            Some(p)
        } else {
            None
        };
        let service = Arc::clone(&service);
        let meta = meta.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle(&service, stream, meta).await {
                tracing::debug!("ShadowQUIC stream ended: {e}");
            }
        });
    }
}
async fn handle(listener: &Listener, mut stream: Duplex, mut meta: Metadata) -> io::Result<()> {
    let (command, dst) = timeout(DEFAULT_HANDSHAKE_TIMEOUT, async {
        match stream.read_u8().await? {
            1 => Ok((1, Some(read_target(&mut stream, None).await?))),
            cmd @ (3 | 4) => {
                let n = match stream.read_u8().await? {
                    1 => 6,
                    4 => 18,
                    _ => return Err(invalid()),
                };
                let mut addr = [0; 18];
                stream.read_exact(&mut addr[..n]).await?;
                if addr.iter().any(|&b| b != 0) {
                    return Err(invalid());
                }
                Ok((cmd, None))
            }
            _ => Err(invalid()),
        }
    })
    .await??;
    if let Some(dst) = dst {
        dst.apply(&mut meta);
        meta.network = Network::Tcp;
        rill_tunnel::route_inbound_tcp(&listener.inner, &mut stream, meta, &[]).await;
        return Ok(());
    }
    let socket = stream.packets(command == 4);
    let mut table = udp::Table::default();
    let mut buf = vec![0; 65535];
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let sink = udp::Sink::Stream(tx);
    let peer = SocketAddr::new(meta.src_ip.ok_or_else(invalid)?, meta.src_port);
    loop {
        tokio::select! {
            packet = socket.read_packet(&mut buf) => {
                let (n, addr) = packet.map_err(io::Error::other)?;
                let target = Target {
                    host: SmolStr::default(),
                    ip: Some(addr.ip()),
                    port: addr.port(),
                };
                table.dispatch(listener, peer, target, &meta, &sink, buf[..n].to_vec());
            }
            Some((addr, data)) = rx.recv() => {
                socket.write_packet(&data, &addr).await.map_err(io::Error::other)?;
            }
            _ = tokio::time::sleep(listener.idle) => return Ok(()),
        }
    }
}
