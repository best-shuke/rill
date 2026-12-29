//! TUIC and Hysteria2 authenticate a connection before dispatching streams.
use super::*;
use rill_proxy::{
    quic_session::{Endpoint, Event, Session, Stream, User},
    tuic::{self, Association, Incoming, Receiver, Wire},
};
use tokio::sync::mpsc;

pub(super) type Reply = (Association, SocketAddr, Vec<u8>);
enum Credentials {
    Tuic(Vec<[u8; 32]>, Arc<[User]>),
    Hy2(Vec<(String, String)>),
}

pub(super) fn start(
    tunnel: &Tunnel,
    name: &str,
    socket: UdpSocket,
    config: &Server,
    max: usize,
) -> io::Result<SocketAddr> {
    let bound = socket.local_addr()?;
    let (cert, key) = config.identity.as_ref().ok_or_else(invalid)?;
    let (kind, endpoint, auth) = match &config.protocol {
        Protocol::Tuic {
            tokens,
            users,
            alpn,
        } => {
            let users: Arc<[User]> = users.clone().into();
            (
                ConnType::Tuic,
                Endpoint::new(cert, key, alpn.clone(), Arc::clone(&users), "")?,
                Credentials::Tuic(
                    tokens.iter().map(|key| tuic::token_hash(key)).collect(),
                    users,
                ),
            )
        }
        Protocol::Hysteria2 { users, alpn, obfs } => (
            ConnType::Hysteria2,
            Endpoint::new(cert, key, alpn.clone(), Arc::from([]), obfs)?,
            Credentials::Hy2(users.clone()),
        ),
        _ => return Err(invalid()),
    };
    let auth = Arc::new(auth);
    let listener = Arc::new(Listener {
        inner: Arc::clone(tunnel.inner()),
        name: name.into(),
        handler: Handler::Quic(kind),
        port: bound.port(),
        tls: None,
        max,
        idle: Duration::from_secs(config.udp_timeout),
        flow_limit: limit(max),
        stream_limit: limit(max),
    });
    tokio::spawn(async move {
        if let Err(e) = endpoint
            .listen(socket, max, move |session| {
                let listener = Arc::clone(&listener);
                let auth = Arc::clone(&auth);
                tokio::spawn(async move {
                    if let Err(e) = handle(&listener, &session, &auth).await {
                        tracing::debug!("{} QUIC session ended: {e}", listener.name);
                    }
                    session.close();
                });
            })
            .await
        {
            tracing::error!("QUIC accept failed: {e}");
        }
    });
    Ok(bound)
}

async fn login(
    session: &Arc<Session>,
    auth: &Credentials,
    rx: &mut Receiver,
    meta: &mut Metadata,
) -> io::Result<(Wire, Option<Stream>)> {
    session.established().await?;
    loop {
        match (auth, session.event().await?) {
            (Credentials::Tuic(tokens, users), Event::Stream(mut stream)) if stream.id == 2 => {
                let (wire, index) = tuic::authenticate(session, &mut stream, tokens, users).await?;
                if let Some(index) = index {
                    let s = hex::encode(users[index].0);
                    meta.in_user = Some(
                        format!(
                            "{}-{}-{}-{}-{}",
                            &s[..8],
                            &s[8..12],
                            &s[12..16],
                            &s[16..20],
                            &s[20..]
                        )
                        .into(),
                    );
                }
                return Ok((wire, None));
            }
            (Credentials::Hy2(users), Event::Stream(mut stream)) if stream.id == 0 => {
                let (index, control) =
                    tuic::authorize_hysteria(session, &mut stream, users).await?;
                meta.in_user = Some(users[index].0.as_str().into());
                return Ok((Wire::Hy2, Some(control)));
            }
            (_, event) => rx.queue_early(event)?,
        }
    }
}

async fn handle(listener: &Listener, session: &Arc<Session>, auth: &Credentials) -> io::Result<()> {
    let mut meta = listener.metadata(session.peer);
    let mut rx = Receiver::default();
    let (wire, _control) = timeout(
        DEFAULT_HANDSHAKE_TIMEOUT,
        login(session, auth, &mut rx, &mut meta),
    )
    .await??;
    let mut table = udp::Table::default();
    let (tx, mut replies) = mpsc::channel::<Reply>(32);
    loop {
        let incoming = tokio::select! {
            Some((assoc, addr, data)) = replies.recv() => {
                assoc.send(session, addr, &data).await?;
                continue;
            }
            event = rx.next(session, wire) => event?,
        };
        match incoming {
            Incoming::Tcp(mut stream) => {
                let permit = if let Some(limit) = &listener.stream_limit {
                    let Ok(permit) = Arc::clone(limit).try_acquire_owned() else {
                        continue;
                    };
                    Some(permit)
                } else {
                    None
                };
                let inner = Arc::clone(&listener.inner);
                let mut meta = meta.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok((host, port))) =
                        timeout(DEFAULT_HANDSHAKE_TIMEOUT, wire.request(&mut stream)).await
                    else {
                        return;
                    };
                    if port == 0
                        || host.is_empty()
                        || host.len() > 255
                        || host.chars().any(|c| c.is_control() || c.is_whitespace())
                    {
                        return;
                    }
                    Target::new(&host, port).apply(&mut meta);
                    meta.network = Network::Tcp;
                    if wire.respond(&mut stream).await.is_ok() {
                        rill_tunnel::route_inbound_tcp(&inner, &mut stream, meta, &[]).await;
                    }
                });
            }
            Incoming::Udp(assoc, addr, data) => {
                if addr.port() == 0 || addr.ip().is_unspecified() {
                    continue;
                }
                // Per-session synthetic key only. Metadata keeps the actual peer.
                let key = SocketAddr::new(IpAddr::V4(assoc.id.into()), u16::from(assoc.stream));
                let target = Target {
                    host: SmolStr::default(),
                    ip: Some(addr.ip()),
                    port: addr.port(),
                };
                table.dispatch(
                    listener,
                    key,
                    target,
                    &meta,
                    &udp::Sink::Quic(tx.clone(), assoc),
                    data,
                );
            }
            Incoming::Dissociate(id) => table.dissociate(id),
        }
    }
}
