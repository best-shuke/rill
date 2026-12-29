use super::*;
use rill_proxy::{mieru, sudoku};

pub(super) async fn mieru(
    listener: &Listener,
    server: &mieru::Server,
    io: TcpStream,
    peer: SocketAddr,
) -> io::Result<()> {
    let (user, conn, target) = timeout(DEFAULT_HANDSHAKE_TIMEOUT, async {
        let (user, mut conn) = server.accept(Box::new(io)).await?;
        let mut head = [0; 3];
        conn.read_exact(&mut head).await?;
        if head[0] != 5 || !matches!(head[1], 1 | 3) || head[2] != 0 {
            return Err(invalid());
        }
        let target = if head[1] == 1 {
            Some(read_target(&mut conn, None).await?)
        } else {
            // The associate request may carry an unspecified address and port.
            let bytes = match conn.read_u8().await? {
                1 => 4,
                4 => 16,
                3 => usize::from(conn.read_u8().await?),
                _ => return Err(invalid()),
            };
            let mut addr = [0; 257];
            conn.read_exact(&mut addr[..bytes + 2]).await?;
            None
        };
        conn.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        conn.flush().await?;
        Ok((user, conn, target))
    })
    .await??;
    let mut meta = listener.metadata(peer);
    meta.in_user = Some(user.into());
    route(listener, peer, meta, conn, target, false).await
}

pub(super) async fn sudoku(
    listener: &Listener,
    server: &sudoku::Settings,
    io: TcpStream,
    peer: SocketAddr,
) -> io::Result<()> {
    let (conn, dest) = timeout(DEFAULT_HANDSHAKE_TIMEOUT, server.accept(Box::new(io))).await??;
    let target = if let Some(addr) = dest {
        let mut data = addr.as_slice();
        let target = read_target(&mut data, None).await?;
        if !data.is_empty() {
            return Err(invalid());
        }
        Some(target)
    } else {
        None
    };
    route(listener, peer, listener.metadata(peer), conn, target, true).await
}

async fn route<S: AsyncRead + AsyncWrite + Unpin + Send>(
    listener: &Listener,
    peer: SocketAddr,
    mut meta: Metadata,
    mut conn: S,
    target: Option<Target>,
    sudoku: bool,
) -> io::Result<()> {
    if let Some(target) = target {
        target.apply(&mut meta);
        meta.network = Network::Tcp;
        rill_tunnel::route_inbound_tcp(&listener.inner, &mut conn, meta, &[]).await;
        return Ok(());
    }

    meta.network = Network::Udp;
    let mut pending = bytes::BytesMut::new();
    let mut table = udp::Table::default();
    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let sink = udp::Sink::Stream(tx);
    loop {
        tokio::select! {
            incoming = async {
                if sudoku { sudoku::read_packet(&mut conn, &mut pending).await }
                else { mieru::read_packet(&mut conn, &mut pending).await }
            } => {
                let data = incoming?;
                let mut payload = &data[..];
                let target = read_target(&mut payload, None).await?;
                table.dispatch(listener, peer, target, &meta, &sink, payload.to_vec());
            }
            Some((addr,data)) = rx.recv() => {
                let packet = if sudoku { sudoku::packet(addr, &data)? } else { mieru::packet(addr, &data)? };
                conn.write_all(&packet).await?;
                conn.flush().await?;
            }
            _ = tokio::time::sleep(listener.idle) => return Ok(()),
        }
    }
}
