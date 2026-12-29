use super::{
    wire::{invalid, varint},
    Wire,
};
use crate::{
    hysteria2::proto,
    quic_session::{Session, Stream, User},
};
use quiche::h3::{qpack, Header, NameValue};
use std::{io, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Only authenticated peers may start routing queued streams and datagrams.
pub async fn authenticate(
    session: &Session,
    stream: &mut Stream,
    tokens: &[[u8; 32]],
    users: &[User],
) -> io::Result<(Wire, Option<usize>)> {
    let version = stream.read_u8().await?;
    if stream.read_u8().await? != 0 {
        return Err(invalid());
    }
    let mut proof = [0; 32];
    match version {
        4 => {
            stream.read_exact(&mut proof).await?;
            if !tokens.iter().any(|t| boring::memcmp::eq(t, &proof)) {
                return Err(invalid());
            }
            Ok((Wire::V4, None))
        }
        5 => {
            let mut id = [0; 16];
            stream.read_exact(&mut id).await?;
            stream.read_exact(&mut proof).await?;
            let index = users
                .iter()
                .position(|(uuid, _)| *uuid == id)
                .ok_or_else(invalid)?;
            if !boring::memcmp::eq(&session.token(index)?, &proof) {
                return Err(invalid());
            }
            Ok((Wire::V5, Some(index)))
        }
        _ => Err(invalid()),
    }
}

/// Hysteria2 starts with one HTTP/3 POST, then uses raw QUIC streams.
/// Send empty SETTINGS to leave the QPACK dynamic table disabled.
pub async fn authorize_hysteria(
    session: &Arc<Session>,
    stream: &mut Stream,
    users: &[(String, String)],
) -> io::Result<(usize, Stream)> {
    let mut control = session.open(true)?;
    control.write_all(&[0, 4, 0]).await?;
    if varint(stream).await? != 1 {
        return Err(invalid());
    }
    let len = varint(stream).await?;
    if len > 65536 {
        return Err(invalid());
    }
    let mut block = vec![0; len as usize];
    stream.read_exact(&mut block).await?;
    if !block.starts_with(&[0, 0]) {
        return Err(invalid());
    }
    let headers = qpack::Decoder::new()
        .decode(&block, 65536)
        .map_err(|_| invalid())?;
    let field = |name: &[u8]| {
        let mut values = headers.iter().filter(|h| h.name() == name);
        let value = values.next().ok_or_else(invalid)?.value();
        if values.next().is_some() {
            return Err(invalid());
        }
        Ok(value)
    };
    if field(b":method")? != b"POST"
        || field(b":path")? != b"/auth"
        || field(b":authority")? != b"hysteria"
    {
        return Err(invalid());
    }
    let auth = field(b"hysteria-auth")?;
    let index = users
        .iter()
        .position(|(_, password)| {
            password.len() == auth.len() && boring::memcmp::eq(password.as_bytes(), auth)
        })
        .ok_or_else(invalid)?;
    let mut body = [0; 256];
    let n = qpack::Encoder::new()
        .encode(
            &[
                Header::new(b":status", b"233"),
                Header::new(b"hysteria-udp", b"true"),
                Header::new(b"hysteria-cc-rx", b"0"),
            ],
            &mut body,
        )
        .map_err(|_| invalid())?;
    let mut response = vec![1];
    proto::put_varint(n as u64, &mut response).map_err(|_| invalid())?;
    response.extend_from_slice(&body[..n]);
    stream.write_all(&response).await?;
    stream.shutdown().await?;
    Ok((index, control))
}
