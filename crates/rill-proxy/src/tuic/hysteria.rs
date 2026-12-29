//! Hysteria v1 wire version 3. A dedicated stream keeps each UDP
//! association open until its packet connection is dropped.
use super::{invalid, Session};
use crate::quic_session::Stream;
use rill_common::Metadata;
use std::{io, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct Hello {
    pub up: u64,
    pub down: u64,
    pub auth: Vec<u8>,
    pub obfs: String,
}

async fn response(stream: &mut Stream, hello: bool) -> io::Result<u32> {
    let ok = stream.read_u8().await?;
    let id = if hello {
        stream.read_u128().await?;
        0
    } else {
        stream.read_u32().await?
    };
    let len = stream.read_u16().await?;
    if ok != 1 {
        return Err(io::ErrorKind::ConnectionRefused.into());
    }
    if len > 0 {
        stream.read_exact(&mut vec![0; len as usize]).await?;
    }
    Ok(id)
}
impl Hello {
    pub(super) async fn login(&self, session: &Arc<Session>) -> io::Result<Stream> {
        let mut stream = session.open(false)?;
        let mut request = Vec::with_capacity(self.auth.len() + 19);
        request.push(3);
        request.extend_from_slice(&self.up.to_be_bytes());
        request.extend_from_slice(&self.down.to_be_bytes());
        let size = u16::try_from(self.auth.len()).map_err(|_| invalid())?;
        request.extend_from_slice(&size.to_be_bytes());
        request.extend_from_slice(&self.auth);
        stream.write_all(&request).await?;
        response(&mut stream, true).await?;
        Ok(stream)
    }
}
pub(super) async fn open(
    session: &Arc<Session>,
    target: Option<&Metadata>,
) -> io::Result<(Stream, u32)> {
    let mut stream = session.open(false)?;
    if let Some(meta) = target {
        let host = if meta.host.is_empty() {
            meta.dst_ip.ok_or_else(invalid)?.to_string()
        } else {
            meta.host.to_string()
        };
        let len = u16::try_from(host.len()).map_err(|_| invalid())?;
        let mut request = Vec::with_capacity(host.len() + 5);
        request.push(0);
        request.extend_from_slice(&len.to_be_bytes());
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&meta.dst_port.to_be_bytes());
        stream.write_all(&request).await?;
    } else {
        stream.write_all(&[1, 0, 0, 0, 0]).await?;
    }
    let id = response(&mut stream, false).await?;
    Ok((stream, id))
}
