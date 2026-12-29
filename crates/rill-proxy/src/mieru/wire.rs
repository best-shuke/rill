//! Mieru v3 TCP segments, standard entropy mode. A direction transmits
//! one nonce, then advances it separately for metadata and payload.
use super::invalid;
use boring::{
    aead::{AeadCtx, Algorithm},
    hash::MessageDigest,
    pkcs5::pbkdf2_hmac,
};
use bytes::{Buf, BytesMut};
use rill_transport::Stream;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::AsyncReadExt;
use tokio_util::codec::{Decoder, Encoder};
type Key = [u8; 32];
type Nonce = [u8; 24];

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn epoch() -> u64 {
    (now() + 60) / 120 * 120
}
fn session_cipher(secret: &Key, time: u64) -> io::Result<AeadCtx> {
    let salt = Sha256::digest(time.to_be_bytes());
    let mut out = [0; 32];
    pbkdf2_hmac(secret, &salt, 64, MessageDigest::sha256(), &mut out).map_err(io::Error::other)?;
    AeadCtx::new_default_tag(&Algorithm::xchacha20_poly1305(), &out).map_err(io::Error::other)
}
pub(super) struct Account {
    name: String,
    secret: Key,
}
impl Account {
    pub fn new(name: &str, password: &str) -> Self {
        Self {
            name: name.into(),
            secret: Sha256::new()
                .chain_update(password)
                .chain_update([0])
                .chain_update(name)
                .finalize()
                .into(),
        }
    }
    fn hint(&self, nonce: &Nonce) -> [u8; 4] {
        Sha256::new()
            .chain_update(&self.name)
            .chain_update(&nonce[..16])
            .finalize()[..4]
            .try_into()
            .unwrap()
    }
}
struct Direction {
    nonce: Nonce,
    first: bool,
    seq: u32,
}
impl Direction {
    fn new(nonce: Nonce) -> Self {
        Self {
            nonce,
            first: true,
            seq: 0,
        }
    }
    fn next(&mut self) -> Nonce {
        let n = self.nonce;
        for b in self.nonce.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        n
    }
}
fn open(cipher: &AeadCtx, nonce: Nonce, data: &mut [u8]) -> io::Result<()> {
    let (body, tag) = data.split_at_mut(data.len() - 16);
    cipher
        .open_in_place(&nonce, body, tag, &[])
        .map_err(|_| invalid())
}
fn seal(cipher: &AeadCtx, nonce: Nonce, out: &mut BytesMut, data: &[u8]) -> io::Result<()> {
    let start = out.len();
    out.extend_from_slice(data);
    let mut tag = [0; 16];
    cipher
        .seal_in_place(&nonce, &mut out[start..], &mut tag, &[])
        .map_err(io::Error::other)?;
    out.extend_from_slice(&tag);
    Ok(())
}

pub struct Server {
    users: Vec<Account>,
    mandatory: bool,
    seen: parking_lot::Mutex<HashMap<Nonce, u64>>,
}
impl Server {
    pub fn new(users: &[(String, String)], mandatory: bool) -> Self {
        Self {
            users: users.iter().map(|(u, p)| Account::new(u, p)).collect(),
            mandatory,
            seen: Default::default(),
        }
    }
    pub(super) async fn handshake(&self, io: &mut Box<dyn Stream>) -> io::Result<(String, Codec)> {
        let mut nonce = [0; 24];
        let mut encrypted = [0; 48];
        io.read_exact(&mut nonce).await?;
        io.read_exact(&mut encrypted).await?;
        let current = epoch();
        for user in &self.users {
            if self.mandatory && nonce[20..] != user.hint(&nonce) {
                continue;
            }
            for time in [current, current.saturating_sub(120), current + 120] {
                let cipher = session_cipher(&user.secret, time)?;
                let mut block = encrypted;
                if open(&cipher, nonce, &mut block).is_err() {
                    continue;
                }
                let id = u32::from_be_bytes(block[6..10].try_into().unwrap());
                if block[0] != 2 || id == 0 {
                    return Err(invalid());
                }
                let mut codec = Codec::new(user, cipher, true, id);
                codec.rx = Direction::new(nonce);
                codec.rx.first = false;
                codec.rx.next();
                codec.parse(&block)?;
                let mut seen = self.seen.lock();
                if seen.len() >= 16384 {
                    seen.retain(|_, expiry| *expiry >= current);
                }
                if seen.len() >= 16384 || seen.insert(nonce, time + 120).is_some() {
                    return Err(invalid());
                }
                return Ok((user.name.clone(), codec));
            }
        }
        Err(invalid())
    }
}

impl crate::framed_io::Segment for Codec {}
pub struct Codec {
    cipher: AeadCtx,
    tx: Direction,
    rx: Direction,
    server: bool,
    id: u32,
    body: Option<(usize, usize, usize)>,
    ended: bool,
}
impl Codec {
    pub(super) fn client(user: &Account) -> io::Result<Self> {
        let cipher = session_cipher(&user.secret, epoch())?;
        Ok(Self::new(
            user,
            cipher,
            false,
            rand::random_range(1..=u32::MAX),
        ))
    }
    fn new(user: &Account, cipher: AeadCtx, server: bool, id: u32) -> Self {
        let mut nonce = rand::random::<Nonce>();
        let hint = user.hint(&nonce);
        nonce[20..].copy_from_slice(&hint);
        Self {
            cipher,
            tx: Direction::new(nonce),
            rx: Direction::new([0; 24]),
            server,
            id,
            body: None,
            ended: false,
        }
    }
    fn parse(&mut self, h: &[u8]) -> io::Result<()> {
        let word = |off| u32::from_be_bytes(h[off..off + 4].try_into().unwrap());
        if word(2).abs_diff((now() / 60) as u32) > 2
            || word(6) != self.id
            || word(10) != self.rx.seq
        {
            return Err(invalid());
        }
        let kind = h[0];
        let peer = u8::from(!self.server);
        let (prefix, n, suffix) = if kind == 2 + peer && self.rx.seq == 0 && h[14] == 0 {
            (0, u16::from_be_bytes([h[15], h[16]]), h[17])
        } else if kind == 6 + peer && h[20] == 0 {
            (h[21], u16::from_be_bytes([h[22], h[23]]), h[24])
        } else if matches!(kind, 4 | 5) {
            self.ended = true;
            (0, 0, h[17])
        } else {
            return Err(invalid());
        };
        if n > 32768 || (kind < 6 && n > 1024) {
            return Err(invalid());
        }
        self.rx.seq = self.rx.seq.wrapping_add(1);
        self.body = Some((prefix.into(), n.into(), suffix.into()));
        Ok(())
    }
}
impl Decoder for Codec {
    type Item = BytesMut;
    type Error = io::Error;
    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        loop {
            if let Some((prefix, n, suffix)) = self.body {
                let wire = n + if n == 0 { 0 } else { 16 };
                let needed = prefix + wire + suffix;
                if src.len() < needed {
                    // The authenticated header bounds the frame size. Grow
                    // once for large frames instead of repeated short reads.
                    src.reserve(needed - src.len());
                    return Ok(None);
                }
                src.advance(prefix);
                let mut data = src.split_to(wire);
                src.advance(suffix);
                self.body = None;
                if n > 0 {
                    open(&self.cipher, self.rx.next(), &mut data)?;
                    data.truncate(n);
                    return Ok(Some(data));
                }
            }
            if self.ended {
                src.clear();
                return Ok(None);
            }
            if self.rx.first {
                if src.len() < 24 {
                    return Ok(None);
                }
                src.copy_to_slice(&mut self.rx.nonce);
                if self.rx.nonce[..20] == self.tx.nonce[..20] {
                    return Err(invalid());
                }
                self.rx.first = false;
            }
            if src.len() < 48 {
                return Ok(None);
            }
            let mut h = src.split_to(48);
            open(&self.cipher, self.rx.next(), &mut h)?;
            self.parse(&h)?;
        }
    }
    fn decode_eof(&mut self, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        let result = self.decode(src)?;
        if result.is_none() && (self.body.is_some() || !src.is_empty()) {
            return Err(invalid());
        }
        Ok(result)
    }
}
impl Encoder<&[u8]> for Codec {
    type Error = io::Error;
    fn encode(&mut self, data: &[u8], out: &mut BytesMut) -> io::Result<()> {
        for part in data.chunks(32768) {
            let mut h = [0; 32];
            let size = (part.len() as u16).to_be_bytes();
            if self.tx.first {
                if part.len() > 1024 {
                    return Err(invalid());
                }
                self.tx.first = false;
                out.extend_from_slice(&self.tx.nonce);
                h[0] = 2 + u8::from(self.server);
                h[15..17].copy_from_slice(&size);
            } else {
                h[0] = 6 + u8::from(self.server);
                h[14..18].copy_from_slice(&self.rx.seq.to_be_bytes());
                h[18..20].copy_from_slice(&256u16.to_be_bytes());
                h[22..24].copy_from_slice(&size);
            }
            h[2..6].copy_from_slice(&((now() / 60) as u32).to_be_bytes());
            h[6..10].copy_from_slice(&self.id.to_be_bytes());
            h[10..14].copy_from_slice(&self.tx.seq.to_be_bytes());
            self.tx.seq = self.tx.seq.wrapping_add(1);
            out.reserve(64 + part.len());
            seal(&self.cipher, self.tx.next(), out, &h)?;
            seal(&self.cipher, self.tx.next(), out, part)?;
        }
        Ok(())
    }
}
