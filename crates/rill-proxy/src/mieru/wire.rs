//! Mieru v3 TCP segments, standard entropy mode. A direction transmits
//! one nonce, then advances it separately for metadata and payload.
use super::invalid;
use boring::{
    aead::{AeadCtx, Algorithm},
    hash::MessageDigest,
    pkcs5::pbkdf2_hmac,
};
use bytes::{Buf, BytesMut};
use futures::StreamExt;
use rill_transport::Stream;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    sync::Arc,
    task::{ready, Context, Poll, Waker},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncReadExt, sync::mpsc, task::JoinHandle};
use tokio_util::codec::{Decoder, Encoder, FramedRead};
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
    // Only the immutable AEAD context is shared. Nonces, sequence numbers
    // and replay admission are still independent of this cache.
    current: parking_lot::Mutex<Option<(u64, Arc<AeadCtx>)>>,
}
impl Account {
    pub fn new(name: &str, password: &str) -> Self {
        Self {
            name: name.into(),
            current: Default::default(),
            secret: Sha256::new()
                .chain_update(password)
                .chain_update([0])
                .chain_update(name)
                .finalize()
                .into(),
        }
    }
    fn cipher(&self, time: u64) -> io::Result<Arc<AeadCtx>> {
        let mut cached = self.current.lock();
        if let Some((when, cipher)) = &*cached {
            if *when == time {
                return Ok(Arc::clone(cipher));
            }
        }
        let cipher = Arc::new(session_cipher(&self.secret, time)?);
        *cached = Some((time, Arc::clone(&cipher)));
        Ok(cipher)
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
        let mut first = [0; 72];
        io.read_exact(&mut first).await?;
        let nonce: Nonce = first[..24].try_into().unwrap();
        let encrypted: [u8; 48] = first[24..].try_into().unwrap();
        let current = epoch();
        for user in &self.users {
            if self.mandatory && nonce[20..] != user.hint(&nonce) {
                continue;
            }
            for time in [current, current.saturating_sub(120), current + 120] {
                let cipher = if time == current {
                    user.cipher(time)?
                } else {
                    // Clock skew must not evict the common epoch.
                    Arc::new(session_cipher(&user.secret, time)?)
                };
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

type Reader = FramedRead<Box<dyn Stream>, Codec>;

// Move receive processing off the relay task only on a bulk transfer.
// Small exchanges keep the single-task path. Bound read-ahead
// so a slow consumer still applies backpressure to the transport.
struct BulkReader {
    frames: mpsc::Receiver<Record>,
    task: JoinHandle<()>,
}

enum Record {
    Data(BytesMut, u32),
    End(io::Result<()>),
}

impl Drop for BulkReader {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl BulkReader {
    fn start(reader: &mut Reader) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let transport = std::mem::replace(reader.get_mut(), Box::new(tokio::io::empty()));
        let (read, write) = tokio::io::split(transport);
        // Keep all buffered ciphertext and the decoder's framing state
        // together. Only the relay owns the live transmit nonce.
        *reader.get_mut() = Box::new(tokio::io::join(read, tokio::io::sink()));
        let codec = reader.decoder_mut();
        let parked = codec.parked.take();
        let encoder = Codec {
            cipher: Arc::clone(&codec.cipher),
            tx: std::mem::replace(&mut codec.tx, Direction::new([0; 24])),
            rx: Direction {
                seq: codec.rx.seq,
                ..Direction::new([0; 24])
            },
            server: codec.server,
            id: codec.id,
            body: None,
            ended: false,
            parked: None,
            bulk: None,
        };
        let writer: Box<dyn Stream> = Box::new(tokio::io::join(tokio::io::empty(), write));
        let mut input = std::mem::replace(reader, FramedRead::with_capacity(writer, encoder, 0));
        let (tx, frames) = mpsc::channel(3);
        let task = runtime.spawn(async move {
            loop {
                let record = match input.next().await {
                    Some(Ok(data)) => Record::Data(data, input.decoder().rx.seq),
                    Some(Err(err)) => Record::End(Err(err)),
                    None => Record::End(Ok(())),
                };
                let done = matches!(record, Record::End(_));
                if tx.send(record).await.is_err() || done {
                    break;
                }
            }
        });
        reader.decoder_mut().bulk = Some(Box::new(Self { frames, task }));
        // A write can trigger the handoff while a different task is
        // waiting for a socket read. The worker replaces the socket waker.
        // Re-poll the consumer so it registers with the channel instead.
        if let Some(waker) = parked {
            waker.wake();
        }
    }
}

impl crate::framed_io::Segment for Codec {
    fn prepare_write(reader: &mut Reader, len: usize) -> usize {
        // Keep the response payload plus its tag within 32 KiB. Shorter
        // uploads let the peer start processing the first complete record
        // sooner. Neither limit changes what we accept on the wire.
        let codec = reader.decoder();
        if codec.server {
            return len.min(32 * 1024 - 16);
        }
        // Once the SOCKS exchange has established both directions, overlap
        // the first response with the rest of a bulk upload.
        if len >= 8192 && codec.bulk.is_none() && !codec.rx.first && !codec.tx.first {
            BulkReader::start(reader);
        }
        len.min(16 * 1024)
    }

    fn poll_frame(reader: &mut Reader, cx: &mut Context<'_>) -> Poll<Option<io::Result<BytesMut>>> {
        let codec = reader.decoder_mut();
        if let Some(bulk) = &mut codec.bulk {
            return Poll::Ready(match ready!(bulk.frames.poll_recv(cx)) {
                Some(Record::Data(frame, seq)) => {
                    // Acknowledge only records delivered to the consumer.
                    codec.rx.seq = seq;
                    Some(Ok(frame))
                }
                Some(Record::End(result)) => result.err().map(Err),
                None => Some(Err(io::ErrorKind::BrokenPipe.into())),
            });
        }
        let Poll::Ready(frame) = reader.poll_next_unpin(cx) else {
            let codec = reader.decoder_mut();
            if !codec.server && !codec.rx.first {
                match &mut codec.parked {
                    Some(waker) => waker.clone_from(cx.waker()),
                    None => codec.parked = Some(cx.waker().clone()),
                }
            }
            return Poll::Pending;
        };
        reader.decoder_mut().parked = None;
        if matches!(&frame, Some(Ok(data)) if data.len() >= 8192) {
            BulkReader::start(reader);
        }
        Poll::Ready(frame)
    }
}
pub struct Codec {
    cipher: Arc<AeadCtx>,
    tx: Direction,
    rx: Direction,
    server: bool,
    id: u32,
    body: Option<(usize, usize, usize)>,
    ended: bool,
    parked: Option<Waker>,
    bulk: Option<Box<BulkReader>>,
}
impl Codec {
    pub(super) fn client(user: &Account) -> io::Result<Self> {
        let cipher = user.cipher(epoch())?;
        Ok(Self::new(
            user,
            cipher,
            false,
            rand::random_range(1..=u32::MAX),
        ))
    }
    fn new(user: &Account, cipher: Arc<AeadCtx>, server: bool, id: u32) -> Self {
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
            parked: None,
            bulk: None,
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
                // Reuse the front of a drained allocation. Otherwise a short
                // tail can split the next record over two transport reads.
                // Never grow a small connection just to anticipate bulk data.
                if src.is_empty() && !src.try_reclaim(32768 + 64) {
                    let _ = src.try_reclaim(8192);
                }
                return Ok(None);
            }
            // Metadata never escapes this poll. Borrow the header directly
            // instead of splitting off a second reference-counted buffer.
            open(&self.cipher, self.rx.next(), &mut src[..48])?;
            self.parse(&src[..32])?;
            src.advance(48);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framed_io::{FramedIo, Segment};
    use tokio::io::{duplex, AsyncWriteExt};

    fn pair() -> (Codec, Codec) {
        let account = Account::new("local", "test");
        let time = epoch();
        let client = Codec::new(&account, account.cipher(time).unwrap(), false, 1);
        let server = Codec::new(&account, account.cipher(time).unwrap(), true, 1);
        (client, server)
    }

    #[tokio::test]
    async fn upload_handoff_waits_for_both_nonces_and_keeps_the_reply() {
        let (mut client, mut server) = pair();
        let mut request = BytesMut::new();
        client.encode(b"request", &mut request).unwrap();
        let (mut tx, rx) = duplex(128);
        let mut reader = FramedRead::new(Box::new(rx) as Box<dyn Stream>, client);
        Codec::prepare_write(&mut reader, 32768);
        assert!(reader.decoder().bulk.is_none());
        let mut reply = BytesMut::new();
        server.encode(b"ok", &mut reply).unwrap();
        tx.write_all(&reply).await.unwrap();
        assert_eq!(reader.next().await.unwrap().unwrap().as_ref(), b"ok");
        assert_eq!(Codec::prepare_write(&mut reader, 4096), 4096);
        assert!(reader.decoder().bulk.is_none());
        // Park the read half on a different waker before the write half
        // triggers the switch. It must wake even without further socket I/O.
        struct Signal(tokio::sync::Notify);
        impl std::task::Wake for Signal {
            fn wake(self: Arc<Self>) {
                self.0.notify_one();
            }
        }
        let signal = Arc::new(Signal(tokio::sync::Notify::new()));
        let waker = Waker::from(Arc::clone(&signal));
        assert!(Codec::poll_frame(&mut reader, &mut Context::from_waker(&waker)).is_pending());
        assert_eq!(Codec::prepare_write(&mut reader, 32768), 16384);
        assert!(reader.decoder().bulk.is_some());
        assert!(futures::poll!(std::pin::pin!(signal.0.notified())).is_ready());
        reply.clear();
        server.encode(b"reply", &mut reply).unwrap();
        tx.write_all(&reply).await.unwrap();
        let data = std::future::poll_fn(|cx| Codec::poll_frame(&mut reader, cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data.as_ref(), b"reply");
    }

    #[tokio::test]
    async fn receive_full_size_records_across_bulk_handoff() {
        for reverse in [false, true] {
            let (mut sender, mut receiver) = pair();
            if reverse {
                std::mem::swap(&mut sender, &mut receiver);
            }
            let mut wire = BytesMut::new();
            sender.encode(b"x", &mut wire).unwrap();
            sender.encode(&[1; 32768], &mut wire).unwrap();
            sender.encode(&[2; 32768], &mut wire).unwrap();
            let (mut tx, rx) = duplex(wire.len());
            tx.write_all(&wire).await.unwrap();
            tx.shutdown().await.unwrap();
            let mut reader = FramedIo::new(Box::new(rx), receiver);
            let mut plain = Vec::new();
            reader.read_to_end(&mut plain).await.unwrap();
            assert_eq!(plain[0], b'x');
            assert_eq!(plain[1..32769], [1; 32768]);
            assert_eq!(plain[32769..], [2; 32768]);
        }
    }

    #[tokio::test]
    async fn bulk_handoff_keeps_buffered_frames_and_reports_authentication_failure() {
        let (mut sender, receiver) = pair();
        let mut wire = BytesMut::new();
        sender.encode(b"start", &mut wire).unwrap();
        sender.encode(&[1; 8192], &mut wire).unwrap();
        for value in 2..10 {
            sender.encode(&[value; 29], &mut wire).unwrap();
        }
        *wire.last_mut().unwrap() ^= 1;
        let (mut tx, rx) = duplex(wire.len());
        tx.write_all(&wire).await.unwrap();
        tx.shutdown().await.unwrap();
        let mut reader =
            FramedRead::with_capacity(Box::new(rx) as Box<dyn Stream>, receiver, wire.len());
        async fn next(reader: &mut Reader) -> io::Result<BytesMut> {
            std::future::poll_fn(|cx| Codec::poll_frame(reader, cx))
                .await
                .unwrap()
        }
        assert_eq!(next(&mut reader).await.unwrap().as_ref(), b"start");
        assert!(reader.decoder().bulk.is_none());
        assert_eq!(next(&mut reader).await.unwrap().as_ref(), &[1; 8192]);
        assert!(reader.decoder().bulk.is_some());
        tokio::task::yield_now().await;
        assert_eq!(reader.decoder().rx.seq, 2);
        for value in 2..9 {
            assert_eq!(next(&mut reader).await.unwrap().as_ref(), &[value; 29]);
            assert_eq!(reader.decoder().rx.seq, u32::from(value) + 1);
        }
        assert_eq!(
            next(&mut reader).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn bulk_handoff_preserves_both_directions_and_half_close() {
        let (client, server) = pair();
        let (a, b) = duplex(997);
        let mut a = FramedIo::new(Box::new(a), client);
        let mut b = FramedIo::new(Box::new(b), server);
        let request: Vec<_> = (0..327_681).map(|i| i as u8).collect();
        let reply = request.iter().rev().copied().collect::<Vec<_>>();
        let send = async {
            a.write_all(b"x").await.unwrap();
            a.write_all(&request).await.unwrap();
            a.shutdown().await.unwrap();
            let mut buf = Vec::new();
            a.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf[0], b'y');
            assert_eq!(buf[1..], reply);
        };
        let receive = async {
            b.write_all(b"y").await.unwrap();
            let mut buf = Vec::new();
            b.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf[0], b'x');
            assert_eq!(buf[1..], request);
            b.write_all(&reply).await.unwrap();
            b.shutdown().await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(send, receive);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn dropping_idle_bulk_reader_releases_transport() {
        let (mut sender, receiver) = pair();
        let mut wire = BytesMut::new();
        sender.encode(b"x", &mut wire).unwrap();
        sender.encode(&[7; 16384], &mut wire).unwrap();
        let (mut tx, rx) = duplex(wire.len());
        tx.write_all(&wire).await.unwrap();
        let mut stream = FramedIo::new(Box::new(rx), receiver);
        stream.read_exact(&mut [0; 16385]).await.unwrap();
        tokio::task::yield_now().await;
        drop(stream);
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), tx.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn epoch_rotation_keeps_active_sessions_and_accounts_independent() {
        let account = Account::new("local", "test");
        let other = Account::new("second", "test");
        let first = account.cipher(120).unwrap();
        assert!(Arc::ptr_eq(&first, &account.cipher(120).unwrap()));
        assert!(!Arc::ptr_eq(&first, &other.cipher(120).unwrap()));
        let next = account.cipher(240).unwrap();
        assert!(!Arc::ptr_eq(&first, &next));
        assert!(Arc::ptr_eq(&next, &account.cipher(240).unwrap()));
        assert_eq!(Arc::strong_count(&first), 1);
    }

    #[test]
    fn fragmented_header_and_body_keep_the_next_record_intact() {
        let (mut sender, mut receiver) = pair();
        let mut wire = BytesMut::new();
        sender.encode(b"hello", &mut wire).unwrap();
        let data: Vec<_> = (0..65537).map(|n| n as u8).collect();
        sender.encode(&data, &mut wire).unwrap();

        // The nonce, authenticated header, body and tag may all arrive
        // separately. The decoder must advance its state only once.
        let mut input = BytesMut::new();
        for n in [23, 1, 47, 1, 5, 15] {
            input.extend_from_slice(&wire.split_to(n));
            assert!(receiver.decode(&mut input).unwrap().is_none());
        }
        input.extend_from_slice(&wire);
        assert_eq!(
            receiver.decode(&mut input).unwrap().unwrap().as_ref(),
            b"hello"
        );
        for expected in data.chunks(32768) {
            let frame = receiver.decode(&mut input).unwrap().unwrap();
            assert_eq!(frame.as_ref(), expected);
        }
        assert!(receiver.decode_eof(&mut input).unwrap().is_none());
        assert!(input.is_empty());
    }

    #[test]
    fn invalid_or_incomplete_frames_do_not_deliver_payload() {
        for offset in [Some(24), Some(71), Some(72), None] {
            let (mut sender, mut receiver) = pair();
            let mut wire = BytesMut::new();
            sender.encode(b"hello", &mut wire).unwrap();
            if let Some(at) = offset {
                wire[at] ^= 1;
            } else {
                wire.truncate(wire.len() - 1);
            }
            assert_eq!(
                receiver.decode_eof(&mut wire).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
