use super::{invalid, table::Table};
use crate::aead::{Aead, TAG_LEN};
use bytes::{Buf, BytesMut};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{io, sync::Arc};
use tokio_util::codec::{Decoder, Encoder};

type Key = [u8; 32];
pub(super) fn mac(key: &[u8], inputs: &[&[u8]]) -> Key {
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts all key lengths");
    for item in inputs {
        h.update(item);
    }
    h.finalize().into_bytes().into()
}

struct Direction {
    base: Key,
    epoch: u32,
    next: u64,
    cipher: Option<Aead>,
}
impl Direction {
    fn new(base: Key) -> Self {
        Self {
            base,
            epoch: rand::random_range(1..u32::MAX),
            next: rand::random_range(1..u64::MAX),
            cipher: None,
        }
    }
    fn prepare(&mut self, aes: bool, epoch: u32, seq: u64) -> io::Result<&Aead> {
        if self.cipher.is_some()
            && (epoch < self.epoch
                || epoch - self.epoch > 8
                || (epoch == self.epoch && seq != self.next))
        {
            return Err(invalid());
        }
        if self.cipher.is_none() || epoch != self.epoch {
            let method: &[u8] = if aes {
                b"aes-128-gcm"
            } else {
                b"chacha20-poly1305"
            };
            let key = mac(
                &self.base,
                &[b"sudoku-record:", method, &epoch.to_be_bytes()],
            );
            self.cipher = Some(if aes {
                Aead::aes_128_gcm(&key[..16])
            } else {
                Aead::chacha20_poly1305(&key)
            });
            self.epoch = epoch;
        }
        self.next = seq.checked_add(1).ok_or_else(invalid)?;
        self.cipher.as_ref().ok_or_else(invalid)
    }
}

pub struct Codec {
    table: Arc<Table>,
    server: bool,
    aes: bool,
    tx: Direction,
    rx: Direction,
    sent: usize,
    hints: [u8; 4],
    count: usize,
    filled: usize,
    frame: BytesMut,
    output: Vec<u8>,
}
impl crate::framed_io::Segment for Codec {}
impl Codec {
    pub(super) fn new(table: Arc<Table>, psk: &Key, server: bool, aes: bool) -> Self {
        let c2s = Direction::new(mac(psk, &[b"sudoku-psk-c2s\x01"]));
        let s2c = Direction::new(mac(psk, &[b"sudoku-psk-s2c\x01"]));
        let (tx, rx) = if server { (s2c, c2s) } else { (c2s, s2c) };
        Self {
            table,
            server,
            aes,
            tx,
            rx,
            sent: 0,
            hints: [0; 4],
            count: 0,
            filled: 0,
            frame: BytesMut::new(),
            output: Vec::new(),
        }
    }
    pub(super) fn rekey(&mut self, psk: &Key, shared: &Key, nonce: &[u8]) {
        let prk = mac(psk, &[shared, nonce]);
        let up = Direction::new(mac(&prk, &[b"sudoku-session-c2s\x01"]));
        let down = Direction::new(mac(&prk, &[b"sudoku-session-s2c\x01"]));
        (self.tx, self.rx) = if self.server { (down, up) } else { (up, down) };
        self.sent = 0;
    }
    fn decrypt(&mut self) -> io::Result<BytesMut> {
        let mut frame = self.frame.split();
        frame.advance(2);
        let header = frame.split_to(12);
        let epoch = u32::from_be_bytes(header[..4].try_into().unwrap());
        let seq = u64::from_be_bytes(header[4..].try_into().unwrap());
        let tag = frame.split_off(frame.len() - TAG_LEN);
        let nonce = header[..].try_into().expect("fixed record header");
        self.rx
            .prepare(self.aes, epoch, seq)?
            .open_detached(nonce, &header, &mut frame, &tag)
            .map_err(|_| invalid())?;
        Ok(frame)
    }
}
impl Decoder for Codec {
    type Item = BytesMut;
    type Error = io::Error;
    fn decode(&mut self, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        if src.is_empty() {
            src.reserve(8192);
            return Ok(None);
        }
        if self.frame.is_empty() {
            self.frame.resize(2, 0);
        }
        // Decode directly into the record. Only fall back to buffering
        // individual clues at a read boundary, escape or padding byte.
        let mut rest = &src[..];
        loop {
            if self.count == 0 {
                let mut n = 0;
                for (out, word) in self.frame[self.filled..]
                    .iter_mut()
                    .zip(rest.as_chunks::<4>().0)
                {
                    let Some(h) = self.table.four(*word) else {
                        break;
                    };
                    *out = self.table.resolve(h)?;
                    n += 1;
                }
                self.filled += n;
                rest = &rest[n * 4..];
            }
            if self.filled < self.frame.len() {
                while self.count < 4 {
                    let Some((&b, next)) = rest.split_first() else {
                        // A completed record may have advanced BytesMut to
                        // the last few bytes of its allocation. FramedRead
                        // only reserves one byte. Reclaim the consumed prefix
                        // before the next read, scaling up on bulk transfers.
                        src.clear();
                        src.reserve(self.frame.len().saturating_mul(4).clamp(8192, 32768));
                        return Ok(None);
                    };
                    rest = next;
                    if let Some(hint) = self.table.hint(b) {
                        self.hints[self.count] = hint;
                        self.count += 1;
                    }
                }
                self.frame[self.filled] = self.table.resolve(self.hints)?;
                self.count = 0;
                self.filled += 1;
                continue;
            }
            if self.filled > 2 {
                src.advance(src.len() - rest.len());
                self.filled = 0;
                return self.decrypt().map(Some);
            }
            let n = usize::from(u16::from_be_bytes([self.frame[0], self.frame[1]]));
            if n < 29 {
                return Err(invalid());
            }
            self.frame.resize(n + 2, 0);
        }
    }
    fn decode_eof(&mut self, src: &mut BytesMut) -> io::Result<Option<BytesMut>> {
        let data = self.decode(src)?;
        if data.is_none() && (self.count != 0 || self.filled != 0) {
            return Err(invalid());
        }
        Ok(data)
    }
}
impl Encoder<&[u8]> for Codec {
    type Error = io::Error;
    fn encode(&mut self, bytes: &[u8], dst: &mut BytesMut) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let len = u16::try_from(bytes.len() + 28).map_err(|_| invalid())?;
        let epoch = self.tx.epoch;
        let seq = self.tx.next;
        let mut header = [0; 12];
        header[..4].copy_from_slice(&epoch.to_be_bytes());
        header[4..].copy_from_slice(&seq.to_be_bytes());

        let frame = &mut self.output;
        frame.clear();
        frame.reserve(usize::from(len) + 2);
        frame.extend(len.to_be_bytes());
        frame.extend(header);
        frame.extend_from_slice(bytes);
        let mut tag = [0; TAG_LEN];
        self.tx
            .prepare(self.aes, epoch, seq)?
            .seal_detached(&header, &header, &mut frame[14..], &mut tag)
            .map_err(|_| invalid())?;
        frame.extend_from_slice(&tag);
        let start = dst.len();
        dst.resize(start + frame.len() * 4, 0);
        let out = &mut dst[start..];
        // Draw one 16-bit puzzle selector per byte, keeping the
        // rotation independent of the choice of the four clues.
        let mut random = [0u16; 512];
        let mut rng = rand::rng();
        for (words, input) in out
            .as_chunks_mut::<4>()
            .0
            .chunks_mut(512)
            .zip(frame.chunks(512))
        {
            let draws = &mut random[..input.len()];
            rand::Rng::fill(&mut rng, draws);
            for ((word, &byte), &draw) in words.iter_mut().zip(input).zip(draws.iter()) {
                *word = self.table.encode(byte, draw);
            }
        }
        self.sent += bytes.len();
        if self.sent >= 32 << 20 {
            self.sent -= 32 << 20;
            self.tx.epoch = self.tx.epoch.checked_add(1).ok_or_else(invalid)?;
            self.tx.next = rand::random_range(1..u64::MAX);
            self.tx.cipher = None;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_padded_records_across_epoch_boundary() {
        for ascii in [true, false] {
            for aes in [true, false] {
                let table = Arc::new(Table::new("codec", ascii));
                let mut tx = Codec::new(Arc::clone(&table), &[3; 32], false, aes);
                tx.sent = (32 << 20) - 1;
                tx.tx.epoch = 10;
                let mut wire = BytesMut::new();
                let second = [7; 4096];
                tx.encode(b"x", &mut wire).unwrap();
                tx.encode(&second, &mut wire).unwrap();
                let mut padded = Vec::new();
                for (i, &byte) in wire.iter().enumerate() {
                    if i % 53 == 0 {
                        padded.push(0xff);
                    }
                    padded.push(byte);
                }
                for chunk in [1, 2, 3, 4, 63, 65536] {
                    let mut rx = Codec::new(Arc::clone(&table), &[3; 32], true, aes);
                    let mut read = BytesMut::new();
                    let mut frames = Vec::new();
                    for fragment in padded.chunks(chunk) {
                        read.extend_from_slice(fragment);
                        while let Some(next) = rx.decode(&mut read).unwrap() {
                            frames.push(next);
                        }
                    }
                    assert_eq!(frames.len(), 2);
                    assert_eq!(&frames[0][..], b"x");
                    assert_eq!(&frames[1][..], &second);
                    assert_eq!(rx.rx.epoch, 11);
                    assert!(rx.decode_eof(&mut read).unwrap().is_none());
                }
            }
        }
    }

    #[test]
    fn short_tail_does_not_limit_subsequent_socket_reads() {
        let table = Arc::new(Table::new("tail", false));
        let mut tx = Codec::new(Arc::clone(&table), &[7; 32], false, false);
        let mut rx = Codec::new(table, &[7; 32], true, false);
        let mut src = BytesMut::with_capacity(8192);
        let mut next = BytesMut::new();
        tx.encode(&[1; 2017], &mut src).unwrap();
        tx.encode(&[2; 16384], &mut next).unwrap();
        src.extend_from_slice(&next.split_to(4));
        assert_eq!(src.len(), 8192);
        assert_eq!(rx.decode(&mut src).unwrap().unwrap().len(), 2017);
        assert!(rx.decode(&mut src).unwrap().is_none());
        assert!(src.capacity() >= 8192);
        let mut reads = 0;
        while !next.is_empty() {
            let n = next.len().min(src.capacity());
            src.extend_from_slice(&next.split_to(n));
            reads += 1;
            if let Some(packet) = rx.decode(&mut src).unwrap() {
                assert_eq!(&packet[..], &[2; 16384]);
                assert!(next.is_empty());
                assert!(reads <= 3);
                return;
            }
        }
        panic!("missing second record");
    }

    #[test]
    fn incomplete_puzzle_or_record_at_eof() {
        let table = Arc::new(Table::new("eof", false));
        let mut tx = Codec::new(Arc::clone(&table), &[5; 32], false, false);
        let mut wire = BytesMut::new();
        tx.encode(b"foo", &mut wire).unwrap();
        for n in [1, 3, 4, 8, 9, wire.len() - 1] {
            let mut rx = Codec::new(Arc::clone(&table), &[5; 32], true, false);
            assert!(rx.decode_eof(&mut BytesMut::from(&wire[..n])).is_err());
        }
        let mut rx = Codec::new(table, &[5; 32], true, false);
        assert!(rx
            .decode_eof(&mut BytesMut::from(&[0xff; 13][..]))
            .unwrap()
            .is_none());
    }
}
