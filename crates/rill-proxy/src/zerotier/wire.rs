//! ZeroTier v11 authenticated HELLO and encrypted unicast frames.
use super::Peer;
use poly1305::{universal_hash::KeyInit, Poly1305};
use salsa20::{
    cipher::{KeyIvInit, StreamCipher},
    Salsa12,
};
use std::{
    collections::{HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    time::SystemTime,
};
use subtle::ConstantTimeEq;

pub(super) const HELLO: u8 = 1;
pub(super) const OK: u8 = 3;
pub(super) const FRAME: u8 = 6;
pub(super) const ECHO: u8 = 8;
const VERSION: [u8; 5] = [11, 1, 0, 0, 0];
const DATA: usize = 27;

// Packet identifiers are random nonces, not monotonically increasing.
#[derive(Default)]
pub(super) struct Recent {
    seen: HashSet<[u8; 8]>,
    order: VecDeque<[u8; 8]>,
}
impl Recent {
    fn accept(&mut self, id: [u8; 8]) -> bool {
        if !self.seen.insert(id) {
            return false;
        }
        if self.order.len() == 4096 {
            self.seen.remove(&self.order.pop_front().unwrap());
        }
        self.order.push_back(id);
        true
    }
}

fn armor(mut key: [u8; 32], packet: &[u8]) -> (Salsa12, Poly1305) {
    for (dst, src) in key[..18].iter_mut().zip(packet) {
        *dst ^= *src;
    }
    key[18] ^= packet[18] & 0xf8;
    key[19] ^= packet.len() as u8;
    key[20] ^= (packet.len() >> 8) as u8;
    let mut stream = Salsa12::new(&key.into(), (&packet[..8]).into());
    let mut block = [0; 64];
    stream.apply_keystream(&mut block);
    (stream, Poly1305::new((&block[..32]).into()))
}

fn append_endpoint(buf: &mut Vec<u8>, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(v) => {
            buf.push(4);
            buf.extend(v.octets());
        }
        IpAddr::V6(v) => {
            buf.push(6);
            buf.extend(v.octets());
        }
    }
    buf.extend(address.port().to_be_bytes());
}

pub(super) struct Packet<'a> {
    pub id: [u8; 8],
    pub verb: u8,
    pub payload: &'a [u8],
}
impl Peer {
    pub fn encode(&self, buf: &mut Vec<u8>, verb: u8, payload: &[u8]) {
        buf.clear();
        buf.extend(rand::random::<[u8; 8]>());
        buf.extend_from_slice(&self.id[..5]);
        buf.extend_from_slice(&self.local[..5]);
        buf.push(if verb == HELLO { 0 } else { 8 });
        buf.resize(DATA, 0);
        buf.push(verb);
        if verb == FRAME {
            buf.extend(self.network.to_be_bytes());
            let protocol = if payload[0] >> 4 == 4 {
                0x0800u16
            } else {
                0x86dd
            };
            buf.extend(protocol.to_be_bytes());
        }
        buf.extend_from_slice(payload);
        let (mut stream, mac) = armor(self.session_key, buf);
        if verb != HELLO {
            stream.apply_keystream(&mut buf[DATA..]);
        }
        let tag = mac.compute_unpadded(&buf[DATA..]);
        buf[19..DATA].copy_from_slice(&tag[..8]);
    }
    pub fn decode<'a>(
        &self,
        buf: &'a mut [u8],
        scratch: &'a mut [u8],
        recent: &mut Recent,
    ) -> Option<Packet<'a>> {
        if buf.len() <= DATA
            || buf[8..13] != self.local[..5]
            || buf[13..18] != self.id[..5]
            || !matches!(buf[18], 0 | 8)
        {
            return None;
        }
        let (mut stream, mac) = armor(self.session_key, buf);
        let tag = mac.compute_unpadded(&buf[DATA..]);
        let id = buf[..8].try_into().ok()?;
        if !bool::from(tag[..8].ct_eq(&buf[19..DATA])) || !recent.accept(id) {
            return None;
        }
        if buf[18] == 8 {
            stream.apply_keystream(&mut buf[DATA..]);
        } else if buf[DATA] != HELLO {
            return None;
        }
        let mut payload = &buf[DATA + 1..];
        let verb = buf[DATA] & 0x7f;
        if buf[DATA] & 0x80 != 0 {
            let n = lz4_flex::block::decompress_into(payload, scratch).ok()?;
            payload = &scratch[..n];
        }
        if verb == HELLO && (payload.get(13..84)? != self.id || payload[0] < 4) {
            return None;
        }
        Some(Packet { id, verb, payload })
    }
    pub fn hello(&self, buf: &mut Vec<u8>, endpoint: SocketAddr) -> [u8; 16] {
        let stamp = (SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64)
            .to_be_bytes();
        let mut data = Vec::with_capacity(128);
        data.extend(VERSION);
        data.extend(stamp);
        data.extend(self.local);
        append_endpoint(&mut data, endpoint);
        data.extend(self.world);
        self.encode(buf, HELLO, &data);
        let mut challenge = [0; 16];
        challenge[..8].copy_from_slice(&buf[..8]);
        challenge[8..].copy_from_slice(&stamp);
        challenge
    }
    pub fn reply(&self, buf: &mut Vec<u8>, p: &Packet<'_>, endpoint: SocketAddr) {
        let mut data = Vec::with_capacity(64);
        data.push(p.verb);
        data.extend(p.id);
        if p.verb == HELLO {
            data.extend_from_slice(&p.payload[5..13]);
            data.extend(VERSION);
            append_endpoint(&mut data, endpoint);
            data.extend([0, 0]);
        } else {
            data.extend_from_slice(p.payload);
        }
        self.encode(buf, OK, &data);
    }
    pub fn frame<'a>(&self, payload: &'a [u8]) -> Option<&'a [u8]> {
        if payload.get(..8)? != self.network.to_be_bytes() {
            return None;
        }
        let ip = payload.get(10..)?;
        let sender = match (&payload[8..10], ip.first()? >> 4) {
            ([0x08, 0x00], 4) => IpAddr::from(<[u8; 4]>::try_from(ip.get(12..16)?).ok()?),
            ([0x86, 0xdd], 6) => IpAddr::from(<[u8; 16]>::try_from(ip.get(8..24)?).ok()?),
            _ => return None,
        };
        self.ips.contains(&sender).then_some(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zerotier::addresses;

    fn peer(local: u8, remote: u8) -> Peer {
        let network = 0xff0a000000000001;
        let id = [remote; 71];
        Peer {
            id,
            local: [local; 71],
            network,
            ips: addresses(network, &id),
            session_key: [42; 32],
            world: [0; 16],
            endpoints: Vec::new(),
        }
    }

    #[test]
    fn frame_authentication_precedes_replay_tracking() {
        let mut buf = Vec::new();
        let mut scratch = [0; 4096];
        let mut recent = Recent::default();
        let sender = peer(1, 2);
        let receiver = peer(2, 1);
        let mut data = [0; 20];
        data[0] = 0x45;
        data[12..16].copy_from_slice(&[10, 1, 1, 1]);
        data[16..20].copy_from_slice(&[10, 2, 2, 2]);
        sender.encode(&mut buf, FRAME, &data);
        for position in [0, 8, 13, 18, 19, 27, 30, buf.len() - 1] {
            let mut corrupt = buf.clone();
            corrupt[position] ^= 1;
            assert!(receiver
                .decode(&mut corrupt, &mut scratch, &mut recent)
                .is_none());
        }
        let mut replay = buf.clone();
        let p = receiver
            .decode(&mut buf, &mut scratch, &mut recent)
            .unwrap();
        assert_eq!(p.verb, FRAME);
        assert_eq!(receiver.frame(p.payload), Some(data.as_slice()));
        assert!(sender.frame(p.payload).is_none());
        assert!(receiver
            .decode(&mut replay, &mut scratch, &mut recent)
            .is_none());
    }

    #[test]
    fn hello_requires_the_pinned_identity() {
        let mut buf = Vec::new();
        let mut scratch = [0; 4096];
        let sender = peer(1, 2);
        let mut receiver = peer(2, 1);
        sender.hello(&mut buf, "127.0.0.1:9993".parse().unwrap());
        assert!(receiver
            .decode(&mut buf, &mut scratch, &mut Recent::default())
            .is_some());
        receiver.id[6] ^= 1;
        assert!(receiver
            .decode(&mut buf, &mut scratch, &mut Recent::default())
            .is_none());
    }
}
