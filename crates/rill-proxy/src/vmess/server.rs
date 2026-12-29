//! VMess AEAD inbound. Only authenticated, chunked AEAD requests reach the router.
use super::{
    header::{self, Security},
    inline::VmessConn,
    kdf::{kdf12, kdf16},
};
use crate::aead::{Aead, TAG_LEN};
use aes::{
    cipher::{BlockDecrypt, KeyInit},
    Aes128,
};
use parking_lot::Mutex;
use rand::RngCore;
use rill_transport::Stream;
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use smol_str::SmolStr;
use std::{
    collections::{HashSet, VecDeque},
    io,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid VMess request")
}

const SKEW: u64 = 120;
const REPLAY_LIMIT: usize = 262_144;

#[derive(Default)]
struct Replay {
    ids: HashSet<[u8; 16]>,
    order: VecDeque<(Instant, [u8; 16])>,
}

impl Replay {
    // A future-dated ID can remain valid for two clock-skew windows.
    // Reject new sessions on saturation instead of evicting still-valid IDs.
    fn insert(&mut self, id: [u8; 16], now: Instant) -> io::Result<()> {
        while self
            .order
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at).as_secs() > 2 * SKEW)
        {
            let (_, old) = self.order.pop_front().unwrap();
            self.ids.remove(&old);
        }
        if self.ids.len() >= REPLAY_LIMIT || !self.ids.insert(id) {
            return Err(invalid());
        }
        self.order.push_back((now, id));
        Ok(())
    }
}

struct User {
    name: SmolStr,
    key: [u8; 16],
    auth: Aes128,
}

impl User {
    fn matches(&self, id: [u8; 16], now: u64) -> bool {
        let mut plain = aes::Block::from(id);
        self.auth.decrypt_block(&mut plain);
        let timestamp = u64::from_be_bytes(plain[..8].try_into().unwrap());
        now.abs_diff(timestamp) <= SKEW
            && crc32fast::hash(&plain[..12]).to_be_bytes() == plain[12..]
    }
}

pub struct Server {
    users: Vec<User>,
    replay: Mutex<Replay>,
}

pub struct Accepted {
    pub user: Option<SmolStr>,
    pub command: u8,
    /// Port, address type and address in VMess/VLESS wire order. Empty for mux.
    pub destination: Vec<u8>,
    /// TCP and XUDP expose a byte stream. For CommandUDP the caller reads
    /// into a full datagram buffer and writes one datagram per call.
    pub stream: Box<dyn Stream>,
}

impl Server {
    pub fn new(users: &[(String, [u8; 16])]) -> Self {
        let users = users
            .iter()
            .map(|(name, id)| {
                let key = header::cmd_key(id);
                let auth = Aes128::new(&kdf16(&key, &[b"AES Auth ID Encryption"]).into());
                User {
                    name: name.into(),
                    key,
                    auth,
                }
            })
            .collect();
        Self {
            users,
            replay: Mutex::default(),
        }
    }

    pub async fn accept(&self, mut stream: Box<dyn Stream>) -> io::Result<Accepted> {
        let mut prefix = [0u8; 42];
        stream.read_exact(&mut prefix).await?;
        let id: [u8; 16] = prefix[..16].try_into().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let user = self
            .users
            .iter()
            .find(|u| u.matches(id, now))
            .ok_or_else(invalid)?;
        let (length, nonce) = prefix[16..].split_at_mut(2 + TAG_LEN);
        let open = |key_label: &[u8], iv_label: &[u8], block: &mut [u8]| -> io::Result<()> {
            let key = kdf16(&user.key, &[key_label, &id, nonce]);
            let iv = kdf12(&user.key, &[iv_label, &id, nonce]);
            let (data, tag) = block.split_at_mut(block.len() - TAG_LEN);
            Aead::aes_128_gcm(&key)
                .open_detached(&iv, &id, data, tag)
                .map_err(|_| invalid())
        };
        open(
            b"VMess Header AEAD Key_Length",
            b"VMess Header AEAD Nonce_Length",
            length,
        )?;
        let len = usize::from(u16::from_be_bytes([length[0], length[1]]));
        // Fixed prefix, optional (port + type + domain length + domain), padding and FNV.
        if !(42..=38 + 2 + 1 + 1 + 255 + 15 + 4).contains(&len) {
            return Err(invalid());
        }
        let mut block = [0; 316 + TAG_LEN];
        stream.read_exact(&mut block[..len + TAG_LEN]).await?;
        open(
            b"VMess Header AEAD Key",
            b"VMess Header AEAD Nonce",
            &mut block[..len + TAG_LEN],
        )?;
        let data = &block[..len - 4];
        if header::fnv1a32(data).to_be_bytes() != block[len - 4..len]
            || data[0] != 1
            || data[36] != 0
        {
            return Err(invalid());
        }
        let options = data[34];
        if !matches!(options, 1 | 5 | 13) {
            return Err(invalid());
        }
        let security = match data[35] & 15 {
            3 => Security::Aes128Gcm,
            4 => Security::ChaCha20Poly1305,
            _ => return Err(invalid()),
        };
        let end = data.len() - usize::from(data[35] >> 4);
        let destination = data.get(38..end).ok_or_else(invalid)?;
        let command = data[37];
        match command {
            1 | 2 if !destination.is_empty() => (),
            3 if destination.is_empty() => (),
            _ => return Err(invalid()),
        }
        self.replay.lock().insert(id, Instant::now())?;
        let iv = data[1..17].try_into().unwrap();
        let key = data[17..33].try_into().unwrap();
        let (reply_key, reply_iv) = header::response_body_keys(&key, &iv);
        let response = response_header(&reply_key, &reply_iv, data[33])?;
        stream.write_all(&response).await?;
        stream.flush().await?;
        let codec = VmessConn::server(
            stream,
            security,
            (key, iv),
            (reply_key, reply_iv),
            options,
            command == 2,
        );
        Ok(Accepted {
            user: (!user.name.is_empty()).then(|| user.name.clone()),
            command,
            destination: destination.to_vec(),
            stream: Box::new(codec),
        })
    }
}

fn response_header(key: &[u8; 16], iv: &[u8; 16], v: u8) -> io::Result<[u8; 38]> {
    let mut response = [0; 38];
    response[1] = 4;
    response[18] = v;
    let (len, body) = response.split_at_mut(18);
    let seal = |key_label: &[u8], iv_label: &[u8], block: &mut [u8]| {
        let (data, tag) = block.split_at_mut(block.len() - TAG_LEN);
        Aead::aes_128_gcm(&kdf16(key, &[key_label]))
            .seal_detached(&kdf12(iv, &[iv_label]), &[], data, tag)
            .map_err(|_| invalid())
    };
    seal(b"AEAD Resp Header Len Key", b"AEAD Resp Header Len IV", len)?;
    seal(b"AEAD Resp Header Key", b"AEAD Resp Header IV", body)?;
    Ok(response)
}

// The optional padding size and masked length consume the same XOF in wire order.
pub(super) struct Masks {
    read: Shake128Reader,
    write: Shake128Reader,
    padded: bool,
    skip: usize,
}

impl Masks {
    pub(super) fn new(iv: &[u8; 16], reply_iv: &[u8; 16], options: u8) -> Option<Box<Self>> {
        let xof = |seed: &[u8]| {
            let mut h = Shake128::default();
            h.update(seed);
            h.finalize_xof()
        };
        (options & 4 != 0).then(|| {
            Box::new(Self {
                read: xof(iv),
                write: xof(reply_iv),
                padded: options & 8 != 0,
                skip: 0,
            })
        })
    }

    fn next(reader: &mut Shake128Reader, padded: bool) -> (usize, u16) {
        let mut word = || {
            let mut bytes = [0; 2];
            reader.read(&mut bytes);
            u16::from_be_bytes(bytes)
        };
        let padding = if padded { usize::from(word() % 64) } else { 0 };
        (padding, word())
    }

    pub(super) fn length(&mut self, wire: u16) -> io::Result<usize> {
        let (padding, mask) = Self::next(&mut self.read, self.padded);
        let n = usize::from(wire ^ mask);
        if n < padding {
            return Err(invalid());
        }
        self.skip = padding;
        Ok(n)
    }

    pub(super) fn strip(&self, frame: &mut Vec<u8>) {
        frame.truncate(frame.len() - self.skip);
    }

    pub(super) fn apply(&mut self, frame: &mut Vec<u8>) -> io::Result<()> {
        let (padding, mask) = Self::next(&mut self.write, self.padded);
        let n = u16::try_from(frame.len() - 2 + padding).map_err(|_| invalid())?;
        frame[..2].copy_from_slice(&(n ^ mask).to_be_bytes());
        if padding > 0 {
            let start = frame.len();
            frame.resize(start + padding, 0);
            rand::rng().fill_bytes(&mut frame[start..]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::body::BodyCipher;
    use super::*;
    use rill_common::Metadata;
    use tokio::io::{duplex, DuplexStream};

    fn fixture(security: Security, udp: bool) -> (Server, header::SealedHeader) {
        let id = [17; 16];
        let server = Server::new(&[("first".into(), [19; 16]), ("alice".into(), id)]);
        let meta = Metadata {
            host: "example.org".into(),
            dst_port: 443,
            ..Default::default()
        };
        let sealed =
            header::seal_request_header(&header::cmd_key(&id), security, &meta, udp).unwrap();
        (server, sealed)
    }

    async fn submit(server: &Server, bytes: &[u8]) -> io::Result<(Accepted, DuplexStream)> {
        let (mut client, transport) = duplex(128 * 1024);
        client.write_all(bytes).await?;
        client.shutdown().await?;
        let request = server.accept(Box::new(transport)).await?;
        Ok((request, client))
    }

    #[tokio::test]
    async fn header_rejects_corruption_truncation_and_replay() {
        let (server, request) = fixture(Security::Aes128Gcm, false);
        let mut bytes = request.bytes;
        for n in [0, 15, 16, 41, 42, bytes.len() - 1] {
            assert!(submit(&server, &bytes[..n]).await.is_err());
        }
        for pos in [0, 16, 34, 42, bytes.len() - 1] {
            bytes[pos] ^= 1;
            assert!(submit(&server, &bytes).await.is_err());
            bytes[pos] ^= 1;
        }
        let (accepted, mut client) = submit(&server, &bytes).await.unwrap();
        assert_eq!(accepted.user.as_deref(), Some("alice"));
        assert_eq!(accepted.command, 1);
        assert_eq!(accepted.destination, b"\x01\xbb\x02\x0bexample.org");
        let (key, iv) = header::response_body_keys(&request.req_key, &request.req_iv);
        header::read_aead_response_header(&mut client, &key, &iv, request.resp_v)
            .await
            .unwrap();
        assert!(submit(&server, &bytes).await.is_err());
        let (server, none) = fixture(Security::None, false);
        assert!(submit(&server, &none.bytes).await.is_err());
    }

    #[test]
    fn replay_window_covers_future_timestamps() {
        let (server, request) = fixture(Security::Aes128Gcm, true);
        let id = request.bytes[..16].try_into().unwrap();
        let user = &server.users[1];
        assert!(!user.matches(id, 0));
        assert!(!user.matches(id, u64::MAX));
        let mut replay = Replay::default();
        let now = Instant::now();
        replay.insert(id, now).unwrap();
        let later = |s| now + std::time::Duration::from_secs(s);
        assert!(replay.insert(id, later(240)).is_err());
        replay.insert(id, later(241)).unwrap();
    }

    #[tokio::test]
    async fn command_udp_preserves_large_back_to_back_records() {
        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305] {
            let (server, request) = fixture(security, true);
            let mut codec =
                BodyCipher::new(security, &request.req_key, &request.req_iv, request.resp_v);
            let mut bytes = request.bytes;
            let packet = vec![27; 20000];
            codec.write_record(&mut bytes, &packet).await.unwrap();
            codec.write_record(&mut bytes, b"tail").await.unwrap();
            let (mut accepted, mut client) = submit(&server, &bytes).await.unwrap();
            assert_eq!(accepted.command, 2);
            let mut buf = vec![0; 65535];
            let n = accepted.stream.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], packet);
            assert_eq!(accepted.stream.read(&mut buf).await.unwrap(), 4);
            assert_eq!(&buf[..4], b"tail");
            let (key, iv) = header::response_body_keys(&request.req_key, &request.req_iv);
            header::read_aead_response_header(&mut client, &key, &iv, request.resp_v)
                .await
                .unwrap();
            accepted.stream.write_all(&packet).await.unwrap();
            accepted.stream.flush().await.unwrap();
            assert_eq!(
                codec.read_record(&mut client).await.unwrap().unwrap(),
                packet
            );
        }
    }

    #[test]
    fn masked_lengths_and_padding_stay_synchronized() {
        for options in [5, 13] {
            let mut masks = Masks::new(&[4; 16], &[4; 16], options).unwrap();
            for n in [17, 18, 1400, 16384, 64, 201, 23, 1, 3333] {
                let mut frame = vec![0; n + 2];
                masks.apply(&mut frame).unwrap();
                let len = masks
                    .length(u16::from_be_bytes([frame[0], frame[1]]))
                    .unwrap();
                assert_eq!(len, frame.len() - 2);
                masks.strip(&mut frame);
                assert_eq!(frame.len(), n + 2);
            }
        }
    }
}
