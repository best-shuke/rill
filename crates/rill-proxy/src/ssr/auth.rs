//! SSR record authentication. The first request uses the connection IV;
//! later records use independent monotonically increasing direction IDs.
use super::invalid;
use aes::cipher::{BlockEncrypt, KeyInit};
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use sha1::Digest;
use shadowsocks::crypto::v1::openssl_bytes_to_key;
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Origin,
    Sha1V4,
    AesMd5,
    AesSha1,
}
impl Mode {
    pub(super) fn aes(self) -> bool {
        matches!(self, Self::AesMd5 | Self::AesSha1)
    }
    fn mac(self, key: &[u8], data: &[u8]) -> [u8; 10] {
        let mut result = [0; 10];
        macro_rules! sign {
            ($hash:ty) => {{
                let mut h =
                    <Hmac<$hash> as Mac>::new_from_slice(key).expect("HMAC accepts all key sizes");
                h.update(data);
                result.copy_from_slice(&h.finalize().into_bytes()[..10]);
            }};
        }
        if self == Self::AesMd5 {
            sign!(md5::Md5);
        } else {
            sign!(sha1::Sha1);
        }
        result
    }
}
pub(super) struct Auth {
    pub mode: Mode,
    pub key: Vec<u8>,
    user: Vec<u8>,
    uid: [u8; 4],
}
impl Auth {
    pub fn new(mode: Mode, key: Vec<u8>, param: &str) -> io::Result<Self> {
        let (user, uid) = if param.is_empty() {
            (key.clone(), rand::random())
        } else {
            if !mode.aes() {
                return Err(invalid());
            }
            let (uid, secret) = param.split_once(':').ok_or_else(invalid)?;
            if secret.is_empty() {
                return Err(invalid());
            }
            let user = if mode == Mode::AesMd5 {
                md5::Md5::digest(secret.as_bytes()).to_vec()
            } else {
                sha1::Sha1::digest(secret.as_bytes()).to_vec()
            };
            (
                user,
                uid.parse::<u32>().map_err(|_| invalid())?.to_le_bytes(),
            )
        };
        Ok(Self {
            mode,
            key,
            user,
            uid,
        })
    }
    pub fn first(&self, iv: &[u8], dst: &[u8]) -> Vec<u8> {
        if self.mode == Mode::Origin {
            return dst.into();
        }
        let mut auth = [0; 16];
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        auth[..4].copy_from_slice(&time.to_le_bytes());
        auth[4..12].copy_from_slice(&rand::random::<[u8; 8]>());
        auth[11] = 0;
        let pad = rand::random::<u8>() as usize % 64;
        let random = rand::random::<[u8; 64]>();
        let mut data = Vec::with_capacity(100 + dst.len());
        let mac_key = [iv, &self.key].concat();
        if self.mode == Mode::Sha1V4 {
            let len = (29 + pad + dst.len()) as u16;
            data.extend_from_slice(&len.to_be_bytes());
            let mut crc = crc32fast::Hasher::new();
            crc.update(&data);
            crc.update(b"auth_sha1_v4");
            crc.update(&self.key);
            data.extend_from_slice(&crc.finalize().to_le_bytes());
            data.push((pad + 1) as u8);
            data.extend_from_slice(&random[..pad]);
            data.extend_from_slice(&auth[..12]);
            data.extend_from_slice(dst);
            data.extend_from_slice(&self.mode.mac(&mac_key, &data));
        } else {
            let len = (35 + pad + dst.len()) as u16;
            auth[12..14].copy_from_slice(&len.to_le_bytes());
            auth[14..].copy_from_slice(&(pad as u16).to_le_bytes());
            let mut material = STANDARD.encode(&self.user);
            material.push_str(if self.mode == Mode::AesMd5 {
                "auth_aes128_md5"
            } else {
                "auth_aes128_sha1"
            });
            let mut key = [0; 16];
            openssl_bytes_to_key(material.as_bytes(), &mut key);
            // Exactly one CBC block, zero IV.
            aes::Aes128::new((&key).into()).encrypt_block((&mut auth).into());
            data.push(rand::random());
            data.extend_from_slice(&self.mode.mac(&mac_key, &data)[..6]);
            data.extend_from_slice(&self.uid);
            data.extend_from_slice(&auth);
            data.extend_from_slice(&self.mode.mac(&mac_key, &data[7..])[..4]);
            data.extend_from_slice(&random[..pad]);
            data.extend_from_slice(dst);
            data.extend_from_slice(&self.mode.mac(&self.user, &data)[..4]);
        }
        data
    }
    fn tag(&self, seq: u32, data: &[u8], header: bool) -> [u8; 4] {
        if self.mode == Mode::Sha1V4 {
            return if header {
                crc32fast::hash(data)
            } else {
                adler2::adler32_slice(data)
            }
            .to_le_bytes();
        }
        let mut key = [0; 36];
        let n = self.user.len();
        key[..n].copy_from_slice(&self.user);
        key[n..n + 4].copy_from_slice(&seq.to_le_bytes());
        self.mode.mac(&key[..n + 4], data)[..4].try_into().unwrap()
    }
    pub fn frame(&self, seq: u32, plain: &[u8], out: &mut Vec<u8>) {
        if self.mode == Mode::Origin {
            out.extend_from_slice(plain);
            return;
        }
        let pad = if plain.len() > 1400 {
            0
        } else {
            rand::random::<u8>() % 16
        };
        let len = (9 + usize::from(pad) + plain.len()) as u16;
        let size = if self.mode.aes() {
            len.to_le_bytes()
        } else {
            len.to_be_bytes()
        };
        out.extend_from_slice(&size);
        out.extend_from_slice(&self.tag(seq, &size, true)[..2]);
        out.push(pad + 1);
        if pad > 0 {
            out.extend_from_slice(&rand::random::<[u8; 16]>()[..usize::from(pad)]);
        }
        out.extend_from_slice(plain);
        out.extend_from_slice(&self.tag(seq, out, false));
    }
    pub fn parse(&self, seq: u32, data: &[u8]) -> io::Result<Option<(usize, usize)>> {
        use subtle::ConstantTimeEq;
        if data.len() < 4 {
            return Ok(None);
        }
        let word = [data[0], data[1]];
        if !bool::from(self.tag(seq, &word, true)[..2].ct_eq(&data[2..4])) {
            return Err(invalid());
        }
        let len = usize::from(if self.mode.aes() {
            u16::from_le_bytes(word)
        } else {
            u16::from_be_bytes(word)
        });
        if !(9..8192).contains(&len) {
            return Err(invalid());
        }
        if data.len() < len {
            return Ok(None);
        }
        if !bool::from(
            self.tag(seq, &data[..len - 4], false)
                .ct_eq(&data[len - 4..len]),
        ) {
            return Err(invalid());
        }
        let padding = if data[4] == 255 {
            let word = [data[5], data[6]];
            let n = if self.mode.aes() {
                u16::from_le_bytes(word)
            } else {
                u16::from_be_bytes(word)
            };
            if n < 3 {
                return Err(invalid());
            }
            usize::from(n)
        } else {
            usize::from(data[4])
        };
        if padding == 0 || padding + 8 > len {
            return Err(invalid());
        }
        Ok(Some((padding + 4, len)))
    }
    pub fn packet(&self, data: &mut Vec<u8>) {
        if self.mode.aes() {
            data.extend_from_slice(&self.uid);
            data.extend_from_slice(&self.mode.mac(&self.user, data)[..4]);
        }
    }
    pub fn unpacket<'a>(&self, data: &'a [u8]) -> io::Result<&'a [u8]> {
        use subtle::ConstantTimeEq;
        if !self.mode.aes() {
            return Ok(data);
        }
        let n = data.len().checked_sub(4).ok_or_else(invalid)?;
        if !bool::from(self.mode.mac(&self.key, &data[..n])[..4].ct_eq(&data[n..])) {
            return Err(invalid());
        }
        Ok(&data[..n])
    }
}
