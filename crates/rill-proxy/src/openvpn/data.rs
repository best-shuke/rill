//! OpenVPN key method 2 and AES-GCM data channel.
use super::invalid;
use boring::{
    hash::MessageDigest,
    prf::tls1_prf,
    symm::{decrypt_aead, encrypt_aead, Cipher},
};
use rill_common::ReplayWindow;
use std::io;

fn prf<const N: usize>(secret: &[u8], seed: &[u8]) -> io::Result<[u8; N]> {
    // TLS 1.0 PRF is part of the OpenVPN key method, independent of
    // the negotiated control channel TLS version.
    let mut result = [0; N];
    let (left, right) = secret.split_at(secret.len() / 2);
    let mut other = [0; N];
    tls1_prf(MessageDigest::md5(), &mut result, left, b"", seed).map_err(io::Error::other)?;
    tls1_prf(MessageDigest::sha1(), &mut other, right, b"", seed).map_err(io::Error::other)?;
    for (dst, byte) in result.iter_mut().zip(other) {
        *dst ^= byte;
    }
    Ok(result)
}

pub(super) fn cipher(name: &str) -> io::Result<Cipher> {
    match name {
        "AES-128-GCM" => Ok(Cipher::aes_128_gcm()),
        "AES-192-GCM" => Ok(Cipher::aes_192_gcm()),
        "AES-256-GCM" => Ok(Cipher::aes_256_gcm()),
        _ => Err(invalid()),
    }
}
pub(super) struct Channel {
    keys: [u8; 256],
    cipher: Cipher,
    header: Vec<u8>,
    sent: u32,
    received: ReplayWindow,
}
impl Channel {
    pub fn new(
        client: &[u8; 112],
        server: &[u8; 64],
        local: &[u8; 8],
        remote: &[u8; 8],
        name: &str,
        peer: Option<u32>,
    ) -> io::Result<Self> {
        let master = prf::<48>(
            &client[..48],
            &[
                b"OpenVPN master secret".as_slice(),
                &client[48..80],
                &server[..32],
            ]
            .concat(),
        )?;
        let keys = prf::<256>(
            &master,
            &[
                b"OpenVPN key expansion".as_slice(),
                &client[80..],
                &server[32..],
                local,
                remote,
            ]
            .concat(),
        )?;
        let header = match peer {
            Some(id) if id < 1 << 24 => ((9u32 << 27) | id).to_be_bytes().to_vec(),
            Some(_) => return Err(invalid()),
            None => vec![6 << 3],
        };
        Ok(Self {
            keys,
            cipher: cipher(name)?,
            header,
            sent: 0,
            received: ReplayWindow::new(),
        })
    }
    pub fn seal(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        self.sent = self.sent.checked_add(1).ok_or_else(invalid)?;
        let mut iv = [0; 12];
        iv[..4].copy_from_slice(&self.sent.to_be_bytes());
        iv[4..].copy_from_slice(&self.keys[64..72]);
        let mut frame = Vec::with_capacity(plain.len() + 24);
        frame.extend_from_slice(&self.header);
        frame.extend_from_slice(&iv[..4]);
        let mut tag = [0; 16];
        let offset = usize::from(self.header.len() == 1);
        let data = encrypt_aead(
            self.cipher,
            &self.keys[..self.cipher.key_len()],
            Some(&iv),
            &frame[offset..],
            plain,
            &mut tag,
        )
        .map_err(io::Error::other)?;
        frame.extend(tag);
        frame.extend(data);
        Ok(frame)
    }
    pub fn open(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let n = self.header.len();
        if !packet.starts_with(&self.header) || packet.len() < n + 20 {
            return None;
        }
        let mut iv = [0; 12];
        iv[..4].copy_from_slice(&packet[n..n + 4]);
        iv[4..].copy_from_slice(&self.keys[192..200]);
        let id = u32::from_be_bytes(packet[n..n + 4].try_into().ok()?);
        let data = decrypt_aead(
            self.cipher,
            &self.keys[128..128 + self.cipher.key_len()],
            Some(&iv),
            &packet[usize::from(n == 1)..n + 4],
            &packet[n + 20..],
            &packet[n + 4..n + 20],
        )
        .ok()?;
        (id != 0 && self.received.check_and_set(u64::from(id))).then_some(data)
    }
}
