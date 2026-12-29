//! Only an explicitly configured local planet is a trust anchor. No updates
//! or identities from unauthenticated network packets enter the peer table.
use super::{invalid, Peer};
use salsa20::{
    cipher::{KeyIvInit, StreamCipher},
    Salsa20,
};
use sha2::{Digest, Sha512};
use std::{
    io,
    net::{IpAddr, SocketAddr},
};
use x25519_dalek::{PublicKey, StaticSecret};

pub(super) type Identity = [u8; 71];

pub(super) fn parse(value: &str) -> io::Result<(Identity, StaticSecret)> {
    let mut parts = value.trim().split(':');
    let mut id = [0; 71];
    let mut secret = [0; 64];
    hex::decode_to_slice(parts.next().ok_or_else(invalid)?, &mut id[..5]).map_err(|_| invalid())?;
    if parts.next() != Some("0") {
        return Err(invalid());
    }
    hex::decode_to_slice(parts.next().ok_or_else(invalid)?, &mut id[6..70])
        .map_err(|_| invalid())?;
    hex::decode_to_slice(parts.next().ok_or_else(invalid)?, &mut secret).map_err(|_| invalid())?;
    let key = StaticSecret::from(<[u8; 32]>::try_from(&secret[..32]).unwrap());
    let signing = ed25519_dalek::SigningKey::from_bytes(secret[32..].try_into().unwrap());
    if parts.next().is_some()
        || PublicKey::from(&key).as_bytes() != &id[6..38]
        || signing.verifying_key().as_bytes() != &id[38..70]
    {
        return Err(invalid());
    }
    Ok((id, key))
}

// ZeroTier identities bind their 40-bit address to both public keys via
// the protocol's memory-hard digest. Run only at initialisation off-runtime.
fn verify(id: &Identity) -> io::Result<()> {
    if id[0] == 255 || id[..5] == [0; 5] || id[5] != 0 || id[70] != 0 {
        return Err(invalid());
    }
    let mut digest = Sha512::digest(&id[6..70]);
    let mut cipher = Salsa20::new((&digest[..32]).into(), (&digest[32..40]).into());
    let mut mem = vec![0u8; 2 * 1024 * 1024];
    let mut block = [0; 64];
    for dst in mem.as_chunks_mut::<64>().0 {
        cipher.apply_keystream(&mut block);
        dst.copy_from_slice(&block);
    }
    for i in (0..mem.len()).step_by(16) {
        let index = |pos| u64::from_be_bytes(mem[pos..pos + 8].try_into().unwrap()) as usize;
        let a = (index(i) & 7) * 8;
        let b = (index(i + 8) % (mem.len() / 8)) * 8;
        digest[a..a + 8].swap_with_slice(&mut mem[b..b + 8]);
        cipher.apply_keystream(&mut digest);
    }
    if digest[0] >= 17 || digest[59..] != id[..5] {
        return Err(invalid());
    }
    Ok(())
}
fn take<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
    let (head, rest) = input.split_first_chunk::<N>().ok_or_else(invalid)?;
    *input = rest;
    Ok(*head)
}
pub(super) fn planet(
    mut input: &[u8],
    local: &Identity,
    key: &StaticSecret,
    network: u64,
) -> io::Result<Vec<Peer>> {
    if take::<1>(&mut input)? != [1] {
        return Err(invalid());
    }
    let world = take::<16>(&mut input)?;
    take::<160>(&mut input)?;
    let [count] = take(&mut input)?;
    if world[..8] == [0; 8] || !(1..=4).contains(&count) {
        return Err(invalid());
    }
    let mut peers = Vec::<Peer>::new();
    for _ in 0..count {
        let id = take::<71>(&mut input)?;
        let ips = super::addresses(network, &id);
        let primary = usize::from(network == super::SIXPLANE);
        if ips[primary] == super::addresses(network, local)[primary]
            || peers.iter().any(|p| p.ips[primary] == ips[primary])
        {
            return Err(invalid());
        }
        let [n] = take(&mut input)?;
        if !(1..=32).contains(&n) {
            return Err(invalid());
        }
        let mut endpoints = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let ip = match take::<1>(&mut input)? {
                [4] => IpAddr::from(take::<4>(&mut input)?),
                [6] => IpAddr::from(take::<16>(&mut input)?),
                _ => return Err(invalid()),
            };
            let port = u16::from_be_bytes(take(&mut input)?);
            if ip.is_unspecified() || ip.is_multicast() || port == 0 {
                return Err(invalid());
            }
            endpoints.push(SocketAddr::new(ip, port));
        }
        let shared =
            key.diffie_hellman(&PublicKey::from(<[u8; 32]>::try_from(&id[6..38]).unwrap()));
        if !shared.was_contributory() {
            return Err(invalid());
        }
        let session_key = Sha512::digest(shared.as_bytes())[..32].try_into().unwrap();
        peers.push(Peer {
            id,
            world,
            ips,
            endpoints,
            session_key,
            local: *local,
            network,
        });
    }
    if !input.is_empty() {
        return Err(invalid());
    }
    Ok(peers)
}
pub(super) fn validate(local: &Identity, peers: &[std::sync::Arc<Peer>]) -> io::Result<()> {
    verify(local)?;
    for peer in peers {
        verify(&peer.id)?;
    }
    Ok(())
}
