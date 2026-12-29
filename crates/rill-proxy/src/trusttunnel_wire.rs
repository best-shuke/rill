//! Shared TrustTunnel UDP2 address representation.
use bytes::BufMut;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
pub fn put_address(buffer: &mut impl BufMut, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(ip) => {
            buffer.put_slice(&[0; 12]);
            buffer.put_slice(&ip.octets());
        }
        IpAddr::V6(ip) => buffer.put_slice(&ip.octets()),
    }
    buffer.put_u16(address.port());
}
// Caller passes an exact 18-byte address slice from the checked header.
pub fn address(bytes: &[u8; 18]) -> SocketAddr {
    // The public wire specification explicitly excludes IPv6 loopback
    // from the otherwise zero-padded IPv4 representation (§11.2).
    let ip = if bytes[..12] == [0; 12] && bytes[..16] != Ipv6Addr::LOCALHOST.octets() {
        IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
    } else {
        let mut octets = [0; 16];
        octets.copy_from_slice(&bytes[..16]);
        IpAddr::V6(Ipv6Addr::from(octets))
    };
    SocketAddr::new(ip, u16::from_be_bytes([bytes[16], bytes[17]]))
}
