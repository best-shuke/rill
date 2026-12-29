use crate::sniffer::SnifferRuntime;
use rill_common::{AuthConfig, ConnType, Metadata, Network};
use rill_tunnel::{route_inbound_tcp_with_socket, Tunnel};
use smol_str::SmolStr;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

const SOCKS5_VERSION: u8 = 0x05;
const NO_AUTH: u8 = 0x00;
const USER_PASS_AUTH: u8 = 0x02;
const NO_ACCEPTABLE_METHODS: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REP_SUCCESS: u8 = 0x00;

pub async fn handle_socks5(
    tunnel: &Tunnel,
    mut stream: TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
) {
    match Box::pin(handle_socks5_inner(&mut stream, src_addr, auth)).await {
        Ok(PostHandshake::Connect {
            host,
            dst_ip,
            dst_port,
            in_user,
        }) => {
            let mut metadata = Metadata {
                network: Network::Tcp,
                conn_type: ConnType::Socks5,
                src_ip: Some(src_addr.ip()),
                src_port: src_addr.port(),
                dst_ip,
                dst_port,
                host,
                in_name: in_name.into(),
                in_port,
                in_user: in_user.as_deref().map(Into::into),
                ..Default::default()
            };
            drop(in_user);
            if let Some(rt) = sniffer {
                Box::pin(rt.sniff(&stream, &mut metadata)).await;
            }
            debug!("SOCKS5 CONNECT to {}", metadata.remote_address());
            route_inbound_tcp_with_socket(tunnel.inner(), &mut stream, metadata, &[], |s| Some(s))
                .await;
        }
        Ok(PostHandshake::UdpAssociate {
            requested_ip,
            requested_port,
            in_user,
        }) => {
            // The handshake (auth + request) is consumed; the control conn is
            // now ours for the association's lifetime.
            if let Err(e) = crate::socks5_udp::handle_udp_associate(
                tunnel,
                stream,
                src_addr,
                requested_ip,
                requested_port,
                &Metadata {
                    in_name: in_name.into(),
                    in_port,
                    in_user: in_user.as_deref().map(Into::into),
                    ..Default::default()
                },
            )
            .await
            {
                debug!("SOCKS5 UDP ASSOCIATE error from {}: {}", src_addr, e);
            }
        }
        Err(e) => debug!("SOCKS5 error from {}: {}", src_addr, e),
    }
}

/// Outcome of the SOCKS5 handshake: CONNECT can enter the relay, or the client
/// requested UDP ASSOCIATE and the (owned) control connection must be handed to
/// the UDP relay.
enum PostHandshake {
    Connect {
        host: SmolStr,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        in_user: Option<String>,
    },
    UdpAssociate {
        requested_ip: Option<IpAddr>,
        requested_port: u16,
        in_user: Option<String>,
    },
}

async fn handle_socks5_inner(
    stream: &mut TcpStream,
    src_addr: SocketAddr,
    auth: Option<&AuthConfig>,
) -> Result<PostHandshake, Box<dyn std::error::Error + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + crate::DEFAULT_HANDSHAKE_TIMEOUT;
    // 1. Version/method negotiation
    // A legal greeting includes at least one method. Grab it with the
    // header in the common case, but reject a two-byte zero-method
    // greeting immediately. Never consume the next protocol message.
    let mut greeting = [0u8; 257];
    let n = tokio::time::timeout_at(deadline, stream.read(&mut greeting[..3]))
        .await
        .map_err(|_| "SOCKS5 handshake timed out")??;
    if n < 2 {
        read_exact_before(stream, &mut greeting[n..2], deadline).await?;
    }
    if greeting[0] != SOCKS5_VERSION {
        return Err("invalid SOCKS version".into());
    }
    let end = 2 + usize::from(greeting[1]);
    let received = n.max(2);
    if received < end {
        read_exact_before(stream, &mut greeting[received..end], deadline).await?;
    }
    let methods = &greeting[2..end];

    let in_user: Option<String> = if let Some(auth) = auth
        .filter(|a| !a.credentials.is_empty())
        .filter(|a| !a.should_skip(&src_addr.ip()))
    {
        if !methods.contains(&USER_PASS_AUTH) {
            stream
                .write_all(&[SOCKS5_VERSION, NO_ACCEPTABLE_METHODS])
                .await?;
            return Err("client does not support username/password auth".into());
        }
        stream.write_all(&[SOCKS5_VERSION, USER_PASS_AUTH]).await?;

        // RFC 1929 sub-negotiation: [0x01, ulen, user..., plen, pass...]
        let mut sub_ver = [0u8; 1];
        read_exact_before(stream, &mut sub_ver, deadline).await?;
        if sub_ver[0] != 0x01 {
            return Err("invalid auth sub-negotiation version".into());
        }
        // Borrow username/password from stack buffers; the username is only
        // copied to the heap after a successful verify (audit #182 — the
        // failure/empty path previously allocated two Strings regardless).
        let mut ulen = [0u8; 1];
        read_exact_before(stream, &mut ulen, deadline).await?;
        let mut user_buf = [0u8; 255];
        read_exact_before(stream, &mut user_buf[..ulen[0] as usize], deadline).await?;
        let mut plen = [0u8; 1];
        read_exact_before(stream, &mut plen, deadline).await?;
        let mut pass_buf = [0u8; 255];
        read_exact_before(stream, &mut pass_buf[..plen[0] as usize], deadline).await?;
        let Ok(username) = std::str::from_utf8(&user_buf[..ulen[0] as usize]) else {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("invalid SOCKS5 username encoding".into());
        };
        let Ok(password) = std::str::from_utf8(&pass_buf[..plen[0] as usize]) else {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("invalid SOCKS5 password encoding".into());
        };

        if !auth.credentials.verify(username, password) {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err(format!("SOCKS5 auth failed for user {username:?}").into());
        }
        stream.write_all(&[0x01, 0x00]).await?;
        Some(username.to_string())
    } else {
        if !methods.contains(&NO_AUTH) {
            stream
                .write_all(&[SOCKS5_VERSION, NO_ACCEPTABLE_METHODS])
                .await?;
            return Err("client does not support no-auth SOCKS5".into());
        }
        stream.write_all(&[SOCKS5_VERSION, NO_AUTH]).await?;
        None
    };

    // 2. Request
    let mut req = [0u8; 4];
    read_exact_before(stream, &mut req, deadline).await?;
    if req[0] != SOCKS5_VERSION {
        return Err("invalid SOCKS version in request".into());
    }

    let cmd = req[1];
    let atyp = req[3];

    // Parse address (for UDP ASSOCIATE this is the client's advertised source).
    let (host, dst_ip, dst_port) = parse_socks5_address(stream, atyp, deadline).await?;

    if cmd == CMD_UDP_ASSOCIATE {
        // Hand the control connection to the UDP relay; it writes its own reply.
        return Ok(PostHandshake::UdpAssociate {
            requested_ip: dst_ip,
            requested_port: dst_port,
            in_user,
        });
    }

    if cmd != CMD_CONNECT {
        // Send command not supported
        let reply = [SOCKS5_VERSION, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        stream.write_all(&reply).await?;
        return Err(format!("unsupported SOCKS5 command: {cmd}").into());
    }

    // 3. Send success reply
    let reply = [
        SOCKS5_VERSION,
        REP_SUCCESS,
        0x00,
        ATYP_IPV4,
        0,
        0,
        0,
        0, // Bind addr
        0,
        0, // Bind port
    ];
    stream.write_all(&reply).await?;

    Ok(PostHandshake::Connect {
        host,
        dst_ip,
        dst_port,
        in_user,
    })
}

async fn parse_socks5_address(
    stream: &mut TcpStream,
    atyp: u8,
    deadline: tokio::time::Instant,
) -> Result<(SmolStr, Option<IpAddr>, u16), Box<dyn std::error::Error + Send + Sync>> {
    // Read the address and port together. Bounded reads preserve any
    // pipelined application data for the sniffer and relay.
    let len = match atyp {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => {
            let mut size = [0; 1];
            read_exact_before(stream, &mut size, deadline).await?;
            usize::from(size[0])
        }
        _ => return Err(format!("unsupported address type: {atyp}").into()),
    };
    let mut body = [0; 257];
    read_exact_before(stream, &mut body[..len + 2], deadline).await?;
    let port = u16::from_be_bytes([body[len], body[len + 1]]);
    let addr = &body[..len];
    let ip = match atyp {
        ATYP_IPV4 => IpAddr::from(<[u8; 4]>::try_from(addr)?),
        ATYP_IPV6 => IpAddr::from(<[u8; 16]>::try_from(addr)?),
        _ => {
            let host = std::str::from_utf8(addr).map_err(|_| "invalid domain name encoding")?;
            return Ok((Metadata::lower_host(host), None, port));
        }
    };
    Ok((SmolStr::default(), Some(ip), port))
}

async fn read_exact_before(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tokio::time::timeout_at(deadline, stream.read_exact(buf))
        .await
        .map_err(|_| "SOCKS5 handshake timed out")??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn coalesced_greeting_and_connect_preserve_pipelined_payload() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (atyp, addr, expected) in [
            (ATYP_IPV4, &[1u8, 2, 3, 4][..], "1.2.3.4"),
            (ATYP_DOMAIN, b"\x03AbC", "abc"),
            (ATYP_IPV6, &[0; 16], "::"),
        ] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut incoming, peer) = listener.accept().await.unwrap();
            let mut req = vec![5, 2, 2, 0, 5, 1, 0, atyp];
            req.extend_from_slice(addr);
            req.extend_from_slice(&[1, 187, 42]);
            client.write_all(&req).await.unwrap();
            client.shutdown().await.unwrap();
            let PostHandshake::Connect {
                host,
                dst_ip,
                dst_port,
                ..
            } = handle_socks5_inner(&mut incoming, peer, None)
                .await
                .unwrap()
            else {
                panic!("expected CONNECT");
            };
            assert_eq!(
                dst_ip.map_or_else(|| host.to_string(), |ip| ip.to_string()),
                expected
            );
            assert_eq!(dst_port, 443);
            assert_eq!(incoming.read_u8().await.unwrap(), 42);
        }
    }
}
