//! Server side of the shared Snell v3/v4/v6 record codecs. v5 uses v4 records.
use super::*;
use rill_proxy::snell::protocol::{
    Snell, COMMAND_CONNECT, COMMAND_UDP, COMMAND_UDP_FORWARD, HEADER_VERSION, RESPONSE_PONG,
    RESPONSE_TUNNEL,
};
use rill_proxy::snell::v6::{SnellV6Mode, V6Codec};
use std::collections::{HashSet, VecDeque};
use tokio::sync::mpsc;

pub(super) struct Settings {
    key: Arc<[u8]>,
    v3: bool,
    v6: Option<V6Codec>,
    udp: bool,
    salts: parking_lot::Mutex<Salts>,
}

#[derive(Default)]
struct Salts {
    set: HashSet<[u8; 16]>,
    order: VecDeque<[u8; 16]>,
}

impl Salts {
    // Record only authenticated requests. Failed handshakes must never evict
    // legitimate salts from the replay window.
    fn remember(&mut self, salt: [u8; 16]) -> io::Result<()> {
        if !self.set.insert(salt) {
            return Err(invalid());
        }
        self.order.push_back(salt);
        if self.order.len() > 4096 {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        Ok(())
    }
}

impl Settings {
    pub(super) fn new(key: &str, version: u8, udp: bool, unshaped: bool) -> Self {
        Self {
            key: Arc::from(key.as_bytes()),
            v3: version == 3,
            v6: (version == 6).then(|| {
                V6Codec::new(
                    if unshaped {
                        SnellV6Mode::Unshaped
                    } else {
                        SnellV6Mode::Default
                    },
                    key.as_bytes(),
                )
            }),
            udp,
            salts: Default::default(),
        }
    }

    pub(super) async fn accept(
        &self,
        listener: &Listener,
        mut stream: TcpStream,
        peer: SocketAddr,
    ) -> io::Result<()> {
        let request = async {
            let mut opening = smallvec::SmallVec::<[u8; 128]>::new();
            opening.resize(self.v6.as_ref().map_or(16, V6Codec::opening_len), 0);
            stream.read_exact(&mut opening).await?;
            let salt = if let Some(codec) = &self.v6 {
                codec.opening_salt(&opening).ok_or_else(invalid)?
            } else {
                opening.as_slice().try_into().map_err(|_| invalid())?
            };
            // Hand the salt back to the authenticated record reader.
            let (r, w) = stream.split();
            let wire = tokio::io::join(std::io::Cursor::new(opening).chain(r), w);
            let key = Arc::clone(&self.key);
            let mut io = if let Some(codec) = &self.v6 {
                Snell::new_v6(wire, key, codec.clone())
            } else if self.v3 {
                Snell::new_v3(wire, key)
            } else {
                Snell::new(wire, key)
            }
            .into_server();
            if io.read_u8().await? != HEADER_VERSION {
                return Err(invalid());
            }
            self.salts.lock().remember(salt)?;
            let cmd = io.read_u8().await?;
            if cmd == 0 {
                io.write_u8(RESPONSE_PONG).await?;
                return Ok(None);
            }
            let id_len = io.read_u8().await? as usize;
            if id_len > 0 {
                if self.v6.is_none() {
                    return Err(invalid());
                }
                // Client ID is supplied by the peer, not an authenticated
                // username. Never allow it to satisfy an IN-USER rule.
                io.read_exact(&mut [0; 255][..id_len]).await?;
            }
            let addr = match cmd {
                COMMAND_CONNECT => {
                    let len = io.read_u8().await? as usize;
                    let mut bytes = [0; 255];
                    io.read_exact(&mut bytes[..len]).await?;
                    Some(host_target(&bytes[..len], io.read_u16().await?)?)
                }
                COMMAND_UDP if self.udp => None,
                _ => return Err(invalid()),
            };
            io.write_u8(RESPONSE_TUNNEL).await?;
            Ok(Some((io, addr)))
        };
        let Some((mut io, dest)) = timeout(DEFAULT_HANDSHAKE_TIMEOUT, request).await?? else {
            return Ok(());
        };
        let mut meta = listener.metadata(peer);
        if let Some(target) = dest {
            target.apply(&mut meta);
            meta.network = Network::Tcp;
            rill_tunnel::route_inbound_tcp(&listener.inner, &mut io, meta, &[]).await;
        } else {
            meta.network = Network::Udp;
            let (tx, mut rx) = mpsc::channel(16);
            let sink = udp::Sink::Stream(tx);
            let mut table = udp::Table::default();
            let mut input = vec![0; io.max_packet_frame_len()];
            let mut output = Vec::new();
            loop {
                // The codec owns partial record state across cancelled reads.
                tokio::select! {
                    res=io.read(&mut input)=>{
                        let n=res?;
                        if n==0 {break;}
                        let (target,data)=decode(&input[..n])?;
                        table.dispatch(listener,peer,target,&meta,&sink,data.to_vec());
                    }
                    Some((addr,data))=rx.recv()=>{
                        output.clear();
                        match addr.ip(){
                            IpAddr::V4(ip)=>{output.push(4);output.extend_from_slice(&ip.octets());}
                            IpAddr::V6(ip)=>{output.push(6);output.extend_from_slice(&ip.octets());}
                        }
                        output.extend_from_slice(&addr.port().to_be_bytes());
                        if output.len()+data.len()>input.len(){continue;}
                        output.extend_from_slice(&data);
                        timeout(listener.idle,io.write_packet_frame(&output)).await??;
                    }
                    ()=tokio::time::sleep(listener.idle)=>break,
                }
            }
        }
        Ok(())
    }
}

fn host_target(host: &[u8], port: u16) -> io::Result<Target> {
    let host = std::str::from_utf8(host).map_err(|_| invalid())?;
    if port == 0
        || host.is_empty()
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
        || (host.contains([':', '/', '[', ']', '@'])
            && rill_common::metadata_ip_literal(host).is_none())
    {
        return Err(invalid());
    }
    Ok(Target::new(host, port))
}

fn decode(frame: &[u8]) -> io::Result<(Target, &[u8])> {
    let [COMMAND_UDP_FORWARD, len, tail @ ..] = frame else {
        return Err(invalid());
    };
    let (ip, n) = match (*len, tail) {
        (0, [4, ..]) => (
            Some(IpAddr::from(
                <[u8; 4]>::try_from(tail.get(1..5).ok_or_else(invalid)?).map_err(|_| invalid())?,
            )),
            5,
        ),
        (0, [6, ..]) => (
            Some(IpAddr::from(
                <[u8; 16]>::try_from(tail.get(1..17).ok_or_else(invalid)?)
                    .map_err(|_| invalid())?,
            )),
            17,
        ),
        (0, _) => return Err(invalid()),
        (len, _) => (None, len as usize),
    };
    let [a, b, data @ ..] = tail.get(n..).ok_or_else(invalid)? else {
        return Err(invalid());
    };
    let port = u16::from_be_bytes([*a, *b]);
    if port == 0 {
        return Err(invalid());
    }
    let target = if let Some(ip) = ip {
        Target {
            ip: Some(ip),
            port,
            host: SmolStr::default(),
        }
    } else {
        host_target(&tail[..n], port)?
    };
    Ok((target, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_salts_cannot_be_reused() {
        let mut salts = Salts::default();
        salts.remember([11; 16]).unwrap();
        assert!(salts.remember([11; 16]).is_err());
    }
    #[test]
    fn domains_and_literal_addresses_preserve_payload() {
        for packet in [
            &[1, 0, 4, 127, 0, 0, 1, 1, 187, 42][..],
            &[1, 3, b'f', b'o', b'o', 1, 187, 42],
        ] {
            for end in 0..packet.len() - 1 {
                assert!(decode(&packet[..end]).is_err());
            }
            let (dest, data) = decode(packet).unwrap();
            assert_eq!(dest.port, 443);
            assert_eq!(data, [42]);
        }
    }
}
