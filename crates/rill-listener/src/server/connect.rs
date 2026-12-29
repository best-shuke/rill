//! HTTP/2 CONNECT. Each stream authenticates and resolves independently.
use super::*;
use http::{Request, Response, StatusCode};
use rill_proxy::naive::{padding_header, Padded};
use rill_transport::h2_common::{H2Stream, RecvState};

impl Listener {
    pub(super) async fn connect_h2<S: AsyncRead + AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream: S,
        peer: SocketAddr,
    ) -> io::Result<()> {
        let Handler::Connect { users, trust } = &self.handler else {
            return Err(invalid());
        };
        let handshake = h2::server::Builder::new()
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(16 * 1024 * 1024)
            .max_header_list_size(16 * 1024)
            .max_concurrent_streams(128)
            .handshake(stream);
        let mut connection = timeout(DEFAULT_HANDSHAKE_TIMEOUT, handshake)
            .await?
            .map_err(io::Error::other)?;
        // Idle unauthenticated clients cannot occupy a slot indefinitely.
        use tokio::time::{timeout_at, Instant};
        let deadline = Instant::now() + DEFAULT_HANDSHAKE_TIMEOUT;
        let mut authenticated = false;
        loop {
            let next = if authenticated {
                connection.accept().await
            } else {
                timeout_at(deadline, connection.accept()).await?
            };
            let Some(next) = next else {
                break;
            };
            let (req, mut respond) = next.map_err(io::Error::other)?;
            let (target, name, padded) = match validate(&req, users, *trust) {
                Ok(v) => v,
                Err(status) => {
                    let mut reject = Response::builder().status(status);
                    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                        reject = reject.header(
                            "proxy-authenticate",
                            if *trust {
                                r#"Basic realm="TrustTunnel""#
                            } else {
                                r#"Basic realm="Naive""#
                            },
                        );
                    }
                    let _ = respond.send_response(reject.body(()).map_err(io::Error::other)?, true);
                    continue;
                }
            };
            authenticated = true;
            if matches!(target, Destination::Check) {
                let _ = respond.send_response(Response::new(()), true);
                continue;
            }
            let permit = if let Some(sem) = &self.stream_limit {
                let Ok(p) = Arc::clone(sem).try_acquire_owned() else {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                };
                Some(p)
            } else {
                None
            };
            let mut response = Response::builder().status(StatusCode::OK);
            if !*trust && req.headers().contains_key("padding-type-request") {
                response = response.header("padding-type-reply", if padded { "1" } else { "0" });
            }
            if padded {
                response = response.header("padding", padding_header());
            }
            let Ok(send) =
                respond.send_response(response.body(()).map_err(io::Error::other)?, false)
            else {
                continue;
            };
            let mut meta = self.metadata(peer);
            meta.network = Network::Tcp;
            meta.in_user = Some(name);

            let listener = Arc::clone(self);
            let io = H2Stream::new(send, RecvState::ready(req.into_body()));
            tokio::spawn(async move {
                let _permit = permit;
                match target {
                    Destination::Check => unreachable!(),
                    Destination::Udp => {
                        meta.network = Network::Udp;
                        let _ = udp::trusttunnel(&listener, io, meta).await;
                    }
                    Destination::Tcp(target) => {
                        target.apply(&mut meta);
                        if meta.conn_type == ConnType::TrustTunnel {
                            let mut io = io;
                            rill_tunnel::route_inbound_tcp(&listener.inner, &mut io, meta, &[])
                                .await;
                        } else {
                            listener.route_stream(Padded::new(io, padded), meta).await;
                        }
                    }
                }
            });
        }
        Ok(())
    }
}

enum Destination {
    Check,
    Udp,
    Tcp(Target),
}

fn validate<T>(
    request: &Request<T>,
    users: &[(SmolStr, String)],
    trust: bool,
) -> Result<(Destination, SmolStr, bool), StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    let auth = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
    let headers = request.headers();
    if request.method() != http::Method::CONNECT
        || request.uri().scheme().is_some()
        || request.uri().path_and_query().is_some()
        || headers.contains_key("content-length")
    {
        return Err(bad);
    }
    let mut values = headers.get_all("proxy-authorization").iter();
    let credentials = values.next().ok_or(auth)?.as_bytes();
    if values.next().is_some() {
        return Err(auth);
    }
    let (user, _) = users
        .iter()
        .find(|(_, v)| bool::from(v.as_bytes().ct_eq(credentials)))
        .ok_or(auth)?;
    let addr = request.uri().authority().ok_or(bad)?;
    if trust {
        match addr.as_str() {
            "_check" => return Ok((Destination::Check, user.clone(), false)),
            "_udp2" => return Ok((Destination::Udp, user.clone(), false)),
            other if other.starts_with('_') => return Err(bad),
            _ => (),
        }
    }
    let port = addr.port_u16().ok_or(bad)?;
    if port == 0 && (trust || !is_uot(addr.host())) {
        return Err(bad);
    }
    let host = addr.host();
    if host.is_empty()
        || host.len() > 255
        || addr.as_str().contains('@')
        || (host.contains(['[', ']', ':']) && rill_common::metadata_ip_literal(host).is_none())
    {
        return Err(bad);
    }
    let padded = if trust {
        false
    } else if let Some(header) = headers.get("padding-type-request") {
        match header
            .to_str()
            .map_err(|_| bad)?
            .split(',')
            .next()
            .map(str::trim)
        {
            Some("1") => true,
            Some("0") => false,
            _ => return Err(bad),
        }
    } else {
        headers.contains_key("padding")
    };
    Ok((
        Destination::Tcp(Target::new(host, port)),
        user.clone(),
        padded,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_every_connect_and_restricts_port_zero_to_uot() {
        let users = [("alice".into(), "Basic YWxpY2U6cHc=".into())];
        let request = |addr: &str| {
            Request::builder()
                .method("CONNECT")
                .uri(addr)
                .header("padding-type-request", "1, 0")
                .header("proxy-authorization", "Basic YWxpY2U6cHc=")
                .body(())
                .unwrap()
        };
        let mut req = request("[::1]:443");
        let (target, user, padding) = validate(&req, &users, false).unwrap();
        assert_eq!(user, "alice");
        let Destination::Tcp(target) = target else {
            panic!()
        };
        assert!(matches!(
            validate(&request("_check"), &users, true),
            Ok((Destination::Check, _, false))
        ));
        assert!(matches!(
            validate(&request("_udp2"), &users, true),
            Ok((Destination::Udp, _, false))
        ));
        assert!(validate(&request("_udp2"), &users, false).is_err());
        assert!(validate(&request("_icmp"), &users, true).is_err());
        assert!(validate(&request("sp.v2.udp-over-tcp.arpa:0"), &users, true).is_err());
        assert_eq!(target.ip, Some("::1".parse().unwrap()));
        assert!(padding);
        req.headers_mut()
            .append("proxy-authorization", "Basic YmFk".parse().unwrap());
        assert_eq!(
            validate(&req, &users, false).err(),
            Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        );
        req.headers_mut().remove("proxy-authorization");
        assert!(validate(&req, &users, false).is_err());
        assert!(validate(&request("localhost:0"), &users, false).is_err());
        assert!(validate(&request("sp.v2.udp-over-tcp.arpa:0"), &users, false).is_ok());
        assert!(validate(&request("sp.v2.udp-over-tcp.arpa.invalid:0"), &users, false).is_err());
    }
}
