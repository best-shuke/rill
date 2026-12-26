use super::*;
use rill_common::{
    AdapterType, DelayHistory, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result as ProxyResult,
};
use rill_transport::tls::TlsConfig;
use std::sync::Mutex;
use tokio::net::TcpListener;

#[derive(Default)]
struct RecordingProxy {
    seen: Mutex<Vec<Metadata>>,
    health: ProxyHealth,
}

#[async_trait::async_trait]
impl ProxyAdapter for RecordingProxy {
    fn name(&self) -> &str {
        "dns-proxy"
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Direct
    }
    fn addr(&self) -> &str {
        ""
    }
    fn support_udp(&self) -> bool {
        false
    }
    async fn dial_tcp(&self, metadata: &Metadata) -> ProxyResult<Box<dyn ProxyConn>> {
        self.seen.lock().unwrap().push(metadata.clone());
        Ok(Box::new(
            TcpStream::connect(SocketAddr::new(metadata.dst_ip.unwrap(), metadata.dst_port))
                .await?,
        ))
    }
    async fn dial_udp(&self, _: &Metadata) -> ProxyResult<Box<dyn ProxyPacketConn>> {
        unreachable!("encrypted DNS uses TCP")
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}
impl Proxy for RecordingProxy {
    fn alive(&self) -> bool {
        true
    }
    fn alive_for_url(&self, _: &str) -> bool {
        true
    }
    fn last_delay(&self) -> u16 {
        0
    }
    fn last_delay_for_url(&self, _: &str) -> u16 {
        0
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }
}

async fn tls_server(http: bool) -> (SocketAddr, Vec<u8>) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let Ok(mut socket) = acceptor.accept(socket).await else {
            return;
        };
        if http {
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                header.push(socket.read_u8().await.unwrap());
            }
            let header = String::from_utf8(header).unwrap();
            assert!(header.starts_with("POST /dns-query HTTP/1.1\r\n"));
            assert!(header.contains(&format!("Host: origin.test:{}\r\n", address.port())));
            let length: usize = header
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            let mut query = vec![0; length];
            socket.read_exact(&mut query).await.unwrap();
            assert_eq!(query, b"dns-query");
            socket.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ndns\r\n7\r\n-answer\r\n0\r\n\r\n").await.unwrap();
        } else {
            assert_eq!(read_lp(&mut socket).await.unwrap(), b"dns-query");
            write_lp(&mut socket, b"dns-answer").await.unwrap();
        }
        socket.shutdown().await.unwrap();
    });
    (address, certificate.to_vec())
}

#[tokio::test]
async fn doh_and_dot_use_proxy_with_verified_tls_and_separate_origin_name() {
    for http in [false, true] {
        let (address, root) = tls_server(http).await;
        let proxy = Arc::new(RecordingProxy::default());
        let routed: DnsProxy = Arc::clone(&proxy) as Arc<dyn Proxy>;
        let tls = TlsLayer::new(&TlsConfig {
            additional_roots: vec![root],
            ..TlsConfig::new("localhost")
        })
        .unwrap();
        let reply = if http {
            doh_exchange(
                address,
                "origin.test",
                "/dns-query",
                b"dns-query",
                Some(&routed),
                &tls,
            )
            .await
        } else {
            dot_exchange(address, "origin.test", b"dns-query", Some(&routed), &tls).await
        }
        .unwrap();
        assert_eq!(reply, b"dns-answer");
        let seen = proxy.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].host, "origin.test");
        assert!(seen[0].internal);
        assert_eq!(seen[0].dst_ip, Some(address.ip()));
    }
}

#[tokio::test]
async fn encrypted_dns_through_proxy_still_rejects_wrong_certificate_name() {
    let (address, root) = tls_server(false).await;
    let proxy: DnsProxy = Arc::new(RecordingProxy::default());
    let tls = TlsLayer::new(&TlsConfig {
        additional_roots: vec![root],
        ..TlsConfig::new("wrong.invalid")
    })
    .unwrap();
    let result = dot_exchange(address, "origin.test", b"dns-query", Some(&proxy), &tls).await;
    assert!(
        matches!(result, Err(ClientError::Tls(_))),
        "routing must preserve certificate verification"
    );
}

#[tokio::test]
async fn skip_cert_verify_accepts_an_untrusted_certificate_only_when_asked() {
    for skip in [false, true] {
        let (address, _root) = tls_server(false).await;
        let tls = tls_layer("localhost", DOT_ALPN, skip).unwrap();
        let result = dot_exchange(address, "localhost", b"dns-query", None, &tls).await;
        if skip {
            assert_eq!(result.unwrap(), b"dns-answer");
        } else {
            assert!(
                matches!(result, Err(ClientError::Tls(_))),
                "a self-signed certificate must be rejected by default"
            );
        }
    }
}

#[test]
fn skip_cert_verify_option_reaches_the_cached_tls_layer() {
    let entry =
        crate::upstream::NameServerEntry::parse("tls://127.0.0.1#skip-cert-verify=true").unwrap();
    let client =
        DnsClient::dot("127.0.0.1:853".parse().unwrap(), "127.0.0.1").with_options(entry.options);
    assert!(client.options.skip_cert_verify);
    let first: *const TlsLayer = client.tls("127.0.0.1", DOT_ALPN).unwrap();
    let second: *const TlsLayer = client.tls("127.0.0.1", DOT_ALPN).unwrap();
    assert_eq!(first, second, "one TLS layer per upstream, not per query");
}

#[test]
fn doh_chunked_body_rejects_truncation_and_oversize() {
    let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked";
    for body in [b"3\r\nab".as_slice(), b"0\r\n", b"ffffffffff\r\n"] {
        assert!(decode_doh_body(header, body).is_err());
    }
    assert!(decode_doh_body("HTTP/1.1 200 OK\r\nContent-Length: 4", b"abc").is_err());
    assert_eq!(
        decode_doh_body(header, b"3;ext=1\r\nabc\r\n0\r\n\r\n").unwrap(),
        b"abc"
    );
}

/// A hostname DoH upstream dials its bootstrap IP but keeps the hostname as
/// TLS name and HTTP `Host`; `skip-cert-verify=true` admits the test cert.
#[tokio::test]
async fn bootstrapped_doh_upstream_keeps_its_hostname() {
    let certified = rcgen::generate_simple_self_signed(vec!["doh.test".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = acceptor.accept(socket).await.unwrap();
        let sni = socket.get_ref().1.server_name().map(str::to_owned);
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(socket.read_u8().await.unwrap());
        }
        let header = String::from_utf8(header).unwrap();
        let length: usize = header
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        let mut query = vec![0; length];
        socket.read_exact(&mut query).await.unwrap();
        let request = Message::from_bytes(&query).unwrap();
        let mut reply = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
        reply.add_queries(request.queries.iter().cloned());
        let body = reply.to_bytes().unwrap();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(&body).await.unwrap();
        socket.shutdown().await.unwrap();
        (sni, header)
    });

    let entry = crate::upstream::NameServerEntry::parse(&format!(
        "https://doh.test:{port}/dns-query#skip-cert-verify=true"
    ))
    .unwrap();
    let resolved = HashMap::from([("doh.test".to_owned(), IpAddr::from([127, 0, 0, 1]))]);
    let client = crate::Resolver::build_client(&entry.url, &resolved, None, entry.options);
    client.query("example.test", RecordType::A).await.unwrap();
    let (sni, header) = server.await.unwrap();
    assert_eq!(sni.as_deref(), Some("doh.test"));
    assert!(
        header.contains(&format!("\r\nHost: doh.test:{port}\r\n")),
        "{header}"
    );
}

/// A DoH upstream that negotiates `h2` serves every query on one TLS
/// connection instead of a handshake per query.
#[cfg(feature = "doh-h2")]
#[tokio::test]
async fn doh_over_h2_keeps_one_connection() {
    let certified = rcgen::generate_simple_self_signed(vec!["doh.test".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key.into())
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let socket = acceptor.accept(socket).await.unwrap();
                let mut server = h2::server::handshake(socket).await.unwrap();
                while let Some(Ok((request, mut respond))) = server.accept().await {
                    tokio::spawn(async move {
                        assert_eq!(
                            request.uri().authority().unwrap().as_str(),
                            format!("doh.test:{port}")
                        );
                        let mut body = request.into_body();
                        let mut query = Vec::new();
                        while let Some(chunk) = body.data().await {
                            query.extend_from_slice(&chunk.unwrap());
                        }
                        let request = Message::from_bytes(&query).unwrap();
                        let mut reply =
                            Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                        reply.add_queries(request.queries.iter().cloned());
                        reply.add_answer(Record::from_rdata(
                            request.queries[0].name().clone(),
                            60,
                            RData::A(hickory_proto::rr::rdata::A(std::net::Ipv4Addr::new(
                                192, 0, 2, 53,
                            ))),
                        ));
                        let mut stream = respond
                            .send_response(http::Response::new(()), false)
                            .unwrap();
                        stream
                            .send_data(bytes::Bytes::from(reply.to_bytes().unwrap()), true)
                            .unwrap();
                    });
                }
            });
        }
    });

    let entry = crate::upstream::NameServerEntry::parse(&format!(
        "https://doh.test:{port}/dns-query#skip-cert-verify=true"
    ))
    .unwrap();
    let resolved = HashMap::from([("doh.test".to_owned(), IpAddr::from([127, 0, 0, 1]))]);
    let client = crate::Resolver::build_client(&entry.url, &resolved, None, entry.options);
    for name in ["a.example", "b.example", "c.example"] {
        let answer = client.query(name, RecordType::A).await.unwrap();
        assert_eq!(answer.answers.len(), 1, "{name}");
    }
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "three queries, one TLS connection"
    );
    assert_eq!(client.reset_connections(), 1);
    client.query("d.example", RecordType::A).await.unwrap();
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[tokio::test]
async fn dot_reuses_validated_stream_then_redials_on_eof_and_reset() {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    let cert = certified.cert.der().clone();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.into())
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = DnsClient::dot(listener.local_addr().unwrap(), "localhost");
    let tls = TlsLayer::new(&TlsConfig {
        additional_roots: vec![cert.to_vec()],
        ..TlsConfig::new("localhost")
    })
    .unwrap();
    assert!(client.tls.set(Ok(tls)).is_ok());
    let peer = tokio::spawn(async move {
        for count in [2, 1, 1] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(socket).await.unwrap();
            for _ in 0..count {
                let mut msg = Message::from_bytes(&read_lp(&mut stream).await.unwrap()).unwrap();
                msg.metadata.message_type = MessageType::Response;
                write_lp(&mut stream, &msg.to_bytes().unwrap())
                    .await
                    .unwrap();
            }
            let _ = stream.shutdown().await;
        }
    });
    for name in ["a.example", "b.example", "c.example"] {
        client.query(name, RecordType::A).await.unwrap();
    }
    assert_eq!(client.reset_connections(), 1);
    client.query("d.example", RecordType::A).await.unwrap();
    peer.await.unwrap();
}
