use rill_common::{Metadata, ProxyAdapter};
use rill_proxy::tailscale::{Options, Tailscale};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    let url = std::env::args().nth(1).unwrap();
    let config = tailscale::Config {
        ephemeral: true,
        control_server_url: url.parse().unwrap(),
        requested_hostname: Some("left".into()),
        ..Default::default()
    };
    let auth = "tskey-auth-local";
    let peer = tailscale::Device::new(&config, Some(auth.into()))
        .await
        .unwrap();
    assert!(matches!(
        peer.is_authorized().await.unwrap(),
        tailscale::AuthState::Authorized
    ));
    let dest = std::net::SocketAddr::new(peer.ipv4_addr().await.unwrap().into(), 8080);
    let tcp = peer.tcp_listen(dest).await.unwrap();
    let udp = peer.udp_bind(dest).await.unwrap();
    let adapter = Tailscale::new(
        "hop",
        Options {
            hostname: Some("right".into()),
            auth: auth.into(),
            control: Some(url),
            tags: vec![],
            udp: true,
        },
    )
    .unwrap();
    let meta = Metadata {
        dst_ip: Some(dest.ip()),
        dst_port: dest.port(),
        ..Default::default()
    };
    let mut c = adapter.dial_tcp(&meta).await.unwrap();
    let mut srv = tcp.accept().await.unwrap();
    let mut buf = [0; 5];
    c.write_all(b"hello").await.unwrap();
    srv.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    srv.write_all(b"world").await.unwrap();
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"world");
    println!("PASS Tailscale TCP");
    let u = adapter.dial_udp(&meta).await.unwrap();
    u.write_packet(b"hello", &dest).await.unwrap();
    let (from, n) = udp.recv_from(&mut buf).await.unwrap();
    assert_eq!((buf, n), (*b"hello", 5));
    udp.send_to(from, b"world").await.unwrap();
    assert_eq!(u.read_packet(&mut buf).await.unwrap(), (5, dest));
    assert_eq!(&buf, b"world");
    println!("PASS Tailscale UDP");
    drop((u, c, tcp, udp, srv, adapter));
    peer.shutdown(Some(std::time::Duration::from_secs(3))).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
}
