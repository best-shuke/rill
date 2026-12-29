//! EasyTier's OS-independent engine requests sockets through these adapters.
//! Resolve and bind outbound paths using the same hooks as other protocols.
use async_trait::async_trait;
use easycore::{
    connectivity::{
        direct::DirectConnectorHost,
        manual::{ManualConnectorHost, ManualInterfaceAddrs},
    },
    host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord},
    socket::{
        tcp::{
            TcpConnectOptions, TcpListenOptions, VirtualTcpListener, VirtualTcpListenerFactory,
            VirtualTcpSocket, VirtualTcpSocketFactory,
        },
        udp::{PreferredIpv6Source, UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
        SocketContext,
    },
};
use easytier_proto::peer_rpc::GetIpListResponse;
use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
};

pub(super) struct Host {
    pub listeners: Vec<SocketAddr>,
    pub peer_names: Vec<String>,
}
pub(super) struct Tcp(TcpStream);
impl AsyncRead for Tcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
impl VirtualTcpSocket for Tcp {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }
}
#[async_trait]
impl VirtualTcpSocketFactory for Host {
    type Socket = Tcp;
    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Tcp> {
        let stream = rill_common::connect_tcp(options.remote_addr).await?;
        stream.set_nodelay(true)?;
        Ok(Tcp(stream))
    }
}
pub(super) struct Listener(TcpListener);
#[async_trait]
impl VirtualTcpListener for Listener {
    type Socket = Tcp;
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    async fn accept(&self) -> io::Result<(Tcp, SocketAddr)> {
        let (stream, peer) = self.0.accept().await?;
        stream.set_nodelay(true)?;
        Ok((Tcp(stream), peer))
    }
}
#[async_trait]
impl VirtualTcpListenerFactory for Host {
    type Listener = Listener;
    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Listener>> {
        let addr = options
            .bind
            .local_addr
            .filter(|addr| self.listeners.contains(addr))
            .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
        Ok(Arc::new(Listener(TcpListener::bind(addr).await?)))
    }
}
pub(super) struct Udp(UdpSocket);
#[async_trait]
impl VirtualUdpSocket for Udp {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.0.send_to(data, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
}
#[async_trait]
impl VirtualUdpSocketFactory for Host {
    type Socket = Udp;
    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Udp>> {
        let addr = options
            .local_addr
            .unwrap_or_else(|| SocketAddr::from(([0; 4], 0)));
        if addr.port() != 0 && !self.listeners.contains(&addr) {
            anyhow::bail!("unexpected EasyTier UDP listener")
        }
        Ok(Arc::new(Udp(rill_common::bind_udp(addr).await?)))
    }
}
#[async_trait]
impl ManualConnectorHost for Host {
    async fn local_addr_for_remote(
        &self,
        remote: SocketAddr,
        _context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        let socket = rill_common::bind_udp(if remote.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(remote).await?;
        Ok(SocketAddr::new(socket.local_addr()?.ip(), 0))
    }
    async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs> {
        Ok(ManualInterfaceAddrs {
            interface_ipv4s: vec![],
            interface_ipv6s: vec![],
            public_ipv6: None,
        })
    }
}
#[async_trait]
impl DirectConnectorHost for Host {
    async fn collect_ip_addrs(&self, _context: &SocketContext) -> GetIpListResponse {
        GetIpListResponse::default()
    }
    fn mapped_listeners(&self) -> Vec<url::Url> {
        Vec::new()
    }
    fn is_local_ip(&self, ip: &IpAddr) -> bool {
        ip.is_loopback() || self.listeners.iter().any(|a| a.ip() == *ip)
    }
    async fn preferred_ipv6_source(
        &self,
        _ip: Ipv6Addr,
        _context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        None
    }
}
#[async_trait]
impl DnsResolver for Host {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        if let Ok(ip) = query.host.parse() {
            return Ok(vec![ip]);
        }
        if !self
            .peer_names
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&query.host))
        {
            anyhow::bail!("hostname outside configured EasyTier peers")
        }
        Ok(rill_common::resolve_host_all(&query.host, 0)
            .await?
            .iter()
            .map(SocketAddr::ip)
            .collect())
    }
}
#[async_trait]
impl DnsRecordResolver for Host {
    async fn resolve_txt(&self, _query: DnsQuery) -> anyhow::Result<String> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }
    async fn resolve_srv(&self, _query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
        Err(io::Error::from(io::ErrorKind::Unsupported).into())
    }
}
