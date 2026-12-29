//! Unprivileged IP endpoints shared by packet tunnel clients. Each family
//! has its own source address. No system routes or TUN devices are created.
use futures::{channel::mpsc, Sink, Stream};
use rill_common::{ProxyConn, ProxyPacketConn, Result};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_smoltcp::{
    device::{AsyncDevice, DeviceCapabilities},
    smoltcp::{
        iface::Config,
        phy::Medium,
        wire::{HardwareAddress, IpCidr},
    },
    Net, NetConfig,
};

struct Device {
    incoming: tokio::sync::mpsc::Receiver<Vec<u8>>,
    outgoing: mpsc::Sender<Vec<u8>>,
    caps: DeviceCapabilities,
}
impl AsyncDevice for Device {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.caps
    }
}
impl Stream for Device {
    type Item = io::Result<Vec<u8>>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.incoming
            .poll_recv(cx)
            .map(|packet| Some(packet.ok_or_else(|| io::ErrorKind::BrokenPipe.into())))
    }
}
impl Sink<Vec<u8>> for Device {
    type Error = io::Error;
    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.outgoing)
            .poll_ready(cx)
            .map_err(io::Error::other)
    }
    fn start_send(mut self: Pin<&mut Self>, packet: Vec<u8>) -> io::Result<()> {
        Pin::new(&mut self.outgoing)
            .start_send(packet)
            .map_err(io::Error::other)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.outgoing)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.outgoing)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}
pub(crate) struct Link {
    pub outgoing: mpsc::Receiver<Vec<u8>>,
    pub incoming: IpSink,
}
#[derive(Clone)]
pub(crate) struct IpSink(Vec<(IpAddr, tokio::sync::mpsc::Sender<Vec<u8>>)>);
impl IpSink {
    pub fn receive(&self, packet: &[u8]) {
        let Some(addr) = destination(packet) else {
            return;
        };
        if let Some((_, tx)) = self.0.iter().find(|(ip, _)| *ip == addr) {
            let _ = tx.try_send(packet.to_vec());
        }
    }
}
pub(super) fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(packet.get(16..20)?).ok()?)),
        6 => Some(IpAddr::from(
            <[u8; 16]>::try_from(packet.get(24..40)?).ok()?,
        )),
        _ => None,
    }
}
pub(crate) struct Stack {
    nets: Vec<(IpAddr, Net)>,
    worker: tokio::task::AbortHandle,
    mtu: usize,
}
impl Drop for Stack {
    fn drop(&mut self) {
        self.worker.abort();
    }
}
impl Stack {
    pub fn new<F: std::future::Future<Output = io::Result<()>> + Send + 'static>(
        ips: &[IpAddr],
        mtu: usize,
        start: impl FnOnce(Link) -> F,
    ) -> Arc<Self> {
        let (tx, outgoing) = mpsc::channel(128);
        let mut incoming = Vec::new();
        let mut nets = Vec::new();
        for &addr in ips {
            let (input, rx) = tokio::sync::mpsc::channel(128);
            incoming.push((addr, input));
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = mtu;
            caps.max_burst_size = Some(64);
            let device = Device {
                caps,
                incoming: rx,
                outgoing: tx.clone(),
            };
            let mut iface = Config::new(HardwareAddress::Ip);
            iface.random_seed = rand::random();
            let ip = addr.into();
            let mut cfg = NetConfig::new(
                iface,
                IpCidr::new(ip, if addr.is_ipv4() { 32 } else { 128 }),
                vec![ip],
            );
            cfg.buffer_size.tcp_rx_size = 128 * 1024;
            cfg.buffer_size.tcp_tx_size = 128 * 1024;
            cfg.buffer_size.udp_rx_size = 65536;
            cfg.buffer_size.udp_tx_size = 65536;
            nets.push((addr, Net::new(device, cfg)));
        }
        let driver = start(Link {
            outgoing,
            incoming: IpSink(incoming),
        });
        let worker = tokio::spawn(async move {
            if let Err(e) = driver.await {
                tracing::debug!("packet tunnel stopped: {e}");
            }
        })
        .abort_handle();
        Arc::new(Self { nets, worker, mtu })
    }
    pub fn running(&self) -> bool {
        !self.worker.is_finished()
    }
    #[cfg(all(test, feature = "easytier"))]
    pub(crate) fn test_net(&self) -> &Net {
        &self.nets[0].1
    }
    fn network(&self, remote: IpAddr) -> io::Result<&(IpAddr, Net)> {
        self.nets
            .iter()
            .find(|(ip, _)| ip.is_ipv4() == remote.is_ipv4())
            .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
    }
    pub async fn tcp(self: &Arc<Self>, remote: SocketAddr) -> Result<Box<dyn ProxyConn>> {
        let socket = tokio::time::timeout(
            Duration::from_secs(15),
            self.network(remote.ip())?.1.tcp_connect(remote),
        )
        .await
        .map_err(io::Error::from)??;
        Ok(Box::new(Tcp {
            socket,
            _stack: Arc::clone(self),
        }))
    }
    pub async fn udp(self: &Arc<Self>, remote: IpAddr) -> Result<Box<dyn ProxyPacketConn>> {
        let (ip, net) = self.network(remote)?;
        let socket = net.udp_bind(SocketAddr::new(*ip, 0)).await?;
        Ok(Box::new(Udp {
            socket,
            stack: Arc::clone(self),
        }))
    }
}
struct Tcp {
    socket: tokio_smoltcp::TcpStream,
    _stack: Arc<Stack>,
}
impl ProxyConn for Tcp {}
impl AsyncRead for Tcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}
impl AsyncWrite for Tcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}
struct Udp {
    socket: tokio_smoltcp::UdpSocket,
    stack: Arc<Stack>,
}
#[async_trait::async_trait]
impl ProxyPacketConn for Udp {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        Ok(self.socket.recv_from(buf).await?)
    }
    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        if buf.len() + if addr.is_ipv4() { 28 } else { 48 } > self.stack.mtu {
            return Err(
                io::Error::new(io::ErrorKind::InvalidInput, "packet exceeds tunnel MTU").into(),
            );
        }
        Ok(self.socket.send_to(buf, *addr).await?)
    }
    fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}
