//! On macOS, adding IP_PKTINFO with the already-bound source IP to
//! each sendmsg is expensive. Keep Quinn's receive path, ECN handling,
//! segmentation and per-sender wakers. Only elide redundant source IPs.
use quinn_jls::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpSender,
};
use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
};
#[derive(Debug)]
struct Bound(Box<dyn AsyncUdpSocket>, IpAddr);

pub(super) fn wrap(socket: Box<dyn AsyncUdpSocket>) -> io::Result<Box<dyn AsyncUdpSocket>> {
    let ip = socket.local_addr()?.ip();
    if ip.is_unspecified() {
        return Ok(socket);
    }
    Ok(Box::new(Bound(socket, ip)))
}
#[derive(Debug)]
struct Sender(Pin<Box<dyn UdpSender>>, IpAddr);
impl AsyncUdpSocket for Bound {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_recv(cx, bufs, meta)
    }
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(Sender(self.0.create_sender(), self.1))
    }
}
impl UdpSender for Sender {
    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }
    fn poll_send(
        mut self: Pin<&mut Self>,
        tx: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if tx.src_ip == Some(self.1) {
            self.0.as_mut().poll_send(
                &Transmit {
                    src_ip: None,
                    ..*tx
                },
                cx,
            )
        } else {
            self.0.as_mut().poll_send(tx, cx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_jls::udp::EcnCodepoint;
    use std::{sync::Arc, task::Waker};

    #[derive(Debug)]
    struct Probe {
        local: SocketAddr,
        expected: Option<IpAddr>,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl AsyncUdpSocket for Probe {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }
        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            _: &mut [IoSliceMut<'_>],
            _: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }
        fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
            Box::pin(Self {
                local: self.local,
                expected: self.expected,
                calls: Arc::clone(&self.calls),
            })
        }
    }

    impl UdpSender for Probe {
        fn poll_send(
            self: Pin<&mut Self>,
            tx: &Transmit<'_>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            assert_eq!(tx.src_ip, self.expected);
            assert_eq!(tx.ecn, Some(EcnCodepoint::Ect0));
            assert_eq!(tx.contents, b"packet");
            assert_eq!(tx.segment_size, Some(3));
            assert_eq!(tx.destination, self.local);
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn only_matching_explicit_source_is_redundant() {
        for (local, src, omit) in [
            ("127.0.0.1:443", "127.0.0.1", true),
            ("[::1]:443", "::1", true),
            ("0.0.0.0:443", "127.0.0.1", false),
            ("[::]:443", "::1", false),
            ("127.0.0.1:443", "127.0.0.2", false),
        ] {
            let local = local.parse().unwrap();
            let src = src.parse().unwrap();
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let inner = Probe {
                local,
                expected: (!omit).then_some(src),
                calls: Arc::clone(&calls),
            };
            let mut sender = wrap(Box::new(inner)).unwrap().create_sender();
            let tx = Transmit {
                destination: local,
                src_ip: Some(src),
                ecn: Some(EcnCodepoint::Ect0),
                contents: b"packet",
                segment_size: Some(3),
            };
            assert!(matches!(
                sender
                    .as_mut()
                    .poll_send(&tx, &mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        }
    }
}
