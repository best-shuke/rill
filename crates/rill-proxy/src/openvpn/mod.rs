//! OpenVPN TUN client. The encrypted control channel authenticates the
//! server, negotiates key method 2 and supplies addresses to the IP stack.
mod control;
mod data;
use crate::ip_stack::Stack;
use boring::{
    pkey::PKey,
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::{store::X509StoreBuilder, X509},
};
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    sync::{oneshot, Mutex},
    time::timeout,
};
use tokio_util::task::AbortOnDropHandle;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

pub struct Options {
    pub host: String,
    pub port: u16,
    pub tcp: bool,
    pub udp: bool,
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub username: String,
    pub password: String,
    pub ciphers: Vec<String>,
    pub auth: String,
    pub mtu: usize,
    pub ping: Duration,
    pub restart: Duration,
    pub timeout: Duration,
}
pub struct OpenVpn {
    name: String,
    addr: String,
    opts: Options,
    connector: SslConnector,
    health: ProxyHealth,
    slot: parking_lot::Mutex<Arc<Mutex<Option<Arc<Stack>>>>>,
}
fn trust(o: &Options) -> std::result::Result<SslConnector, boring::error::ErrorStack> {
    let mut connector = SslConnector::builder(SslMethod::tls())?;
    connector.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    let mut store = X509StoreBuilder::new()?;
    for ca in X509::stack_from_pem(o.ca.as_bytes())? {
        store.add_cert(ca)?;
    }
    connector.set_cert_store(store.build());
    if !o.cert.is_empty() {
        connector.set_certificate(X509::from_pem(o.cert.as_bytes())?.as_ref())?;
        for extra in X509::stack_from_pem(o.cert.as_bytes())?.into_iter().skip(1) {
            connector.add_extra_chain_cert(extra)?;
        }
        connector.set_private_key(PKey::private_key_from_pem(o.key.as_bytes())?.as_ref())?;
        connector.check_private_key()?;
    }
    Ok(connector.build())
}
impl OpenVpn {
    pub fn new(name: &str, opts: Options) -> io::Result<Self> {
        if opts.host.is_empty()
            || opts.port == 0
            || opts.ca.is_empty()
            || opts.cert.is_empty() != opts.key.is_empty()
            || opts.ciphers.is_empty()
            || opts.ciphers.iter().any(|v| data::cipher(v).is_err())
            || !matches!(opts.auth.as_str(), "SHA1" | "SHA256" | "SHA384" | "SHA512")
            || !(1280..=9000).contains(&opts.mtu)
            || opts.timeout.is_zero()
            || [&opts.username, &opts.password]
                .iter()
                .any(|v| v.contains('\0') || v.len() > 65534)
            || X509::stack_from_pem(opts.ca.as_bytes())
                .map_err(|_| invalid())?
                .is_empty()
        {
            return Err(invalid());
        }
        let connector = trust(&opts).map_err(|_| invalid())?;
        Ok(Self {
            name: name.into(),
            addr: format!("{}:{}", opts.host, opts.port),
            opts,
            connector,
            health: ProxyHealth::new(),
            slot: Default::default(),
        })
    }
    async fn stack(&self) -> io::Result<Arc<Stack>> {
        let slot = Arc::clone(&self.slot.lock());
        let mut current = slot.lock().await;
        if let Some(stack) = current.as_ref().filter(|s| s.running()) {
            return Ok(Arc::clone(stack));
        }
        let stack = timeout(self.opts.timeout, self.start())
            .await
            .map_err(io::Error::from)??;
        *current = Some(Arc::clone(&stack));
        Ok(stack)
    }
    async fn start(&self) -> io::Result<Arc<Stack>> {
        let o = &self.opts;
        let control = control::Control::connect(o).await?;
        let (local, remote) = (control.local, control.peer);
        let (io, pump) = tokio::io::duplex(65536);
        let (ready, rx) = oneshot::channel();
        let mut worker = AbortOnDropHandle::new(tokio::spawn(control.run(pump, rx)));
        let config = self.connector.configure().map_err(io::Error::other)?;
        let tls = tokio_boring::connect(config, &o.host, io)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "OpenVPN TLS handshake failed",
                )
            })?;
        let mut tls = BufReader::new(tls);
        let mut source = [0; 112];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut source);
        let mut msg = vec![0, 0, 0, 0, 2];
        msg.extend(source);
        let proto = if o.tcp { "TCPv4_CLIENT" } else { "UDPv4" };
        let cipher = &o.ciphers[0];
        let bits = data::cipher(cipher)?.key_len() * 8;
        let options=format!("V4,dev-type tun,link-mtu 1550,tun-mtu {},proto {proto},cipher {cipher},auth {},keysize {bits},key-method 2,tls-client",o.mtu,o.auth);
        let info = format!(
            "IV_VER=rill\nIV_PROTO=6\nIV_CIPHERS={}\n",
            o.ciphers.join(":")
        );
        for field in [&options, &o.username, &o.password, &info] {
            if field.is_empty() {
                msg.extend([0; 2]);
                continue;
            }
            msg.extend(
                u16::try_from(field.len() + 1)
                    .map_err(|_| invalid())?
                    .to_be_bytes(),
            );
            msg.extend_from_slice(field.as_bytes());
            msg.push(0);
        }
        tls.write_all(&msg).await?;
        let mut prefix = [0; 5];
        tls.read_exact(&mut prefix).await?;
        if prefix[4] & 15 != 2 {
            return Err(invalid());
        }
        let mut server = [0; 64];
        tls.read_exact(&mut server).await?;
        for _ in 0..4 {
            let len = usize::from(tls.read_u16().await?);
            if len > 16384 {
                return Err(invalid());
            }
            let mut value = vec![0; len];
            tls.read_exact(&mut value).await?;
            if len > 0 && value[len - 1] != 0 {
                return Err(invalid());
            }
        }
        tls.write_all(b"PUSH_REQUEST\0").await?;
        let mut reply = Vec::new();
        (&mut tls).take(65536).read_until(0, &mut reply).await?;
        if reply.pop() != Some(0) {
            return Err(invalid());
        }
        let reply = std::str::from_utf8(&reply)
            .map_err(|_| invalid())?
            .strip_prefix("PUSH_REPLY,")
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let mut ips = Vec::new();
        let mut peer = None;
        let mut name = cipher.as_str();
        let mut mtu = o.mtu;
        for item in reply.split(',') {
            let mut fields = item.split_ascii_whitespace();
            let kind = fields.next();
            let field = fields.next().unwrap_or("");
            match kind {
                Some("ifconfig" | "ifconfig-ipv6") => {
                    let ip: IpAddr = field
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .parse()
                        .map_err(|_| invalid())?;
                    if ip.is_unspecified()
                        || ip.is_multicast()
                        || ips.iter().any(|a: &IpAddr| a.is_ipv4() == ip.is_ipv4())
                    {
                        return Err(invalid());
                    }
                    ips.push(ip);
                }
                Some("cipher") => name = field,
                Some("peer-id") => peer = Some(field.parse().map_err(|_| invalid())?),
                Some("tun-mtu") => mtu = mtu.min(field.parse().map_err(|_| invalid())?),
                Some("compress" | "comp-lzo" | "key-derivation" | "push-continuation") => {
                    return Err(invalid())
                }
                _ => (),
            }
        }
        if ips.is_empty() || mtu < 1280 || !o.ciphers.iter().any(|c| c == name) {
            return Err(invalid());
        }
        let channel = data::Channel::new(&source, &server, &local, &remote, name, peer)?;
        Ok(Stack::new(&ips, mtu, move |link| async move {
            ready.send((link, channel)).map_err(|_| invalid())?;
            let mut buf = [0; 1024];
            loop {
                tokio::select! {
                    end = &mut worker => return end.map_err(io::Error::other)?,
                    n = tls.read(&mut buf) => {
                        if n? == 0 { return Ok(()); }
                    }
                }
            }
        }))
    }
}
async fn target(m: &Metadata) -> io::Result<SocketAddr> {
    if let Some(ip) = m.dst_ip {
        Ok(SocketAddr::new(ip, m.dst_port))
    } else {
        rill_common::resolve_host(&m.host, m.dst_port).await
    }
}
#[async_trait::async_trait]
impl ProxyAdapter for OpenVpn {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::OpenVpn
    }
    fn support_udp(&self) -> bool {
        self.opts.udp
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn reset_sessions(&self) {
        *self.slot.lock() = Default::default();
    }
    async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let addr = target(m).await?;
        self.stack().await?.tcp(addr).await
    }
    async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if !self.support_udp() {
            return Err(RillError::UdpNotSupported);
        }
        let addr = target(m).await?;
        self.stack().await?.udp(addr.ip()).await
    }
}
