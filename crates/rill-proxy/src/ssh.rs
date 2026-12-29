//! SSH direct-tcpip forwarding, multiplexed over one authenticated connection.
use crate::{dialer::TcpDialer, StreamConn};
use async_trait::async_trait;
use rill_common::{
    AdapterType, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result, RillError,
};
use russh::{
    client,
    keys::{self, key::PrivateKeyWithHashAlg, PrivateKey, PublicKey, PublicKeyOrCertificate},
};
use std::{sync::Arc, time::Duration};

struct Verify(Arc<[PublicKey]>);

impl client::Handler for Verify {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Ok(false);
        };
        Ok(self.0.is_empty()
            || self
                .0
                .iter()
                .any(|expected| expected.key_data() == key.key_data()))
    }
}

type Session = client::Handle<Verify>;
type Cached = tokio::sync::Mutex<Option<Arc<Session>>>;

pub struct Ssh {
    name: String,
    addr: String,
    user: String,
    password: String,
    key: Option<Arc<PrivateKey>>,
    host_keys: Arc<[PublicKey]>,
    config: Arc<client::Config>,
    server: String,
    port: u16,
    dialer: Arc<dyn TcpDialer>,
    pool: parking_lot::Mutex<[Arc<Cached>; 2]>,
    health: ProxyHealth,
}

pub struct Options<'a> {
    pub server: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub password: &'a str,
    pub private_key: &'a str,
    pub passphrase: &'a str,
    pub host_keys: Vec<String>,
    pub algorithms: Vec<String>,
}

fn error(e: &russh::Error) -> RillError {
    RillError::Proxy(format!("ssh: {e}"))
}

impl Ssh {
    pub fn new(name: &str, o: &Options<'_>, dialer: Arc<dyn TcpDialer>) -> Result<Self> {
        if o.username.is_empty() || o.port == 0 || o.server.is_empty() {
            return Err(RillError::Config(
                "ssh: missing server, port or username".into(),
            ));
        }
        let key = if o.private_key.is_empty() {
            if !o.passphrase.is_empty() {
                return Err(RillError::Config(
                    "ssh: passphrase without private-key".into(),
                ));
            }
            None
        } else {
            // Never resolve a provider-supplied string as a local file.
            let pass = (!o.passphrase.is_empty()).then_some(o.passphrase);
            Some(Arc::new(
                keys::decode_secret_key(o.private_key, pass).map_err(|_| {
                    RillError::Config("ssh: invalid inline private key or passphrase".into())
                })?,
            ))
        };
        let host_keys = o
            .host_keys
            .iter()
            .map(|s| {
                PublicKey::from_openssh(s.trim())
                    .map_err(|_| RillError::Config("ssh: invalid host-key".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        if host_keys.is_empty() {
            tracing::warn!(
                proxy = name,
                "SSH host-key omitted, server identity will not be checked"
            );
        }
        let mut cfg = client::Config {
            keepalive_interval: Some(Duration::from_secs(30)),
            ..Default::default()
        };
        if !o.algorithms.is_empty() {
            let algorithms = o
                .algorithms
                .iter()
                .map(|s| {
                    let alg = keys::Algorithm::new(s).map_err(|_| {
                        RillError::Config("ssh: invalid host-key-algorithms".into())
                    })?;
                    if !cfg.preferred.key.contains(&alg) {
                        return Err(RillError::Config(
                            "ssh: unsupported host-key algorithm".into(),
                        ));
                    }
                    Ok(alg)
                })
                .collect::<Result<Vec<_>>>()?;
            cfg.preferred.key = algorithms.into();
        }
        Ok(Self {
            name: name.into(),
            addr: format!("{}:{}", o.server, o.port),
            user: o.username.into(),
            password: o.password.into(),
            key,
            host_keys: host_keys.into(),
            config: Arc::new(cfg),
            server: o.server.into(),
            port: o.port,
            dialer,
            pool: Default::default(),
            health: ProxyHealth::new(),
        })
    }

    async fn login(&self, stream: Box<dyn rill_transport::Stream>) -> Result<Session> {
        let mut session = client::connect_stream(
            Arc::clone(&self.config),
            stream,
            Verify(Arc::clone(&self.host_keys)),
        )
        .await
        .map_err(|e| error(&e))?;
        if let Some(key) = &self.key {
            let hash = if key.algorithm().is_rsa() {
                session
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|e| error(&e))?
                    .flatten()
            } else {
                None
            };
            let pair = PrivateKeyWithHashAlg::new(Arc::clone(key), hash);
            if session
                .authenticate_publickey(&self.user, pair)
                .await
                .map_err(|e| error(&e))?
                .success()
            {
                return Ok(session);
            }
        }
        let success = if !self.password.is_empty() {
            session
                .authenticate_password(&self.user, &self.password)
                .await
                .map_err(|e| error(&e))?
                .success()
        } else if self.key.is_none() {
            session
                .authenticate_none(&self.user)
                .await
                .map_err(|e| error(&e))?
                .success()
        } else {
            false
        };
        if !success {
            return Err(RillError::Proxy("ssh: authentication failed".into()));
        }
        Ok(session)
    }

    async fn session(&self, internal: bool) -> Result<Arc<Session>> {
        let slot = Arc::clone(&self.pool.lock()[usize::from(internal)]);
        let mut cached = slot.lock().await;
        if let Some(session) = cached.as_ref().filter(|s| !s.is_closed()) {
            return Ok(Arc::clone(session));
        }
        let stream = self.dialer.dial(&self.server, self.port, internal).await?;
        let session = Arc::new(self.login(stream).await?);
        *cached = Some(Arc::clone(&session));
        Ok(session)
    }

    async fn open(session: &Session, target: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let host = if target.host.is_empty() {
            target
                .dst_ip
                .ok_or_else(|| RillError::Proxy("ssh: missing destination".into()))?
                .to_string()
        } else {
            target.host.to_string()
        };
        let channel = session
            .channel_open_direct_tcpip(host, u32::from(target.dst_port), "127.0.0.1", 0)
            .await
            .map_err(|e| error(&e))?;
        Ok(Box::new(StreamConn(Box::new(channel.into_stream()))))
    }
}

#[async_trait]
impl ProxyAdapter for Ssh {
    fn name(&self) -> &str {
        &self.name
    }
    fn addr(&self) -> &str {
        &self.addr
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Ssh
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn reset_sessions(&self) {
        *self.pool.lock() = Default::default();
    }
    async fn dial_tcp(&self, target: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let session = self.session(target.is_internal()).await?;
        Self::open(&session, target).await
    }
    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        target: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        let session = self.login(Box::new(stream)).await?;
        Self::open(&session, target).await
    }
    async fn dial_udp(&self, _: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        Err(RillError::UdpNotSupported)
    }
}
