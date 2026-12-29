//! Hysteria2 realm rendezvous API. Keep all registry operations synchronous,
//! never holding the registry lock across HTTP body or event I/O.
use super::*;
use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, Limited, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    service::service_fn,
    Request, Response,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use serde_json::{json, Value};
use std::{collections::HashMap, convert::Infallible};
use tokio::{
    sync::{mpsc, oneshot, Mutex},
    time::Instant,
};

type Body = UnsyncBoxBody<Bytes, Infallible>;
type Reply = Response<Body>;
type Error = (u16, &'static str);
const BAD: Error = (400, "bad_request");
const AUTH: Error = (401, "invalid_token");
const ABSENT: Error = (404, "realm_not_found");
const BUSY: Error = (503, "rate_limited");
const TTL: u64 = 60;
const QUEUE: usize = 16;
struct Registration {
    token: String,
    ip: IpAddr,
    expiry: Instant,
    addresses: Value,
    events: mpsc::Sender<Bytes>,
    stream: Arc<Mutex<mpsc::Receiver<Bytes>>>,
    pending: HashMap<String, oneshot::Sender<Value>>,
}
#[derive(Default)]
struct Entries {
    names: HashMap<String, Registration>,
    counts: HashMap<IpAddr, usize>,
}
impl Entries {
    fn remove(&mut self, id: &str) {
        if let Some(reg) = self.names.remove(id) {
            if let Some(count) = self.counts.get_mut(&reg.ip) {
                *count -= 1;
                if *count == 0 {
                    self.counts.remove(&reg.ip);
                }
            }
        }
    }
}
pub(super) struct Registry {
    token: String,
    pattern: regex::Regex,
    max: usize,
    per_ip: usize,
    proxy_header: String,
    entries: parking_lot::Mutex<Entries>,
}
fn json_reply(status: u16, value: &Value) -> Reply {
    let body = if status == 204 {
        Bytes::new()
    } else {
        Bytes::from(value.to_string())
    };
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(body).boxed_unsync())
        .unwrap()
}
fn valid_hex(value: &str, n: usize) -> bool {
    value.len() == n && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn addresses(body: &Value) -> Result<&Value, Error> {
    let field = &body["addresses"];
    let list = field.as_array().ok_or(BAD)?;
    if !(1..=8).contains(&list.len())
        || !list.iter().all(|addr| {
            addr.as_str()
                .is_some_and(|s| s.parse::<SocketAddr>().is_ok())
        })
    {
        return Err(BAD);
    }
    Ok(field)
}
fn matches_token(token: &str, expected: &str) -> bool {
    !expected.is_empty() && bool::from(expected.as_bytes().ct_eq(token.as_bytes()))
}
fn event(kind: &str, data: &Value) -> Bytes {
    format!("event: {kind}\ndata: {data}\n\n").into()
}
impl Registry {
    pub(super) fn new(
        token: &str,
        pattern: &str,
        max: usize,
        per_ip: usize,
        proxy_header: &str,
    ) -> io::Result<Arc<Self>> {
        let registry = Arc::new(Self {
            token: token.into(),
            pattern: regex::Regex::new(pattern).map_err(io::Error::other)?,
            max,
            per_ip,
            proxy_header: proxy_header.into(),
            entries: Default::default(),
        });
        let weak = Arc::downgrade(&registry);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(registry) = weak.upgrade() else {
                    break;
                };
                let mut entries = registry.entries.lock();
                let now = Instant::now();
                let expired: Vec<_> = entries
                    .names
                    .iter()
                    .filter(|(_, r)| r.expiry <= now)
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in expired {
                    entries.remove(&id);
                }
            }
        });
        Ok(registry)
    }
    pub(super) async fn serve<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
        self: &Arc<Self>,
        io: S,
        ip: IpAddr,
    ) -> io::Result<()> {
        let registry = Arc::clone(self);
        let service = service_fn(move |request| {
            let registry = Arc::clone(&registry);
            async move {
                let response =
                    registry
                        .handle(request, ip)
                        .await
                        .unwrap_or_else(|(status, code)| {
                            json_reply(status, &json!({"error":code,"message":code}))
                        });
                Ok::<_, Infallible>(response)
            }
        });
        let mut server = Builder::new(TokioExecutor::new());
        server
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10));
        server.http2().max_concurrent_streams(64);
        server
            .serve_connection(TokioIo::new(io), service)
            .await
            .map_err(io::Error::other)
    }
    async fn handle(&self, req: Request<Incoming>, ip: IpAddr) -> Result<Reply, Error> {
        let (parts, body) = req.into_parts();
        let path = parts
            .uri
            .path()
            .strip_prefix("/v1/")
            .ok_or((404, "not_found"))?;
        let (id, action) = path.split_once('/').unwrap_or((path, ""));
        if !self.pattern.is_match(id) {
            return Err(BAD);
        }
        let token = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .ok_or(AUTH)?;
        let method = parts.method.as_str();
        let global = method == "POST" && matches!(action, "" | "connect");
        if global && !matches_token(token, &self.token) {
            return Err(AUTH);
        }
        let bytes = timeout(Duration::from_secs(10), Limited::new(body, 4096).collect())
            .await
            .map_err(|_| BAD)?
            .map_err(|_| BAD)?
            .to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).map_err(|_| BAD)?
        };
        if method == "POST" && action == "connect" {
            return self.connect(id, &body).await;
        }
        let mut entries = self.entries.lock();
        if global {
            let addresses = addresses(&body)?.clone();
            if entries.names.contains_key(id) {
                return Err((409, "realm_taken"));
            }
            if self.max > 0 && entries.names.len() >= self.max {
                return Err((429, "realm_limit_reached"));
            }
            let ip = parts
                .headers
                .get(&self.proxy_header)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .and_then(|s| {
                    s.trim()
                        .parse()
                        .ok()
                        .or_else(|| s.trim().parse::<SocketAddr>().ok().map(|a| a.ip()))
                })
                .unwrap_or(ip)
                .to_canonical();
            let count = entries.counts.entry(ip).or_default();
            if self.per_ip > 0 && *count >= self.per_ip {
                return Err((429, "ip_limit_reached"));
            }
            let mut random = [0; 16];
            boring::rand::rand_bytes(&mut random).map_err(|_| BUSY)?;
            let token = hex::encode(random);
            *count += 1;
            let (events, rx) = mpsc::channel(QUEUE);
            entries.names.insert(
                id.into(),
                Registration {
                    token: token.clone(),
                    ip,
                    addresses,
                    expiry: Instant::now() + Duration::from_secs(TTL),
                    events,
                    stream: Arc::new(Mutex::new(rx)),
                    pending: HashMap::new(),
                },
            );
            return Ok(json_reply(200, &json!({"session_id":token,"ttl":TTL})));
        }
        let reg = entries
            .names
            .get_mut(id)
            .filter(|r| r.expiry > Instant::now() && matches_token(token, &r.token))
            .ok_or(AUTH)?;
        match (method, action) {
            ("DELETE", "") => {
                entries.remove(id);
                Ok(json_reply(204, &Value::Null))
            }
            ("POST", "heartbeat") => {
                if !body["addresses"].is_null() {
                    reg.addresses = addresses(&body)?.clone();
                }
                reg.expiry = Instant::now() + Duration::from_secs(TTL);
                let data = json!({"ttl":TTL});
                let _ = reg.events.try_send(event("heartbeat_ack", &data));
                Ok(json_reply(200, &data))
            }
            ("GET", "events") => {
                let rx = Arc::clone(&reg.stream).try_lock_owned().map_err(|_| BUSY)?;
                let stream = futures::stream::unfold(rx, |mut rx| async move {
                    let bytes = rx.recv().await?;
                    Some((Ok::<_, Infallible>(Frame::data(bytes)), rx))
                });
                Ok(Response::builder()
                    .header("content-type", "text/event-stream")
                    .header("cache-control", "no-cache")
                    .body(StreamBody::new(stream).boxed_unsync())
                    .unwrap())
            }
            ("POST", path) if path.starts_with("connects/") => {
                let nonce = &path[9..];
                if !valid_hex(nonce, 32) {
                    return Err(BAD);
                }
                let addrs = addresses(&body)?.clone();
                let missing = (404, "attempt_not_found");
                reg.pending
                    .remove(nonce)
                    .ok_or(missing)?
                    .send(addrs)
                    .map_err(|_| missing)?;
                Ok(json_reply(204, &Value::Null))
            }
            _ => Err((404, "not_found")),
        }
    }
    async fn connect(&self, id: &str, body: &Value) -> Result<Reply, Error> {
        let addresses = addresses(body)?;
        let nonce = body["nonce"].as_str().ok_or(BAD)?;
        let obfs = body["obfs"].as_str().ok_or(BAD)?;
        if !valid_hex(nonce, 32) || !valid_hex(obfs, 64) {
            return Err(BAD);
        }
        let (rx, fallback) = {
            let mut entries = self.entries.lock();
            let reg = entries
                .names
                .get_mut(id)
                .filter(|r| r.expiry > Instant::now())
                .ok_or(ABSENT)?;
            reg.pending.retain(|_, tx| !tx.is_closed());
            if reg.pending.len() >= QUEUE || reg.pending.contains_key(nonce) {
                return Err(BUSY);
            }
            let (tx, rx) = oneshot::channel();
            reg.events
                .try_send(event(
                    "punch",
                    &json!({"addresses":addresses,"nonce":nonce,"obfs":obfs}),
                ))
                .map_err(|_| BUSY)?;
            reg.pending.insert(nonce.into(), tx);
            (rx, reg.addresses.clone())
        };
        let result = match timeout(Duration::from_secs(10), rx).await {
            Ok(Ok(fresh)) => fresh,
            Ok(Err(_)) => return Err(ABSENT),
            Err(_) => fallback,
        };
        Ok(json_reply(
            200,
            &json!({"addresses":result,"nonce":nonce,"obfs":obfs}),
        ))
    }
}
