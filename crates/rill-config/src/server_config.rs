//! Keep unsupported transports and authentication settings from silently
//! opening a plain TCP listener.
use crate::{raw::RawListener, ListenerSpec};
use anyhow::{bail, ensure, Context, Result};
use rill_common::inbound::{Protocol, Server};
use serde_yaml::Value;
use std::collections::HashSet;

pub(super) fn parse(kind: &str, raw: &RawListener) -> Result<ListenerSpec> {
    let udp_timeout = raw.udp_timeout.unwrap_or(60);
    ensure!(
        (1..=rill_common::MAX_DURATION_SECS).contains(&udp_timeout),
        "invalid udp-timeout"
    );
    ensure!(
        raw.shadow_tls.is_none()
            && raw.res_tls.is_none()
            && raw.jls_config.is_none()
            && raw.kcp_tun.is_none()
            && raw.mux_option.is_none()
            && raw.simple_obfs.is_none()
            && raw.cipher.is_none()
            && raw.password.is_none()
            && (kind == "snell" || raw.udp.is_none()),
        "unsupported {kind} listener options"
    );
    if kind == "sudoku" {
        ensure!(
            raw.users.is_none()
                && raw.options.keys().all(|k| matches!(
                    k.as_str(),
                    "key"
                        | "enable-pure-downlink"
                        | "disable-http-mask"
                        | "http-mask-mode"
                        | "aead-method"
                        | "table-type"
                        | "padding-rate"
                )),
            "unsupported sudoku option"
        );
        let text = |k: &str| {
            raw.options
                .get(k)
                .map_or(Ok(""), |v| v.as_str().context("invalid sudoku option"))
        };
        let flag = |k: &str, d| {
            raw.options
                .get(k)
                .map_or(Ok(d), |v| v.as_bool().context("invalid sudoku boolean"))
        };
        let key = text("key")?.trim();
        ensure!(
            !key.is_empty()
                && !(matches!(key.len(), 64 | 128) && key.bytes().all(|b| b.is_ascii_hexdigit())),
            "expected sudoku v1 PSK"
        );
        ensure!(
            flag("enable-pure-downlink", true)?
                && matches!(text("http-mask-mode")?, "" | "legacy")
                && raw
                    .options
                    .get("padding-rate")
                    .is_none_or(|v| v.as_f64() == Some(0.0)),
            "unsupported sudoku framing"
        );
        let ascii = match text("table-type")? {
            "" | "prefer_entropy" | "entropy" => false,
            "prefer_ascii" | "ascii" => true,
            _ => bail!("unsupported sudoku table"),
        };
        let aes = match text("aead-method")? {
            "" | "chacha20-poly1305" => false,
            "aes-128-gcm" => true,
            _ => bail!("unsupported sudoku AEAD"),
        };
        return Ok(ListenerSpec::Server(Box::new(Server {
            protocol: Protocol::Sudoku {
                key: key.to_owned(),
                ascii,
                aes,
                http: !flag("disable-http-mask", false)?,
            },
            identity: None,
            udp_timeout,
        })));
    }
    if kind == "mieru" {
        ensure!(
            raw.options
                .keys()
                .all(|k| matches!(k.as_str(), "transport" | "user-hint-is-mandatory"))
                && raw.options.get("transport").and_then(Value::as_str) == Some("TCP"),
            "mieru requires transport: TCP with standard framing"
        );
        let mandatory = raw
            .options
            .get("user-hint-is-mandatory")
            .map_or(Ok(false), |v| {
                v.as_bool().context("invalid user-hint-is-mandatory")
            })?;
        let map = raw
            .users
            .as_ref()
            .and_then(Value::as_mapping)
            .context("missing mieru users")?;
        ensure!(!map.is_empty(), "empty mieru users");
        let mut users = Vec::new();
        for (user, secret) in map {
            let user = user
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .context("invalid mieru username")?;
            let secret = secret
                .as_str()
                .filter(|s| !s.is_empty())
                .context("invalid mieru password")?;
            users.push((user.to_owned(), secret.to_owned()));
        }
        return Ok(ListenerSpec::Server(Box::new(Server {
            protocol: Protocol::Mieru { users, mandatory },
            identity: None,
            udp_timeout,
        })));
    }
    if kind == "shadowquic" {
        ensure!(
            cfg!(feature = "shadowquic"),
            "shadowquic requires --features shadowquic"
        );
        ensure!(
            raw.options
                .keys()
                .all(|k| matches!(k.as_str(), "alpn" | "jls-upstream")),
            "unsupported shadowquic option"
        );
        let upstream = raw
            .options
            .get("jls-upstream")
            .and_then(Value::as_mapping)
            .context("missing jls-upstream")?;
        ensure!(
            upstream
                .keys()
                .all(|k| matches!(k.as_str(), Some("addr" | "sni"))),
            "unsupported jls-upstream option"
        );
        let addr = upstream
            .get("addr")
            .and_then(Value::as_str)
            .context("missing jls-upstream.addr")?;
        let (server, port) = addr
            .rsplit_once(':')
            .context("invalid jls-upstream address")?;
        ensure!(
            !server.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0),
            "invalid jls-upstream address"
        );
        let sni = upstream
            .get("sni")
            .map_or(Ok(server), |v| v.as_str().context("invalid sni"))?
            .to_owned();
        tracing::warn!(
            "shadowquic uses jls-upstream for SNI only, unauthenticated connections are dropped"
        );
        let alpn: Vec<String> = raw
            .options
            .get("alpn")
            .map(|v| serde_yaml::from_value(v.clone()))
            .transpose()?
            .unwrap_or_default();
        ensure!(
            alpn.iter().all(|v| !v.is_empty() && v.len() <= 255),
            "invalid shadowquic alpn"
        );
        let mut users = Vec::new();
        let mut names = HashSet::new();
        for user in raw
            .users
            .as_ref()
            .and_then(Value::as_sequence)
            .context("missing shadowquic users")?
        {
            let field = |k: &str| {
                user.get(k)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .context("invalid shadowquic user")
            };
            let name = field("username")?;
            ensure!(names.insert(name), "duplicate shadowquic user");
            users.push((name.into(), field("password")?.into()));
        }
        ensure!(!users.is_empty(), "empty shadowquic users");
        return Ok(ListenerSpec::Server(Box::new(Server {
            protocol: Protocol::ShadowQuic { users, sni, alpn },
            identity: None,
            udp_timeout,
        })));
    }
    for key in raw.options.keys() {
        match (kind, key.as_str()) {
            ("naive" | "trusttunnel", "network")
                if raw.options[key]
                    .as_sequence()
                    .is_some_and(|net| net.len() == 1 && net[0].as_str() == Some("tcp")) => {}
            (
                "hysteria2-realm",
                "token"
                | "certificate"
                | "private-key"
                | "realm-name-pattern"
                | "max-realms"
                | "max-realms-per-ip"
                | "trusted-proxy-header",
            )
            | ("tuic" | "hysteria2", "certificate" | "private-key" | "alpn")
            | ("tuic", "token")
            | ("hysteria2", "obfs" | "obfs-password")
            | ("snell", "psk" | "version" | "mode")
            | ("naive" | "trusttunnel" | "vmess", "certificate" | "private-key")
            | ("tunnel", "network" | "target")
            | ("trojan" | "anytls" | "vless", "certificate" | "private-key" | "allow-insecure") => {
            }
            ("vless", "decryption") if raw.options[key].as_str() == Some("none") => (),
            _ => bail!("unsupported {kind} listener option {key}"),
        }
    }
    let field = |k: &str| {
        raw.options
            .get(k)
            .and_then(Value::as_str)
            .context("missing or invalid listener field")
    };
    let (protocol, identity) = if kind == "snell" {
        ensure!(raw.users.is_none(), "snell users are unsupported");
        let psk = field("psk")?;
        ensure!(!psk.is_empty(), "empty snell psk");
        let version = match raw.options.get("version").map(Value::as_u64) {
            None | Some(Some(0)) => 4,
            Some(Some(v @ 3..=6)) => v as u8,
            _ => bail!("snell listener supports versions 3 to 6"),
        };
        ensure!(
            version != 6 || (12..=255).contains(&psk.len()),
            "snell v6 psk must contain 12 to 255 bytes"
        );
        (
            Protocol::Snell {
                psk: psk.to_owned(),
                unshaped: match raw.options.get("mode").map(Value::as_str) {
                    None | Some(Some("")) => false,
                    Some(Some("default")) if version == 6 => false,
                    Some(Some("unshaped")) if version == 6 => true,
                    _ => bail!("unsupported snell listener mode"),
                },
                version,
                udp: raw.udp.unwrap_or(false),
            },
            None,
        )
    } else if kind == "tunnel" {
        ensure!(raw.users.is_none(), "tunnel cannot authenticate users");
        let networks = raw
            .options
            .get("network")
            .and_then(Value::as_sequence)
            .context("network must list tcp and/or udp")?;
        let (mut tcp, mut udp) = (false, false);
        for item in networks {
            match item.as_str() {
                Some("tcp") => tcp = true,
                Some("udp") => udp = true,
                _ => bail!("invalid tunnel network"),
            }
        }
        ensure!(tcp || udp, "empty tunnel network");
        let (host, port) = field("target")?
            .rsplit_once(':')
            .context("expected target host:port")?;
        let port = port.parse::<u16>().context("invalid target port")?;
        ensure!(
            port != 0 && !host.is_empty() && host.len() <= 255,
            "invalid target"
        );
        let host = if let Some(ip) = rill_common::metadata_ip_literal(host) {
            ip.to_string()
        } else {
            ensure!(
                !host.contains([':', '[', ']', '/'])
                    && !host.chars().any(|c| c.is_whitespace() || c.is_control()),
                "invalid target host"
            );
            host.to_ascii_lowercase()
        };
        (
            Protocol::Tunnel {
                host,
                port,
                tcp,
                udp,
            },
            None,
        )
    } else {
        let insecure = match raw.options.get("allow-insecure") {
            None => false,
            Some(value) => value
                .as_bool()
                .context("allow-insecure must be a boolean")?,
        };
        let identity = if raw.options.contains_key("certificate")
            || raw.options.contains_key("private-key")
        {
            let (cert, key) = (field("certificate")?, field("private-key")?);
            rill_transport::tls::server::acceptor(cert, key)?;
            Some((cert.to_owned(), key.to_owned()))
        } else {
            ensure!(
                !matches!(kind, "naive" | "trusttunnel"),
                "{kind} requires an inline certificate and private-key"
            );
            ensure!(
                matches!(kind, "vless" | "vmess"|"hysteria2-realm") || insecure,
                "{kind} requires inline certificate and private-key or explicit allow-insecure: true"
            );
            None
        };
        if kind == "hysteria2-realm" {
            let token = field("token")?;
            ensure!(
                !token.trim().is_empty() && raw.users.is_none(),
                "realm requires a non-empty token"
            );
            let number = |k: &str, default| {
                raw.options.get(k).map_or(Ok(default), |v| {
                    v.as_u64()
                        .and_then(|n| usize::try_from(n).ok())
                        .context("invalid realm limit")
                })
            };
            let pattern = if raw.options.contains_key("realm-name-pattern") {
                field("realm-name-pattern")?
            } else {
                "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"
            };
            regex::Regex::new(pattern).context("invalid realm pattern")?;
            let proxy_header = if raw.options.contains_key("trusted-proxy-header") {
                field("trusted-proxy-header")?
            } else {
                ""
            };
            ensure!(
                proxy_header
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "invalid proxy header"
            );
            let protocol = Protocol::Realm {
                token: token.into(),
                pattern: pattern.into(),
                max: number("max-realms", 65536)?,
                per_ip: number("max-realms-per-ip", 4)?,
                proxy_header: proxy_header.into(),
            };
            return Ok(ListenerSpec::Server(Box::new(Server {
                protocol,
                identity,
                udp_timeout,
            })));
        }
        if matches!(kind, "tuic" | "hysteria2") {
            let list = |key: &str| -> Result<Vec<String>> {
                let Some(value) = raw.options.get(key) else {
                    return Ok(Vec::new());
                };
                value
                    .as_sequence()
                    .context("expected a list")?
                    .iter()
                    .map(|s| {
                        s.as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .context("invalid list item")
                    })
                    .collect()
            };
            let alpn = list("alpn")?;
            ensure!(alpn.iter().all(|v| v.len() <= 255), "invalid alpn");
            let mut users = Vec::new();
            if let Some(value) = &raw.users {
                for (name, password) in value.as_mapping().context("expected a user map")? {
                    let name = name
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .context("empty username")?;
                    let password = password
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .context("empty password")?;
                    users.push((name.to_owned(), password.to_owned()));
                }
            }
            let (protocol, identity) = if kind == "tuic" {
                let tokens = list("token")?;
                ensure!(
                    !users.is_empty() || !tokens.is_empty(),
                    "tuic requires credentials"
                );
                let mut seen = HashSet::new();
                let users = users
                    .into_iter()
                    .map(|(name, password)| {
                        let uuid = crate::proxy_parser::parse_uuid_literal(&name)
                            .map_err(|_| anyhow::anyhow!("invalid TUIC uuid"))?;
                        ensure!(seen.insert(uuid), "duplicate UUID");
                        Ok((uuid, password))
                    })
                    .collect::<Result<Vec<_>>>()?;
                (
                    Protocol::Tuic {
                        tokens,
                        users,
                        alpn,
                    },
                    identity,
                )
            } else {
                let mut seen = HashSet::new();
                ensure!(
                    !users.is_empty() && users.iter().all(|(_, p)| seen.insert(p)),
                    "hysteria2 requires unique passwords"
                );
                let obfs = if raw.options.contains_key("obfs")
                    || raw.options.contains_key("obfs-password")
                {
                    ensure!(
                        field("obfs")? == "salamander" && !field("obfs-password")?.is_empty(),
                        "invalid hysteria2 obfs"
                    );
                    field("obfs-password")?.into()
                } else {
                    String::new()
                };
                (Protocol::Hysteria2 { users, obfs, alpn }, identity)
            };
            return Ok(ListenerSpec::Server(Box::new(Server {
                protocol,
                identity,
                udp_timeout,
            })));
        } else if kind == "anytls" {
            let users = raw
                .users
                .as_ref()
                .and_then(Value::as_mapping)
                .filter(|u| !u.is_empty())
                .context("anytls requires a non-empty username to password map")?;
            let mut passwords = Vec::new();
            let mut seen = HashSet::new();
            for (user, pass) in users {
                let user = user
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .context("invalid anytls username")?;
                let pass = pass
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .context("invalid anytls password")?;
                ensure!(seen.insert(pass), "duplicate anytls password");
                passwords.push((user.to_owned(), pass.to_owned()));
            }
            return Ok(ListenerSpec::Server(Box::new(Server {
                protocol: Protocol::AnyTls(passwords),
                identity,
                udp_timeout,
            })));
        }
        let users = raw
            .users
            .as_ref()
            .and_then(Value::as_sequence)
            .filter(|u| !u.is_empty())
            .context("non-empty users list required")?;
        let mut passwords = Vec::new();
        let mut ids = Vec::new();
        let mut seen = HashSet::new();
        let key = if matches!(kind, "vmess" | "vless") {
            "uuid"
        } else {
            "password"
        };
        for (i, u) in users.iter().enumerate() {
            let entry = u.as_mapping().context("invalid user")?;
            for k in entry.keys() {
                ensure!(
                    k.as_str() == Some(key)
                        || k.as_str() == Some("username")
                        || (kind == "vmess"
                            && k.as_str() == Some("alterId")
                            && u["alterId"].as_u64() == Some(0))
                        || (kind == "vless"
                            && k.as_str() == Some("flow")
                            && u["flow"].as_str() == Some("")),
                    "unsupported users[{i}] field or flow"
                );
            }
            let name = match u.get("username") {
                None => String::new(),
                Some(Value::Number(n)) => n.to_string(),
                Some(v) => v.as_str().context("invalid username")?.to_owned(),
            };
            let secret = u
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .with_context(|| format!("users[{i}] requires {key}"))?;
            if key == "uuid" {
                let id = crate::proxy_parser::parse_uuid(secret)
                    .map_err(|_| anyhow::anyhow!("invalid users[{i}] uuid"))?;
                ensure!(!ids.iter().any(|(_, v)| *v == id), "duplicate user uuid");
                ids.push((name, id));
            } else {
                if matches!(kind, "naive" | "trusttunnel") {
                    ensure!(
                        !name.is_empty()
                            && !name.contains(':')
                            && !passwords.iter().any(|(n, _)| n == &name),
                        "invalid or duplicate username"
                    );
                } else {
                    ensure!(seen.insert(secret), "duplicate user password");
                }
                passwords.push((name, secret.to_owned()));
            }
        }
        (
            if kind == "vmess" {
                Protocol::Vmess(ids)
            } else if kind == "vless" {
                Protocol::Vless(ids)
            } else if kind == "trusttunnel" {
                Protocol::TrustTunnel(passwords)
            } else if kind == "naive" {
                Protocol::Naive(passwords)
            } else {
                Protocol::Trojan(passwords)
            },
            identity,
        )
    };
    Ok(ListenerSpec::Server(Box::new(Server {
        protocol,
        identity,
        udp_timeout,
    })))
}
