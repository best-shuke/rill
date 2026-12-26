//! Machine-readable diagnostics. Include fixed field names and counts only.
//! URLs, rule contents, credentials and arbitrary YAML values stay out.
use rill_config::Config;
use serde_json::{json, Value};

pub(super) fn report(config: &Config) -> Value {
    let raw = &config.raw;
    let mut issues = Vec::new();
    let mut add = |field: &str, status: &str, detail: &str| {
        issues.push(json!({"field":field,"status":status,"detail":detail}));
    };
    if raw.listeners.as_ref().is_some_and(|l| !l.is_empty()) {
        add(
            "listeners",
            "restart_required",
            "Named listener edits take effect at startup",
        );
    }
    if let Some(tun) = &raw.tun {
        for (key, value) in [
            ("tun.auto-redirect", &tun.auto_redirect),
            (
                "tun.endpoint-independent-nat",
                &tun.endpoint_independent_nat,
            ),
            ("tun.mtu-v6", &tun.mtu_v6),
            ("tun.include-uid", &tun.include_uid),
            ("tun.exclude-uid", &tun.exclude_uid),
        ] {
            if value.is_some() {
                add(key, "ignored", "Unsupported TUN option");
            }
        }
        if !cfg!(target_os = "linux") && tun.strict_route == Some(true) {
            add(
                "tun.strict-route",
                "ignored",
                "IPv6 blocking is implemented on Linux only",
            );
        }
        if !cfg!(target_os = "linux")
            && matches!(
                tun.stack.as_ref().and_then(serde_yaml::Value::as_str),
                Some("system" | "mixed")
            )
        {
            add("tun.stack", "fallback", "Using lwIP on this platform");
        }
    }
    if let Some(dns) = &raw.dns {
        if dns.prefer_h3 == Some(true) {
            add("dns.prefer-h3", "ignored", "DoH uses HTTP/2 or HTTP/1.1");
        }
        let mut inspect = |field: &str, url: &str| {
            if url.starts_with("quic://") {
                add(field, "fallback", "DoQ uses DNS over TLS");
            } else if url.starts_with("sdns://") {
                add(field, "ignored", "DNS stamps are unsupported");
            } else if let Ok(entry) = rill_dns::NameServerEntry::parse(url) {
                if !entry.ignored_parameters.is_empty() {
                    add(field, "ignored", "Unsupported nameserver parameters");
                }
                if entry.proxy.as_deref().is_some_and(|name| {
                    !matches!(name, "DIRECT" | "RULES") && !config.proxies.contains_key(name)
                }) {
                    add(
                        field,
                        "unavailable",
                        "Undefined DNS outbound. Use #sni=hostname for a TLS name",
                    );
                }
            }
        };
        for (field, list) in [
            ("dns.nameserver", &dns.nameserver),
            ("dns.fallback", &dns.fallback),
            ("dns.default-nameserver", &dns.default_nameserver),
            ("dns.proxy-server-nameserver", &dns.proxy_server_nameserver),
            ("dns.direct-nameserver", &dns.direct_nameserver),
        ] {
            for url in list.iter().flatten() {
                inspect(field, url);
            }
        }
        for policy in dns.nameserver_policy.iter().flat_map(|m| m.values()) {
            for url in policy.as_urls() {
                inspect("dns.nameserver-policy", url);
            }
        }
    }
    issues.sort_by_cached_key(Value::to_string);
    issues.dedup();
    json!({"schema":1,"valid":true,"issues":issues,
        "effective":{"rules":config.rules.len(),"proxies_including_builtin":config.proxies.len(),
        "named_listeners":config.listeners.named.len(),"dns":config.dns.enabled,
        "tcp_concurrent":config.general.tcp_concurrent,"unified_delay":raw.unified_delay.unwrap_or(false)}})
}
