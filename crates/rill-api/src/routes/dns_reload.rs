//! DNS reconciliation shared by config reloads, API edits and provider refreshes.
use super::*;

/// `true` when the `dns:` section references runtime objects outside
/// itself: `#name`-tagged nameservers capture `Arc<dyn Proxy>` snapshots
/// at resolver-build time, and `rule-set:` nameserver-policy keys resolve
/// against the rule-provider registry. When either config references
/// them, a proxies/groups/rule-providers change must also rebuild DNS —
/// otherwise the resolver keeps dialing through adapters the new route
/// table no longer owns (issue #514 review).
pub(super) fn dns_uses_runtime_refs(raw: &RawConfig) -> bool {
    dns_uses_proxy_refs(raw) || rill_config::dns_parser::dns_needs_rule_providers(raw)
}

/// `true` when the `dns:` section names a proxy adapter (`#name` tags) —
/// the subset of runtime refs that capture `Arc<dyn Proxy>` at build time.
/// Unlike `rule-set:` policy matchers (whose providers live in
/// `state.rule_providers` and refresh independently), a retained resolver
/// must be rebuilt whenever the route table's registry generation is
/// replaced, so this subset forces a rebuild on every commit (issue #533).
fn dns_uses_proxy_refs(raw: &RawConfig) -> bool {
    let Some(dns) = raw.dns.as_ref() else {
        return false;
    };
    // Only a node or group name captures adapters: option parameters
    // (`#h3=true`), `#DIRECT` and the live `#RULES` router capture none.
    // An entry that does not parse is counted whenever it has a fragment.
    let tagged = |s: &str| {
        rill_dns::upstream::NameServerEntry::parse(s).map_or(s.contains('#'), |entry| {
            entry
                .proxy
                .is_some_and(|name| name != "DIRECT" && name != "RULES")
        })
    };
    let urls_tagged = |urls: &Option<Vec<String>>| {
        urls.as_deref()
            .is_some_and(|us| us.iter().map(String::as_str).any(tagged))
    };
    urls_tagged(&dns.nameserver)
        || urls_tagged(&dns.fallback)
        || urls_tagged(&dns.default_nameserver)
        || urls_tagged(&dns.proxy_server_nameserver)
        || urls_tagged(&dns.direct_nameserver)
        || dns
            .nameserver_policy
            .as_ref()
            .is_some_and(|m| m.iter().any(|(_k, v)| v.as_urls().into_iter().any(tagged)))
}

/// `true` when two raw configs carry identical DNS-relevant inputs —
/// `dns:` plus `hosts:`, `ipv6`, and `geodata`, which all feed the
/// resolver build. Compared structurally (the `Raw*` types derive
/// `PartialEq`; map sections are order-insensitive, list sections keep
/// list order — same semantics the JSON comparison had, without building
/// a DOM per commit). Runtime references force a rebuild independently.
/// Strictness affects validation even when the YAML under DNS is unchanged.
fn dns_inputs_equal(a: &RawConfig, b: &RawConfig) -> bool {
    // `geox-url` is the top-level alias for `geodata.url.*` — it feeds the
    // same `parse_geodata` result, so it joins the DNS-input comparison.
    a.dns == b.dns
        && a.hosts == b.hosts
        && a.ipv6 == b.ipv6
        && a.geodata == b.geodata
        && a.geox_url == b.geox_url
        && rill_config::geodata_mode(a) == rill_config::geodata_mode(b)
        && a.strict.unwrap_or(false) == b.strict.unwrap_or(false)
}

/// Decide whether `candidate` requires a DNS rebuild, and if so parse it.
/// `raw_config` must still hold the PRE-commit raw when this runs — the
/// comparison is old-vs-candidate. Shared by the API commit paths and the
/// subscription refresh loop (issue #514). `None` means unchanged — the
/// running resolver stays — which is only possible when neither side uses
/// `#name`/`rule-set:` runtime refs: those capture adapters whose registry
/// generation dies with the route swap, so they force a rebuild even on
/// unrelated changes (issue #533). `Err` rejects the whole mutation (issue
/// #514): a broken dns section must fail the PUT, not silently persist
/// while the process keeps resolving through the old resolver.
/// `rule_providers` is the CANDIDATE build's provider set
/// (`RebuildResult::rule_providers`) — `rule-set:` policy matchers clone
/// these Arcs so the resolver shares one provider object with the rules
/// and the live registry the commit installs (issue #533 review).
/// `prefetched_payloads` is the same build's payload snapshot
/// (`RebuildResult::prefetched_payloads`) — the DNS geo scan and private
/// provider load reuse those bytes instead of re-fetching them (issue
/// #543). Pass `None` only when no routing rebuild ran for this commit.
/// `prior_resolver` is the resolver generation being replaced — the
/// tunnel's live resolver — so the rebuild can carry the fake-IP pool
/// over when the range and store identity (in-memory vs the same
/// backing file) are unchanged (issue #514 review follow-up).
/// `dialer_registry` is the registry generation `proxies` was published
/// into — the candidate build's own cell. Provider fetch contexts built
/// here retain it so chained download adapters keep resolving after later
/// rebuilds (issue #533).
///
/// Callers must hold the `CONFIG_MUTATION` lane — the old-vs-candidate
/// comparison is only meaningful while no sibling commit can interleave
/// (issue #543).
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct piece of one commit's rebuild context"
)]
pub async fn reconcile_dns_config(
    raw_config: &RwLock<RawConfig>,
    candidate: &RawConfig,
    config_path: Option<&str>,
    proxies: &std::collections::HashMap<smol_str::SmolStr, Arc<dyn rill_common::Proxy>>,
    rule_providers: Option<&HashMap<String, Arc<rill_config::rule_provider::RuleProvider>>>,
    prefetched_payloads: Option<&Arc<rill_config::rule_provider::PrefetchedPayloads>>,
    prior_resolver: Option<Arc<rill_dns::Resolver>>,
    dialer_registry: Option<&rill_proxy::dialer::ProxyRegistry>,
) -> Result<Option<rill_config::DnsConfig>, (StatusCode, String)> {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    let unchanged = {
        let old = raw_config.read();
        // `#name`/`rule-set:` references capture objects whose identity is
        // generation-bound: proxy Arcs die with this commit's registry
        // cell, and a retained resolver's provider matchers would orphan
        // the moment the commit swaps `state.rule_providers` — they would
        // keep working but miss every later `PUT /providers/rules/{name}`
        // refresh (issue #533 review). Rebuild whenever either side has
        // them, even when the raw inputs compare equal.
        dns_inputs_equal(&old, candidate)
            && !dns_uses_runtime_refs(&old)
            && !dns_uses_runtime_refs(candidate)
    };
    if unchanged {
        return Ok(None);
    }
    let cache_dir = config_path
        .filter(|p| !p.is_empty())
        .map(rill_config::resource_cache_dir_for_config_path);
    rill_config::parse_dns_from_raw(
        candidate,
        cache_dir.as_deref(),
        proxies,
        rule_providers,
        prefetched_payloads,
        prior_resolver.as_deref(),
        dialer_registry,
    )
    .await
    .map(Some)
    .map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("dns config rebuild failed: {e}"),
        )
    })
}

/// Publish `dns.resolver` to every consumer that must not lag a route
/// swap: the tunnel slot, the process-wide host-resolver hook, and a live
/// standalone `dns.listen` server's resolver slot.
///
/// Commit paths call this BEFORE `update_routing`/`reload_routing` — the
/// swap drops the old `RouteTable` and its dialer-registry cell, so a
/// consumer still serving the old resolver would see its chained `#name`
/// upstreams fail closed until `publish_dns` ran (issue #533 review).
/// Idempotent: `publish_dns` re-runs the same installs (and additionally
/// handles listener rebinds). Writing the slot of a soon-to-be-rebound
/// server is harmless — it either keeps serving on the new generation or
/// is torn down moments later.
///
/// Callers must hold the `CONFIG_MUTATION` lane (issue #543) — the slot
/// swap must be ordered against the commit that produced `dns`.
pub fn install_resolver_everywhere(
    tunnel: &Tunnel,
    dns_server: &RwLock<Option<DnsServerHandle>>,
    dns: &rill_config::DnsConfig,
) {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    tunnel.set_resolver(Arc::clone(&dns.resolver));

    // Same host-resolver policy as `main.rs` startup: installed whenever
    // DNS is enabled, unconditionally on VPN platforms where it is the
    // only thing keeping proxy-server lookups off libc `getaddrinfo`.
    const VPN_PLATFORM: bool = cfg!(any(target_os = "android", target_os = "ios"));
    if dns.enabled || VPN_PLATFORM {
        rill_common::set_host_resolver(Arc::new(
            rill_dns::ResolverHostHook::new_with_proxy_resolver(
                Arc::clone(&dns.resolver),
                dns.proxy_resolver.clone(),
            ),
        ));
    } else {
        rill_common::clear_host_resolver();
    }

    if let Some(h) = dns_server.read().as_ref() {
        *h.resolver_slot.write() = Arc::clone(&dns.resolver);
    }
}

/// Publish a rebuilt [`rill_config::DnsConfig`]: swap the tunnel's resolver
/// slot (routing lookups + built-in DIRECT), refresh the standalone DNS
/// server (in-place resolver swap when the listen addr is unchanged,
/// rebind otherwise), and re-install the process-wide host-resolver hook
/// under the same policy startup uses (issue #514). Callers must hold
/// the `CONFIG_MUTATION` lane (issue #543).
pub async fn publish_dns(
    tunnel: &Tunnel,
    dns_server: &RwLock<Option<DnsServerHandle>>,
    dns: &rill_config::DnsConfig,
) {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    install_resolver_everywhere(tunnel, dns_server, dns);

    // Standalone `dns.listen` server keep-decision: `keep` also requires a
    // live serve task — the slot was already swapped above, so an
    // unchanged listen addr with a live task needs nothing more.
    {
        let guard = dns_server.read();
        if let Some(h) = guard.as_ref() {
            if dns.enabled && dns.listen_addr == Some(h.listen) && !h.task.is_finished() {
                info!("DNS resolver hot-swapped on unchanged listen socket");
                return;
            }
        }
    }

    // Listen addr changed, server toggled, or its task died: bind the new
    // socket BEFORE tearing the old listener down — a failed bind must not
    // strand the running server (the config is already committed; the old
    // listener is the only working path left).
    let new_bound = if dns.enabled {
        match dns.listen_addr {
            Some(addr) => {
                let server = rill_dns::DnsServer::new(Arc::clone(&dns.resolver), addr);
                let slot = server.resolver_slot();
                match server.bind().await {
                    Ok(bound) => Some((bound, slot)),
                    Err(e) => {
                        warn!("dns.listen {addr} bind failed after config reload: {e}");
                        None
                    }
                }
            }
            None => None,
        }
    } else {
        None
    };
    match new_bound {
        Some((bound, slot)) => {
            let task = tokio::spawn(async move {
                if let Err(e) = bound.run().await {
                    warn!("DNS server error: {e}");
                }
            });
            // Install the new handle BEFORE tearing the old listener down:
            // `replace` commits the swap synchronously, so a cancellation
            // in the abort/await below can never leave the slot empty with
            // zero DNS listeners (issue #621).
            let old = dns_server.write().replace(DnsServerHandle {
                listen: dns.listen_addr.unwrap(),
                task,
                resolver_slot: slot,
            });
            if let Some(old) = old {
                old.task.abort();
                let _ = old.task.await;
            }
        }
        None => {
            // No new listener. Two sub-cases: the config turned the server
            // OFF (`!dns.enabled || listen_addr: None`) — tear the old one
            // down — or a rebind FAILED while the config still wants one —
            // keep the old listener alive (a live-but-stale listener beats
            // none; the config is already committed). All parking_lot guard
            // work stays inside the block — only the Send-able handle
            // escapes, so the abort/await below keeps this future Send.
            let old = {
                let mut guard = dns_server.write();
                let wanted = dns.enabled && dns.listen_addr.is_some();
                match guard.take() {
                    Some(old) if wanted && !old.task.is_finished() => {
                        warn!(
                            "dns.listen rebind failed; keeping existing listener on {}",
                            old.listen
                        );
                        // The socket stays, but the resolver generation
                        // must still follow — `tunnel.set_resolver` already
                        // swapped routing; leaving the kept listener on its
                        // old slot would serve a stale generation
                        // (issue #514 review).
                        *old.resolver_slot.write() = Arc::clone(&dns.resolver);
                        *guard = Some(old);
                        None
                    }
                    other => other,
                }
            };
            if let Some(old) = old {
                old.task.abort();
                let _ = old.task.await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_in_dns_build_options_invalidate_the_resolver() {
        let raw: RawConfig =
            serde_yaml::from_str("dns: {enable: true, fallback: [1.1.1.1]}").unwrap();
        let mut next = raw.clone();
        next.geodata_mode = Some(true);
        assert!(!dns_inputs_equal(&raw, &next));
        next.geodata_mode = Some(false);
        next.strict = Some(false);
        assert!(dns_inputs_equal(&raw, &next));
        next.strict = Some(true);
        assert!(!dns_inputs_equal(&raw, &next));
    }

    /// Issue #533: a `#name` nameserver captures adapters whose registry
    /// generation dies with every route swap, and a `rule-set:` policy key
    /// captures provider Arcs whose identity dies when the commit swaps
    /// `state.rule_providers` — a retained resolver would keep matching
    /// against orphaned objects. When either ref exists the resolver must
    /// rebuild on EVERY commit; "unchanged" is only valid without them
    /// (issue #533 review).
    #[test]
    fn runtime_refs_force_dns_rebuild_on_identical_inputs() {
        let raw_with_tag: RawConfig =
            serde_yaml::from_str("dns:\n  enable: true\n  nameserver:\n    - tcp://1.1.1.1#P\n")
                .unwrap();
        // Identical raw on both sides — dns_inputs_equal says unchanged, but
        // the proxy ref must override (its adapters' cell died in the swap).
        assert!(dns_inputs_equal(&raw_with_tag, &raw_with_tag));
        assert!(dns_uses_proxy_refs(&raw_with_tag));

        let unchanged = dns_inputs_equal(&raw_with_tag, &raw_with_tag)
            && !dns_uses_runtime_refs(&raw_with_tag)
            && !dns_uses_runtime_refs(&raw_with_tag);
        assert!(!unchanged, "a `#name` nameserver must force a rebuild");

        // Fragments that name no adapter capture nothing, so they must not
        // force a rebuild (and a re-bootstrap) on every commit.
        for fragment in ["h3=true", "DIRECT&ecs=1.2.3.0/24", "RULES", "sni=one.one"] {
            let raw: RawConfig = serde_yaml::from_str(&format!(
                "dns:\n  enable: true\n  nameserver: ['tcp://1.1.1.1#{fragment}']\n  \
                 nameserver-policy:\n    a.test: 'tcp://1.1.1.1#{fragment}'\n"
            ))
            .unwrap();
            assert!(!dns_uses_proxy_refs(&raw), "#{fragment}");
        }
        let raw: RawConfig = serde_yaml::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    a.test: 'tcp://1.1.1.1#h3=true&P'\n",
        )
        .unwrap();
        assert!(dns_uses_proxy_refs(&raw));

        // rule-set: policy refs also force a rebuild — the matcher holds
        // provider Arcs that must track the committed generation's set.
        let raw_with_ruleset: RawConfig = serde_yaml::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    'rule-set:cn':\n      - 223.5.5.5\nrule-providers:\n  cn:\n    type: inline\n    behavior: domain\n    payload: [example.cn]\n",
        )
        .unwrap();
        assert!(!dns_uses_proxy_refs(&raw_with_ruleset));
        assert!(dns_uses_runtime_refs(&raw_with_ruleset));
        let unchanged = dns_inputs_equal(&raw_with_ruleset, &raw_with_ruleset)
            && !dns_uses_runtime_refs(&raw_with_ruleset)
            && !dns_uses_runtime_refs(&raw_with_ruleset);
        assert!(!unchanged, "a `rule-set:` policy ref must force a rebuild");

        let raw_plain: RawConfig =
            serde_yaml::from_str("dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n").unwrap();
        assert!(!dns_uses_runtime_refs(&raw_plain));
        assert!(
            dns_inputs_equal(&raw_plain, &raw_plain)
                && !dns_uses_runtime_refs(&raw_plain)
                && !dns_uses_runtime_refs(&raw_plain)
        );
    }

    /// `geox-url` feeds `parse_geodata`, which feeds the DNS build — two
    /// raws that differ ONLY in `geox-url` must compare unequal, otherwise a
    /// `PUT /configs` that touches just the alias would be judged unchanged
    /// and skip the resolver-side geodata reparse.
    #[test]
    fn dns_inputs_equal_counts_geox_url() {
        let raw_a: RawConfig =
            serde_yaml::from_str("dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n").unwrap();
        let raw_b: RawConfig = serde_yaml::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n\
             geox-url:\n  mmdb: https://cdn.test/Country.mmdb\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        assert!(dns_inputs_equal(&raw_b, &raw_b));
    }
}
