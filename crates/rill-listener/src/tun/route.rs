//! RAII route installation for the TUN inbound's `auto-route`.
//!
//! v1 deliberately routes only the fake-IP range into the device (see the
//! module docs in `mod.rs` for the loop-freedom argument). Routes are added
//! with the blocking `route_manager` API at listener startup and removed on
//! drop; a failed add is a warning, not a fatal error, because the device
//! subnet's own on-link route frequently already covers the range (in which
//! case some platforms report "route exists").

use std::net::IpAddr;

use ipnet::IpNet;
#[cfg(target_os = "linux")]
use route_manager::RouteKind;
use route_manager::{Route, RouteManager};
use tracing::{debug, warn};

pub(super) struct RouteGuard {
    manager: RouteManager,
    installed: Vec<Route>,
}

impl RouteGuard {
    /// Keep working exclusions during a retry. Remember only successful
    /// additions so a partially failed batch can be retried independently.
    pub(super) fn reconcile(&mut self, wanted: &[Route]) -> std::io::Result<bool> {
        // Link loss can remove kernel routes while the guard survives.
        // Do not take ownership of a matching route installed by another app.
        let live = self.manager.list()?;
        let present = |route: &Route| {
            live.iter().any(|r| {
                main_table(r)
                    && unicast(r)
                    && !if_scoped(r)
                    && r.destination() == route.destination()
                    && r.prefix() == route.prefix()
                    && r.if_index() == route.if_index()
                    && r.gateway() == route.gateway()
            })
        };
        let mut complete = true;
        self.installed.retain(|r| {
            if !present(r) {
                return false;
            }
            if wanted.contains(r) {
                return true;
            }
            if let Err(e) = self.manager.delete(r) {
                debug!("tun: removing obsolete exclusion {r}: {e}");
                complete = false;
                return true;
            }
            false
        });
        for route in wanted {
            if !present(route) && !self.installed.contains(route) {
                match self.manager.add(route) {
                    Ok(()) => self.installed.push(route.clone()),
                    Err(e) => {
                        warn!("tun: retrying failed exclusion {route}: {e}");
                        complete = false;
                    }
                }
            }
        }
        Ok(complete)
    }

    /// Install one on-link route per net through interface `if_index`.
    /// Individual failures are logged and skipped so a pre-existing
    /// equivalent route does not abort listener startup.
    pub(super) fn setup(if_index: u32, nets: &[IpNet]) -> std::io::Result<Self> {
        let routes = nets
            .iter()
            .map(|net| Route::new(net.network(), net.prefix_len()).with_if_index(if_index))
            .collect();
        Self::install(routes, false)
    }

    /// Install `routes` as given — the global scope's exclusions through
    /// the physical gateway and strict-route's unreachable routes, which no
    /// device owns. With `replace_stale`, an identical route a crashed
    /// predecessor left behind is deleted first: nothing else would ever
    /// remove it, and the add would fail on it.
    pub(super) fn install(routes: Vec<Route>, replace_stale: bool) -> std::io::Result<Self> {
        let mut manager = RouteManager::new()?;
        let mut installed = Vec::with_capacity(routes.len());
        for route in routes {
            if replace_stale && manager.delete(&route).is_ok() {
                debug!("tun auto-route: removed a stale {route}");
            }
            match manager.add(&route) {
                Ok(()) => {
                    debug!("tun auto-route: added {route}");
                    installed.push(route);
                }
                Err(e) => warn!(
                    "tun auto-route: failed to add {route}: {e} \
                     (continuing — an equivalent route may already exist)"
                ),
            }
        }
        Ok(Self { manager, installed })
    }
}

/// One consistent view of both uplinks. The interface alone cannot
/// distinguish two Wi-Fi networks or an IPv6-only gateway change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Defaults {
    pub name: String,
    addresses: Vec<IpAddr>,
    v4: (Option<IpAddr>, u32),
    v6: Option<(Option<IpAddr>, u32)>,
}

impl Defaults {
    pub(super) fn index(&self) -> u32 {
        self.v4.1
    }
}

fn physical(routes: &[Route], v6: bool, tun_index: u32) -> Option<&Route> {
    routes
        .iter()
        .filter(|r| {
            r.prefix() == 0
                && r.destination().is_ipv6() == v6
                && r.destination().is_unspecified()
                && unicast(r)
                && !if_scoped(r)
                && main_table(r)
                && r.if_index().is_some_and(|i| i != tun_index)
        })
        .min_by_key(|r| {
            #[cfg(target_os = "windows")]
            if !v6 {
                return default_candidate(r).metric;
            }
            metric(r)
        })
}

pub(super) fn defaults(tun_index: u32) -> std::io::Result<Option<Defaults>> {
    let routes = RouteManager::new()?.list()?;
    let Some(v4) = physical(&routes, false, tun_index) else {
        return Ok(None);
    };
    let Some(name) = v4.if_name().cloned() else {
        return Ok(None);
    };
    let key = |r: &Route| {
        (
            r.gateway(),
            r.if_index().expect("physical route has an index"),
        )
    };
    let v6 = physical(&routes, true, tun_index);
    let mut addresses: Vec<_> = getifaddrs::getifaddrs()?
        .filter(|addr| {
            addr.index.is_some()
                && (addr.index == v4.if_index() || addr.index == v6.and_then(Route::if_index))
        })
        .filter_map(|addr| addr.address.ip_addr())
        .collect();
    addresses.sort_unstable();
    Ok(Some(Defaults {
        name,
        addresses,
        v4: key(v4),
        v6: v6.map(key),
    }))
}

/// A forwarding route — not an unreachable/blackhole one (Linux, macOS;
/// Windows lists forwarding routes only).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unicast(route: &Route) -> bool {
    route.kind() == route_manager::RouteKind::Unicast
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn unicast(_route: &Route) -> bool {
    true
}

/// The route's metric, lower wins; macOS routes have none.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn metric(route: &Route) -> u32 {
    route.metric().unwrap_or(0)
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn metric(_route: &Route) -> u32 {
    0
}

/// macOS `RTF_IFSCOPE`: a default only sockets scoped to its interface use
/// (every non-primary interface has one).
#[cfg(target_os = "macos")]
fn if_scoped(route: &Route) -> bool {
    route.if_scope()
}
#[cfg(not(target_os = "macos"))]
fn if_scoped(_route: &Route) -> bool {
    false
}

/// Linux lists every routing table; only `main` holds the default route
/// the host actually uses.
#[cfg(target_os = "linux")]
fn main_table(route: &Route) -> bool {
    const RT_TABLE_MAIN: u8 = 254;
    route.table() == RT_TABLE_MAIN
}
#[cfg(not(target_os = "linux"))]
fn main_table(_route: &Route) -> bool {
    true
}

/// `route-exclude-address` under global scope: each prefix through the
/// physical default of its family, more specific than the TUN's split
/// routes so it keeps bypassing the device. A family without a physical
/// default has nothing to route its exclusions through and is skipped.
pub(super) fn exclusion_routes(nets: &[IpNet], tun_index: u32) -> std::io::Result<Vec<Route>> {
    let table = RouteManager::new()?.list()?;
    let mut routes = Vec::with_capacity(nets.len());
    for v6 in [false, true] {
        let family: Vec<&IpNet> = nets
            .iter()
            .filter(|n| matches!(n, IpNet::V6(_)) == v6)
            .collect();
        if family.is_empty() {
            continue;
        }
        let Some(default) = physical(&table, v6, tun_index) else {
            warn!(
                "tun route-exclude-address: no physical IPv{} default route — {} \
                 exclusion(s) not installed",
                if v6 { 6 } else { 4 },
                family.len()
            );
            continue;
        };
        let gateway = default.gateway();
        let if_index = default.if_index().expect("physical route has an index");
        for net in family {
            let mut route = Route::new(net.network(), net.prefix_len()).with_if_index(if_index);
            if let Some(gateway) = gateway {
                route = route.with_gateway(gateway);
            }
            routes.push(route);
        }
    }
    Ok(routes)
}

/// Global scope's return traffic under strict reverse-path filtering.
///
/// A reply to a dial bound to the physical interface arrives on that
/// interface, but the kernel's reverse-path lookup for its source picks the
/// TUN's split route — so with `rp_filter = 1` (strict; the default for new
/// interfaces on RHEL-family hosts) every such reply is dropped and DIRECT
/// dials time out. While global scope binds outbound sockets to an
/// interface, its filter is loosened to `2` (any route back suffices — the
/// systemd and Ubuntu default) and restored on drop. The effective value is
/// the larger of `all` and the interface's own, so only the interface is
/// touched. IPv6 has no such filter.
pub(super) struct RpFilterGuard {
    #[cfg(target_os = "linux")]
    iface: String,
    #[cfg(target_os = "linux")]
    previous: String,
}

impl RpFilterGuard {
    /// Loosen `iface` if its effective filter is strict; `None` when there
    /// is nothing to do (already loose or off, not Linux, or unreadable).
    #[cfg(target_os = "linux")]
    pub(super) fn loosen(iface: &str) -> Option<Self> {
        let path = |name: &str| format!("/proc/sys/net/ipv4/conf/{name}/rp_filter");
        let read = |name: &str| -> Option<u8> {
            std::fs::read_to_string(path(name))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        let own = read(iface)?;
        if read("all").unwrap_or(0).max(own) != 1 {
            return None;
        }
        if let Err(e) = std::fs::write(path(iface), "2") {
            warn!(
                "tun: rp_filter on '{iface}' is strict and could not be loosened ({e}); \
                 replies to DIRECT dials may be dropped"
            );
            return None;
        }
        tracing::info!("tun: rp_filter on '{iface}' loosened from 1 to 2 for return traffic");
        Some(Self {
            iface: iface.to_owned(),
            previous: own.to_string(),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn loosen(_iface: &str) -> Option<Self> {
        None
    }
}

#[cfg(target_os = "linux")]
impl Drop for RpFilterGuard {
    fn drop(&mut self) {
        // The interface may be gone by now (unplugged); nothing to restore then.
        let path = format!("/proc/sys/net/ipv4/conf/{}/rp_filter", self.iface);
        if std::fs::write(&path, &self.previous).is_ok() {
            debug!(
                "tun: rp_filter on '{}' restored to {}",
                self.iface, self.previous
            );
        }
    }
}

/// strict-route without IPv6 in the device: all global IPv6 unreachable,
/// as mihomo does on Linux, so it cannot leave by the physical interface
/// and bypass the proxy. Two `/1`s outrank the physical `::/0` the same
/// way the split routes do; on-link prefixes (the LAN, link-local) stay
/// reachable, as their IPv4 counterparts do.
#[cfg(target_os = "linux")]
pub(super) fn strict_ipv6_routes() -> Vec<Route> {
    ["::/1", "8000::/1"]
        .into_iter()
        .map(|cidr| {
            let net: IpNet = cidr.parse().expect("static CIDR parses");
            Route::new(net.network(), net.prefix_len()).with_kind(RouteKind::Unreachable)
        })
        .collect()
}
/// Not installed outside Linux (see the call site): macOS has no strict
/// routing in mihomo, and Windows blocks with filters rather than routes.
#[cfg(not(target_os = "linux"))]
pub(super) fn strict_ipv6_routes() -> Vec<Route> {
    Vec::new()
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        for route in &self.installed {
            if let Err(e) = self.manager.delete(route) {
                warn!("tun auto-route: failed to remove {route}: {e}");
            }
        }
    }
}

/// Detect the physical interface carrying the IPv4 default route, for
/// global route scope's outbound-socket binding (#375).
///
/// - Linux reads `/proc/net/route` and returns the interface of the lowest-metric
///   UP `0.0.0.0/0` entry.
/// - macOS and Windows list the routing table (`route_manager`) and return
///   the interface of the best `0.0.0.0/0` route — see
///   [`pick_default_interface`]. On Windows the name is the interface
///   alias (`Ethernet`, `Wi-Fi`, …).
///
/// The TUN's own split defaults are never the answer, even when they are
/// installed: a config reload detects the new configuration's interface
/// while the old global-scope listener's routes still exist (issue #695),
/// and the kernel lists `0.0.0.0/1` *before* the real default — so the
/// mask must be `/0`, not just the destination.
pub(super) fn default_interface() -> std::io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/route")?;
        parse_default_interface(&table).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no IPv4 default route found in /proc/net/route",
            )
        })
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        let routes = RouteManager::new()?.list()?;
        pick_default_interface(routes.iter().map(default_candidate)).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no IPv4 default route found in the routing table",
            )
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "default-interface auto-detection is not implemented on this platform \
             (Linux, macOS and Windows only; #375)",
        ))
    }
}

/// The fields of a routing-table entry that decide default-interface
/// detection on macOS and Windows, lifted out of `route_manager::Route`
/// (whose platform-specific accessors only exist on their own target) so
/// the selection is unit-testable on every host.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
#[derive(Debug, Clone)]
struct DefaultCandidate {
    destination: std::net::IpAddr,
    prefix: u8,
    if_name: Option<String>,
    /// macOS `RTF_IFSCOPE`: a default that only applies to sockets already
    /// scoped to its interface — every non-primary interface has one.
    scoped: bool,
    /// Effective metric, lower wins. Windows: route metric + interface
    /// metric. macOS has no metric; the table order decides.
    metric: u32,
}

#[cfg(target_os = "macos")]
fn default_candidate(route: &Route) -> DefaultCandidate {
    DefaultCandidate {
        destination: route.destination(),
        prefix: route.prefix(),
        if_name: route.if_name().cloned(),
        scoped: route.if_scope(),
        metric: 0,
    }
}

#[cfg(target_os = "windows")]
fn default_candidate(route: &Route) -> DefaultCandidate {
    let interface_metric = route
        .if_index()
        .and_then(rill_common::outbound_iface::interface_metric_v4)
        .unwrap_or(0);
    DefaultCandidate {
        destination: route.destination(),
        prefix: route.prefix(),
        if_name: route.if_name().cloned(),
        scoped: false,
        metric: route.metric().unwrap_or(0).saturating_add(interface_metric),
    }
}

/// Pure selection behind [`default_interface`] on macOS and Windows: the
/// interface of the unscoped IPv4 `0.0.0.0/0` route with the lowest
/// metric, the first listed winning a tie. Requiring prefix `/0` skips the
/// TUN's own `0.0.0.0/1` split route, which shares the destination.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn pick_default_interface(routes: impl IntoIterator<Item = DefaultCandidate>) -> Option<String> {
    routes
        .into_iter()
        .filter(|r| {
            r.prefix == 0
                && r.destination == std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                && !r.scoped
        })
        .filter_map(|r| r.if_name.map(|name| (r.metric, name)))
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, name)| name)
}

/// Pure parser behind [`default_interface`], split out for unit testing on
/// every host (hence `test` in the cfg — only Linux uses it at runtime).
/// `/proc/net/route` columns: Iface, Destination (hex LE),
/// Gateway, Flags (hex; bit 0 = RTF_UP), RefCnt, Use, Metric, Mask, … A
/// default route has destination `00000000`, mask `00000000` (a split
/// `0.0.0.0/1` shares the destination but has mask `00000080`) and the UP
/// flag set.
#[cfg(any(target_os = "linux", test))]
fn parse_default_interface(table: &str) -> Option<String> {
    let mut best = None;
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let [iface, dest, _gateway, flags, _refcnt, _use, cost, mask, ..] = cols[..] else {
            continue;
        };
        let up = u32::from_str_radix(flags, 16).is_ok_and(|f| f & 0x1 != 0);
        if dest == "00000000" && mask == "00000000" && up {
            let Ok(cost) = cost.parse::<u32>() else {
                continue;
            };
            if best.is_none_or(|(old, _)| cost < old) {
                best = Some((cost, iface));
            }
        }
    }
    best.map(|(_, iface)| iface.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{parse_default_interface, pick_default_interface, DefaultCandidate};

    #[test]
    fn linux_default_prefers_lower_metric_even_if_listed_last() {
        let table = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 A 0003 0 0 300 00000000\nen1 00000000 B 0003 0 0 10 00000000";
        assert_eq!(parse_default_interface(table).as_deref(), Some("en1"));
    }

    #[test]
    fn changing_gateway_or_ipv6_changes_snapshot() {
        let mut defaults = super::Defaults {
            name: "en0".into(),
            addresses: vec![],
            v4: (Some("192.0.2.1".parse().unwrap()), 1),
            v6: None,
        };
        let before = defaults.clone();
        defaults.v4.0 = Some("192.0.2.2".parse().unwrap());
        assert_ne!(before, defaults);
        let before = defaults.clone();
        defaults.v6 = Some((None, 1));
        assert_ne!(before, defaults);
    }

    fn candidate(net: &str, if_name: &str, scoped: bool, metric: u32) -> DefaultCandidate {
        let net: ipnet::IpNet = net.parse().unwrap();
        DefaultCandidate {
            destination: net.addr(),
            prefix: net.prefix_len(),
            if_name: Some(if_name.to_string()),
            scoped,
            metric,
        }
    }

    /// A macOS table with two uplinks: the primary's default is unscoped,
    /// the secondary's carries `RTF_IFSCOPE` (`netstat -rn` flags `UGScg`
    /// vs `UGScIg`).
    #[test]
    fn macos_picks_the_unscoped_default() {
        let table = [
            candidate("0.0.0.0/0", "en0", true, 0),
            candidate("0.0.0.0/0", "en1", false, 0),
            candidate("127.0.0.0/8", "lo0", false, 0),
            candidate("192.168.0.0/24", "en1", false, 0),
            candidate("::/0", "utun0", false, 0),
        ];
        assert_eq!(pick_default_interface(table).as_deref(), Some("en1"));
    }

    /// Windows ranks defaults by route metric + interface metric; with
    /// automatic metrics the route metric ties at 0 and the interface
    /// decides.
    #[test]
    fn windows_picks_the_lowest_effective_metric() {
        let table = [
            candidate("0.0.0.0/0", "Wi-Fi", false, 35),
            candidate("0.0.0.0/0", "Ethernet", false, 25),
            candidate("::/0", "Ethernet 2", false, 5),
        ];
        assert_eq!(pick_default_interface(table).as_deref(), Some("Ethernet"));
        // A tie keeps table order.
        let tie = [
            candidate("0.0.0.0/0", "Ethernet", false, 25),
            candidate("0.0.0.0/0", "Wi-Fi", false, 25),
        ];
        assert_eq!(pick_default_interface(tie).as_deref(), Some("Ethernet"));
    }

    /// Issue #695, on the route-table platforms: a reload detects the
    /// interface while the running global listener's split defaults are
    /// installed. They share the default's destination (and on Windows may
    /// undercut its metric) but are `/1`, never `/0`.
    #[test]
    fn route_table_detection_skips_the_tun_split_default_routes() {
        let table = [
            candidate("0.0.0.0/1", "utun7", false, 0),
            candidate("128.0.0.0/1", "utun7", false, 0),
            candidate("::/1", "utun7", false, 0),
            candidate("8000::/1", "utun7", false, 0),
            candidate("0.0.0.0/0", "en0", false, 10),
        ];
        assert_eq!(
            pick_default_interface(table.clone()).as_deref(),
            Some("en0")
        );
        // Only the split routes left (no real default): nothing to bind to.
        let only_split = table.into_iter().filter(|r| r.prefix == 1);
        assert_eq!(pick_default_interface(only_split), None);
        // A default whose interface has no resolvable name is unusable.
        let nameless = DefaultCandidate {
            if_name: None,
            ..candidate("0.0.0.0/0", "x", false, 0)
        };
        assert_eq!(pick_default_interface([nameless]), None);
    }

    /// The real routing table, unprivileged: listing routes needs no root.
    /// A host without an IPv4 default route (offline CI) legitimately has
    /// nothing to detect; anything detected must be a real interface.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_detects_a_real_interface_from_the_live_table() {
        match super::default_interface() {
            Ok(name) => {
                let c_name = std::ffi::CString::new(name.clone()).unwrap();
                // SAFETY: `c_name` is a valid NUL-terminated string.
                let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
                assert_ne!(index, 0, "detected interface '{name}' must exist");
                println!("detected default interface: {name} (index {index})");
            }
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{e}"),
        }
    }

    const SAMPLE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";

    #[test]
    fn picks_the_up_default_route_interface() {
        assert_eq!(parse_default_interface(SAMPLE).as_deref(), Some("eth0"));
    }

    #[test]
    fn ignores_down_defaults_and_empty_tables() {
        // Same default entry but with the UP bit clear → not a candidate.
        let down = SAMPLE.replace("00000000\t0101A8C0\t0003", "00000000\t0101A8C0\t0002");
        assert_eq!(parse_default_interface(&down), None);
        assert_eq!(parse_default_interface("Iface\tDestination\n"), None);
        assert_eq!(parse_default_interface(""), None);
    }

    /// Issue #695: a reload detects the interface while the running global
    /// listener's split defaults are installed, and the kernel lists
    /// `0.0.0.0/1` ahead of the real default (captured from a live table
    /// with `0.0.0.0/1` + `128.0.0.0/1` on the TUN).
    #[test]
    fn skips_the_tun_split_default_routes() {
        let table = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
rill-tun\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0
rill-tun\t00000080\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";
        assert_eq!(parse_default_interface(table).as_deref(), Some("eth0"));
        // Only the split routes left (no real default): nothing to bind to.
        let only_split: String = table
            .lines()
            .filter(|l| !l.starts_with("eth0"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(parse_default_interface(&only_split), None);
    }
}
