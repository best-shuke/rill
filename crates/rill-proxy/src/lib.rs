//! Outbound proxy protocol implementations and groups for the rill kernel.
//!
//! Adapters for Shadowsocks, Trojan, VLESS, VMess, Hysteria2, Snell, AnyTLS,
//! HTTP, SOCKS5, GOST relay, Direct, and Reject, plus Selector, URLTest, Fallback,
//! LoadBalance, and Relay groups.

/// BoringSSL record-layer AEAD shared by Snell, Sudoku, VMess and VLESS encryption.
#[cfg(any(
    feature = "snell",
    feature = "sudoku",
    feature = "vmess",
    feature = "vless-encryption"
))]
mod aead;
#[cfg(feature = "xpro")]
pub mod xpro;

#[cfg(any(feature = "ss", feature = "gost-relay"))]
mod cert_pin;
pub mod dialer;
pub mod direct;
pub mod dns_out;
#[cfg(any(feature = "vless", feature = "gost-relay"))]
mod framed_udp;
#[cfg(feature = "gost-relay")]
pub mod gost_relay;
pub mod group;
pub mod health;
#[cfg(feature = "naive")]
pub mod naive;

/// Connect the transport timing hook to the engine's aggregate counters.
pub fn enable_tls_metrics() {
    rill_transport::tls::observe_handshakes(|elapsed, success| {
        rill_common::diagnostics::TLS.record(elapsed);
        if !success {
            rill_common::diagnostics::Event::TlsError.count();
        }
    });
}
pub mod http_adapter;
#[cfg(feature = "mux")]
pub mod mux;
// A standalone GOST build needs only the smux v1 codec. Keep its module
// path identical to the full build without compiling other mux protocols.
#[cfg(all(
    any(
        feature = "sudoku",
        feature = "mieru",
        feature = "shadowquic",
        feature = "gost-relay"
    ),
    not(feature = "mux")
))]
pub mod mux {
    #[cfg(any(feature = "sudoku", feature = "shadowquic", feature = "mieru"))]
    pub mod address;
    #[cfg(feature = "gost-relay")]
    pub mod smux;
}
#[cfg(feature = "easytier")]
pub mod easytier;
#[cfg(any(feature = "sudoku", feature = "mieru"))]
mod framed_io;
#[cfg(any(
    feature = "zerotier",
    feature = "easytier",
    feature = "openvpn",
    feature = "wireguard",
    feature = "masque"
))]
mod ip_stack;
#[cfg(feature = "masque")]
pub mod masque;
#[cfg(feature = "mieru")]
pub mod mieru;
#[cfg(feature = "openvpn")]
pub mod openvpn;
#[cfg(feature = "tuic")]
pub mod quic_session;
pub mod reject;
pub mod rematch;
#[cfg(feature = "shadowquic")]
pub mod shadowquic;
pub mod socks5_adapter;
#[cfg(feature = "ssh")]
pub mod ssh;
#[cfg(feature = "ssr")]
pub mod ssr;
pub mod stream_conn;
#[cfg(feature = "sudoku")]
pub mod sudoku;
#[cfg(feature = "tailscale")]
pub mod tailscale;
#[cfg(any(
    all(feature = "vmess", not(target_os = "macos")),
    feature = "vless-encryption"
))]
pub(crate) mod tasked_duplex;
pub mod transport_chain;
#[cfg(feature = "trusttunnel")]
pub mod trusttunnel;
#[cfg(feature = "trusttunnel-wire")]
pub mod trusttunnel_wire;
#[cfg(feature = "tuic")]
pub mod tuic;
pub mod unavailable;
#[cfg(feature = "wireguard")]
pub mod wireguard;
#[cfg(feature = "zerotier")]
pub mod zerotier;

#[cfg(feature = "ech-tls-tunnel")]
pub mod ech_tls_tunnel;
#[cfg(feature = "ss")]
pub mod gost_plugin;
#[cfg(feature = "ss")]
pub mod jls_plugin;
#[cfg(feature = "kcptun")]
pub mod kcptun_plugin;
#[cfg(feature = "ss")]
mod plugin_util;
#[cfg(all(any(feature = "ss", feature = "vmess"), target_os = "macos"))]
mod record_io;

#[cfg(all(target_os = "macos", any(feature = "ss", feature = "trojan")))]
mod coalesced;
#[cfg(feature = "ss")]
pub mod restls_plugin;
#[cfg(feature = "ss")]
pub mod shadow_tls_plugin;
#[cfg(feature = "ss")]
pub mod shadowsocks_adapter;
#[cfg(feature = "ss")]
pub mod v2ray_plugin;

/// `uot.AddrParser` per-packet address headers — shared by the anytls and
/// kcptun UDP-over-TCP relays.
#[cfg(any(feature = "naive", feature = "anytls", feature = "kcptun"))]
mod uot;
#[cfg(any(feature = "naive", feature = "kcptun"))]
mod uot_packet;

#[cfg(feature = "trojan")]
pub mod trojan;

#[cfg(feature = "snell")]
pub mod snell;
#[cfg(feature = "snell")]
pub use snell::{SnellAdapter, SnellObfs, SnellV6Mode, SnellVersion};

#[cfg(feature = "anytls")]
pub mod anytls_adapter;
#[cfg(feature = "anytls")]
pub use anytls_adapter::AnytlsAdapter;

#[cfg(feature = "hysteria2")]
mod hysteria2;
#[cfg(feature = "hysteria2")]
pub mod hysteria2_adapter;
#[cfg(feature = "hysteria2")]
pub use hysteria2_adapter::{Hy2Adapter, Hy2HopInterval, Hy2Obfs, Hy2Options};

#[cfg(feature = "vless")]
pub(crate) mod vless;
#[cfg(feature = "vless")]
pub mod vless_adapter;

#[cfg(feature = "vmess")]
pub mod vmess;

pub use direct::DirectAdapter;
pub use dns_out::DnsOutAdapter;
pub use group::dialer_proxy::DialerProxyAdapter;
pub use group::fallback::FallbackGroup;
pub use group::load_balance::{LbStrategy, LoadBalanceGroup};
pub use group::relay::RelayGroup;
pub use group::selector::SelectorGroup;
pub use group::selector_store::SelectorStore;
pub use group::urltest::UrlTestGroup;
pub use http_adapter::HttpAdapter;
pub use reject::RejectAdapter;
#[cfg(feature = "ss")]
pub use shadowsocks_adapter::ShadowsocksAdapter;
pub use socks5_adapter::Socks5Adapter;
pub use stream_conn::StreamConn;
pub use transport_chain::TransportChain;
#[cfg(feature = "trojan")]
pub use trojan::TrojanAdapter;
pub use unavailable::UnavailableAdapter;

#[cfg(feature = "vless")]
pub use vless_adapter::{VlessAdapter, VlessFlow};

#[cfg(feature = "vless-encryption")]
pub use vless::encryption::{parse_client_encryption, ClientInstance as VlessEncryptionClient};
#[cfg(feature = "vmess")]
pub use vmess::VmessAdapter;

// ─── Stream-desync poison ────────────────────────────────────────────────────

/// Drop guard shared by stream-framed UDP packet conns (trojan, vless,
/// anytls-uot, kcptun-uot, snell).
/// Unless `complete` is set, dropping the guard — via an early `?` return
/// OR the future being cancelled mid-frame — marks the conn desynced:
/// consumed read bytes cannot be un-read and a partially written frame
/// leaves the peer parsing garbage, so either way the only safe recovery
/// is to fail fast and let the tunnel tear the session down and re-dial
/// (issue #514).
#[cfg(any(
    feature = "trojan",
    feature = "naive",
    feature = "gost-relay",
    feature = "vless",
    feature = "anytls",
    feature = "kcptun",
    feature = "snell"
))]
pub(crate) struct PoisonOnIncomplete<'a> {
    flag: &'a std::sync::atomic::AtomicBool,
    pub(crate) complete: bool,
}

#[cfg(any(
    feature = "trojan",
    feature = "naive",
    feature = "gost-relay",
    feature = "vless",
    feature = "anytls",
    feature = "kcptun",
    feature = "snell"
))]
impl<'a> PoisonOnIncomplete<'a> {
    pub(crate) fn new(flag: &'a std::sync::atomic::AtomicBool) -> Self {
        Self {
            flag,
            complete: false,
        }
    }
}

#[cfg(any(
    feature = "trojan",
    feature = "naive",
    feature = "gost-relay",
    feature = "vless",
    feature = "anytls",
    feature = "kcptun",
    feature = "snell"
))]
impl Drop for PoisonOnIncomplete<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Fail-fast check shared by the stream-framed packet conns. Every consumer
/// calls it at `read_packet`/`write_packet` entry; consumers whose parked
/// operations could otherwise miss the poison re-check after acquiring the
/// direction lock. Consumers that cannot tear their direction's framing
/// skip the re-check deliberately (e.g. snell/vless reads — the codec keeps
/// mid-frame state internally; see call sites).
#[cfg(any(
    feature = "trojan",
    feature = "naive",
    feature = "gost-relay",
    feature = "vless",
    feature = "anytls",
    feature = "kcptun",
    feature = "snell"
))]
pub(crate) fn check_not_desynced(
    flag: &std::sync::atomic::AtomicBool,
) -> Result<(), rill_common::RillError> {
    if flag.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(rill_common::RillError::Proxy(
            "udp-over-tcp: connection desynced by an earlier incomplete frame".into(),
        ));
    }
    Ok(())
}

// ─── Error bridge ────────────────────────────────────────────────────────────

/// Convert a `TransportError` into a `RillError`.
///
/// A `From<TransportError> for RillError` blanket impl is not possible here
/// due to Rust's orphan rules (neither type is local to `rill-proxy`).
/// Adapters call `.map_err(transport_to_proxy_err)?` at the connection
/// boundary instead — or hand-roll the identical `Io`-arm-preserving
/// match inline where a per-site context string is needed (e.g.
/// `socks5_adapter`, `anytls_adapter`).
///
/// ADR-0001 §1 invariants still hold:
/// - No adapter constructs `TransportError` variants by hand.
/// - No `anyhow::Error` crosses the `rill-transport` boundary.
#[allow(clippy::needless_pass_by_value)] // used as map_err(fn) callback — must take by value
pub(crate) fn transport_to_proxy_err(e: rill_transport::TransportError) -> rill_common::RillError {
    // An `Io` arm carries the real io error — `raw_os_error` survives for
    // `DialFailureTracker`'s local-resource classification (issue #668);
    // stringifying it would dead-mark members for EMFILE & friends.
    match e {
        rill_transport::TransportError::Io(e) => rill_common::RillError::Io(e),
        other => rill_common::RillError::Proxy(other.to_string()),
    }
}
