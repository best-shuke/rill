use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AdapterType {
    Direct,
    Masque,
    Tailscale,
    OpenVpn,
    ZeroTier,
    EasyTier,
    WireGuard,
    Rematch,
    Reject,
    RejectDrop,
    Selector,
    Fallback,
    UrlTest,
    LoadBalance,
    Relay,
    ShadowsocksR,
    Shadowsocks,
    Naive,
    Ssh,
    Sudoku,
    Mieru,
    ShadowQuic,
    Tuic,
    GostRelay,
    Socks5,
    Http,
    Vmess,
    Vless,
    Trojan,
    Hysteria,
    Hysteria2,
    TrustTunnel,
    Xpro,
    Anytls,
    Snell,
    /// Built-in nop adapter (`PASS`) — a matched rule is skipped silently
    /// by the match loop (upstream `C.Pass`).
    Pass,
    /// Built-in nop adapter (`PASS-RULE`) — inside a SUB-RULE block it
    /// skips the inner rule; at top level it rejects like `REJECT`
    /// (upstream `C.PassRule`).
    PassRule,
    /// Direct-dialing built-in named `COMPATIBLE` — upstream registers it
    /// as GLOBAL's default member (upstream `C.Compatible`).
    Compatible,
    /// `type: dns` — answered by rill's own resolver (upstream `C.Dns`).
    Dns,
}

impl fmt::Display for AdapterType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdapterType::Direct => write!(f, "Direct"),
            AdapterType::Masque => write!(f, "Masque"),
            AdapterType::Tailscale => write!(f, "Tailscale"),
            AdapterType::OpenVpn => write!(f, "OpenVPN"),
            AdapterType::ZeroTier => write!(f, "ZeroTier"),
            AdapterType::EasyTier => write!(f, "EasyTier"),
            AdapterType::WireGuard => write!(f, "WireGuard"),
            AdapterType::Rematch => write!(f, "Rematch"),
            AdapterType::Reject => write!(f, "Reject"),
            AdapterType::RejectDrop => write!(f, "RejectDrop"),
            AdapterType::Selector => write!(f, "Selector"),
            AdapterType::Fallback => write!(f, "Fallback"),
            AdapterType::UrlTest => write!(f, "URLTest"),
            AdapterType::LoadBalance => write!(f, "LoadBalance"),
            AdapterType::Relay => write!(f, "Relay"),
            AdapterType::ShadowsocksR => write!(f, "ShadowsocksR"),
            AdapterType::Shadowsocks => write!(f, "Shadowsocks"),
            AdapterType::Naive => write!(f, "Naive"),
            AdapterType::Ssh => write!(f, "Ssh"),
            AdapterType::Sudoku => write!(f, "Sudoku"),
            AdapterType::Mieru => write!(f, "Mieru"),
            AdapterType::ShadowQuic => write!(f, "ShadowQUIC"),
            AdapterType::Tuic => write!(f, "Tuic"),
            AdapterType::GostRelay => write!(f, "GostRelay"),
            AdapterType::Socks5 => write!(f, "Socks5"),
            AdapterType::Http => write!(f, "Http"),
            AdapterType::Vmess => write!(f, "Vmess"),
            AdapterType::Vless => write!(f, "Vless"),
            AdapterType::Trojan => write!(f, "Trojan"),
            AdapterType::Hysteria => write!(f, "Hysteria"),
            AdapterType::Hysteria2 => write!(f, "Hysteria2"),
            AdapterType::Xpro => write!(f, "XPro"),
            AdapterType::TrustTunnel => write!(f, "TrustTunnel"),
            AdapterType::Anytls => write!(f, "AnyTLS"),
            AdapterType::Snell => write!(f, "Snell"),
            AdapterType::Pass => write!(f, "Pass"),
            AdapterType::PassRule => write!(f, "PassRule"),
            AdapterType::Compatible => write!(f, "Compatible"),
            AdapterType::Dns => write!(f, "Dns"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConnType {
    Http,
    Https,
    Socks4,
    Socks5,
    Shadowsocks,
    Vmess,
    Vless,
    Redir,
    TProxy,
    Trojan,
    Tun,
    /// Legacy marker used for internal health probes.
    Tunnel,
    /// User traffic on a named tunnel must count toward group activity.
    PortForward,
    Snell,
    AnyTls,
    Naive,
    TrustTunnel,
    Sudoku,
    Mieru,
    ShadowQuic,
    Tuic,
    Hysteria2,
    Inner,
}

impl fmt::Display for ConnType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnType::Http => write!(f, "HTTP"),
            ConnType::Https => write!(f, "HTTPS"),
            ConnType::Socks4 => write!(f, "Socks4"),
            ConnType::Socks5 => write!(f, "Socks5"),
            ConnType::Shadowsocks => write!(f, "Shadowsocks"),
            ConnType::Vmess => write!(f, "Vmess"),
            ConnType::Vless => write!(f, "Vless"),
            ConnType::Redir => write!(f, "Redir"),
            ConnType::TProxy => write!(f, "TProxy"),
            ConnType::Trojan => write!(f, "Trojan"),
            ConnType::Tun => write!(f, "Tun"),
            ConnType::AnyTls => write!(f, "AnyTLS"),
            ConnType::Snell => write!(f, "Snell"),
            ConnType::TrustTunnel => write!(f, "TrustTunnel"),
            ConnType::Naive => write!(f, "Naive"),
            ConnType::PortForward | ConnType::Tunnel => write!(f, "Tunnel"),
            ConnType::Sudoku => write!(f, "Sudoku"),
            ConnType::Mieru => write!(f, "Mieru"),
            ConnType::ShadowQuic => write!(f, "ShadowQUIC"),
            ConnType::Tuic => write!(f, "Tuic"),
            ConnType::Hysteria2 => write!(f, "Hysteria2"),
            ConnType::Inner => write!(f, "Inner"),
        }
    }
}
