//! Validated options shared between config and native inbound listeners.
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub protocol: Protocol,
    pub identity: Option<(String, String)>,
    pub udp_timeout: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Sudoku {
        key: String,
        ascii: bool,
        aes: bool,
        http: bool,
    },
    Mieru {
        users: Vec<(String, String)>,
        mandatory: bool,
    },
    ShadowQuic {
        users: Vec<(String, String)>,
        sni: String,
        alpn: Vec<String>,
    },
    Realm {
        token: String,
        pattern: String,
        max: usize,
        per_ip: usize,
        proxy_header: String,
    },
    Tuic {
        tokens: Vec<String>,
        users: Vec<([u8; 16], String)>,
        alpn: Vec<String>,
    },
    Hysteria2 {
        users: Vec<(String, String)>,
        obfs: String,
        alpn: Vec<String>,
    },
    Tunnel {
        host: String,
        port: u16,
        tcp: bool,
        udp: bool,
    },
    Snell {
        psk: String,
        version: u8,
        unshaped: bool,
        udp: bool,
    },
    Vmess(Vec<(String, [u8; 16])>),
    Vless(Vec<(String, [u8; 16])>),
    AnyTls(Vec<(String, String)>),
    TrustTunnel(Vec<(String, String)>),
    Naive(Vec<(String, String)>),
    Trojan(Vec<(String, String)>),
}

impl Server {
    pub fn type_name(&self) -> &'static str {
        match self.protocol {
            Protocol::Sudoku { .. } => "sudoku",
            Protocol::Mieru { .. } => "mieru",
            Protocol::ShadowQuic { .. } => "shadowquic",
            Protocol::Realm { .. } => "hysteria2-realm",
            Protocol::Tuic { .. } => "tuic",
            Protocol::Hysteria2 { .. } => "hysteria2",
            Protocol::Tunnel { .. } => "tunnel",
            Protocol::Snell { .. } => "snell",
            Protocol::Vmess(_) => "vmess",
            Protocol::Vless(_) => "vless",
            Protocol::AnyTls(_) => "anytls",
            Protocol::TrustTunnel(_) => "trusttunnel",
            Protocol::Naive(_) => "naive",
            Protocol::Trojan(_) => "trojan",
        }
    }
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct(self.type_name())
            .field("tls", &self.identity.is_some())
            .finish_non_exhaustive()
    }
}
