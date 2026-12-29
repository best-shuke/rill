mod auth;
mod client;
mod config;
mod driver;
mod error;
pub(crate) mod obfs;
pub(crate) mod proto;
mod tcp;
pub(crate) mod tls;
mod udp;

pub use client::ReconnectableClient;
pub use config::Config;
pub use error::{Error, Result};
/// Adapter-side bound for `host:port` datagram addresses (issue #657).
pub use proto::MAX_ADDRESS_LENGTH;
pub use tcp::DuplexStream;
pub use udp::UdpSession;
