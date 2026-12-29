//! Server-side TLS identity for native stream listeners.
use boring::{
    pkey::PKey,
    ssl::{SslAcceptor, SslMethod},
    x509::X509,
};

/// Parse an inline PEM chain (leaf first) and verify its key before binding.
pub fn acceptor(cert: &str, key: &str) -> std::io::Result<SslAcceptor> {
    build(cert, key, false)
}

/// Require HTTP/2 when the listener only accepts multiplexed CONNECT.
pub fn build(cert: &str, key: &str, h2: bool) -> std::io::Result<SslAcceptor> {
    build_http(cert, key, h2, false)
}
pub fn build_http(
    cert: &str,
    key: &str,
    h2: bool,
    allow_http1: bool,
) -> std::io::Result<SslAcceptor> {
    use std::io::{Error, ErrorKind};
    let invalid = |_| {
        Error::new(
            ErrorKind::InvalidInput,
            "invalid certificate chain or private key",
        )
    };
    let mut chain = X509::stack_from_pem(cert.as_bytes())
        .map_err(invalid)?
        .into_iter();
    let leaf = chain
        .next()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "missing leaf certificate"))?;
    let key = PKey::private_key_from_pem_passphrase(key.as_bytes(), b"").map_err(invalid)?;
    let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(invalid)?;
    if allow_http1 {
        tls.set_alpn_select_callback(|_, offered| {
            boring::ssl::select_next_proto(b"\x02h2\x08http/1.1", offered)
                .ok_or(boring::ssl::AlpnError::NOACK)
        });
    } else if h2 {
        tls.set_alpn_select_callback(|_, offered| {
            boring::ssl::select_next_proto(b"\x02h2", offered)
                .ok_or(boring::ssl::AlpnError::ALERT_FATAL)
        });
    }
    tls.set_certificate(&leaf).map_err(invalid)?;
    for cert in chain {
        tls.add_extra_chain_cert(cert).map_err(invalid)?;
    }
    tls.set_private_key(&key).map_err(invalid)?;
    tls.check_private_key().map_err(invalid)?;
    Ok(tls.build())
}
