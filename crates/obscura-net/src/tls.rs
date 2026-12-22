//! TLS configuration shared by the reqwest clients.
//!
//! reqwest's `rustls-tls` feature uses rustls with the *ring* crypto provider,
//! whose key-exchange groups are X25519, P-256 and P-384 only. Servers that
//! accept nothing but the X25519MLKEM768 hybrid post-quantum group (as current
//! Chrome and Firefox offer by default) then abort the handshake with
//! `handshake_failure`. The aws-lc-rs provider implements X25519MLKEM768; with
//! rustls' `prefer-post-quantum` feature it is offered first, followed by the
//! classical groups, so other servers keep working.

use std::sync::Arc;

/// A rustls client configuration using the aws-lc-rs provider (post-quantum
/// key exchange first), the Mozilla root store and HTTP/1.1 ALPN, for
/// `reqwest::ClientBuilder::use_preconfigured_tls`.
pub fn client_config() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    // reqwest is built without its http2 feature, so only offer HTTP/1.1.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

#[cfg(test)]
mod tests {
    #[test]
    fn offers_post_quantum_group_first() {
        let config = super::client_config();
        let first = config.crypto_provider().kx_groups[0].name();
        assert_eq!(first, rustls::NamedGroup::X25519MLKEM768);
    }
}
