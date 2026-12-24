//! The TLS setup shared by both of the daemon's connections, HTTPS (`reqwest`) and
//! WebSocket (`tokio-tungstenite`).
//!
//! It prefers X25519MLKEM768, a hybrid of X25519 and ML-KEM-768: traffic recorded
//! today stays closed unless both are broken. A server without it picks one of the
//! classical groups, which are the ones the daemon offered before.
//!
//! The groups are listed here, not taken from the provider's defaults, because those
//! change with rustls's `prefer-post-quantum` feature.

use std::sync::Arc;

use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};

fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..aws_lc_rs::default_provider()
    }
}

/// The Mozilla roots compiled into the binary.
pub fn public_roots() -> RootCertStore {
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

pub fn client_config(roots: RootCertStore) -> Arc<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .expect("the provider has TLS 1.2 and 1.3 cipher suites")
        .with_root_certificates(roots)
        .with_no_client_auth();
    // The session store also remembers the last group each server picked, and rustls then
    // sends a key share for that group only. A server may just take the share it is sent,
    // so one classical answer (say, from an old load-balancer node) could keep the daemon
    // on classical key exchange until it restarts. Connections are few and long, so full
    // handshakes cost nothing that matters.
    config.resumption = Resumption::disabled();
    Arc::new(config)
}

/// The same setup for `reqwest`, which speaks HTTP/1.1 here and says so in ALPN. (It
/// takes a config as is, so it no longer adds that itself.)
pub fn for_http(config: &ClientConfig) -> ClientConfig {
    let mut config = config.clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}
