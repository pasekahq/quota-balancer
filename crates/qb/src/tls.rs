//! TLS of qb's outbound connections (`docs/adr/0002-hybrid-post-quantum-tls.md`).
//!
//! Every HTTPS connection qb makes (the vendor adapters, the OAuth token endpoint, the agent's
//! usage fetcher) uses rustls' aws-lc-rs provider and offers the hybrid group X25519MLKEM768
//! (ML-KEM-768, FIPS 203, with X25519) first and X25519 beside it in the same `ClientHello`,
//! then secp256r1 and secp384r1. A recorded session stays closed if elliptic curves fall, and
//! a server without the hybrid group answers the X25519 share with no extra round trip.

use std::sync::{Arc, OnceLock};

use rustls::crypto::{CryptoProvider, aws_lc_rs};

/// rustls' aws-lc-rs provider with the key exchange groups X25519MLKEM768, X25519, secp256r1
/// and secp384r1, in that order.
///
/// The order is set here, not taken from aws-lc-rs' defaults, which put secp384r1 ahead of the
/// X25519 whose share qb sends beside the hybrid one.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = aws_lc_rs::default_provider();
            provider.kx_groups = vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::SECP256R1,
                aws_lc_rs::kx_group::SECP384R1,
            ];
            Arc::new(provider)
        })
        .clone()
}

/// The TLS config of every ureq agent qb builds: [`provider`] and ureq's default roots.
pub fn tls_config() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(provider())
        .build()
}
