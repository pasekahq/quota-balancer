//! Hybrid post-quantum key exchange for qb's outbound TLS (`docs/adr/0002-hybrid-post-quantum-tls.md`).
//!
//! Every HTTPS connection qb makes (the vendor adapters, the OAuth token endpoint, the agent's
//! usage fetcher) offers the hybrid group X25519MLKEM768 first and X25519 beside it in the same
//! `ClientHello`, then secp256r1 and secp384r1. The hybrid secret is ML-KEM-768
//! (FIPS 203, the pure-Rust `ml-kem` crate) joined with X25519 (ring): it stays secret while
//! either half holds, so a recorded session stays closed if elliptic curves fall, and nothing is
//! lost if the lattice half falls. A server without the group answers the X25519 share, with no
//! extra round trip.
//!
//! Wire layout of X25519MLKEM768 (codepoint 0x11ec, draft-ietf-tls-ecdhe-mlkem): the ML-KEM part
//! comes first in the client share (encapsulation key ‖ X25519 public key), in the server share
//! (ciphertext ‖ X25519 public key) and in the shared secret (ML-KEM secret ‖ X25519 secret),
//! as in rustls' own aws-lc-rs implementation of the same group.

use std::sync::{Arc, OnceLock};

use ml_kem::{
    B32, Decapsulate as _, DecapsulationKey768, EncapsulationKey768, Key, KeyExport as _, Seed,
    ml_kem_768,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup, ring,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize as _;

/// Length of an ML-KEM-768 encapsulation key, the post-quantum part of the client share.
const MLKEM768_ENCAP_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext, the post-quantum part of the server share.
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// Length of an X25519 public key.
const X25519_LEN: usize = 32;

/// The hybrid group X25519MLKEM768.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid;

/// rustls' ring provider with the key exchange groups [`X25519MLKEM768`], X25519, secp256r1 and
/// secp384r1, in that order.
///
/// The order is set here, not taken from ring's defaults: rustls 0.23.48 put secp384r1 first
/// among them, which would make it the group a server without the hybrid one picks.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            // rustls 0.23.48 deprecates the ring provider for lacking post-quantum groups; this
            // module adds that group itself (ADR-0002), so ring stays. The move to aws-lc-rs is
            // tracked in #142.
            #[allow(deprecated)]
            let mut provider = ring::default_provider();
            provider.kx_groups = vec![
                X25519MLKEM768,
                ring::kx_group::X25519,
                ring::kx_group::SECP256R1,
                ring::kx_group::SECP384R1,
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

fn invalid_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    provider()
        .secure_random
        .fill(buf)
        .map_err(|_| Error::FailedToGetRandomBytes)
}

#[derive(Debug)]
struct Hybrid;

impl SupportedKxGroup for Hybrid {
    /// The client's half: a fresh X25519 key and a fresh ML-KEM-768 key from a 64-byte seed.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = ring::kx_group::X25519.start()?;
        let mut seed = [0u8; 64];
        fill_random(&mut seed)?;
        let decapsulation = DecapsulationKey768::from_seed(Seed::from(seed));
        seed.zeroize();
        let mut pub_key = Vec::with_capacity(MLKEM768_ENCAP_LEN + X25519_LEN);
        pub_key.extend_from_slice(decapsulation.encapsulation_key().to_bytes().as_slice());
        pub_key.extend_from_slice(classical.pub_key());
        Ok(Box::new(Active {
            classical,
            decapsulation,
            pub_key,
        }))
    }

    /// The server's half: encapsulate to the client's key and answer its X25519 share. qb never
    /// serves TLS; this keeps the group correct in a server config and lets the tests run a
    /// whole handshake.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_ENCAP_LEN + X25519_LEN {
            return Err(invalid_share());
        }
        let (post_quantum_share, classical_share) = client_share.split_at(MLKEM768_ENCAP_LEN);
        let key = Key::<EncapsulationKey768>::try_from(post_quantum_share)
            .map_err(|_| invalid_share())?;
        let encapsulation = EncapsulationKey768::new(&key).map_err(|_| invalid_share())?;
        let classical = ring::kx_group::X25519.start_and_complete(classical_share)?;
        let mut message = [0u8; 32];
        fill_random(&mut message)?;
        // The randomness of FIPS 203 ML-KEM.Encaps, drawn fresh above and used once (ml-kem's
        // `hazmat` API, enabled in Cargo.toml).
        let (ciphertext, mut post_quantum_secret) =
            encapsulation.encapsulate_deterministic(&B32::from(message));
        message.zeroize();
        let secret = joined_secret(post_quantum_secret.as_slice(), &classical.secret);
        post_quantum_secret.as_mut_slice().zeroize();

        let mut pub_key = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + X25519_LEN);
        pub_key.extend_from_slice(ciphertext.as_slice());
        pub_key.extend_from_slice(&classical.pub_key);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// The ML-KEM secret followed by the X25519 secret, in a buffer rustls zeroizes on drop.
fn joined_secret(post_quantum: &[u8], classical: &SharedSecret) -> SharedSecret {
    let mut secret = Vec::with_capacity(post_quantum.len() + classical.secret_bytes().len());
    secret.extend_from_slice(post_quantum);
    secret.extend_from_slice(classical.secret_bytes());
    SharedSecret::from(secret)
}

struct Active {
    classical: Box<dyn ActiveKeyExchange>,
    decapsulation: DecapsulationKey768,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CIPHERTEXT_LEN + X25519_LEN {
            return Err(invalid_share());
        }
        let (post_quantum_share, classical_share) = peer_pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);
        let ciphertext =
            ml_kem_768::Ciphertext::try_from(post_quantum_share).map_err(|_| invalid_share())?;
        // X25519 first, as rustls does: a bad point fails before any ML-KEM secret exists.
        let classical = self.classical.complete(classical_share)?;
        let mut post_quantum_secret = self.decapsulation.decapsulate(&ciphertext);
        let secret = joined_secret(post_quantum_secret.as_slice(), &classical);
        post_quantum_secret.as_mut_slice().zeroize();
        Ok(secret)
    }

    /// The X25519 share goes into the same `ClientHello`, so a server without the hybrid group
    /// picks X25519 with no `HelloRetryRequest`.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_halves_agree_on_a_64_byte_secret() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), MLKEM768_ENCAP_LEN + X25519_LEN);
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), MLKEM768_CIPHERTEXT_LEN + X25519_LEN);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes().len(), 64);
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn the_classical_half_is_the_x25519_tail_of_the_share() {
        let client = X25519MLKEM768.start().unwrap();
        let (group, share) = client.hybrid_component().unwrap();
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(share, &client.pub_key()[MLKEM768_ENCAP_LEN..]);
    }

    #[test]
    fn a_changed_ciphertext_gives_another_secret() {
        let client = X25519MLKEM768.start().unwrap();
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        let mut tampered = server.pub_key.clone();
        tampered[0] ^= 1;
        // ML-KEM's implicit rejection: no error, a secret the server does not have.
        let secret = client.complete(&tampered).unwrap();
        assert_ne!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn shares_of_the_wrong_length_are_refused() {
        let client = X25519MLKEM768.start().unwrap();
        let short = &client.pub_key()[..MLKEM768_ENCAP_LEN];
        assert!(X25519MLKEM768.start_and_complete(short).is_err());
        assert!(client.complete(&[0u8; X25519_LEN]).is_err());
    }

    #[test]
    fn the_provider_lists_the_group_first_and_only_for_tls13() {
        let provider = provider();
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(
            provider.kx_groups[1..]
                .iter()
                .any(|group| group.name() == NamedGroup::X25519)
        );
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
    }
}
