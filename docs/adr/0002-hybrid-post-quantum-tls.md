# ADR 0002: Hybrid post-quantum key exchange for outbound TLS

Status: Accepted

## Context

Everything qb sends to a vendor goes over TLS 1.3 from ureq 3 with rustls 0.23 and the `ring`
provider: the gateway's model requests (the whole conversation of every turn), OAuth refreshes
and sign-in code exchanges, and the agent's usage probes. The `ring` provider offers X25519,
P-256 and P-384 only. A session's keys come from that one elliptic-curve exchange, so a passive
observer who records the traffic today can read it once X25519 is broken ("harvest now, decrypt
later"). The certificate signatures only matter at the moment of the handshake; the key exchange
is what protects recorded traffic.

The hybrid group X25519MLKEM768 (codepoint 0x11ec, draft-ietf-tls-ecdhe-mlkem) joins ML-KEM-768
(NIST FIPS 203, August 2024) with X25519: the session secret is the concatenation of both
secrets, so it holds while either half holds. Chrome, Firefox, Cloudflare and OpenSSL 3.5 offer it
by default. On 2026-11-30 a client offering only X25519MLKEM768 completed TLS 1.3 handshakes with
`api.anthropic.com`, `api.openai.com` and `chatgpt.com` (OpenSSL 3.5.8 from Node 24): the
vendors already accept it, and only qb's side is missing.

rustls implements the group in its `aws-lc-rs` provider only; `ring` has no ML-KEM. Switching
providers would add aws-lc's C build and several hundred KiB to a binary with a 4 MiB budget.

## Decision

Amended 2026-12-16 (#142): the owner moved qb to rustls' `aws-lc-rs` provider. rustls 0.23.48
deprecates its `ring` provider for lacking post-quantum groups, and ureq 3.6 defaults to
aws-lc-rs for the same reason. The first version of this decision, qb's own group over `ring`,
is under "Before #142" below.

1. Every ureq agent qb builds for an outbound connection (gateway vendor transport, OAuth client,
   agent fetcher) uses `tls::provider()` through `tls::tls_config()` (`crates/qb/src/tls.rs`).
2. `tls::provider()` is rustls' `aws-lc-rs` provider with the key exchange groups
   X25519MLKEM768, X25519, secp256r1 and secp384r1, in that order. The group X25519MLKEM768 is
   aws-lc's (ML-KEM-768 per FIPS 203, X25519, the draft's wire layout); qb implements no group.
   The order is set by qb: aws-lc-rs' default puts secp384r1 ahead of X25519.
3. The client sends the hybrid share and an X25519 share in the same `ClientHello`, so a server
   without the group picks X25519 with no extra round trip and no loss of compatibility.
4. The certificate verification, the roots, TLS 1.2 support and every other setting stay ureq's
   defaults. ureq keeps `rustls-no-provider`: the provider is always named by qb.

## Consequences

- Recorded qb traffic to vendors that accept the group stays closed if X25519 alone is broken.
  Authentication is still ECDSA/RSA certificates: an attacker who can forge those in real time
  can still impersonate a vendor. That needs post-quantum certificates from the vendors' CAs and
  is out of qb's hands.
- The key exchange is maintained upstream (aws-lc, rustls). `ml-kem` and its RustCrypto
  dependencies leave the tree, and so does `ring`; `rustls` stays a direct dependency so qb can
  name the provider.
- New build dependency: `aws-lc-sys` compiles aws-lc's C and assembly with the `cc` toolchain of
  the musl build (no cmake, no bindgen: its bindings for x86_64 and aarch64 musl are
  pregenerated). Its licences (ISC, Apache-2.0, MIT, BSD-3-Clause) are already allowed in
  `deny.toml`.
- Binary size (static musl x86_64, release profile): 4,564,248 bytes against 3,888,184 with `ring`
  and `pq_tls.rs` (+676,064). The owner raised the binary budget from 4 MiB to 4.5 MiB
  (4,718,592 bytes) for this move.
- The tests in `crates/qb/tests/tls.rs` check the group order and run whole handshakes with
  hybrid and classical peers; the ignored `vendor_endpoints_accept_the_hybrid_group` checks
  interop with the vendors over the network.

## Before #142

Until 2026-12-16 qb kept rustls' `ring` provider, because switching providers would add aws-lc's
C build and several hundred KiB to the binary. `crates/qb/src/pq_tls.rs` implemented
X25519MLKEM768 as a rustls `SupportedKxGroup`: X25519 from `ring`, ML-KEM-768 from the pure-Rust
RustCrypto crate `ml-kem` 0.3.4 (0.3.3 removed a secret-indexed table lookup from noise sampling,
0.3.4 hardened its equality tests), the ML-KEM key from a 64-byte seed of the provider's random
source, zeroized on drop. That made 13 direct non-workspace dependencies and raised the MSRV from
1.85 to 1.87 (`ml-kem` 0.3.4 and `ctutils` 0.4.4, RUSTSEC-2026-0385); the MSRV stays 1.87.
