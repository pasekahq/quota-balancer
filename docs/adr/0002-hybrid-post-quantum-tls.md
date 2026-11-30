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

1. `crates/qb/src/pq_tls.rs` implements X25519MLKEM768 as a rustls `SupportedKxGroup`: X25519
   from rustls' `ring` provider, ML-KEM-768 from the pure-Rust RustCrypto crate `ml-kem` (0.3.4 or
   later: 0.3.3 removed a secret-indexed table lookup from noise sampling, 0.3.4 hardened its
   equality tests). The wire layout is the
   draft's and rustls' own: ML-KEM first in both shares and in the secret. The ML-KEM key comes
   from a 64-byte seed of the provider's random source and is zeroized on drop.
2. `pq_tls::provider()` is the `ring` provider with that group first. Every ureq agent qb builds
   for an outbound connection (gateway vendor transport, OAuth client, agent fetcher) uses it
   through `pq_tls::tls_config()`.
3. The client sends the hybrid share and an X25519 share in the same `ClientHello`
   (`hybrid_component`), so a server without the group picks X25519 with no extra round trip and
   no loss of compatibility.
4. The certificate verification, the roots, TLS 1.2 support and every other setting stay ureq's
   defaults.

## Consequences

- Recorded qb traffic to vendors that accept the group stays closed if X25519 alone is broken.
  Authentication is still ECDSA/RSA certificates: an attacker who can forge those in real time
  can still impersonate a vendor. That needs post-quantum certificates from the vendors' CAs and
  is out of qb's hands.
- New crates: `ml-kem` and its RustCrypto dependencies (`kem`, `module-lattice`, `hybrid-array`,
  `sha3`, `keccak` and their helpers); `rustls`, already in the tree through ureq, becomes a
  direct dependency so qb can name the provider. That makes 13 direct non-workspace
  dependencies, one over the soft limit of AGENTS.md rule 4, for the reason above.
- The MSRV rises from 1.85 to 1.87: `ml-kem` 0.3.4 and `ctutils` 0.4.4 or later, whose
  constant-time masks no longer compile to branches (RUSTSEC-2026-0385), need it; staying on 1.85
  would pin a crate with that advisory into the key exchange.
- The group is ours to keep correct until rustls offers it over `ring` or a pure-Rust provider;
  then `pq_tls.rs` shrinks to choosing that provider. The tests in `crates/qb/tests/pq_tls.rs`
  run whole handshakes with hybrid and classical peers; the ignored
  `vendor_endpoints_accept_the_hybrid_group` checks interop with the vendors over the network.
