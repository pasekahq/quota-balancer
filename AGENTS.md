# AGENTS.md — rules for coding agents in this repository

Read this before changing anything. `README.md` is for humans; this file is for you.

## What this is

`qb` is a pre-flight quota scheduler for coding-agent subscriptions: one static Rust binary with
the roles `qbd` daemon, `qb agent`, `qb` CLI and the optional `qb gateway` (model traffic for its
credential owner, decided in `docs/adr/0001-model-gateway.md`; the Anthropic and OpenAI adapters are linked)
and a JSON `/v1` API over HTTP/1.1 on a unix socket. Design: `docs/design.md`. Contract: `docs/api.md`. Plan:
`docs/roadmap.md`. Decisions: `docs/adr/`.

## Layout

| Path | What |
|---|---|
| `crates/qb-core` | Pure policy: state, `pick`, `report`, leases. **No I/O, no clock, no `unsafe`.** The caller passes `now`. |
| `crates/qb-proto` | Wire types of `/v1`. Every message is declared here exactly once. Fixtures in `tests/fixtures/`. |
| `crates/qb-vendors` | Pure, total parsers of vendor quota data (stream-json, statusline, rollouts, usage endpoints) into `qb-proto` window reports. Rules in `docs/vendors.md`; fixtures in `tests/fixtures/`. |
| `crates/qb-anthropic` | Pure translation between canonical C4 turns and the Anthropic Messages API, both directions: request body and header modes, SSE parser and event translator, rate-limit headers and error classification, and the `/v1/messages` front's decoder and encoders. Rules in `docs/anthropic.md`; fixtures in `tests/fixtures/`. |
| `crates/qb-openai` | Pure translation between canonical C4 turns and the OpenAI Chat Completions and Responses APIs, both directions: Responses request body and header modes (API key, ChatGPT login), the Chat Completions upstream for OpenAI-compatible API keys, SSE parser and event translators, rate-limit headers and error classification, and the `/v1/chat/completions` and `/v1/responses` fronts' decoders and encoders. Rules in `docs/openai.md`; fixtures in `tests/fixtures/`. |
| `crates/qb` | The binary: `http.rs` (framing and query strings), `server.rs` (`poll()` loop, the SIGHUP reload of roles and clients), `api.rs` (routing), `admin.rs` (`qbd`'s `/v1/admin/*`: the admin check, the roles read from disk, the `roles_file` rendered and replaced, and the reload on request), `rewrite.rs` (the 0600 backup and atomic replacement of a file `qbd` or the gateway rewrites, and the TOML strings and floats of a rendered file), `journal.rs` (journal lines, rotation, replay), `jsonl.rs` (bounded line reads, the reader of the JSONL files the gateway reads back), `client.rs`, `listen.rs` (systemd socket activation), `hangup.rs` (SIGHUP as a signalfd for the reloads of `qbd` and the gateway), `agent.rs` (probe loop, HTTPS fetcher), `tls.rs` (the rustls aws-lc-rs provider with the hybrid X25519MLKEM768 key exchange first that every outbound ureq agent uses, `docs/adr/0002-hybrid-post-quantum-tls.md`), `sandbox.rs` (agent, gateway and login hardening), `units.rs` (the shipped systemd units embedded in the binary and an installed copy's directive-level drift for `qb units check`), `gateway/` (`qb gateway`: `config.rs`, `config_edit.rs` the `[[routes]]` of the config file rendered and spliced and the logins' `spend_cap`s set for `PUT /v1/model/config/routes`, `creds.rs` credential files and refresh, `import.rs` `qb login import`, `signin.rs` the PKCE sign-in of `qb login` and of the gateway's `oauth/*` endpoints, `secret_body.rs` the key and sign-in paste bodies decoded without unzeroized copies, `base64url.rs` the base64url codec of PKCE values, JWT payloads and client tokens and their random source, `upstream.rs` the adapter seam, `vendor.rs` the ureq transport the adapters share, `anthropic.rs` the Anthropic adapter, `openai_upstream.rs` the OpenAI Responses adapter, `chat_upstream.rs` the Chat Completions adapter, `oauth.rs` the OAuth token endpoint client (refresh and sign-in code exchange), `core.rs` pick/report/rotation, `spend.rs` the monthly spend count of capped logins, `batches.rs` the Anthropic Message Batches and their store, `families.rs` the version each login runs for a model family (`docs/adr/0003-model-families.md`), `audit.rs` the admin audit file, `admin.rs` `qbd`'s `/v1/admin/*` forwarded for the gateway's own uid, `usage.rs` the usage ledger and its sums, `tokens.rs` the named loopback clients' token files, their rotation and grace, `front.rs` the unix socket, the loopback listener and the C4 front, `answer.rs` the HTTP fronts' SSE or body answer, `messages.rs` the `/v1/messages` front, `openai.rs` the `/v1/chat/completions` and `/v1/responses` fronts), `main.rs` (CLI). |
| `deploy/systemd/` | Unit templates with hardening. |
| `ci/release.sh`, `.github/workflows/release.yml` | Release builds, checks, assets, `SHA256SUMS` and notes; a tag `v<version>` publishes (`docs/release.md`). `crates/qb/build.rs` embeds the git revision `qb --version` prints and packs the relative relocations of the x86_64 musl binary. |
| `ci/budgets.sh` | Binary size and static-link checks; the other budgets are the acceptance lane (`docs/design.md`, "Budgets"). |
| `ci/runtime_dir_preserve.sh` | Fails unless a unit's effective `[Service]` `RuntimeDirectoryPreserve` is `yes`; the `systemd-units` job runs it on the gateway unit. |
| `clients/python/` | `qb_client.py`: single-file stdlib client (Python ≥ 3.9) to copy in; `contract.rs` drives it through `contract_driver.py`, so `cargo test` needs `python3`. |
| `ci/broad_check.py` | Stdlib-only driver for fmt + clippy + test (`python3 -m ci.broad_check`); external harnesses call this. |
| `ci/light_check.py` | Stdlib-only light check that compiles nothing (`python3 -m ci.light_check`): `cargo fmt --all --check`, and `cargo metadata --locked` when `Cargo.lock` changed against the merge base with `origin/main`. |

## Commands (all must pass before you push)

If `cargo` is not on `PATH`, use `$HOME/.cargo/bin/cargo`.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --locked --target x86_64-unknown-linux-musl && ci/budgets.sh
```

aws-lc-sys' build script compiles aws-lc's C for the musl target; `CC_x86_64_unknown_linux_musl`
names the compiler when `x86_64-linux-musl-gcc` is not installed: `musl-gcc` from `musl-tools`.
The host `gcc` compiles against glibc's headers and the static link fails on `__fprintf_chk`.

Optional locally, always in CI: `cargo deny check`, `gitleaks git .`, and the `systemd-units`
job: the exposure of every service unit within its own threshold (a new unit needs a case there)
and the gateway unit's `RuntimeDirectoryPreserve=yes`:

```sh
for unit in deploy/systemd/*.service; do
  case "${unit##*/}" in
    qbd.service) threshold=15 ;;
    qb-agent.service) threshold=69 ;;
    qb-gateway.service) threshold=62 ;;
    *) echo "no exposure threshold for $unit"; continue ;;
  esac
  systemd-analyze security --offline=yes --threshold="$threshold" --no-pager "$unit"
done
ci/runtime_dir_preserve.sh deploy/systemd/qb-gateway.service
```

Release builds are CPU-heavy (fat LTO). Run one cargo build at a time on shared hosts, under
`nice`, and do not start parallel builds of other projects.

## Hard rules

1. **No secrets anywhere in the repo**: no tokens, cookies, real account ids, e-mails or
   credential files, not even in tests. Fixtures are synthetic or anonymised (`login-1`,
   `vendor-a`). gitleaks scans the full history in CI.
2. **Nothing environment-specific in code or docs**: no host names, IPs, user names, home paths
   or names of the orchestrators that use `qb`. Everything deployment-specific goes through
   config; examples live in `deploy/examples/` with neutral names.
3. **No telemetry, no phone-home, no update checks.** Three components may connect outbound,
   all only over TCP 443 to vendor endpoints: the agent's vendor probes, off by default,
   `qb gateway`'s model requests, reads of the vendor's models list for a model family
   (ADR 0003), OAuth token refreshes and sign-in code exchanges for the
   credentials in its config, and `qb login`'s one authorization code exchange for a login in
   that config.
4. **Stay synchronous and small.** No tokio/hyper/axum/reqwest/chrono/openssl (enforced by
   `deny.toml`). A new dependency needs a reason in the PR description; keep direct
   dependencies ≤ 12 and the tree ≲ 50 crates (`cargo tree`).
5. **Budgets are part of the contract**: binary ≤ 4.5 MiB, daemon RSS ≤ 4 MiB after 10⁴ picks,
   `qbd.service` exposure ≤ 1.5. Do not raise a limit to make CI green; fix the cause or ask.
6. **The daemon never holds vendor credentials** and never opens outbound sockets. Only four
   components touch credential files, all as the credential owner, non-dumpable, under
   landlock and with `zeroize` after use: `qb agent` reads them read-only for the duration of
   one request; `qb gateway` reads them for each upstream request and to hash them into the
   fingerprint it reports to `qbd` (never the secret), and writes them only to store refreshed
   OAuth tokens and, on its own uid's request, beside a 0600 backup of the old
   file, the new key of an `api_key` login from the body of `POST /v1/model/logins/{name}/key`
   or the tokens of an OAuth login's sign-in, whose code `POST .../oauth/code` brings for the
   verifier and state that `POST .../oauth/start` drew and kept in its memory;
   `qb login import`, run by the operator, reads one source file and writes one login's
   credential file, non-dumpable before it reads the gateway config and
   under landlock (read the config's and the source's directories, read-write the target's
   directory, no TCP) before it opens the source; `qb login`, run by the operator, exchanges a
   pasted authorization code and writes one login's credential file, non-dumpable before it
   reads the gateway config and under landlock (read the config's directory, read-write the
   target's directory, the resolver files, TCP connect to port 443 only) before it reads
   stdin. All writers write 0600, a temporary file renamed in the same directory. None puts a
   secret into a log, an error, a response or a report.
7. **`unsafe`** is forbidden in `qb-core` and `qb-proto` and denied in `qb`; the exceptions
   (`listen.rs`, fd ownership from systemd; `hangup.rs`, the SIGHUP mask and signalfd) carry a
   `SAFETY:` comment. New exceptions need the same and a test.
8. **Wire compatibility**: `/v1` only grows. New response fields are optional; request types
   keep `deny_unknown_fields`. Change a type in `qb-proto` → update `docs/api.md` and add or
   adjust a fixture.

## Conventions

- Rust edition 2024, MSRV 1.87 (`rust-version` in `Cargo.toml`; CI checks it).
- Errors are values: no `unwrap()` outside tests; `expect()` only for real invariants.
- Logs go to stderr via `qb::log` (journald priority prefixes), no logging framework.
- Times are Unix seconds (`u64`), fractions are `0.0..=1.0`.
- Policy logic gets table tests in `qb-core`; transport behaviour gets contract tests in
  `crates/qb/tests/contract.rs` over a real socket.
- Commits: imperative mood, one logical change; PRs must have green CI before merge.
- Docs are in English. Keep README for humans (what, why, how to run); put agent-only rules here.
