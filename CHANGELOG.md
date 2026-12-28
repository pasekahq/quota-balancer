# Changelog

All notable changes to `qb` are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before 1.0, a minor version may
break the CLI, the config files or `/v1`; the wire contract in [docs/api.md](docs/api.md) only
grows within a minor version.

The release workflow publishes the section of a version as its release notes; how a release is
made and verified is in [docs/release.md](docs/release.md).

## [Unreleased]

### Fixed

- `qbd`: a full disk no longer destroys the journal. A new file replaces the old one only once its
  header is written. Two failed attempts used to replace the last good file with an empty one, and
  a restart lost all marks, leases and the lease counter.
- `qbd`: a mark cleared or a lease released while the journal could not be written no longer comes
  back after a restart, once a later change could be written.
- `qb agent` exits with status 2 at its next probe once `/etc/resolv.conf` or `/etc/hosts` was
  replaced by rename, so that `Restart=on-failure` starts it again with the new file. Every probe
  failed until someone restarted it.
- `qb gateway`: the entry after one that a full disk cut short is no longer lost with it, in the
  usage ledger and in the audit file.
- `qb gateway`: a usage ledger file rotated while a batch is settled gets the time of the rotation
  as its stamp. It got the start of the settlement, and usage queries left out newer lines in it.
- `qb gateway`: a full disk or an unwritable credential directory during an OAuth refresh no longer
  costs the login its sign-in. The token is refreshed only when the file can be written, and a pair
  that still cannot be written serves from memory until it can; only a restart before that loses it.
- `qb pick` refuses `--login` or `--effort` without `--vendor` and `--model` as a usage error. It
  ignored the flag and picked by `--difficulty`.
- A declared window that the vendor's usage endpoint leaves out no longer costs one probe per
  `pick`: after a successful probe a login is probed again once `[snapshot] ttl_s` has passed.
- `qb gateway`: a vendor's error answer over 64 KiB keeps its reason. The whole body was dropped, so
  a conversation too long for the model could end as `bad_request`.
- `qb gateway`, Responses front: a call of a `custom` tool that a client tool search loaded, or
  that is in a namespace, comes back as `custom_tool_call`, and goes to an OpenAI login as one in later turns. It was a
  `function_call`, which the client's handler of the tool never saw.
- `qb gateway`, Responses front: a function named like a hosted tool declared before it
  (`web_search`) is accepted. The request was refused as "declared twice".
- `qb gateway`: a turn whose OAuth token was refused after another turn had already replaced it uses
  the new token. It refreshed that one again, and left the login when the token endpoint refused.
- `qb gateway`: a login whose key or token was replaced while a request was in flight is picked again
  after a late 401 of the old one. It stayed `auth_dead` until a reload, a restart or a reset.
- `qb gateway`: a client token rotation that fails only at the sync of the directory keeps the new
  token, which is in the file, and the grace of the old one. The gateway answered 500 and refused
  the token in the file.

## [0.7.1] - 2026-12-28

### Added

- `qb gateway` logs one line for each vendor answer that fails, is refused or is cancelled, with
  its cause (`vendor_refusal`, `vendor_error`, `malformed_stream`, `stream_cut`, `timeout`,
  `network`, `client` or `gateway`), the vendor's stop reason and refusal category, the block left
  open, the types of the last events, event and byte counts, the time and the vendor's request id
  ([docs/config.md](docs/config.md#why-an-answer-ended-early)).

### Changed

- The gateway's log no longer quotes a vendor's error message for a turn, a batch or a model
  family that is rolled back, since the message may quote the request. The client still gets it.

### Fixed

- A refusal of the Anthropic API in the middle of a content block, which the vendor leaves open,
  ends the turn with the stop reason `refusal` instead of the error `malformed vendor stream:
  message_stop inside a block`, and is not tried again.

## [0.7.0] - 2026-12-27

### Added

- The model families `astra`, `sol`, `terra` and `luna` of the `openai` API family: a ladder
  candidate with `family = "sol"`, `version = "latest"` runs the newest version an API key or a
  ChatGPT login serves, by the rules of the Anthropic families. Versions the account does not have
  are skipped, and a list that cannot be read leaves the version that runs
  ([ADR 0003](docs/adr/0003-model-families.md)).

### Changed

- `/v1/messages`, `/v1/chat/completions` and `/v1/responses` answer with the `model` that ran, as
  the `route` event names it, and no longer with the name the client sent. A client that maps a
  model name to a route through `fronts.models` now sees which version answered.

## [0.6.0] - 2026-12-24

### Added

- A ladder candidate may name a model family instead of a model: `family = "opus"`, `"sonnet"` or
  `"haiku"` with `version = "latest"`. `qb gateway` runs it as the newest version the login
  serves: it reads the vendor's models list after a turn (at most every `families.refresh_s`,
  6 hours by default), takes a newer version once a trial request on the login answered, and goes
  back to the version before when the new one refuses turns. A start without network runs a
  version `qb` knows (`claude-opus-5-6`, `claude-sonnet-5-6`, `claude-haiku-5-5`). A `model` stays
  a pin. `[families]` in the gateway config keeps the versions across restarts
  ([ADR 0003](docs/adr/0003-model-families.md)).
- `claude-sonnet-5-6` takes mid-conversation system messages in place, as the vendor lists it.

### Security

- `POST /v1/pick` refuses a `run_id` longer than 128 bytes with 400 `bad_request`, as it does an
  over-long `on_behalf_of`. `qbd` keeps the `run_id` on the lease and in the journal, so a local
  client sending long ones could grow the daemon past its memory limit.

### Fixed

- `qb gateway` answers a method other than `PATCH` on `/v1/model/config/routes/{alias}` with 405
  to every caller and records no audit line; another uid's `GET` or `POST` got a 403 with a
  `config_routes` refusal in the audit file.
- The lines a `PUT` or `PATCH` of `/v1/model/config/routes` adds to a gateway config file whose
  lines end in `\r\n` end in `\r\n` too, not in a bare `\n`.
- `qb units check` takes the last assignment of a single-valued directive, as systemd does, so an
  installed unit that sets `RuntimeDirectoryPreserve=no` and then `=yes` no longer drifts from a
  shipped `=yes`; and it keeps the whitespace inside a quoted value, so `Environment="A=b  c"`
  drifts from `Environment="A=b c"`.
- A caller who hangs up on `GET /v1/model/batches/{batch_id}/results` while the gateway still
  reads the batch's status now shuts that vendor request down at once, as it does the results
  request; it ran up to the 600 s attempt bound. `docs/api.md` states that the 120 s idle bound
  also covers the results answer's head, and `qb batch`'s usage error names `--timeout`.
- `qb gateway` sends a pick or a lease report that `qbd` answers 429 `too_many_requests` (its
  `[limits]` bucket of the gateway's client is empty) again after 250, 500 and 1000 ms. A lease
  report refused once was dropped and left the lease held until it expired, and parallel turns
  then failed. A pick refused every time now names `qbd`'s rate limit in its `overloaded` error;
  `docs/config.md` says how to size `[limits]` for a gateway.

## [0.5.1] - 2026-12-16

### Security

- Outbound TLS moves from rustls' `ring` provider, which rustls 0.23.48 deprecates, to its
  `aws-lc-rs` provider: the hybrid X25519MLKEM768 key exchange (ML-KEM-768 with X25519) is now
  aws-lc's, and qb's own implementation of the group (`pq_tls.rs`, with `ml-kem` and its
  RustCrypto helpers) is gone. The groups and their order are unchanged: X25519MLKEM768 first
  with an X25519 share beside it, then secp256r1 and secp384r1
  ([ADR 0002](docs/adr/0002-hybrid-post-quantum-tls.md), #142).

### Changed

- The static x86_64 binary is linked with its relative relocations packed (`DT_RELR`) when it is
  built with Rust 1.93 or newer: a file about 100 KB smaller with the same code. An older Rust
  links it as before.
- New build dependency: `aws-lc-sys` compiles aws-lc's C (with the `cc` toolchain the musl build
  already used for `ring`). It adds about 676,000 bytes to the static x86_64 binary, whose budget in
  `ci/budgets.sh` rises from 4 MiB to 4.5 MiB (owner decision); the binary is 4,502,808 bytes.
- `qbd` replays its journal a line at a time, so a restart no longer takes memory in proportion to
  `rotate_bytes`.
- `qb gateway` holds fewer copies of a turn. Once a vendor request is built, only its JSON is kept
  while the vendor answers; a batch submit frees the client's body too; a route that ignores the
  client's effort and a conversation with another vendor's `thinking` no longer copy the turn. The
  requests to the vendors are the same bytes.
- `qb gateway` builds a vendor request from borrowed texts, images, tool results and schemas instead
  of a second copy of the turn, and `/v1/messages` frees the client's body once it is parsed. A turn
  of texts and images takes about twice its body at the peak, not three times.
- A smaller binary: its sorts share one copy of the standard sort (`qb_proto::sort`), and JSON is
  read from bytes everywhere, through one copy of the reader instead of two.

## [0.5.0] - 2026-12-15

### Added

- Refusal category and answering model on `stop`: the terminal `stop` event of a gateway turn
  carries two optional fields. `refusal_category` is the category the vendor's safety layer
  named for a `refusal`, as it named it (an open set such as `cyber`); the Anthropic adapter
  takes it from `stop_details.category`. `model` is the model that answered, as the vendor
  reported it (`message_start.model`, `response.model`, the Chat Completions chunks' `model`),
  which may differ from `route.model`. Each is absent when the vendor sends nothing, so a turn
  without them reads as before. The `/v1/messages`, `/v1/chat/completions` and `/v1/responses`
  fronts do not pass them on. `openapi-gateway.json` 1.5.0.

## [0.4.1] - 2026-12-10

### Fixed

- **Images in a tool result**: the `/v1/messages` front no longer refuses a `tool_result` whose
  blocks hold an image (a screenshot tool's output) with `400 … may hold text blocks only`. The
  canonical `tool_result` block gets an optional `parts` (its output in order as `text` and
  base64 `image` blocks); the Anthropic upstream sends them unchanged, the OpenAI upstreams send
  `content`, where an `[image omitted: <media_type>]` marker stands in each image's place. A
  `document` or an image by URL in a `tool_result` becomes a marker line instead of a 400.
  `openapi-gateway.json` 1.4.0.

## [0.4.0] - 2026-12-10

### Added

- **Turn tags**: a `TurnRequest` may name a `tag` of the gateway config's new `[tags]` table,
  which binds each tag to 1 to 32 of its logins. Every pick of a tagged turn, its retries and
  chain steps included, is limited to the route's logins the tag binds; the turn never moves to
  another login. A tag that is unknown or binds no login of the route, and a `dead` answer of
  `qbd` for its logins, end the turn with the new class `no_login_for_tag` (503, not
  retryable).
- **Usage per tag**: each usage ledger line of a tagged turn's attempts carries its `tag`, and
  `GET /v1/model/usage` groups by it with `group_by=tag`. `openapi-gateway.json` 1.2.0.
- **Route edit in place**: `PATCH /v1/model/config/routes/{alias}` sets a pin route's `effort`
  or replaces a chain route's steps in the gateway config file, rewriting only the values that
  change and keeping every comment; same `If-Match`, validation, backup, reload and audit as the
  `PUT`. `openapi-gateway.json` 1.3.0.
- **Unit drift check**: `qb units check <UNIT_FILE>...` compares installed unit files with the
  `qbd.service`, `qbd.socket`, `qb-agent.service` and `qb-gateway.service` the binary ships,
  directive by directive, and prints each missing, extra or changed directive with both values;
  exit 1 on drift. It reports only and writes nothing. README "Upgrade" gives the steps.

### Fixed

- **Gateway queue instead of refusals**: a connection beyond the gateway's connection threads
  waits, without a thread, in a bounded queue (512) of the main thread, and a turn beyond
  `max_turns` waits for one to end, each for up to 300 s; the gateway's own uid (the owner's
  engine) goes first in both. Only a full queue or the end of the wait is refused, as the
  gateway's own 503 `qb gateway busy, not the vendor` with `retry-after: 1`, no longer as the
  429/529 overload a client reads as the vendor's.
- **Gateway turns default**: `max_turns` defaults to 16 instead of 4, and the shipped
  `qb-gateway.service` raises `TasksMax` from 8 to 32 and `MemoryMax` from 96M to 368M to fit it.
  With 4 turns and 8 tasks a burst of parallel requests from one client took every connection
  slot and thread, and every other client, the owner's chat included, got 429/529.
- **Batch reserves**: a lost message batch create (no answer that tells its outcome) holds its
  reserve under the login's `spend_cap` for 24 hours after its submit, no longer to the month's
  end; `POST /v1/model/spend/reset` also releases those reserves at once and for good, while
  created batches keep theirs until they settle. The spend answers give a zero USD value as
  `0.0`, never `-0.0`.
- **Spend windows in `qbd`**: the gateway reports a capped login's `spend` window to `qbd` within
  a second after a lost batch create's reserve expires, and each capped login's window at its
  start, so `qbd` no longer holds a login at its cap until the month's end for a reserve the
  gateway dropped.
- **Batch store**: the store drops a settled record 30 days after its settlement and an unsettled
  one 60 days after its submit, which bounds the idempotency window. A create answered 504 or 524
  keeps its key refused like one without an answer, while one that failed before the connection
  was made frees it. An unusable credential is 500 `unavailable` and marks the login in `qbd` as
  a turn does, no longer a 502 reported `error`.
- **Replaced credential directory**: a credential load of `qb gateway` refused because its
  directory was removed and created again after the sandbox bound the old one names the
  directory and asks for a restart, no longer a bare `Permission denied`. A turn that ends after
  a credential it could not load carries that load's error in its message.
- **Batch transfer bounds**: `qb batch submit`, `status` and `cancel` give up after 660 s, or
  `--timeout <seconds>`, and exit 1 naming the socket instead of waiting forever; `qb batch
  results` names stdout when writing to it fails instead of reporting a cut transfer. A results
  body is no longer cut at 600 s while it keeps flowing; it breaks after 120 s without a byte, and
  a caller who hangs up ends the vendor read at once.

## [0.3.1] - 2026-12-08

### Fixed

- **Replaced resolver files**: when `/etc/resolv.conf` or `/etc/hosts` is replaced by rename
  after `qb gateway` started, as a network agent or a hypervisor's guest tools do (some at every
  boot), the sandbox can no longer read it and every upstream request failed with `failed to
  lookup address information` until someone restarted the gateway. The gateway now watches the
  directories of the resolver files with inotify, set up before landlock, and checks the files
  it bound whenever it wakes, without waking an idle gateway on its own. Once one was replaced it
  logs a warning and exits with status 2 as soon as no turn runs, at the latest after 5 minutes,
  so that `Restart=on-failure` starts it again with the new file. A file rewritten in place
  changes nothing.

### Security

- `serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659).

## [0.3.0] - 2026-11-30

Hybrid post-quantum key exchange on every outbound TLS connection, a quota reset for a login paid
up early, and the provenance bundle among the release assets.

### Security

- **Hybrid X25519MLKEM768 key exchange** on outbound TLS: every connection qb opens to a vendor
  (the gateway's model requests, OAuth refreshes and sign-in exchanges, the agent's usage probes)
  offers the hybrid group X25519MLKEM768 (ML-KEM-768, NIST FIPS 203, with X25519) first, with an
  X25519 share in the same `ClientHello`, so recorded model traffic stays closed if X25519 alone is
  broken, and a server without the group still completes the handshake on X25519 with no extra
  round trip. ML-KEM-768 comes from the pure-Rust `ml-kem` crate, X25519 from rustls' `ring`
  provider; certificate verification and roots are unchanged
  ([ADR 0002](docs/adr/0002-hybrid-post-quantum-tls.md)).

### Changed

- **MSRV 1.87** (was 1.85): `ml-kem` 0.3.4 and `ctutils` 0.4.4 or later (RUSTSEC-2026-0385) need
  it. New dependencies: `ml-kem` and its RustCrypto helpers; `rustls`, already linked through
  `ureq`, is now a direct dependency.
- The shipped `qb-gateway.service` sets `RuntimeDirectoryPreserve=yes`: the runtime directory and
  the socket's path survive stops and restarts, so a client that sees the directory through its
  own mount namespace is no longer cut off from the socket until it restarts. An installed
  drop-in that sets the same key is redundant and can be removed.

### Added

- **`qb login reset --quota`**: `POST /v1/admin/logins/reset` takes an optional `quota`, which
  also clears the `exhausted`, `rate_limited` and dead-model marks and the window readings of the
  logins, so a login paid up or topped up before its windows reset works again without a
  restart or a renamed login. Admin clients of `qbd` only, journaled and logged.
- **`qb-<version>.intoto.jsonl`** release asset: the build provenance attestation of the release
  as Sigstore bundles, so that `gh attestation verify <asset> -R pasekahq/quota-balancer --bundle
  qb-<version>.intoto.jsonl` works from the release alone (docs/release.md).

## [0.2.0] - 2026-11-24

Anthropic Message Batches through the gateway, credential marks that follow a replaced
credential, and fixes before the first pilot.

### Added

- **Message Batches** for `api_key` Anthropic logins: `POST /v1/model/batches` submits a batch on
  a route, `GET /v1/model/batches/{batch_id}` reads its status, `.../results` streams its results
  and `.../cancel` cancels it, each for the caller that created it, with a `[batches]` store in
  the gateway config. A batch reserves its cost under the login's `spend_cap` before its create
  and settles it from its complete results. `qb batch submit|status|results|cancel` drives them
  from the CLI.
- **`qb login reset`** and credential fingerprints: `POST /v1/report` takes an optional
  `credential` fingerprint, and an `auth_stale` or `auth_dead` mark clears once the gateway
  announces another credential for the login, so a replaced key or sign-in no longer stays dead.

### Changed

- The examples, `docs/config.md` and the runbooks identify `qbd`'s clients by `bearer_sha256`:
  the shipped `qbd.service` runs with `PrivateUsers=yes`, which shows every caller's uid as the
  overflow uid, so a client by `uid` matched nobody. The gateway example sets
  `qbd_bearer_file`, `qb-agent.service` sets `QB_BEARER_FILE`.
- The installation check of the shipped examples follows the documented client rule, and finds a
  route whose `logins` cannot serve its pin, chain steps or ladder.

### Fixed

- A token refresh that failed in transport, with a 5xx or with a 429 no longer ends the turn: the login
  is left for the rest of the turn without a mark in `qbd`, and the turn moves to the next login;
  it ends `unavailable`, retryable, only when none is left.
- A tool call cut by the output token limit (`max_tokens` on Anthropic, `length` on Chat
  Completions, an incomplete Responses answer) is dropped and the turn ends with `max_tokens`,
  instead of failing as `unavailable`, being retried on another login and paid twice.
- A 401 is reported with the fingerprint of the credential the attempt sent, so a key replaced
  while a request was in flight is not marked dead.
- `GET /v1/model/usage` totals saturate at the `u64` limits and survive a rotation between
  listing and reading the ledger.
- The key and sign-in paste bodies of `/v1/model/logins/{name}/*` are decoded without
  unzeroized copies of the secret.

## [0.1.0] - 2026-11-22

The first tagged release: static musl binaries for x86_64 and aarch64, `SHA256SUMS` and build
provenance attestations.

### Added

- **`qbd`, the pre-flight scheduler.** `POST /v1/pick` chooses a vendor, model and login from a
  role's ladder by spend-before-reset urgency, per-role reserves and a lease that holds the
  expected cost; `POST /v1/report` takes quota windows and outcomes (`usage_limit`, `rejected`,
  429 back-off, `auth_stale`, `model_unavailable`); `GET /v1/state`, `/v1/why/{lease_id}`,
  `/v1/health` and `/v1/roles`. A pick may be limited to an allow-list of logins. HTTP/1.1 on a
  unix socket with `SO_PEERCRED` peer identity, bearer tokens for forwarded sockets, a token
  bucket per client and systemd socket activation.
- **State and journal.** State in RAM, an append-only journal with rotation and replay at start,
  or no journal at all; `qb simulate` replays a journal against a config without a daemon.
- **Reloads and admin API.** `SIGHUP` reloads roles and clients; roles may live in a separate
  `roles_file`; admin clients read and replace it through `GET`/`PUT /v1/admin/roles` and
  reload through `POST /v1/admin/reload`.
- **`qb agent`.** Runs as the credential owner and answers the daemon's probe jobs from vendor
  usage endpoints, non-dumpable, under landlock and with `zeroize`; probes are off by default.
- **Vendor parsers** (`qb-vendors`) for the quota data vendor CLIs already emit: stream-json
  rate-limit events, statusline rate limits, session rollouts and usage endpoint responses;
  `qb report --from-stream-json` posts the windows of a log.
- **`qb gateway`, the optional model gateway** for its own credential owner
  ([ADR 0001](docs/adr/0001-model-gateway.md)): `POST /v1/model/turn` streaming NDJSON events,
  `GET /v1/model/routes` and `/v1/model/ladder`, `POST /v1/model/cancel` and `/v1/model/reload`.
  Every turn is a `qbd` pick with windows reported from rate-limit headers and errors, and
  rotates to the next login or vendor of a chain on `usage_limit`.
- **Upstreams**: the Anthropic Messages API (OAuth subscription login or API key, automatic
  prompt caching, signed thinking), the OpenAI Responses API (ChatGPT subscription login or API
  key) and Chat Completions for OpenAI-compatible API keys such as OpenRouter; cross-vendor
  fallback with stable tool call ids.
- **Fronts**: `POST /v1/messages`, `POST /v1/chat/completions` and `POST /v1/responses` on the
  gateway's unix socket and an optional loopback port, for SDK clients and vendor CLIs.
- **Gateway operation**: named loopback client tokens with route limits and rotation with a
  grace period, a content-free usage ledger and `GET /v1/model/usage`, an append-only admin
  audit file and `GET /v1/model/audit`, monthly spend caps per API key login, `GET`/`PUT
  /v1/model/config/routes`, replacement of an API key and OAuth sign-in through
  `/v1/model/logins/{name}/*`, and `qbd`'s admin API forwarded for the gateway's own uid.
- **Logins**: `qb login import` copies an existing credential file into the gateway's store;
  `qb login` signs a login in with PKCE. Credential files are 0600 and replaced atomically.
- **Operation**: hardened systemd units (`qbd.socket` and `qbd.service`, `qb-agent.service`,
  `qb-gateway.service`) with their exposure checked in CI, `on_dead`/`on_recover` hooks,
  neutral examples in `deploy/examples/`, runbooks in `docs/runbooks/`, and a single-file
  stdlib Python client in `clients/python/`.
- **Budgets** checked in CI: a static binary of at most 4 MiB, daemon and gateway peak RSS of at
  most 4 MiB, pick p99 of at most 1 ms, no idle wake-ups.
- **Release**: a release workflow that builds static binaries for `x86_64-unknown-linux-musl` and
  `aarch64-unknown-linux-musl`, publishes them bare and as tarballs with `SHA256SUMS`, and
  attests their build provenance. `qb --version` prints the git revision it was built from,
  e.g. `qb 0.1.0 (0123456789ab)`.

[Unreleased]: https://github.com/pasekahq/quota-balancer/compare/v0.7.1...HEAD
[0.7.1]: https://github.com/pasekahq/quota-balancer/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/pasekahq/quota-balancer/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/pasekahq/quota-balancer/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/pasekahq/quota-balancer/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/pasekahq/quota-balancer/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/pasekahq/quota-balancer/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/pasekahq/quota-balancer/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/pasekahq/quota-balancer/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/pasekahq/quota-balancer/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/pasekahq/quota-balancer/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/pasekahq/quota-balancer/releases/tag/v0.1.0
