# quota-balancer (`qb`)

[![CI](https://github.com/pasekahq/quota-balancer/actions/workflows/ci.yml/badge.svg)](https://github.com/pasekahq/quota-balancer/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/pasekahq/quota-balancer/badge)](https://scorecard.dev/viewer/?uri=github.com/pasekahq/quota-balancer)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)

A small pre-flight scheduler for people who run coding agents on their own subscriptions.

Before your orchestrator starts an agent, it asks `qb` *where* to run it: which vendor, model and
login has quota left, which window resets soonest and should be spent first, and which
candidates are dead until a reset. `qb` answers in microseconds over a local unix socket and
holds a short lease so that parallel workers do not all pile onto the same last 2 % of a window.

With `qbd` and `qb agent` alone, your agents talk to their vendors directly, with their own CLIs
and credentials, and `qbd` never sees model traffic or a token. An agent loop without vendor
adapters of its own can instead send its model requests through the optional `qb gateway` role:
it runs as the owner of the logins, holds their OAuth tokens and API keys, refreshes the tokens,
picks and rotates logins through `qbd` and streams the answers back. It carries model traffic
only for its own credential owner. The decision is [ADR 0001](docs/adr/0001-model-gateway.md);
the gateway serves logins of the Anthropic Messages API, by OAuth token or API key, and of the
OpenAI Responses API, by ChatGPT subscription login or API key, and of OpenAI-compatible Chat
Completions APIs, by API key.

> **Status: alpha (0.6.x).** The daemon, CLI, agent probes and the model gateway (Anthropic
> Messages, OpenAI Responses, API keys, OpenRouter, fallback chains, Anthropic Message Batches) work and run in the author's
> own setup; multi-host use is next. Expect breaking changes between minor versions. See
> [CHANGELOG.md](CHANGELOG.md) and [docs/roadmap.md](docs/roadmap.md).

## Why

Agent orchestrators that juggle several subscriptions usually pick by a fixed order and find
out a login is exhausted only when a run fails. The quota numbers are already there: the vendor
CLIs print them into the streams your orchestrator reads anyway. `qb` collects those numbers,
keeps a tiny model of every window, and turns them into a decision:

- **spend-before-reset**: quota that will reset unused soon is spent first;
- **reserves per role**: keep headroom for reviews or urgent work;
- **dead vs. rate-limited**: a 429 back-off is not the same as an exhausted week;
- **fail fast**: a run that starts on a limit is reported and re-picked within seconds.

## Design in one screen

```
 orchestrator / CLI ──HTTP/1.1 over unix socket──▶ qbd   (policy, leases, journal)
   (reports windows seen in vendor streams)          no vendor secrets, no network
                                                      ▲ ▲ "probe login X" (optional)
 qb agent (runs as the credential owner) ─────────────┘ │ answers with numbers only
                                                        │ pick / report
 agent loop ──unix socket──▶ qb gateway (optional) ─────┘
   (one model API)           runs as the credential owner,
                             holds and refreshes its tokens ──HTTPS──▶ vendor APIs
```

- **One static binary, four roles**: `qbd` (daemon), `qb agent`, `qb gateway` (optional), `qb`
  CLI.
- **Synchronous and minimal**: no async runtime; `httparse` + `serde_json` + `rustix`.
- **State in RAM** plus an append-only journal (or none); `qbd` writes nothing else to disk but
  the `roles_file` an admin's `PUT /v1/admin/roles` replaces.
- **Hardened by default**: the daemon runs with `DynamicUser`, `PrivateNetwork`, a syscall
  filter and a 16 MB memory cap; `systemd-analyze security` rates the template 0.2 ("SAFE").
- **No telemetry.** `qb` makes no network connections except, optionally, the agent's
  probe to the vendor endpoints you configure, the gateway's requests to the vendors of its
  own credentials and `qb login`'s exchange of the sign-in code you paste.

More in [docs/design.md](docs/design.md); the wire contract is in [docs/api.md](docs/api.md), the
daemon's config file in [docs/config.md](docs/config.md).

## Budgets

These are enforced in CI on every change (`ci/budgets.sh` and the acceptance lane, see
[docs/design.md](docs/design.md#budgets)):

| Budget | Limit |
|---|---|
| static musl binary | ≤ 4.5 MiB |
| daemon peak RSS after 10 000 picks | ≤ 4 MiB |
| pick latency over the unix socket, p99 | ≤ 1 ms |
| idle daemon wake-ups | 0 |
| disk writes with `journal = off`, no admin `PUT /v1/admin/roles` | 0 bytes |
| `qbd.service` exposure (`systemd-analyze security`) | ≤ 1.5 |

## Download

[Releases](https://github.com/pasekahq/quota-balancer/releases) carry static binaries for
x86_64 and arm64 Linux, bare (`qb-x86_64-unknown-linux-musl`, `qb-aarch64-unknown-linux-musl`)
and as tarballs with the license, a `SHA256SUMS` file and build provenance attestations:

```sh
gh release download --pattern '*' -R pasekahq/quota-balancer   # the latest release
sha256sum -c SHA256SUMS
gh attestation verify qb-x86_64-unknown-linux-musl -R pasekahq/quota-balancer --bundle qb-*.intoto.jsonl
sudo install -m 0755 qb-x86_64-unknown-linux-musl /usr/local/bin/qb
```

`gh attestation` needs `gh` 2.49 or newer; Ubuntu 24.04 packages 2.45. Without `gh`, download the
files from the releases page.

`qb --version` prints the version and the git revision of the build. Asset names, the checks of
the release workflow and the maintainer steps are in [docs/release.md](docs/release.md).

## Build

Requires Rust 1.87 or newer (`rustup` recommended).

```sh
cargo build --release
cargo test --workspace

# fully static binary, as shipped
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## Try it

With `qb` on `PATH`, in a checkout of this repository (for its example configs):

```sh
qb --socket /tmp/qb.sock daemon --config deploy/examples/minimal.toml &
qb --socket /tmp/qb.sock health
qb --socket /tmp/qb.sock pick --role worker --difficulty 1
curl --unix-socket /tmp/qb.sock http://qb/v1/state
```

`state` lists the logins from the config with their quota windows. Until a client reports
windows (`POST /v1/report`, see [docs/api.md](docs/api.md)) every window counts as unused, so
`pick` answers `run` on `login-1` with `"stale": true`.

More commands (`qb --help` lists every option):

```sh
qb why l-257                      # the lease, the reason it was granted, its login now
qb report --login login-1 --from-stream-json run.jsonl   # a Claude stream-json log, - = stdin
qb simulate --config new.toml /var/lib/qb/journal --pick '{"role":"worker","difficulty":1}'
qb --bearer-file token state                              # or QB_BEARER_FILE=token
qb --socket gw.sock batch submit --route batch --key nightly-1 requests.jsonl   # - = stdin
qb --socket gw.sock batch results msgbatch_01 > results.jsonl   # also: status, cancel
```

- `report --from-stream-json` posts the windows of the log's last `rate_limit_event` with the
  outcome `rejected` if that event was rejected, else `ok`. It reads one line at a time, skips
  lines it cannot parse and lines over 1 MiB, and exits 1 without posting when the log has no
  such event.
- `simulate` replays a journal against a config without a daemon and writes nothing; see
  [docs/journal.md](docs/journal.md).
- `--bearer-file` sends the file's token, trailing whitespace trimmed, as
  `Authorization: Bearer`, for a socket forwarded from another host. The token is never taken
  from the command line; an empty file is a usage error.

## Install as a service

Templates live in [`deploy/systemd/`](deploy/systemd): `qbd.socket` + `qbd.service` (system
units, socket activation) and `qb-agent.service` (a user unit for the credential owner). Copy
the binary to `/usr/local/bin/qb` (the user units run `~/.local/bin/qb`), write
`/etc/qb/qbd.toml` (start from
[`deploy/examples/qbd.toml`](deploy/examples/qbd.toml)), create a `qb-clients` group for the
users allowed to talk to the daemon, then `systemctl enable --now qbd.socket`. The shipped unit's
`PrivateUsers=yes` hides callers' uids from `qbd`, so declare its clients by `bearer_sha256` and
give each caller its token file ([docs/config.md](docs/config.md#clients)); until then `qb health`
answers and every other command gets `unauthorized`.

The agent sends the token in `~/.config/qb/qbd-bearer` to `qbd` and reads
`~/.config/qb/agent.toml` of its user (start from
[`deploy/examples/agent.toml`](deploy/examples/agent.toml)); probes stay off until
`[probe] enabled = true` in the daemon's config.
The gateway runs as `qb-gateway.service`, a user unit of the credential owner reading
`~/.config/qb/gateway.toml` (start from [`deploy/examples/gateway.toml`](deploy/examples/gateway.toml));
[docs/runbooks/hermes-secretary-cutover.md](docs/runbooks/hermes-secretary-cutover.md) installs it
next to a Hermes agent and switches that agent's Anthropic provider to it.

### Upgrade

1. Replace the binary, `qbd`'s first and then the gateway's and the agents' where they run
   from different copies: a gateway needs a `qbd` at least as new as itself.
2. Compare the installed units with the ones the new binary ships:
   `qb units check /etc/systemd/system/qbd.service /etc/systemd/system/qbd.socket` and, as the
   credential owner, `qb units check ~/.config/systemd/user/qb-agent.service
   ~/.config/systemd/user/qb-gateway.service`. Each missing, extra or changed directive is one
   line naming the unit, section and directive with the shipped and installed values; exit 1
   when any unit drifts, 0 with `<unit>: no drift` for each. Values are compared as systemd
   reads them: the last assignment of a single-valued directive such as `UMask` wins, a list
   such as `Environment` collects every assignment, and whitespace counts only inside quotes.
3. Apply the reported changes you want by hand in the unit file, or in a drop-in
   (`<unit>.d/*.conf`). A drift that is your own edit (user, socket mode, paths) stays.
4. `systemctl daemon-reload` (`systemctl --user daemon-reload` for user units), then restart
   `qbd` and the gateway or agent.

`qb units check` only reports: the units are templates you edit, so replacing them could undo a
deliberate change. It reads only the files it is given and writes nothing; drop-ins are the place
for local changes and are not part of the check.

## Terms of service

Use `qb` only with your own subscriptions and keys, for your own work. It does not share, relay
or pool accounts between people, and it must not be used to do so: a gateway serves the one
person who owns its credentials, and its sockets are not for other people's clients.

The gateway's OAuth mode uses a subscription login through a client that is not the vendor's
own: it presents itself to the subscription endpoint as the vendor's CLI. A vendor's terms may
allow subscription logins only in its own clients, and may restrict or close an account used
otherwise. Read the terms of every vendor whose logins you put into the gateway. Where they
forbid it, use the key mode: an API key on the vendor's public API, which the gateway serves
through the same routes, so its clients do not change. Vendor terms change; read them again
when they do.

## Contribute

Outside contributions are welcome. The project is built by AI agents with human review; if you have spare tokens, help us finish it.

- Find a task: [`help wanted`](https://github.com/pasekahq/quota-balancer/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22), [`good first issue`](https://github.com/pasekahq/quota-balancer/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22), [`token-heavy`](https://github.com/pasekahq/quota-balancer/issues?q=is%3Aissue+is%3Aopen+label%3Atoken-heavy) (big tasks), or [`help wanted` across pasekahq](https://github.com/issues?q=is%3Aopen+is%3Aissue+org%3Apasekahq+label%3A%22help+wanted%22).
- Every issue says where to start, how to check locally and when it is done; sizes are `size/S`, `size/M`, `size/L`.
- Claim an issue by commenting on it or asking to be assigned (label `claimed`); a claim is released after 14 days without a PR. One issue — one PR.
- Contributions are accepted under the project's license, AGPL-3.0-only; there is no CLA and no sign-off is required. See [CONTRIBUTING.md](CONTRIBUTING.md).
- Plans are in the [roadmap](docs/roadmap.md). Tests need no servers of ours: see [Checks in CONTRIBUTING.md](CONTRIBUTING.md#checks).

## License

Copyright (C) 2026 the quota-balancer contributors.

Licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (SPDX: `AGPL-3.0-only`).
If you run a modified `qb` for users over a network, section 13 asks you to offer them its source.

Contributions are accepted under the same license, with no CLA and no sign-off; see [CONTRIBUTING.md](CONTRIBUTING.md).
