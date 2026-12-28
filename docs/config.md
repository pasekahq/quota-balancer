# Config

`qbd` reads one TOML file at start-up, and the roles file it names, if any:

```sh
qb daemon --config PATH
```

Without `--config` the path is `$QB_CONFIG`, else `/etc/qb/qbd.toml`. A missing, unreadable or
invalid file stops the daemon before it binds its socket: exit code 2 and one line on stderr
naming the file, the field path, the reason and the line where the file holds the field, for
example

```
qb: /etc/qb/qbd.toml: roles[0].ladder[1].candidates[2].vendor: undeclared vendor `vendor-c` (line 42)
```

The file holds no secrets: clients are identified by uid or by the SHA-256 of their bearer
token, never by the token itself. It must be readable by the daemon's user (with
`DynamicUser=yes` that means world-readable, mode 0644).

Working examples: [`deploy/examples/`](../deploy/examples).

## Rules for the whole file

- Unknown keys are rejected everywhere.
- Names (`name` of vendors, windows, logins, roles, clients) are non-empty and unique within
  their list; windows are unique per vendor.
- Every reference (`vendor`, `window`, `role`) names something declared in the config: the file
  and its `roles_file` together.
- Times are seconds, sizes are bytes, fractions are `0.0..=1.0`.

## `[[vendors]]`

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Vendor id, e.g. `vendor-a`. |
| `windows` | array of tables | Quota windows every login of this vendor has, at most 4. |

Each window:

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Window name as clients report it, e.g. `five_hour`, `seven_day`. |
| `length_s` | integer > 0 | Window length. |
| `t_burn_s` | integer ≤ `length_s` | `T_burn`: inside this time before a reset, the role reserves of the window are dropped. |

## `[[logins]]`

At most 32.

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Login name used in `report` and `/v1/state`, e.g. `login-1`. |
| `vendor` | string | Declared vendor. |

## `[[roles]]`

The roles live in exactly one place: in this file, or in the file the top-level key
`roles_file` names.

| Key | Type | Meaning |
|---|---|---|
| `roles_file` | string | Optional absolute path of a TOML file that holds the `[[roles]]` and nothing else, e.g. `/var/lib/qb/roles.toml`. With it, `[[roles]]` in this file is an error; without it, this file declares them. A missing, unreadable or invalid roles file stops the start like this file does; there is no default empty role set. Errors in it name the roles file. An admin's `PUT /v1/admin/roles` ([api.md](api.md#put-v1adminroles)) rewrites this file without its comments, with backups beside it, so `qbd` must be able to write its directory, as it can `/var/lib/qb` under the shipped unit. |

Each role:

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Role used in `pick` requests, e.g. `worker`. |
| `ladder` | array of tables | Steps, one per difficulty. |
| `reserves` | array of tables | Optional reserves `R(role, difficulty, window)`. |

Each ladder step:

| Key | Type | Meaning |
|---|---|---|
| `difficulty` | integer 0..=255 | Unique within the role. |
| `candidates` | array of tables | 1 to 8 candidates in preference order. |

Each candidate:

| Key | Type | Meaning |
|---|---|---|
| `vendor` | string | Declared vendor. |
| `model` | string | Model name passed to the vendor CLI: a pin, which nothing moves. |
| `family` | `"opus"`, `"sonnet"`, `"haiku"`, `"astra"`, `"sol"`, `"terra"` or `"luna"` | Instead of `model`: the newest version of this Anthropic (the first three) or OpenAI model family. `qbd` hands it out as the model of that name, which the Claude CLI takes as an alias and the gateway turns into the newest version the login serves ([`[families]`](#gateway-config)). `model = "opus"` means the same, and is what `PUT /v1/admin/roles` writes. |
| `version` | `"latest"` | Optional, with `family` only. |
| `effort` | string | Optional reasoning effort. |
| `tier` | integer 0..=255 | Lower tiers are preferred. |
| `cost_per_minute` | float `0.0..=1.0` | Optional fraction of the vendor's shortest window one minute of work uses; default `leases.cost_per_minute`. |

Each reserve:

| Key | Type | Meaning |
|---|---|---|
| `difficulty` | integer | A ladder step of the same role. |
| `window` | string | A window name declared by some vendor; it constrains only candidates whose vendor declares it. |
| `fraction` | float `0.0..=1.0` | Part of the window this role keeps free at this difficulty. |

A `(difficulty, window)` pair appears at most once per role.

## `[[clients]]`

Optional. Each client needs `uid`, `bearer_sha256` or both.

Under the shipped [`qbd.service`](../deploy/systemd/qbd.service) identify clients by
`bearer_sha256`. Its `PrivateUsers=yes` runs `qbd` in a user namespace where every caller's uid
is the overflow uid 65534, so a client by `uid` matches nobody there and gets 401. The callers
send the token with `--bearer-file` or `$QB_BEARER_FILE` (the CLI and `qb agent`) or
`qbd_bearer_file` (the gateway). A `uid` works where `qbd` sees real peer uids: a `qbd` run
without `PrivateUsers=`, for example from a shell.

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Client name in leases and the journal. |
| `uid` | integer | Local peer uid (`SO_PEERCRED`); unique. |
| `bearer_sha256` | string | SHA-256 of the bearer token as 64 hex characters; unique. Plaintext tokens are rejected. |
| `role` | string | Declared role; a client listed in `[probe] agents` may omit it. |
| `admin` | boolean | May call `/v1/admin/*` ([api.md](api.md#admin-v1admin)); default `false`. Only this file grants it. |

Compute the hash with `printf %s "$TOKEN" | sha256sum`. How a request is matched to a client is
described in [api.md](api.md#callers).

## `[journal]`

Required.

| Key | Type | Meaning |
|---|---|---|
| `mode` | `"path"` or `"off"` | `off` keeps no journal on disk and takes no other key. |
| `path` | string | With `mode = "path"`: absolute path of the journal file; the previous one is `<path>.1`. Under systemd it lives in the unit's `StateDirectory`, `/var/lib/qb`. |
| `rotate_bytes` | integer > 0 | With `mode = "path"`: rotation size, default 1048576. |

The journal's format, rotation and replay are described in [journal.md](journal.md).

## `[snapshot]`

Optional.

| Key | Type | Meaning |
|---|---|---|
| `ttl_s` | integer > 0 | Age after which a window snapshot is stale, default 300. A stale snapshot is still used; `pick` answers with `stale: true`. |

## `[leases]`

Optional. Every `run` holds a lease that reserves the task's cost; see [api.md](api.md).

| Key | Type | Meaning |
|---|---|---|
| `ttl_s` | integer > 0 | A lease expires this long after its pick plus `expected_minutes`, default 3600. |
| `cost_per_minute` | float `0.0..=1.0` | Cost rate of candidates without their own and of pins, default 0.002. |

## `[outcomes]`

Optional. How long the marks of report outcomes last.

| Key | Type | Meaning |
|---|---|---|
| `rate_limit_backoff_s` | integer > 0 | A login stays `rate_limited` this long after `http_429`, default 60. |
| `model_unavailable_s` | integer > 0 | A model stays dead on a login this long after `model_unavailable`, default 86400. |

## `[probe]`

Optional. Lazy probes: an agent fetches a login's usage endpoint when a `pick` needs its data;
the protocol is in [api.md](api.md#agents-and-probes).

| Key | Type | Meaning |
|---|---|---|
| `enabled` | bool | Hand out probe jobs, default `false`. Off, agents may wait but never get a job. |
| `agents` | array of strings | Declared client names that may act as agents, default none. |
| `backoff_initial_s` | integer > 0 | Back-off after a login's first failed probe, default 30. |
| `backoff_max_s` | integer ≥ `backoff_initial_s` | Ceiling of the doubling back-off, default 3600. |

## `[limits]`

Optional. A token bucket per client; see [api.md](api.md#callers).

| Key | Type | Meaning |
|---|---|---|
| `rate_per_s` | float > 0 | Refill rate in requests per second, default 5.0. |
| `burst` | integer > 0 | Bucket size, default 20. |

Every request counts, a `qb gateway`'s too: about two per turn (its pick and the report that
releases the lease), plus one per login when it starts or reloads and one per spend change of a
capped login. Give the gateway's client a `rate_per_s` above twice the turns it runs per second
and a `burst` above twice its `max_turns`. The gateway sends a pick or a lease report that `qbd`
answers 429 again after 250, 500 and 1000 ms; a pick still refused ends the turn `overloaded`
naming `qbd`'s rate limit, and a report still refused leaves the lease held until it expires.

## `[hooks]`

Optional. Commands run when a login becomes `auth_dead` and when it leaves it; when and how
they run is in [design.md](design.md#hooks).

| Key | Type | Meaning |
|---|---|---|
| `on_dead` | array of strings | Absolute program path, then its arguments; run when a login becomes `auth_dead`. Not empty. |
| `on_recover` | array of strings | The same, run when a login leaves `auth_dead`. |

The program is exec'd without a shell and gets the event in its environment: `QB_EVENT`
(`dead` or `recover`), `QB_LOGIN` and `QB_VENDOR`. It must be executable by the daemon's user.
For example, with

```toml
[hooks]
on_dead = ["/usr/local/libexec/qb-hook"]
on_recover = ["/usr/local/libexec/qb-hook"]
```

and `/usr/local/libexec/qb-hook`

```sh
#!/bin/sh
logger -t qb-hook -p user.warning "login $QB_LOGIN of $QB_VENDOR: $QB_EVENT"
```

## Reloading roles and clients

SIGHUP, or `POST /v1/admin/reload` from an admin client
([api.md](api.md#post-v1adminreload)), makes the running `qbd` read its config file and its
`roles_file` again, as one unit. The operator sends the signal; the shipped unit has no
`ExecReload=`:

```sh
systemctl kill --kill-whom=main -s HUP qbd.service
```

`--kill-whom=main` keeps the signal from a hook that is running at that moment. Both files go
through the same parsing and validation as at startup. A config that validates and differs from
the running one only in `[[roles]]` (ladders and reserves) and `[[clients]]` becomes the
running config: the next `pick` uses the new ladders and reserves and the next request is
identified against the new clients. `qbd` logs

```
qbd: reloaded /etc/qb/qbd.toml: <n> roles, <m> clients
```

Every other key needs a restart: `[[vendors]]` and their windows, `[[logins]]`, `roles_file`,
`[journal]`, `[snapshot]`, `[leases]`, `[outcomes]`, `[probe]`, `[limits]` and `[hooks]`. A file
that cannot be read, does not validate or changes one of them is refused and nothing changes;
`qbd` logs one line naming the first such key or the fault, with the line where the file has
one:

```
qbd: reload refused: /etc/qb/qbd.toml: limits: changed; it takes effect only on a restart
```

A reload keeps the live state: every lease stays in `/v1/state` with its reserved cost and is
released by a report of its `lease_id`, also when the new config drops its role; login statuses,
windows, marks, probes and the agents waiting in `POST /v1/agent/next` stay too.

## Agent config

`qb agent` reads its own TOML file, given with `qb agent --config PATH`, under the same rules
for the whole file and with the same exit code 2 and one-line errors. It lists the logins this
agent holds credentials for, 1 to 32:

```toml
[[logins]]
name = "login-1"
kind = "claude"
credentials = ".claude/.credentials.json"
```

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Login name as declared in the daemon's config. |
| `kind` | `"claude"` or `"codex"` | Usage endpoint and response format: Claude `oauth/usage` or Codex `wham/usage` (see [vendors.md](vendors.md)). |
| `credentials` | string | Non-empty path of the vendor CLI's credential file; a relative path starts at the agent's working directory. The agent can read only the directories of these files, resolved at start (see [design.md](design.md#roles-and-privilege-separation)). |

The agent connects as a client of the daemon, so it needs a `[[clients]]` entry listed in
`[probe] agents` there, and `--bearer-file` or `$QB_BEARER_FILE` when it connects by bearer.

## Gateway config

`qb gateway --config PATH` reads its own TOML file, under the same rules for the whole file and
with the same exit code 2 and one-line errors naming the field path and line. Decisions behind
it: [ADR 0001](adr/0001-model-gateway.md); its API: [api.md](api.md#model-gateway-v1model).
Example: [`deploy/examples/gateway.toml`](../deploy/examples/gateway.toml), with its `qbd` side in
[`deploy/examples/qbd.toml`](../deploy/examples/qbd.toml); [Examples](#examples) takes the login
and route shapes out of them one at a time.

Top-level keys come before the tables (`[[clients]]`, `[[logins]]`, `[[routes]]`, `[tags]`,
`[openai_models]`, `[prices]`, `[usage]`, `[batches]`, `[families]`, `[fronts]`):

| Key | Type | Meaning |
|---|---|---|
| `socket` | string | Required. Absolute path of the gateway's unix socket; a stale socket file is replaced. |
| `socket_mode` | integer | `0o600` (default): only the gateway's user may connect; `0o660`: its group too. |
| `qbd_socket` | string | Absolute path of `qbd`'s socket, default `/run/qb/qb.sock`. |
| `qbd_bearer_file` | string | Absolute path of a file with the gateway's bearer token for `qbd`, read at start; without it `qbd` identifies the gateway by uid, which the shipped `qbd.service` hides ([`[[clients]]`](#clients)). |
| `max_turns` | integer 1..=16 | Turns running at once, default 16; a further turn waits up to 300 s for one to end, then gets 503. |
| `max_request_bytes` | integer | Largest body of `POST /v1/model/turn`, of `POST /v1/model/batches` and of a `POST` to an HTTP front, default 8388608, at most 33554432; other requests take at most 64 KiB. |
| `max_attempts` | integer 1..=16 | Attempts per turn, default 4: picks whose login the gateway tries. |
| `spend_file` | string | Absolute path of the file that counts the spend of the logins with a `spend_cap`; required when one has it ([Spend caps](#spend-caps)). |
| `audit_file` | string | Absolute path of the file each admin action (reload, spend reset, client token rotation, config edit) is appended to as one JSON line, created with mode 0600 in an existing directory; an existing file whose mode lets its group or others in is narrowed to 0600 at startup (the gateway does not start when it cannot), on each reload and before each append; without it nothing is recorded and `GET /v1/model/audit` answers 404 ([api.md](api.md#get-v1modelaudit)). |

`[[clients]]`, optional: callers besides the gateway's own uid. Such a caller must also reach
the socket file: `socket_mode = 0o660` with the caller in the gateway user's group, and a
directory it may traverse. The shipped unit's `RuntimeDirectoryMode=0700` keeps everyone else
out of the runtime directory; with clients, set `RuntimeDirectoryMode=0750` and a shared group,
or put the socket in a directory outside it. The shipped unit also sets
`RuntimeDirectoryPreserve=yes`, so the runtime directory and the socket's path survive stops and
restarts: a client that sees the directory through its own mount namespace keeps the directory it
saw, and a re-created one would cut it off from the socket until the client restarts. An
installed drop-in that sets the same key is redundant and can be removed.

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Caller name in the log; 1 to 128 bytes of ASCII letters, digits, `.`, `-`, `_` and `:`, not `.` or `..`, not of the form `uid:<digits>`. |
| `uid` | integer | Peer uid (`SO_PEERCRED`); unique. |

`[[logins]]`, 1 to 32: the logins this gateway holds credentials for.

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Login name as declared in `qbd`'s `[[logins]]`. |
| `kind` | `"oauth_anthropic"`, `"chatgpt_oauth"` or `"api_key"` | Credential type; it selects the adapter's auth mode and must match the file's `type`. |
| `api` | `"anthropic"`, `"openai"` or `"chat_completions"` | The vendor API family the login speaks; it selects the adapter. `"anthropic"` (the default) for an `oauth_anthropic` login, `"openai"` (the default) for a `chatgpt_oauth` login; required for an `api_key` login. `"chat_completions"` is the Chat Completions API of OpenRouter or another OpenAI-compatible vendor, only for an `api_key` login. |
| `base_url` | string | Base URL of the vendor API, default the family's public endpoint: `https://api.anthropic.com` for `anthropic`, below which the gateway calls `/v1/messages`; for `openai` the URL below which it calls `/responses`, `https://api.openai.com/v1` for a key and `https://chatgpt.com/backend-api/codex` for a ChatGPT login. Required for `chat_completions`: the URL below which the gateway calls `/chat/completions`, e.g. `https://openrouter.ai/api/v1`. `https://` on port 443, or `http://` with a loopback host (`localhost`, `127.0.0.0/8`, `::1`); an optional path, no user, query or fragment. |
| `referer` | string | Only for a `chat_completions` login: sent as `http-referer`, OpenRouter's app attribution. Non-empty printable ASCII. |
| `title` | string | Only for a `chat_completions` login: sent as `x-title`, OpenRouter's app name. Non-empty printable ASCII. |
| `token_url` | string | Only for an `oauth_anthropic` or `chatgpt_oauth` login: the full URL of the OAuth token endpoint its refreshes and `qb login` sign-ins go to, instead of the vendor's endpoints ([anthropic.md](anthropic.md#oauth-token-refresh), [openai.md](openai.md#serving-the-upstream)). Same rules as `base_url`. |
| `credentials` | string | Absolute path of the credential file. |
| `spend_cap` | number > 0 | Only for an `api_key` login: USD it may spend per UTC calendar month ([Spend caps](#spend-caps)). |

The sandbox lets the gateway connect to TCP port 443 only, on every host: a loopback `http`
`base_url` or `token_url` must name port 443 too (`http://127.0.0.1:443`), or its requests fail
`unavailable`. Other ports work only where the sandbox is not enforced.

Every login `qbd` can pick for a route of this gateway needs an entry here: a pick of a login
without one fails the turn as a configuration error. Give the gateway's logins their own `qbd`
vendor and role to keep them apart from logins used elsewhere.

A credential file is the gateway's own copy, never a vendor CLI's file (two refreshers would race
for one rotating refresh token); `qb login` makes one from a new sign-in of an OAuth login
([Signing in](#signing-in)), `qb login import` from an existing credential
([Importing credentials](#importing-credentials)), and the running gateway replaces an `api_key`
login's key ([Replacing a key](#replacing-a-key)) or signs an OAuth login in again
([Signing in through the gateway](#signing-in-through-the-gateway)) on request. It is JSON, a
regular file owned by the gateway's user with mode 0600; anything else is refused:

```json
{"type": "oauth_anthropic", "access_token": "...", "refresh_token": "...", "expires_at": 1800000000}
{"type": "chatgpt_oauth", "access_token": "...", "account_id": "...", "refresh_token": "...", "expires_at": 1800000000}
{"type": "api_key", "key": "..."}
```

The sandbox opens each credential directory once at startup and keeps the directory it found,
not its path. Replace a credential file inside its directory, by rename as the gateway,
`qb login` and `qb login import` do. A directory removed and created again (or moved aside and
replaced) stays closed to the running gateway until it restarts: each load from it fails with
`<file>: Permission denied (os error 13): the credential directory <dir> was replaced after the
gateway confined itself to the old one; restart the gateway`, which the gateway logs, the error
of a turn that ends after such a load carries, and a batch call answers. The login stays marked
unusable in `qbd` until the restarted gateway announces its credential.

An OAuth token (`oauth_anthropic`, `chatgpt_oauth`) expiring within 60 s, or rejected by the
vendor, is refreshed and the file replaced atomically (temporary 0600 file in the same
directory, fsync, rename, fsync of the directory); one refresh per file runs at a time, and a
token another attempt already replaced is not refreshed again. Without a writable directory with
free space the token is not refreshed, since a refresh spends the refresh token. When the write
fails after the refresh, the gateway logs it, keeps the new pair in memory and writes it at a later
use of the login; a gateway restarted before that needs a new sign-in. A `chatgpt_oauth` file holds the
access token of a ChatGPT subscription login and its account id
([openai.md](openai.md#serving-the-upstream)), which a refresh keeps; `refresh_token` and
`expires_at` are optional. Without `refresh_token` the token is used as it is, and a token the
vendor rejects makes the login unusable: the attempt is reported to `qbd` as `http_401` and the
turn moves to the next login. A field of another type (`key` in an OAuth file, `account_id` in
an `oauth_anthropic` or `api_key` file, an OAuth field in an `api_key` file) or any other field
is refused, and the error names the field, never a value. The gateway may create, write and
remove files in its config file's directory, the credential files' directories, the
directories of `spend_file`, `audit_file`, `usage.file`, `batches.file` and `families.file`, the directories of
the named clients' `token_file`s and the directory of `fronts.grace_file`, and nowhere else.

`[[routes]]`, 1 to 64: aliases clients name in `route`, each mapped to a `qbd` pick target: a
ladder step, a pin, or a chain of pins.

| Key | Type | Meaning |
|---|---|---|
| `alias` | string | `^[a-z][a-z0-9_-]{0,63}$`, unique. |
| `role` | string | `qbd` role of the pick. |
| `difficulty` | integer 0..=255 | Ladder step of the role, with `qbd`'s fallback to neighbouring steps, tiers and reserves. |
| `vendor`, `model` | string | Instead of `difficulty`: a pin of one vendor and model, without ladder or role reserve. |
| `effort` | string | Reasoning effort of a pin. |
| `chain` | array of tables | Instead of `difficulty`, `vendor`, `model` and `effort`: 1 to 8 steps `{ vendor, model, effort }`, each a pin (`vendor` and `model` required), which a turn tries in order ([api.md](api.md#attempts-and-rotation)). |
| `expected_minutes` | integer | Expected length of a turn, for the lease's cost. |
| `client_effort` | string | Whose reasoning effort a turn sends: `use` (default) the client's, else the picked candidate's, the pin's or the chain step's; `ignore` only the pick's, or none when it has none, whatever effort the client sent ([api.md](api.md#post-v1modelturn)). |
| `logins` | array of strings | 1 to 32 distinct `[[logins]]` names of this file: every pick of a turn on the route, on each step of a chain, names them as `qbd`'s `logins`, so the turn runs on no other login, and `GET /v1/model/routes` and `GET /v1/model/ladder` take the route's state over them only ([api.md](api.md#get-v1modelroutes)). Without it every login is open to the route. The gateway does not know a login's vendor, which `qbd`'s config declares, so it cannot check this at load: list at least one login of the pinned vendor, of each chain step's vendor, or, for a ladder route, of a candidate vendor of its step or of a neighbouring step, else `qbd` never picks the route (or that chain step). |

A chain across vendors: [Examples](#a-route-chaining-subscription-key-and-openrouter).

`GET` and `PUT /v1/model/config/routes` read and replace these items as JSON
([api.md](api.md#get-and-put-v1modelconfigroutes)). A `PUT` rewrites only the `[[routes]]` items,
from each header to the line of its last value: the rest of the file stays byte for byte, and
comments inside the items are lost. It keeps the old file as `<config>.bak-<unix s>`, mode
0600, and writes the new one by a rename in the config file's directory, mode 0600: a config
path that is a symlink becomes a regular 0600 file, and the symlink's target keeps the old
bytes. `routes` given as an inline array, or an item whose `[[routes.chain]]` follows another
table, cannot be edited this way. `PATCH /v1/model/config/routes/{alias}` sets a pin's `effort` or a
chain's steps in place and keeps the comments inside the items
([api.md](api.md#patch-v1modelconfigroutesalias)). Lines either edit adds, `spend_cap` lines
included, end in `\r\n` when the file's first line does, else in `\n`.

`qbd` needs a `[[clients]]` entry for the gateway (by bearer with `qbd_bearer_file`, or by uid
when `qbd` runs without `PrivateUsers=`) whose `role` is one the routes name, with `admin = true` when the gateway's
own uid is to reach `qbd`'s admin API through it ([api.md](api.md#qbds-admin-api-getput-v1adminroles-post-v1adminreload-and-post-v1adminloginsreset)).
One such entry serves every route: `qbd` picks for the role a request names, not for the
caller's declared role, so the other roles the routes name need no client of their own.

`[tags]`, optional: tags a turn may name in `tag` ([api.md](api.md#post-v1modelturn)), each
bound to logins of this file. A key is a tag name, `^[a-z][a-z0-9_-]{0,63}$`; its value is an
array of 1 to 32 distinct `[[logins]]` names, of any kind. A tagged turn runs only on its
route's logins (`logins`, else every login) that the tag binds, on every pick, retry and chain
step; a tag unknown to the file or binding none of them refuses the turn with
`no_login_for_tag`. The gateway knows no tag the file does not declare.

```toml
[tags]
team-a = ["login-key-1"]
team-b = ["login-sub-1", "login-sub-2"]
```

`[openai_models]`, optional: settings of models of the `openai` API family, keyed by model id as
`qbd` picks it, at most 256. An entry applies to every route and login of `api = "openai"` that
runs the model, pinned or picked from a ladder; a model without one keeps the defaults.

```toml
[openai_models."model-plain"]
reasoning = false
```

| Key | Type | Meaning |
|---|---|---|
| `reasoning` | boolean | Required. `false`: the model's Responses requests carry no `reasoning`, no effort (of the request or the pick) and no `include`, for a model that refuses the parameter ([openai.md](openai.md#serving-the-upstream)). `true` is the default. |

`[prices]`, optional: USD per million tokens of a model id as `qbd` picks it, at most 256. A
price is all four keys, each a number ≥ 0; it prices an attempt whose vendor reports no cost,
for the count of a capped login and the `usd` of the usage ledger.

```toml
[prices."model-large"]
input = 3.0
output = 15.0
cache_read = 0.3
cache_write = 3.75
```

| Key | Type | Meaning |
|---|---|---|
| `input` | number | Input tokens neither read from nor written to the prompt cache; disjoint from `cache_read` and `cache_write`. |
| `output` | number | Output tokens. |
| `cache_read` | number | Input tokens read from the prompt cache. |
| `cache_write` | number | Input tokens written to the prompt cache. |

`[usage]`, optional: the usage ledger, one JSON line per adapter attempt, who used what and what
it cost, without content ([api.md](api.md#usage-ledger)), summed by
[`GET /v1/model/usage`](api.md#get-v1modelusage); without it no ledger is kept and that
endpoint answers 404.

```toml
[usage]
file = "/var/lib/qb-gateway/usage/usage.jsonl"
keep_days = 90
```

| Key | Type | Meaning |
|---|---|---|
| `file` | string | Required. Absolute path of the live ledger file, created with mode 0600 in an existing directory. |
| `rotate_bytes` | integer 1024..=1073741824 | Default 16777216. Before a line would take a non-empty `file` past this size, `file` is renamed to `<file>.<unix s>`, stamped with the time of the rotation (the next free second when that name exists), and a new `file` starts. |
| `keep_days` | integer 1..=3660 | Required. At each rotation the rotated files whose stamp lies more than this many days back are removed. |

The ledger is `file` and the files `<file>.<digits>` beside it; rotation and pruning touch no
other file of the directory.

`[batches]`, optional: the batch store, which binds each Anthropic Message Batch the gateway
creates to its caller, login and idempotency key and keeps its settlement
([Message batches](api.md#message-batches)); without it every batch endpoint answers 404.

```toml
[batches]
file = "/var/lib/qb-gateway/batches.json"
```

| Key | Type | Meaning |
|---|---|---|
| `file` | string | Required. Absolute path of the store, created with mode 0600 in an existing directory and replaced by rename on each change. A file that does not parse as a store stops the start with an error naming it. |

A batch runs only on an `api_key` login of the `anthropic` API family: the vendor refuses
subscription OAuth tokens for batches. The store holds no credential and no prompt text; the
gateway drops a record once it is past the store's retention
([Message batches](api.md#message-batches)).

`[families]`, optional: where the gateway keeps the version each login runs for a model family.
The families work without the table, but a restart then starts them over on the versions this `qb`
knows. The rules are in [ADR 0003](adr/0003-model-families.md).

```toml
[families]
file = "/var/lib/qb-gateway/families.json"
```

| Key | Type | Meaning |
|---|---|---|
| `file` | string | Required. Absolute path of the state file, created with mode 0600 in an existing directory and replaced by rename on each change. A file that cannot be read is logged and started anew; removing it makes the gateway forget rejected versions. |
| `refresh_s` | integer 300..=604800 | Default 21600. Seconds between two reads of a login's models list. |

When the model of a pick on a login of the `anthropic` API family is `opus`, `sonnet` or `haiku`, or
on one of the `openai` API family (an API key or a ChatGPT login) `astra`, `sol`, `terra` or `luna`,
from a ladder candidate, a pin or a chain step, the turn runs the newest version of that family the
login serves. After such a turn, once `refresh_s` passed, the gateway reads the vendor's models
list with the login's credential, sends a newer version one small trial request and runs it from
then on when that answers. A version that fails the trial is left alone for a day, and one that
refuses turns the version before it serves is rolled back. Each of these logs one line:

```text
gateway: family opus on login-1: claude-opus-5-7 replaces claude-opus-5-6
gateway: family opus on login-1: claude-opus-5-7 failed its trial, claude-opus-5-6 stays: vendor answered HTTP 400: ...
gateway: family opus on login-1: rolled back from claude-opus-5-7 to claude-opus-5-6: model_unavailable
```

On a login with a `spend_cap` a version without a `[prices]` entry is not taken. To stay on one
version, give its id as `model`.

### Spend caps

An `api_key` login with a `spend_cap` has its spend counted in USD per UTC calendar month. Each
adapter call on it, finished or failed, adds its cost: the cost the vendor reports (OpenRouter's
`usage.cost`), else the call's last `usage` at the model's `[prices]` entry, also when the turn
ended in an error after content. A call with neither counts nothing, and the gateway logs one
warning per such model and run. The counts live in `spend_file`, which the gateway alone writes
(temporary 0600 file in the same directory, fsync, rename); they survive a restart and a reload
and start from zero at each month's start. A file that is not a spend file stops the start.

A message batch on a capped login needs a `[prices]` entry for its model. Its submit reserves an
upper bound of its cost, half of each request's `params` JSON bytes at the input price plus its
`max_tokens` at the output price, and is refused 429 `quota_exhausted` without a vendor call when
the month's spend plus the login's open reserves plus this reserve would pass the cap
([api.md](api.md#message-batches)). The reserve is kept in the batch store, so it survives a
restart, and counts toward the cap for turns and later batches while it is open
([api.md](api.md#get-v1modelspend-and-post-v1modelspendreset)). The batch's first complete results read settles it: the
reserve goes and the succeeded requests' `usage` at half the model's `[prices]` entry is added in
the month of the settlement. A batch stored before its login had a cap reserves nothing, and its
model without a price counts nothing, with the same warning. The spend file lists the batches its
month counts, so a batch adds its cost once, also across a restart.

A login whose count plus open reserves reached its cap is not called: the gateway checks before
each adapter call, whatever `qbd` picked, and the turn moves on as after a usage limit before the
first event, to another login or the next chain step, else ends `quota_exhausted` with
`resets_at` at the next month's start. The gateway reports the count to `qbd` as the login's
window `spend` (`utilization` = (spent + reserved) / cap, at most 1, `resets_at` = the next
month's start) at its start, after every call on the login, every batch submit's stored or
removed reserve and every batch settlement, and when a lost batch create's reserve stops counting
([api.md](api.md#get-v1modelspend-and-post-v1modelspendreset)), so `qbd` stops picking it and
`GET /v1/model/routes` shows the route `exhausted` with that reset. `qbd` keeps only windows its vendor declares, so give the capped API-key logins a `qbd`
vendor of their own that declares `spend`, and no uncapped login:

```toml
[[vendors]]
name = "vendor-d"
windows = [{ name = "spend", length_s = 2678400, t_burn_s = 0 }]
```

On a vendor that also serves uncapped logins, `spend` would be their longest window and never
observed: a usage limit on one of them would mark it exhausted until that window's reset, up to
31 days, and its snapshot would stay stale.

`qb --socket <gateway socket> spend` prints each capped login's `spent_usd`, `reserved_usd`,
`cap_usd` and `period_end`; `qb --socket <gateway socket> spend reset <login>` sets its count to zero
([api.md](api.md#get-v1modelspend-and-post-v1modelspendreset)). A reset, or a cap raised by a
reload, makes the login run again: the gateway reports the new `spend` window to `qbd` at once.
`GET` and `PUT /v1/model/config/routes` read and set or remove the `spend_cap`s of the `api_key`
logins in the file and reload it ([api.md](api.md#get-and-put-v1modelconfigroutes)).

`[fronts]`, optional: the HTTP fronts, `POST /v1/messages`
([anthropic.md](anthropic.md#the-v1messages-front)), `POST /v1/chat/completions` and
`POST /v1/responses` ([openai.md](openai.md#serving-the-fronts)). Its keys are shared by all of
them; each front is served when its sub-table is present, and at least one must be. A front
without its sub-table answers 404.

| Key | Type | Meaning |
|---|---|---|
| `models` | table of strings | Client `model` names, which an answer replaces by the id that ran, each mapped to a route alias, at most 256; for example `{ "claude-sonnet-4-5-20250929" = "chat", "gpt-5" = "chat" }`. A `model` equal to an alias needs no entry; a key may not be an alias, and a value must be one. Any other `model` is answered 400 `invalid_request_error`. |
| `listen` | string | A loopback TCP address, `127.0.0.1:<port>` or `[::1]:<port>`, that serves the HTTP fronts, and `GET /v1/model/ladder` to named clients, besides the unix socket, for clients that only speak HTTP over TCP; any other address, or port 0, is a config error. Needs `token_sha256`, at least one `[[fronts.clients]]` entry, or both. |
| `token_sha256` | string | With `listen`, and only with it: SHA-256 of the unnamed client token as 64 hex characters; its turns run as the caller `client-token`. Plaintext tokens are rejected. |
| `rotate_grace_s` | integer 0..=604800 | Seconds a named client's previous token stays accepted after a rotation of its `token_file`, default 3600; 0 refuses it at once. |
| `grace_file` | string | Absolute path of the file the gateway keeps the previous tokens' hashes in, so their grace outlasts a restart; required when a named client has `token_file`. Only hashes and times, mode 0600, in an existing directory. |
| `ping_interval_s` | integer 1..=30 | Seconds a started stream may stay silent before the front writes an SSE keep-alive, default 10. |

`[fronts.messages]`: the `POST /v1/messages` front.

| Key | Type | Meaning |
|---|---|---|
| `vendor` | string | Required. The `qbd` vendor whose logins speak the Anthropic API: its thinking blocks reach clients as Anthropic blocks, and the thinking blocks clients send back count as its own. |

`[fronts.openai]`: the `POST /v1/chat/completions` and `POST /v1/responses` fronts.

| Key | Type | Meaning |
|---|---|---|
| `vendor` | string | Required. The `qbd` vendor whose logins speak the OpenAI API: its thinking reaches Responses clients as their reasoning items, and the reasoning items clients send back count as its own. |
| `max_tokens` | integer ≥ 1 | Required. The output bound of a request that names none (`max_completion_tokens`, `max_tokens`, `max_output_tokens`). |

`[[fronts.clients]]`, with `listen` and only with it: named client tokens, so the gateway tells
the clients of the loopback listener apart. Each entry's turns run as its `name`, the caller in
the gateway's admissions and log lines. The unnamed `token_sha256` and named clients coexist: a
request with the unnamed token runs as `client-token` on every route, one with a named client's
token as that client. An empty `clients = []` is a config error.

| Key | Type | Meaning |
|---|---|---|
| `name` | string | Required, 1 to 128 bytes of ASCII letters, digits, `.`, `-`, `_` and `:`, not `.` or `..`, and unique, so `POST /v1/model/clients/<name>/rotate` names it as it stands. Neither a `[[clients]]` name, nor `client-token`, nor of the form `uid:<digits>`. |
| `token_sha256` | string | SHA-256 of the client's token as 64 hex characters, made as below; no other named client and not `fronts.token_sha256` may have the same hash. Exactly one of `token_sha256` and `token_file`. |
| `token_file` | string | Absolute path of a file that holds the client's token, at most 4096 bytes, one trailing newline cut, not empty. The gateway reads it at start and on every reload, keeps only its SHA-256 and writes a fresh token to it on a rotation ([Client token rotation](#client-token-rotation)). An unreadable or empty file fails the start and refuses a reload, naming the field; no other client may hold the same token. Needs `grace_file`. |
| `routes` | array of strings | Route aliases the client may run on and read the ladder of, at least one; absent means every route. A request whose `model` resolves, through `models` or as an alias, to another route is answered 403 before any pick ([api.md](api.md#model-gateway-v1model)), as is a `GET /v1/model/ladder` of another route or of a role none of these routes names ([api.md](api.md#get-v1modelladder)). |

```toml
[[fronts.clients]]
name = "client-a"
token_sha256 = "<64 hex characters>"
routes = ["chat"]
```

Moving the consumers of the listener from `fronts.token_sha256` to named clients, one at a time:
[runbooks/named-clients-cutover.md](runbooks/named-clients-cutover.md).

Every request on `listen` carries a client token of `[fronts]` in `x-api-key` or
`Authorization: Bearer`, so a client switches to the gateway with its base URL and API key: an
Anthropic SDK with `http://127.0.0.1:<port>`, an OpenAI SDK with `http://127.0.0.1:<port>/v1`. Generate the token and its hash with:

```sh
TOKEN="qb-$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf %s "$TOKEN" | sha256sum
```

The token must not start with `sk-ant-`, `eyJ` or `cc-`: some Anthropic clients take a key of
that shape for a subscription OAuth token and send it with another identity. The `qb-` prefix
above avoids that. Anyone on the host who knows the token can spend the gateway's logins, so
keep it as private as a vendor key.

### Client token rotation

The gateway's own uid rotates the token of a named client with `token_file` through
`POST /v1/model/clients/<name>/rotate` ([api.md](api.md#post-v1modelclientsnamerotate)): the
gateway writes 32 random bytes from the kernel, base64url-encoded (43 characters), to the file
by a rename in its directory, mode 0600, and accepts the new token from the next loopback
connection. The token reaches the client only through the file; the answer never carries it.
The previous token stays accepted for `rotate_grace_s`; its hash and the end of its grace go to
`grace_file` first, so a reload or a restart within the grace still accepts it. Each client has one previous token: a second
rotation replaces it. Entries whose grace is over are ignored and dropped at the next write.
Neither the answer, the audit, the log nor the usage ledger holds a token; they show the first
12 hex characters of the new token's SHA-256. A rotation leaves the config file as it is.

```toml
[fronts]
listen = "127.0.0.1:8080"
grace_file = "/var/lib/qb-gateway/grace.json"

[[fronts.clients]]
name = "client-b"
token_file = "/var/lib/qb-gateway/tokens/client-b.token"
```

Switching a Hermes agent to the Messages front, and back: [runbooks/hermes-secretary-cutover.md](runbooks/hermes-secretary-cutover.md).

Moving `qbd`'s roles to a `roles_file` and giving the heads the role `hive-heads` and the routes
`hive-step-1` to `hive-step-5`: [runbooks/hive-ladder-cutover.md](runbooks/hive-ladder-cutover.md).

### Examples

Each shape below is a part of [`deploy/examples/gateway.toml`](../deploy/examples/gateway.toml)
and the lines of [`deploy/examples/qbd.toml`](../deploy/examples/qbd.toml) it needs; the two files
together are one working installation. Every route of that gateway but `hive-step-1` to
`hive-step-5` runs on the `qbd` role `gateway`, which `qbd.toml` declares with a ladder and
grants to the gateway by its `qbd_bearer_file`:

```toml
# gateway.toml
qbd_bearer_file = "/var/lib/qb-gateway/credentials/qbd-bearer"

# qbd.toml
[[clients]]
name = "gateway"
bearer_sha256 = "0000000000000000000000000000000000000000000000000000000000000004"
role = "gateway"
```

#### An OpenAI API key

A key of the `openai` API family, capped at 50 USD a month. Its vendor reports no cost, so the
models it runs need a `[prices]` entry, and the cap needs `spend_file`:

```toml
# gateway.toml
spend_file = "/var/lib/qb-gateway/spend.json"

[[logins]]
name = "key-2"
kind = "api_key"
api = "openai"
spend_cap = 50.0
credentials = "/var/lib/qb-gateway/credentials/key-2.json"

[prices."model-large"]
input = 2.0
output = 8.0
cache_read = 0.5
cache_write = 0.0
```

```toml
# qbd.toml: a vendor of its own with the spend window and no uncapped login
[[vendors]]
name = "vendor-c"
windows = [{ name = "spend", length_s = 2678400, t_burn_s = 0 }]

[[logins]]
name = "key-2"
vendor = "vendor-c"
```

Without `spend_cap`, the key needs neither `spend_file` nor a price, and its vendor declares
`windows = []`, as `vendor-e` does for the Anthropic key `key-1`. The credential file comes from
an env file ([Importing credentials](#importing-credentials)):

```sh
qb login import --config /etc/qb/gateway.toml --from env --source /path/to/vendor.env \
  --var VENDOR_KEY key-2
```

#### A ChatGPT subscription login

The `openai` API family over the ChatGPT backend. Its vendor is the one the OpenAI fronts name:

```toml
# gateway.toml
[[logins]]
name = "login-3"
kind = "chatgpt_oauth"
credentials = "/var/lib/qb-gateway/credentials/login-3.json"

[fronts.openai]
vendor = "vendor-b"
max_tokens = 8192
```

```toml
# qbd.toml
[[vendors]]
name = "vendor-b"
windows = [{ name = "five_hour", length_s = 18000, t_burn_s = 1800 }]

[[logins]]
name = "login-3"
vendor = "vendor-b"
```

Fill its credential file with a sign-in of its own ([Signing in](#signing-in)), or import the
Codex CLI's ([Importing credentials](#importing-credentials)):

```sh
qb login --config /etc/qb/gateway.toml login-3
qb login import --config /etc/qb/gateway.toml --from codex --source /path/to/codex/auth.json login-3
```

#### An OpenRouter-style key

A key of an OpenAI-compatible vendor over Chat Completions, with OpenRouter's app attribution and
a cap of 20 USD a month. OpenRouter reports each call's cost, so it needs no price:

```toml
# gateway.toml
[[logins]]
name = "key-3"
kind = "api_key"
api = "chat_completions"
base_url = "https://openrouter.ai/api/v1"
referer = "https://app.example.com"
title = "example-app"
spend_cap = 20.0
credentials = "/var/lib/qb-gateway/credentials/key-3.json"
```

```toml
# qbd.toml
[[vendors]]
name = "vendor-d"
windows = [{ name = "spend", length_s = 2678400, t_burn_s = 0 }]

[[logins]]
name = "key-3"
vendor = "vendor-d"
```

Its model ids are the vendor's own, such as `vendor-x/model-large`. The credential file comes
from `qb login import --from env`, as for the OpenAI key.

#### A route chaining subscription, key and OpenRouter

The route `chat` tries the Anthropic subscription logins first, then the OpenAI key, then the
OpenRouter-style key; a turn moves to the next step only before the client has seen an event:

```toml
# gateway.toml
[[logins]]
name = "login-1"
kind = "oauth_anthropic"
credentials = "/var/lib/qb-gateway/credentials/login-1.json"

[[logins]]
name = "login-2"
kind = "oauth_anthropic"
credentials = "/var/lib/qb-gateway/credentials/login-2.json"

[[routes]]
alias = "chat"
role = "gateway"
chain = [
  { vendor = "vendor-a", model = "model-large" },
  { vendor = "vendor-c", model = "model-large", effort = "medium" },
  { vendor = "vendor-d", model = "vendor-x/model-large" },
]
expected_minutes = 2
```

```toml
# qbd.toml: vendor-c and vendor-d with their keys as above
[[vendors]]
name = "vendor-a"
windows = [
  { name = "five_hour", length_s = 18000, t_burn_s = 1800 },
  { name = "seven_day", length_s = 604800, t_burn_s = 43200 },
]

[[logins]]
name = "login-1"
vendor = "vendor-a"

[[logins]]
name = "login-2"
vendor = "vendor-a"
```

Each step's vendor serves only logins of this gateway: when `qbd` answers a step's pick with a
login the gateway config has no credential entry for, the turn moves to the next step, and on a
ladder or pin route such a pick ends the turn.
`[fronts.messages] vendor = "vendor-a"` gives the Anthropic logins' thinking blocks to
`/v1/messages` clients.

#### Ladder routes that send the candidate's effort

`gateway.toml` declares `hive-step-1` to `hive-step-5`, each `role = "hive-heads"`,
`difficulty` 1 to 5 and `client_effort = "ignore"`. `qbd.toml` declares the role `hive-heads`
with steps 1 to 5, each with three candidates and an effort of its own: the Anthropic
subscription vendor `vendor-a` and the OpenAI subscription vendor `vendor-b` at tier 1, and
`vendor-g` at tier 3, the vendor of the capped API key `key-4`. A turn on `hive-step-3` sends
the step-3 candidate's model and effort, whatever effort its client asked for. Each route
lists `logins = ["login-1", "login-3", "key-4"]`, so the heads never run on, and their ladder
never shows, the second Anthropic subscription `login-2`, which `vendor-a` serves too.

### Importing credentials

`qb login import` copies a credential another client already holds into a login's credential
file, as the gateway's user. An OAuth login is better signed in on its own with `qb login`
([Signing in](#signing-in)), which gives the gateway a refresh token no other client holds:

```sh
qb login import --config /etc/qb/gateway.toml --from hermes --source /path/to/hermes/auth.json \
  --provider anthropic --entry work login-1
qb login import --config /etc/qb/gateway.toml --from env --source /path/to/vendor.env \
  --var VENDOR_KEY key-1
```

It reads the source and the gateway config only, makes no network call and leaves the source as
it was; it confines itself before reading the source
([design.md](design.md#roles-and-privilege-separation)). It writes the login's `credentials` file in the format above, atomically with mode 0600,
and refuses a file that exists unless `--force` is given. It refuses a source whose credential
type differs from the login's `kind`. No output and no error carries a value: an error names
the file, the field and the problem. A refused import exits 1, a usage error 2.

| `--from` | Source file | Type | Fields |
|---|---|---|---|
| `hermes` | Hermes `auth.json`, the entry of `credential_pool.<provider>` named by `--entry` (its `id`, else its one `label`); `--entry` may be left out when the provider has one entry | `--provider anthropic`: `oauth_anthropic` when the entry's `auth_type` is `oauth` or its access token starts with `sk-ant-oat`, else `api_key`; `--provider openai-codex`: `chatgpt_oauth` | `access_token` → `access_token` (`key` for `api_key`); `refresh_token` → `refresh_token`; `expires_at_ms` (ms) or else `expires_at` (ISO 8601 with a time zone) → `expires_at` in Unix seconds; `chatgpt_account_id` claim of the access token (a JWT) → `account_id` |
| `claude-code` | Claude Code's `.credentials.json` | `oauth_anthropic` | `claudeAiOauth.accessToken` → `access_token`; `claudeAiOauth.refreshToken` → `refresh_token`; `claudeAiOauth.expiresAt` (ms) → `expires_at` in Unix seconds |
| `codex` | The Codex CLI's `auth.json` | `chatgpt_oauth` | `tokens.access_token` → `access_token`; `tokens.refresh_token` → `refresh_token`; `tokens.account_id`, else the `chatgpt_account_id` claim of `tokens.id_token` → `account_id`; no `expires_at`, so the gateway refreshes after the vendor rejects the token |
| `env` | An env file of `NAME=value` lines; `export ` and one pair of quotes around the value are dropped, the last line of the name counts | `api_key` | the value of `--var NAME` → `key` |

A refresh token is single-use: each refresh returns a new one and invalidates the old. When the
imported credential has one, the source client and the gateway share it, and the first refresh
by either leaves the other with a dead token. The command still writes the file, then prints one
warning naming the source client, recommending a dedicated sign-in of the login (`qb login`,
[Signing in](#signing-in)) or no further use of the source client with that account.

### Signing in

`qb login` signs an `oauth_anthropic` or `chatgpt_oauth` login in from scratch with OAuth PKCE,
as the gateway's user, on a host without a browser:

```sh
qb login --config /etc/qb/gateway.toml login-1
```

1. It prints what to do on stderr and one authorize URL on stdout. The URL carries the vendor's
   public client id, redirect URI and scopes, a fresh S256 code challenge and a random `state`;
   the verifier never leaves the process.
2. Open the URL in a browser on any device and sign in with the account of the login.
3. Paste one line on stdin:
   - `oauth_anthropic`: the vendor's page shows a code of the form `code#state`; paste it whole.
   - `chatgpt_oauth`: the browser is sent to `http://localhost:1455/auth/callback?code=...`,
     which fails to load where no Codex CLI listens; paste the full address from the address
     bar.
4. A `state` other than the one sent is refused before any request. The code and the verifier
   go to the login's `token_url`, else the vendor's token endpoint
   ([anthropic.md](anthropic.md#oauth-sign-in), [openai.md](openai.md#oauth-sign-in)), and the
   answer's tokens are written to the login's `credentials` file in the format above,
   atomically with mode 0600: the access token, the refresh token and `expires_at`, and for
   `chatgpt_oauth` the `account_id` from the `chatgpt_account_id` claim of the answer's
   `id_token`. One line on stdout names the file, the type and the login.

The refresh token is the gateway's own: no other client holds it, so no other client's refresh
invalidates it, as one can after `qb login import`.

It refuses an `api_key` login (`qb login import --from env` writes one) and a file that exists
unless `--force` is given, before it prints the URL. A vendor refusal names the status and the
OAuth error code; a refused or failed sign-in writes nothing and is started again. No output and
no error carries the code, the verifier, a token or the account id. It confines itself before it
reads stdin ([design.md](design.md#roles-and-privilege-separation)): like the gateway, it
connects to TCP port 443 only, so a loopback `token_url` must name port 443. A refused sign-in
exits 1, a usage error 2.

### Replacing a key

The gateway's own uid replaces the key of an `api_key` login of the running config through
`POST /v1/model/logins/<name>/key` with the body `{"key": "..."}`
([api.md](api.md#post-v1modelloginsnamekey)). The key travels only in the request body over the
gateway's socket. The gateway copies the old credential file to `<file>.bak-<unix s>` (mode
0600, never over a file), writes the new file in the format above atomically with mode 0600,
and the login's next attempt sends the new key; no reload or restart is needed. Neither the
answer, the audit, the log nor the usage ledger holds the key; they show the first 12 hex
characters of its SHA-256. The gateway never removes a backup: delete the old ones when the new
key works.

The gateway cannot read a key from a path: its sandbox opens no directory after startup. To
replace a key from a file, run `qb login import --force` on that file as the gateway's user
([Importing credentials](#importing-credentials)); the login's next attempt reads the new file,
and `qb --socket <gateway socket> reload` is needed only when the config changed as well. An
OAuth login is signed in again through the gateway
([Signing in through the gateway](#signing-in-through-the-gateway)) or with `qb login --force`
([Signing in](#signing-in)).

### Signing in through the gateway

The gateway's own uid signs an `oauth_anthropic` or `chatgpt_oauth` login of the running config
in again without a shell on the gateway's host, in two requests over the gateway's socket
([api.md](api.md#post-v1modelloginsnameoauthstart-and-oauthcode)):

1. `POST /v1/model/logins/<name>/oauth/start` answers the authorize URL, what to paste back
   (`code_state` or `redirect_url`, as in step 3 of [Signing in](#signing-in)) and
   `expires_at`, 600 s later. The verifier and the state stay in the gateway's memory; a new
   start replaces the login's pending sign-in.
2. Open the URL in a browser on any device and sign in with the account of the login.
3. `POST /v1/model/logins/<name>/oauth/code` with `{"pasted": "..."}` sends what the page
   showed or the address the browser failed to load. A wrong state or a paste without a code is
   refused and the sign-in stays pending; otherwise the code is exchanged at the login's
   `token_url`, else the vendor's token endpoint, and the sign-in is used up whatever the
   vendor answers.

The gateway copies the old credential file to `<file>.bak-<unix s>` (mode 0600, never over a
file) and writes the new tokens in the format above atomically with mode 0600, as `qb login`
writes them; the login's next attempt sends the new token, with no reload or restart. The
exchange connects to TCP port 443 only, like the gateway's refreshes, so a loopback `token_url`
must name port 443 where the sandbox is enforced. No answer, log line, audit line or usage line
holds the code, the verifier, the state, a token or the account id; the state leaves the gateway
only inside the authorize URL. The gateway never removes a backup.

### A login `auth_dead` in `qbd`

A login whose credential failed even after a refresh, or whose file is unusable, is
`auth_dead` in `qbd` ([api.md](api.md#attempts-and-rotation)), which keeps the mark across
restarts. A new credential brings it back: `qbd` keeps a fingerprint of the credential file with
the mark, and the gateway tells `qbd` the fingerprint of each credential file when it starts and
the changed ones after each reload, so a mark of another file clears.

- A key replaced or a login signed in through the gateway clears the mark at once.
- After `qb login`, `qb login import` or an edit of the file (a `chmod` too), reload the gateway
  (`qb --socket <gateway socket> reload` or SIGHUP) or restart it.
- Without a change of the file, an admin client of `qbd` clears the mark with
  `qb login reset <LOGIN>` or `qb login reset --all`
  ([api.md](api.md#post-v1adminloginsreset)); `qb --socket <gateway socket> login reset ...`
  goes through the gateway when its `[[clients]]` entry in `qbd` has `admin = true`.
- A login marked `exhausted` that works again before its windows reset (a subscription paid up,
  a key topped up): `qb login reset --quota <LOGIN>`, same admin rule, clears the quota marks too.

The fingerprints need a `qbd` at least as new as the gateway: an older one refuses a report
that carries one. Upgrade `qbd` first.

### Why an answer ended early

Each answer of a vendor that fails, is refused or is cancelled leaves one line on stderr (one per
attempt, so a turn that moves on to another login may leave several). It is one line in the log,
wrapped here:

```text
gateway: turn turn-1 on login-1: refusal: the vendor refused to answer; cause=vendor_refusal
  model=claude-opus-5-6 http=200 vendor_error=none stop_reason=refusal category=cyber
  open_block=1:text events=60 last=message_start,content_block_start,content_block_delta*56,message_delta,message_stop
  bytes=9120 vendor_request_id=req_1 elapsed_ms=8120 sent_to_client=yes
```

| Field | Meaning |
|---|---|
| `cause` | `vendor_refusal`: the vendor's safety layer stopped the answer; `vendor_error`: an error status or an error inside the stream; `malformed_stream`: the stream breaks its protocol or a size bound of the gateway; `stream_cut`: the vendor closed the stream before its end; `timeout`: a time bound of the gateway ran out; `network`: the connection could not be made or broke; `client`: the client cancelled or left; `gateway`: the gateway sent no request |
| `http` | status of the vendor's answer |
| `vendor_error` | type or code of the vendor's error |
| `stop_reason`, `category` | the last stop reason and refusal category, as the vendor named them |
| `open_block` | index and type of the content block that was never stopped |
| `events`, `last` | how many events came, and the types of the last ones; `*56` is that many in a row |
| `bytes` | bytes of the stream read |
| `vendor_request_id` | the vendor's id of the request, for its support |
| `elapsed_ms` | time since the attempt began |
| `sent_to_client` | whether any event of the answer reached the client |

A field without a value is `none`. The line never holds text of a prompt or an answer, tool
arguments, or the vendor's error message, which may quote the request; the client gets that
message. A name of the vendor that is not a plain identifier is `other`.

### Reload

SIGHUP, `systemctl --user reload qb-gateway` or `qb --socket <gateway socket> reload`
([api.md](api.md#post-v1modelreload)) makes the running gateway read its config file again. The
new file goes through the same parsing and validation as at startup. A valid file that changes
no restart-only key becomes the config of every turn admitted from then on: routes and their
chains, `[tags]`, logins and their credential files, `token_url`, `spend_cap`, `max_turns`,
`max_request_bytes`, `max_attempts`, `[openai_models]`, `[prices]`, `[[clients]]`, and `[fronts]`
but `listen` and `grace_file`, so the fronts'
`models`, the client tokens (`token_sha256` and `[[fronts.clients]]`), `rotate_grace_s` and the
fronts served; a reload reads every `token_file` again, and a change to the client tokens
applies to the next loopback connection. Previous tokens within their grace stay accepted. The gateway logs
`gateway: reloaded <file>: <n> routes, <m> logins`.

A turn already admitted finishes on the config of its admission, its retries and chain steps
included; its stream is not cut. Refresh locks of the credential files carry over.

These keys need a restart: `socket`, `socket_mode`, `fronts.listen` (the listeners exist before
the sandbox), `qbd_socket` and `qbd_bearer_file` (the token is read once at startup),
`spend_file`, `audit_file`, `[usage]`, `[batches]`, `[families]` and `fronts.grace_file` (the sandbox opens
their directories once), and a login whose `credentials` or a named client whose `token_file` lies in
a directory the sandbox did not open at startup (it opens the directories of the config file, the startup
config's credential files, `spend_file`, `audit_file`, `usage.file`, `batches.file`, `families.file`, token files and
`grace_file` once; one missing then stays closed until a restart). A file that cannot be read,
does not validate, changes one of them or names a token file that cannot be read is refused: the running config stays, the gateway logs one line
`gateway: reload refused: <file>: <field>: <reason>` with the line where the file has one, and
`qb reload` exits 1 with the same reason. The sandbox lets the gateway read, create, write and
remove files in its config file's directory, so an editor may replace the file by rename and
`PUT /v1/model/config/routes` writes the file and its backups there, which needs that directory
writable by the gateway's user; give the config a directory of its own (the shipped unit's is
one). The gateway warns at startup when that directory is the root, its user's `$HOME` or a
directory above it, where every file beneath it would be readable and replaceable.
