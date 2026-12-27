# ADR 0003: Model families that follow the newest version

Status: Accepted

## Context

A ladder candidate names one model id. When a vendor publishes a new version of a model, every
installation keeps the old one until someone edits its config. Owners want a step to say "the
newest Opus" and to get a new version without an edit, and not to lose turns when the new version
is not there for their login or refuses their requests.

`qbd` cannot find out what is new: it holds no credentials and opens no outbound sockets
(AGENTS.md, rule 6). The gateway has both, and it is the one that sends the model id to the vendor.

## Decision

1. A candidate of `qbd`'s ladder takes `family = "opus" | "sonnet" | "haiku"`, with
   `version = "latest"`, instead of `model`. `qbd` treats it as the model of that name: `opus`,
   `sonnet`, `haiku`. The vendor's own CLI takes the same names as aliases of its newest models, so
   a client that runs the picked model with the CLI needs no change either. An id in `model` stays
   a pin and is never moved.
2. The gateway turns such a name into a concrete id per login, because two logins may not serve
   the same versions. It does so before the attempt, so the `route` event, the usage ledger,
   `[prices]` and the ladder answer name the id that ran. The rule applies wherever the picked
   model has one of these names on a login of the `anthropic` API family, so also to a pin or a
   chain step.
3. What is newest comes from the vendor's models list (`GET /v1/models`), read with the login's own
   credential after a turn ran the family, at most once per `families.refresh_s` (6 hours). An idle
   gateway asks nothing. Only ids of the form `claude-<family>-<major>[-<minor>][-<date>]` count;
   previews and other suffixes do not.
4. A newer version is taken only after a trial request on that login answered: a small turn with
   what agents send (a system prompt, a tool, thinking, an effort). A 400 or 404 rejects the
   version for a day; a limit, an overload or a transport failure tells nothing, and the trial is
   repeated later.
5. The version before stays at hand. A turn the running version refuses before any event, with a
   404, or with a 400 in its first 20 turns, runs once more on the version before. If that serves
   it, the version is rolled back: at once when it has served no turn yet, else after three such
   turns in a row. It is not tried again for a week, or until another `qb` runs. If both refuse,
   the client gets the first refusal. After a 404 the login's version is then dead: `qbd` marks the
   family `model_unavailable` there, so its ladder moves on, and the gateway tries every version of
   the list, older ones too, at once and then from every 15 minutes up to `refresh_s`. When one
   answers, the gateway takes it and reports `ok` for the family, which clears the mark.
6. `qb` knows a newest version of each family and, for Opus and Sonnet, the one before it. (Haiku
   4.5 refuses the adaptive thinking the adapter sends.) They serve until the list was
   read and whenever it cannot be read, so a start needs no network, and an upgrade of `qb` brings
   a new version to a login whose list is closed.
7. Each switch, rejected version and rollback is one log line. The standings are kept in
   `families.file` when it is set, so a restart keeps them.

## Consequences

- The gateway makes one more kind of outbound request, to the same vendor endpoint and with the
  same credential as its model requests. It is not an update check of `qb`.
- A trial costs a few hundred tokens per new version, login and family. It counts toward a
  `spend_cap` and has no line in the usage ledger, which records turns.
- On a login with a `spend_cap` a version without a `[prices]` entry is not taken: its spend could
  not be counted. A version that loses its price, or a login that gets a cap, moves to one with a
  price at the next turn.
- The standings go by the login's name. A login whose account or `base_url` changes keeps its
  versions until a turn or a refresh tells otherwise.
- The routes and ladder answers name one version: that of the first login they list for the step.
- A message batch runs the resolved id but has no second try on the version before.
- A new version may cost more or behave differently. An owner who does not want that pins an id.

## Amendment 2026-12-27: OpenAI families, and answers that name the version

1. The families `astra`, `sol`, `terra` and `luna` (`gpt-<major>[.<minor>]-<family>`, with or
   without a date) follow the same rules on logins of the `openai` API family. An API key's list is
   `GET /models` below its base URL. A ChatGPT login's is the one the vendor's CLI reads,
   `/models?client_version=…`: it holds what the account's plan offers. It leaves out models that
   need a newer CLI than the version named, so the gateway names one above every real version, and
   the trial request tells whether it can speak to the model. Entries the list hides are not taken.
2. A login starts on the versions of point 6, not on the newest one of its list: a version runs
   only after its trial.
3. The HTTP fronts answer with the `model` that ran, the `model` of the `route` event, and no longer
   echo the client's name. A client name is a route's name, so the echo told a client that pinned
   `claude-opus-5-5` in its config that this version answered while the route ran another.

## Alternatives

- **Resolve in `qbd` from a list an agent reports.** It adds a wire message and leaves the trial
  and the rollback, which need a model request, in the gateway anyway.
- **Send the family name to the vendor.** The Messages API takes ids only.
- **A timer in the gateway.** It would wake an idle process and spend a subscription's requests
  with nobody using it.
