//! Anthropic Message Batches on `api_key` logins: `POST /v1/model/batches` creates one on the
//! login qbd picks for a route; `GET /v1/model/batches/{batch_id}`, `GET .../results` and
//! `POST .../cancel` read its status, read its results and cancel it through the same login.
//! The store binds each batch to its caller, login and idempotency key and keeps its
//! settlement: the first complete results read prices the succeeded requests, adds their cost to
//! a capped login's spend once and appends one usage line per request. On a capped login a submit
//! reserves an upper bound of the batch's cost, which counts toward the cap until the batch
//! settles; a lost create's counts for a day or until a spend reset releases it. The store is
//! one JSON file replaced by rename (mode 0600) on each change; it keeps a record, and with it
//! its idempotency key, for [`SETTLED_KEEP_S`] after its settlement or [`UNSETTLED_KEEP_S`] after
//! its submit.

use std::io::{self, BufReader, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use qb_anthropic::request::AuthMode;
use qb_anthropic::wire::WireUsage;
use qb_anthropic::{limits, stream};
use qb_proto::sort::sort;
use qb_proto::{
    BatchCounts, BatchProcessing, BatchRequest, BatchStatus, BatchSubmit, Decision, ErrorClass,
    GatewayError, Object, Outcome, PickRequest, StopReason, Usage, UsageLine, UsdSource,
    WindowReport,
};
use qb_vendors::rfc3339;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::anthropic::{self, DEFAULT_BASE_URL};
use super::config::{Api, CredentialKind, GatewayConfig, GatewayLogin, Price, Route};
use super::core::{Gateway, redact, refusal, unpickable};
use super::creds::{self, CredError};
use super::families;
use super::front::RESULTS_CHUNK;
use super::spend;
use super::upstream::{CancelToken, Failure};
use super::vendor::{self, Request};
use crate::rewrite::write_atomic;
use crate::server::unix_now;
use crate::{log, sha256};

/// Path of the Message Batches API below the base URL.
const BATCHES_PATH: &str = "/v1/messages/batches";

/// Seconds a lost create's reserve counts: the vendor's batch lifetime, after which a batch the
/// create may have made has ended, and without a `batch_id` the gateway can never settle it.
const LOST_RESERVE_S: u64 = 86_400;

/// Seconds a settled record stays in the store after its settlement.
const SETTLED_KEEP_S: u64 = 30 * 86_400;

/// Seconds an unsettled record stays in the store after its submit: past the vendor's results
/// lifetime, after which it can no longer be settled.
const UNSETTLED_KEEP_S: u64 = 60 * 86_400;

/// A refusal or failure: the answer's status and its body.
pub(super) type Refused = (u16, GatewayError);

fn refused(status: u16, class: ErrorClass, message: impl Into<String>) -> Refused {
    (status, GatewayError::new(class, false, message))
}

fn no_store() -> Refused {
    let message = "this gateway runs no batches: its config has no `[batches]` table";
    refused(404, ErrorClass::BadRequest, message)
}

/// One batch the gateway created, or a submit whose create request is under way or ended
/// without a known outcome: then `batch_id` is absent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    batch_id: Option<String>,
    client: String,
    route: String,
    login: String,
    model: String,
    idempotency_key: String,
    /// Hex SHA-256 of the submit's body.
    body_sha256: String,
    /// Unix time of the submit.
    created_at: u64,
    /// USD the submit reserved under its login's `spend_cap`; absent on an uncapped login and on
    /// a lost create a spend reset released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserve_usd: Option<f64>,
    /// Present once a complete results read settled the batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settled: Option<Settlement>,
}

impl Record {
    /// Whether the record is within the store's retention at `now`.
    fn kept(&self, now: u64) -> bool {
        match self.settled {
            Some(s) => now.saturating_sub(s.at) <= SETTLED_KEEP_S,
            None => now.saturating_sub(self.created_at) <= UNSETTLED_KEEP_S,
        }
    }
}

/// How a batch was settled.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settlement {
    /// Unix time of the settlement.
    at: u64,
    /// USD of the succeeded requests at half the model's `[prices]` entry; absent without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    usd: Option<f64>,
}

/// The file's contents.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    batches: Vec<Record>,
}

struct State {
    records: Vec<Record>,
    /// `(client, idempotency_key)` of the submits running now.
    running: Vec<(String, String)>,
    /// The batches a results read holds the settlement of.
    settling: Vec<String>,
}

impl State {
    fn position(&self, batch_id: &str) -> Option<usize> {
        self.records
            .iter()
            .position(|r| r.batch_id.as_deref() == Some(batch_id))
    }

    /// Whether `r` is a lost create: no `batch_id` and no running submit.
    fn lost(&self, r: &Record) -> bool {
        r.batch_id.is_none()
            && !self
                .running
                .iter()
                .any(|(c, k)| *c == r.client && *k == r.idempotency_key)
    }

    /// USD the unsettled records of `login` created in the month of `now` reserve; a lost create
    /// reserves nothing once [`LOST_RESERVE_S`] are past its `created_at`.
    fn reserved(&self, login: &str, now: u64) -> f64 {
        let (start, end) = spend::month(now);
        self.records
            .iter()
            .filter(|r| r.login == login && r.settled.is_none())
            .filter(|r| (start..end).contains(&r.created_at))
            .filter(|r| !self.lost(r) || now.saturating_sub(r.created_at) <= LOST_RESERVE_S)
            .filter_map(|r| r.reserve_usd)
            .sum()
    }

    /// The instant after `after` at which each reserve of a create without a `batch_id` stops
    /// counting once the create is lost, and the create's login.
    fn expiries(&self, after: u64) -> impl Iterator<Item = (u64, &str)> {
        self.records
            .iter()
            .filter(|r| r.batch_id.is_none() && r.reserve_usd.is_some())
            .map(|r| {
                (
                    r.created_at.saturating_add(LOST_RESERVE_S + 1),
                    r.login.as_str(),
                )
            })
            .filter(move |&(at, _)| at > after)
    }
}

/// The batch store of `[batches]`.
pub(super) struct Store {
    file: PathBuf,
    state: Mutex<State>,
}

/// What a submit's idempotency key found.
enum Found<'s> {
    /// The batch an earlier submit of the same body created, and its id.
    Batch(String, Record),
    /// Nothing: the key is the caller's until the claim drops.
    Claimed(Claim<'s>),
}

/// A running submit's hold on its `(client, idempotency_key)`; dropping it lets the key go.
struct Claim<'s> {
    store: &'s Store,
    client: String,
    key: String,
}

/// A results read's hold on the settlement of its batch; dropping it lets a later read settle.
struct Settling<'s> {
    store: &'s Store,
    batch_id: String,
}

impl Store {
    /// The store in `file` without the records past the retention at `now`; a missing file
    /// holds no batch.
    ///
    /// # Errors
    /// The file cannot be read or is not a batch store.
    pub(super) fn open(file: &Path, now: u64) -> Result<Self, String> {
        let mut records = match std::fs::read(file) {
            Ok(bytes) => {
                serde_json::from_slice::<Stored>(&bytes)
                    .map_err(|e| format!("{}: not a batch store: {e}", file.display()))?
                    .batches
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("{}: {e}", file.display())),
        };
        records.retain(|r| r.kept(now));
        Ok(Self {
            file: file.to_owned(),
            state: Mutex::new(State {
                records,
                running: Vec::new(),
                settling: Vec::new(),
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drops the records past the retention at `now` from `records` and writes the rest to the
    /// file.
    fn save(&self, records: &mut Vec<Record>, now: u64) -> Result<(), String> {
        records.retain(|r| r.kept(now));
        let stored = Stored {
            batches: records.clone(),
        };
        let bytes = serde_json::to_vec(&stored).map_err(|e| e.to_string())?;
        write_atomic(&self.file, &bytes).map_err(|e| format!("{}: {e}", self.file.display()))
    }

    /// The record of the batch `batch_id`.
    fn find(&self, batch_id: &str) -> Option<Record> {
        let state = self.state();
        state.position(batch_id).map(|i| state.records[i].clone())
    }

    /// USD the unsettled batches of `login` created in the month of `now` reserve, pending
    /// creates included and lost ones within [`LOST_RESERVE_S`].
    pub(super) fn reserved(&self, login: &str, now: u64) -> f64 {
        self.state().reserved(login, now)
    }

    /// The soonest instant after `after` at which a lost create's reserve stops counting.
    pub(super) fn next_expiry(&self, after: u64) -> Option<u64> {
        self.state().expiries(after).map(|(at, _)| at).min()
    }

    /// The logins, sorted, whose lost creates' reserves stop counting after `after` and by
    /// `until`.
    pub(super) fn expired(&self, after: u64, until: u64) -> Vec<String> {
        let state = self.state();
        let mut logins: Vec<String> = state
            .expiries(after)
            .filter(|&(at, _)| at <= until)
            .map(|(_, login)| login.to_owned())
            .collect();
        sort(&mut logins);
        logins.dedup();
        logins
    }

    /// Drops the reserves of the lost creates of `login` and writes the file at `now`.
    ///
    /// # Errors
    /// The file could not be written; the reserves stay dropped in memory.
    pub(super) fn release_lost(&self, login: &str, now: u64) -> Result<(), String> {
        let mut state = self.state();
        let lost: Vec<usize> = (0..state.records.len())
            .filter(|&i| {
                let r = &state.records[i];
                r.login == login && r.reserve_usd.is_some() && state.lost(r)
            })
            .collect();
        if lost.is_empty() {
            return Ok(());
        }
        for i in lost {
            state.records[i].reserve_usd = None;
        }
        self.save(&mut state.records, now)
    }

    /// The record of the unsettled batch `batch_id` and the hold on its settlement; `None` when
    /// the batch is settled, unknown or held by another read.
    fn settling(&self, batch_id: &str) -> Option<(Record, Settling<'_>)> {
        let mut state = self.state();
        let i = state.position(batch_id)?;
        if state.records[i].settled.is_some() || state.settling.iter().any(|b| b == batch_id) {
            return None;
        }
        state.settling.push(batch_id.to_owned());
        let hold = Settling {
            store: self,
            batch_id: batch_id.to_owned(),
        };
        Some((state.records[i].clone(), hold))
    }

    /// Looks up `client`'s `key` for a body of hash `sha`: its batch, or a claim on the key.
    ///
    /// # Errors
    /// 409 when a submit with the key is running, the key was used with another body, or its
    /// earlier submit has no known outcome.
    fn claim(&self, client: &str, key: &str, sha: &str) -> Result<Found<'_>, Refused> {
        let mut state = self.state();
        let taken = |c: &str, k: &str| c == client && k == key;
        let conflict = |message: String| refused(409, ErrorClass::BadRequest, message);
        // Before the records: a running submit's pending record is no unknown outcome yet.
        if state.running.iter().any(|(c, k)| taken(c, k)) {
            return Err(conflict(format!(
                "a submit with idempotency_key `{key}` is running"
            )));
        }
        if let Some(r) = state
            .records
            .iter()
            .find(|r| taken(&r.client, &r.idempotency_key))
        {
            if r.body_sha256 != sha {
                return Err(conflict(format!(
                    "idempotency_key `{key}` was used with another body"
                )));
            }
            return match &r.batch_id {
                Some(id) => Ok(Found::Batch(id.clone(), r.clone())),
                None => Err(conflict(format!(
                    "the outcome of the earlier submit with idempotency_key `{key}` is unknown: it \
                     may have created a batch on login `{}`; submit with a new key",
                    r.login
                ))),
            };
        }
        state.running.push((client.to_owned(), key.to_owned()));
        Ok(Found::Claimed(Claim {
            store: self,
            client: client.to_owned(),
            key: key.to_owned(),
        }))
    }
}

impl Claim<'_> {
    fn ours(&self, r: &Record) -> bool {
        r.client == self.client && r.idempotency_key == self.key
    }

    /// Stores `record`, which has no `batch_id`, before its create request goes out, when
    /// `afford` accepts the USD its login's records reserve; false when it does not. Under the
    /// store's lock, so concurrent submits see each other's reserve.
    ///
    /// # Errors
    /// The file could not be written; the store stays as it was.
    fn pending(&self, record: Record, afford: impl FnOnce(f64) -> bool) -> Result<bool, String> {
        let mut state = self.store.state();
        if !afford(state.reserved(&record.login, record.created_at)) {
            return Ok(false);
        }
        let now = record.created_at;
        state.records.push(record);
        let saved = self.store.save(&mut state.records, now);
        if saved.is_err() {
            state.records.retain(|r| !self.ours(r));
        }
        saved.map(|()| true)
    }

    /// Binds the pending record to the vendor's `batch_id` and writes the file at `now`.
    ///
    /// # Errors
    /// The file could not be written; the bound record stays in memory, so a repeat answers it
    /// until a restart.
    fn bind(&self, batch_id: &str, now: u64) -> Result<(), String> {
        let mut state = self.store.state();
        for r in state.records.iter_mut().filter(|r| self.ours(r)) {
            r.batch_id = Some(batch_id.to_owned());
        }
        self.store.save(&mut state.records, now)
    }

    /// Removes the pending record of a create that never reached the vendor or that it refused,
    /// so the key may be used again, and writes the file at `now`.
    fn forget(&self, now: u64) {
        let mut state = self.store.state();
        state.records.retain(|r| !self.ours(r));
        if let Err(e) = self.store.save(&mut state.records, now) {
            log::error(&format!("gateway: batch store: {e}"));
        }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut state = self.store.state();
        state
            .running
            .retain(|(c, k)| c != &self.client || k != &self.key);
    }
}

impl Settling<'_> {
    /// Marks the batch settled as `settlement`.
    ///
    /// # Errors
    /// The file could not be written; the record stays unsettled.
    fn settle(&self, settlement: Settlement) -> Result<(), String> {
        let mut state = self.store.state();
        let Some(i) = state.position(&self.batch_id) else {
            return Err(format!("no batch `{}` in the store", self.batch_id));
        };
        state.records[i].settled = Some(settlement);
        let saved = self.store.save(&mut state.records, settlement.at);
        if saved.is_err() {
            if let Some(i) = state.position(&self.batch_id) {
                state.records[i].settled = None;
            }
        }
        saved
    }
}

impl Drop for Settling<'_> {
    fn drop(&mut self) {
        let mut state = self.store.state();
        state.settling.retain(|b| b != &self.batch_id);
    }
}

/// The vendor's `message_batch` object, the fields the gateway reads.
#[derive(Deserialize)]
struct MessageBatch {
    id: String,
    processing_status: BatchProcessing,
    request_counts: BatchCounts,
    created_at: String,
    ended_at: Option<String>,
    expires_at: String,
}

/// The body of the vendor's create request: each request's `params` with `model` first.
#[derive(Serialize)]
struct Create<'a> {
    requests: Vec<CreateRequest<'a>>,
}

#[derive(Serialize)]
struct CreateRequest<'a> {
    custom_id: &'a str,
    params: Params<'a>,
}

#[derive(Serialize)]
struct Params<'a> {
    model: &'a str,
    #[serde(flatten)]
    rest: &'a Object,
}

/// The status of `record`'s batch from the vendor's `batch` object.
fn status(record: &Record, batch: MessageBatch) -> Result<BatchStatus, String> {
    let time = |field: &str, text: &str| {
        rfc3339::parse(text).map_err(|e| format!("the vendor's batch `{field}`: {e}"))
    };
    Ok(BatchStatus {
        created_at: time("created_at", &batch.created_at)?,
        ended_at: batch.ended_at.map(|t| time("ended_at", &t)).transpose()?,
        expires_at: time("expires_at", &batch.expires_at)?,
        batch_id: batch.id,
        route: record.route.clone(),
        login: record.login.clone(),
        model: record.model.clone(),
        processing_status: batch.processing_status,
        request_counts: batch.request_counts,
    })
}

/// Whether `login` may run batches: an `api_key` login of the Anthropic API family.
fn runs_batches(login: &GatewayLogin) -> bool {
    login.kind == CredentialKind::ApiKey && login.api == Api::Anthropic
}

/// The logins of `route` that may run batches, every login of `config` when it lists none.
fn batch_logins(config: &GatewayConfig, route: &Route) -> Vec<String> {
    let listed = |name: &str| {
        route
            .logins
            .as_ref()
            .is_none_or(|names| names.iter().any(|n| n == name))
    };
    config
        .logins
        .iter()
        .filter(|l| listed(&l.name) && runs_batches(l))
        .map(|l| l.name.clone())
        .collect()
}

/// How a vendor request on a login ended without the answer it asked for.
enum Fault {
    /// The vendor refused it.
    Failed(Failure),
    /// An intermediary's gateway timeout, 504 or 524, which may hide a request the vendor ran.
    TimedOut(Failure),
    /// The login's credential could not be loaded, so nothing was sent.
    Credential(CredError),
    /// It never reached the vendor: it failed in the host name lookup, the connect or the TLS
    /// handshake.
    Unsent(String),
    /// No answer that tells the outcome: the request failed after it left the gateway, or the
    /// body is not the one asked.
    Lost(String),
}

/// A batch object the vendor answered with 200, and the rate-limit windows of its answer.
type Sent = Result<(MessageBatch, Vec<WindowReport>), Fault>;

/// Sends a request of the Message Batches API at `path` below the base URL of `login` on an agent
/// of `config` that `cancel` shuts down: a `POST` of `body`, else a `GET`. The vendor's 200
/// answer with its body unread.
fn request(
    gateway: &Gateway,
    login: &GatewayLogin,
    path: &str,
    body: Option<Vec<u8>>,
    (config, cancel): (&ureq::config::Config, &CancelToken),
) -> Result<vendor::Answer, Fault> {
    let credential = gateway
        .credential(login, unix_now())
        .map_err(Fault::Credential)?;
    let base = login.base_url.as_deref().unwrap_or(DEFAULT_BASE_URL);
    let url = format!("{base}{path}");
    let headers = AuthMode::ApiKey.headers();
    let post = body.is_some();
    let typed = body.as_ref().is_some_and(|b| !b.is_empty());
    let request = Request {
        url: &url,
        headers: headers
            .iter()
            .filter(|(n, _)| *n != "accept" && (typed || *n != "content-type"))
            .map(|(n, v)| (*n, v.as_str()))
            .collect(),
        secret_header: AuthMode::ApiKey.secret_header(),
        body: body.unwrap_or_default(),
    };
    let sent = if post {
        vendor::post(config, request, credential.secret(), cancel)
    } else {
        vendor::get(config, &request, credential.secret(), cancel)
    };
    let mut answer = sent.map_err(|b| {
        let message = redact(b.failure, &credential).message;
        if b.unsent {
            Fault::Unsent(message)
        } else {
            Fault::Lost(message)
        }
    })?;
    if answer.status == 200 {
        return Ok(answer);
    }
    let lost = |f: Failure| Fault::Lost(redact(f, &credential).message);
    let body = answer.short_body(cancel).map_err(lost)?;
    let f = limits::classify_response(answer.status, &answer.headers(), &body);
    let f = redact(anthropic::failure(f), &credential);
    if matches!(answer.status, 504 | 524) {
        return Err(Fault::TimedOut(f));
    }
    Err(Fault::Failed(f))
}

/// [`request`] whose 200 answer is a batch object, bounded by the gateway's batch attempt bound
/// and shut down by `cancel`.
fn call(
    gateway: &Gateway,
    login: &GatewayLogin,
    path: &str,
    body: Option<Vec<u8>>,
    cancel: &CancelToken,
) -> Sent {
    let config = vendor::attempt_within(gateway.batch_bounds.0);
    let mut answer = request(gateway, login, path, body, (&config, cancel))?;
    let windows = limits::rate_limits(&answer.headers()).windows;
    let body = answer
        .short_body(cancel)
        .map_err(|f| Fault::Lost(f.message))?;
    let batch = serde_json::from_slice::<MessageBatch>(&body)
        .map_err(|e| Fault::Lost(format!("the vendor answered 200 without a batch: {e}")))?;
    Ok((batch, windows))
}

/// USD a batch of `requests` costs at most at half of `price`: each request's `params` JSON
/// bytes as input tokens and its `max_tokens` as output tokens.
#[allow(clippy::cast_precision_loss)] // byte and token counts stay far below 2^53
fn reserve(requests: &[BatchRequest], price: &Price) -> f64 {
    let micro: f64 = requests
        .iter()
        .map(|r| {
            let bytes = serde_json::to_vec(&r.params).expect("a JSON object serializes");
            let max_tokens = r.max_tokens().expect("a validated request has max_tokens");
            bytes.len() as f64 * price.input + max_tokens as f64 * price.output
        })
        .sum();
    0.5 * micro / 1_000_000.0
}

/// Reports the spend window of `login` to qbd when `config` gives it a `spend_cap`.
fn publish_spend(gateway: &Gateway, config: &GatewayConfig, login: &str) {
    if let Some(cap) = config.login(login).and_then(|l| l.spend_cap) {
        gateway.publish_spend(login, Some(cap));
    }
}

/// The pick of a batch submit: the route's role and pin among its `api_key` Anthropic `logins`,
/// the idempotency key as the run id, on behalf of `client`.
fn pick_request(route: &Route, key: &str, client: &str, logins: &[String]) -> PickRequest {
    PickRequest {
        role: route.role.clone(),
        difficulty: route.difficulty,
        pin: route.pin(0),
        resume_of: None,
        avoid_vendor: None,
        need: Vec::new(),
        expected_minutes: route.expected_minutes,
        run_id: Some(key.to_owned()),
        on_behalf_of: Some(client.to_owned()),
        logins: Some(logins.to_vec()),
    }
}

/// Answers `POST /v1/model/batches` of `client` with `body`: creates the batch on a login qbd
/// picks among the route's `api_key` Anthropic logins and stores it before the answer, or
/// answers the batch an earlier submit of the same body and key created. On a login with a
/// `spend_cap` the stored record reserves the batch's [`reserve`] first.
///
/// # Errors
/// 404 without `[batches]`; 400 a body that does not validate, an unknown or chain route, a
/// route without an `api_key` Anthropic login, a capped login's model without `[prices]`; 409 a
/// key used with another body, an earlier submit of unknown outcome or a running one; 429 a
/// reserve the login's cap cannot take; qbd's and the vendor's refusals; 502 a create whose
/// outcome is unknown; 500 the store could not be written.
pub(super) fn submit(
    gateway: &Gateway,
    client: &str,
    body: Zeroizing<Vec<u8>>,
) -> Result<BatchStatus, Refused> {
    let store = gateway.batches().ok_or_else(no_store)?;
    let bad = |message: String| refused(400, ErrorClass::BadRequest, message);
    let submit: BatchSubmit = serde_json::from_slice(&body).map_err(|e| bad(e.to_string()))?;
    submit.validate().map_err(bad)?;
    let sha = sha256::hex(sha256::digest(&body));
    drop(body);
    let claim = match store.claim(client, &submit.idempotency_key, &sha)? {
        Found::Batch(batch_id, record) => {
            return read(gateway, &record, &batch_id, &CancelToken::new());
        }
        Found::Claimed(claim) => claim,
    };
    let config = gateway.config();
    let alias = submit.route.as_str();
    let route = config
        .route(alias)
        .ok_or_else(|| bad(format!("unknown route alias `{alias}`")))?;
    if !route.chain.is_empty() {
        return Err(bad(format!(
            "route `{alias}` is a chain route; a batch runs on a pin or ladder route"
        )));
    }
    let logins = batch_logins(&config, route);
    if logins.is_empty() {
        return Err(bad(format!(
            "route `{alias}` has no `api_key` Anthropic login; OAuth logins cannot run batches"
        )));
    }
    let pick = gateway
        .pick_once(&pick_request(
            route,
            &submit.idempotency_key,
            client,
            &logins,
        ))
        .map_err(|e| (e.class.http_status(), e))?;
    let (Decision::Run, Some(lease), Some(model), Some(login)) = (
        pick.decision,
        pick.lease_id.as_deref(),
        pick.model.as_deref(),
        pick.login.as_deref(),
    ) else {
        let e = unpickable(&pick, alias, None);
        return Err((e.class.http_status(), e));
    };
    let Some(entry) = config.login(login).filter(|l| logins.contains(&l.name)) else {
        gateway.report(lease, Outcome::Error, Vec::new());
        let message = format!("qbd picked login `{login}`, which cannot run batches");
        return Err(refused(502, ErrorClass::Unavailable, message));
    };
    let resolved =
        families::of(entry, model).map(|family| gateway.families.resolve(&config, entry, family));
    let model = resolved.as_deref().unwrap_or(model);
    let record = Record {
        batch_id: None,
        client: client.to_owned(),
        route: alias.to_owned(),
        login: login.to_owned(),
        model: model.to_owned(),
        idempotency_key: submit.idempotency_key.clone(),
        body_sha256: sha,
        created_at: gateway.now(),
        reserve_usd: None,
        settled: None,
    };
    let record = pending(
        gateway,
        (&config, entry),
        lease,
        &claim,
        &submit.requests,
        record,
    )?;
    let create = Create {
        requests: submit
            .requests
            .iter()
            .map(|r| CreateRequest {
                custom_id: &r.custom_id,
                params: Params {
                    model,
                    rest: &r.params,
                },
            })
            .collect(),
    };
    let fingerprint = creds::fingerprint(&entry.credentials);
    let json = serde_json::to_vec(&create);
    // Only the JSON waits for the vendor's answer.
    drop(create);
    drop(submit);
    let sent = match json {
        Ok(body) => call(
            gateway,
            entry,
            BATCHES_PATH,
            Some(body),
            &CancelToken::new(),
        ),
        Err(e) => Err(Fault::Unsent(e.to_string())),
    };
    created(gateway, (lease, &fingerprint), &claim, &record, sent)
}

/// Stores `record`, the pending submit of `requests` on `entry` of `config`, through `claim`; on
/// a login with a `spend_cap` it reserves their [`reserve`], and the login's spend window goes to
/// qbd after the write. A refusal reports the lease `lease` `error`.
///
/// # Errors
/// 400 a capped login's model without a `[prices]` entry; 429 a reserve that would pass the cap;
/// 500 the store could not be written.
fn pending(
    gateway: &Gateway,
    (config, entry): (&GatewayConfig, &GatewayLogin),
    lease: &str,
    claim: &Claim<'_>,
    requests: &[BatchRequest],
    mut record: Record,
) -> Result<Record, Refused> {
    let (login, model, now) = (
        entry.name.as_str(),
        record.model.as_str(),
        record.created_at,
    );
    let capped = match (entry.spend_cap, config.price(model)) {
        (None, _) => None,
        (Some(cap), Some(price)) => Some((cap, reserve(requests, price))),
        (Some(_), None) => {
            gateway.report(lease, Outcome::Error, Vec::new());
            let message = format!(
                "model `{model}` has no `[prices.\"{model}\"]` entry; a batch on login `{login}`, \
                 which has a spend_cap, needs one"
            );
            return Err(refused(400, ErrorClass::BadRequest, message));
        }
    };
    record.reserve_usd = capped.map(|(_, usd)| usd);
    let afford = |reserved: f64| {
        capped.is_none_or(|(cap, usd)| gateway.spent(login, now) + reserved + usd <= cap)
    };
    match claim.pending(record.clone(), afford) {
        Ok(true) => {}
        Ok(false) => {
            let (cap, usd) = capped.expect("an uncapped login affords every batch");
            let window = gateway.spend_window(login, cap, now);
            let resets_at = window.resets_at;
            gateway.report(lease, Outcome::Error, vec![window]);
            log::warn(&format!(
                "gateway: batch `{}` of {} on {login}: a reserve of {usd} USD passes the spend cap",
                record.idempotency_key, record.client
            ));
            let message = format!(
                "login `{login}` cannot reserve {usd} USD for the batch: its spend and open batch \
                 reserves of the month would pass its spend_cap of {cap} USD"
            );
            let mut e = GatewayError::new(ErrorClass::QuotaExhausted, true, message);
            e.resets_at = resets_at;
            return Err((e.class.http_status(), e));
        }
        Err(e) => {
            gateway.report(lease, Outcome::Error, Vec::new());
            log::error(&format!("gateway: batch store: {e}"));
            let message = format!("cannot write the batch store: {e}");
            return Err(refused(500, ErrorClass::Unavailable, message));
        }
    }
    if let Some((cap, _)) = capped {
        gateway.publish_spend(login, Some(cap));
    }
    Ok(record)
}

/// Reports the create request `sent` of the submit `record` on lease `lease` and stores or forgets
/// the batch; `fp` is the fingerprint of the credential file it read.
fn created(
    gateway: &Gateway,
    (lease, fp): (&str, &str),
    claim: &Claim<'_>,
    record: &Record,
    sent: Sent,
) -> Result<BatchStatus, Refused> {
    let (key, login) = (&record.idempotency_key, &record.login);
    let batch = match sent {
        Ok((batch, windows)) => {
            gateway.report(lease, Outcome::Ok, windows);
            batch
        }
        Err(Fault::Failed(f)) => {
            let (outcome, e) = refusal(&f);
            gateway.report_attempt(lease, login, outcome, f.windows, fp);
            claim.forget(gateway.now());
            publish_spend(gateway, &gateway.config(), login);
            log::warn(&format!(
                "gateway: batch `{key}` of {} on {login}: {}: {}",
                record.client,
                f.kind.as_str(),
                f.message
            ));
            return Err((e.class.http_status(), e));
        }
        Err(Fault::Credential(e)) => {
            let answer = unloaded(gateway, Some(lease), login, fp, &e);
            claim.forget(gateway.now());
            publish_spend(gateway, &gateway.config(), login);
            return Err(answer);
        }
        Err(Fault::Unsent(message)) => {
            gateway.report(lease, Outcome::Error, Vec::new());
            claim.forget(gateway.now());
            publish_spend(gateway, &gateway.config(), login);
            log::warn(&format!(
                "gateway: batch `{key}` of {} on {login}: not sent: {message}",
                record.client
            ));
            let message = format!("the batch create was not sent ({message})");
            return Err(refused(502, ErrorClass::Unavailable, message));
        }
        Err(Fault::TimedOut(Failure {
            message, windows, ..
        })) => return Err(lost(gateway, lease, record, &message, windows)),
        Err(Fault::Lost(message)) => {
            return Err(lost(gateway, lease, record, &message, Vec::new()));
        }
    };
    if let Err(e) = claim.bind(&batch.id, gateway.now()) {
        log::error(&format!("gateway: batch store: {e}"));
        let message = format!(
            "batch `{}` was created but the batch store could not be written: {e}",
            batch.id
        );
        return Err(refused(500, ErrorClass::Unavailable, message));
    }
    log::info(&format!(
        "gateway: batch {} of {} created on {login}",
        batch.id, record.client
    ));
    status(record, batch).map_err(|e| refused(502, ErrorClass::Unavailable, e))
}

/// Reports `error` and `windows` for the lease `lease` of the create of `record`, whose outcome
/// `message` leaves unknown; its pending record stays, so its key stays refused.
fn lost(
    gateway: &Gateway,
    lease: &str,
    record: &Record,
    message: &str,
    windows: Vec<WindowReport>,
) -> Refused {
    gateway.report(lease, Outcome::Error, windows);
    let (key, login) = (&record.idempotency_key, &record.login);
    log::warn(&format!(
        "gateway: batch `{key}` of {} on {login}: outcome unknown: {message}",
        record.client
    ));
    let message = format!(
        "the outcome of the batch create is unknown ({message}); idempotency_key `{key}` stays \
         refused"
    );
    refused(502, ErrorClass::Unavailable, message)
}

/// Reports to qbd, as a turn does, that the credential of `login`, whose file has the
/// fingerprint `fp`, could not be loaded as `e` says, on `lease` when the call holds one; the
/// answer is 500 `unavailable`, retryable when the failure may pass by itself.
fn unloaded(
    gateway: &Gateway,
    lease: Option<&str>,
    login: &str,
    fp: &str,
    e: &CredError,
) -> Refused {
    if e.unusable {
        gateway.report_unusable(lease, login, fp);
    } else if let Some(lease) = lease {
        gateway.report(lease, Outcome::Error, Vec::new());
    }
    log::warn(&format!("gateway: batch call on {login}: {e}"));
    let message = format!("the credential of login `{login}` cannot be used: {e}");
    (
        500,
        GatewayError::new(ErrorClass::Unavailable, !e.unusable, message),
    )
}

/// The record of the batch `batch_id` that `client`, the gateway's own uid when `own`, may use.
///
/// # Errors
/// 404 without `[batches]` or for an unknown batch, 403 another caller's batch.
fn owned(gateway: &Gateway, client: &str, own: bool, batch_id: &str) -> Result<Record, Refused> {
    let store = gateway.batches().ok_or_else(no_store)?;
    let record = store.find(batch_id).ok_or_else(|| {
        refused(
            404,
            ErrorClass::BadRequest,
            format!("no batch `{batch_id}`"),
        )
    })?;
    if record.client != client && !own {
        let message = format!("batch `{batch_id}` belongs to another caller");
        return Err(refused(403, ErrorClass::Auth, message));
    }
    Ok(record)
}

/// Answers `GET /v1/model/batches/{batch_id}` of `client`, the gateway's own uid when `own`.
///
/// # Errors
/// As [`owned`] and [`read`].
pub(super) fn get(
    gateway: &Gateway,
    client: &str,
    own: bool,
    batch_id: &str,
) -> Result<BatchStatus, Refused> {
    let record = owned(gateway, client, own, batch_id)?;
    read(gateway, &record, batch_id, &CancelToken::new())
}

/// Answers `GET /v1/model/batches/{batch_id}/results` of `client`, the gateway's own uid when
/// `own`: the body of the vendor's results of the ended batch, read as it arrives from the base
/// URL of the login that created it on a connection that `cancel` shuts down; the batch's status
/// is read first under the same `cancel`. A read that gets no byte within the gateway's idle
/// bound fails, the wait for the answer's head included; the body has no bound on its total
/// time.
///
/// # Errors
/// As [`owned`] and [`read`]; 409 a batch that has not ended, the vendor's refusal, 502 no
/// answer.
pub(super) fn results<'g>(
    gateway: &'g Gateway,
    client: &str,
    own: bool,
    batch_id: &str,
    cancel: &CancelToken,
) -> Result<Results<'g, impl Read>, Refused> {
    let record = owned(gateway, client, own, batch_id)?;
    let status = read(gateway, &record, batch_id, cancel)?;
    if status.processing_status != BatchProcessing::Ended {
        let message = format!(
            "batch `{batch_id}` is `{}`; its results exist once it is `ended`",
            status.processing_status.as_str()
        );
        return Err(refused(409, ErrorClass::BadRequest, message));
    }
    let config = gateway.config();
    let entry = batch_login(&config, &record)?;
    let path = format!("{BATCHES_PATH}/{batch_id}/results");
    let store = gateway.batches().ok_or_else(no_store)?;
    // Held from before the vendor request to the settlement, so a concurrent read settles
    // nothing.
    let unsettled = store.settling(batch_id);
    let (attempt, idle) = gateway.batch_bounds;
    let config = vendor::streaming_config(attempt, idle);
    let answer = request(gateway, entry, &path, None, (&config, cancel))
        .map_err(|f| fault_refused(gateway, entry, f))?;
    Ok(Results {
        gateway,
        batch_id: batch_id.to_owned(),
        body: answer.into_reader(),
        cancel: cancel.clone(),
        unsettled,
    })
}

/// The vendor's results body of an ended batch, the token that ends its read when the caller
/// hangs up, and the batch's record and the hold on its settlement while it is unsettled and no
/// other read holds it.
pub(super) struct Results<'g, R> {
    gateway: &'g Gateway,
    batch_id: String,
    body: R,
    cancel: CancelToken,
    unsettled: Option<(Record, Settling<'g>)>,
}

/// Where a copy of a batch's results broke before the vendor's end of body.
pub(super) enum Cut {
    /// The vendor's body broke.
    Vendor(io::Error),
    /// The caller's side could not be written, or the caller hung up.
    Caller,
}

impl<R: Read> Results<'_, R> {
    /// Copies the body unchanged to `send` in pieces of at most [`RESULTS_CHUNK`] bytes; once
    /// the body of an unsettled batch ends and every line parses as a result, settles the batch
    /// before it returns.
    ///
    /// # Errors
    /// The body broke, `send` failed or the caller hung up; nothing is settled.
    pub(super) fn copy(self, send: impl FnMut(&[u8]) -> io::Result<()>) -> Result<(), Cut> {
        let tee = Tee {
            body: self.body,
            send,
            cut: None,
        };
        let mut reader = BufReader::with_capacity(RESULTS_CHUNK, tee);
        // A cancel shuts the vendor connection down, which may read as the end of the body.
        let hung_up = || {
            if self.cancel.is_cancelled() {
                Err(Cut::Caller)
            } else {
                Ok(())
            }
        };
        let Some((record, hold)) = self.unsettled else {
            drain(&mut reader)?;
            return hung_up();
        };
        let Ok(read) = read_results(&mut reader) else {
            return Err(cut_of(&mut reader));
        };
        drain(&mut reader)?;
        hung_up()?;
        let id = &self.batch_id;
        match read {
            Ok(billed) => settle(self.gateway, (&record, &hold), id, billed),
            Err(line) => log::warn(&format!(
                "gateway: results of batch {id}: line {line} is not a batch result; the batch \
                 stays unsettled"
            )),
        }
        Ok(())
    }
}

/// A reader of `body` that hands each read to `send` before it returns it.
struct Tee<R, F> {
    body: R,
    send: F,
    /// Set by the first failure; every later read fails.
    cut: Option<Cut>,
}

impl<R: Read, F: FnMut(&[u8]) -> io::Result<()>> Read for Tee<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cut.is_some() {
            return Err(io::Error::other("the results copy broke"));
        }
        let n = loop {
            match self.body.read(buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    let kept = io::Error::new(e.kind(), e.to_string());
                    self.cut = Some(Cut::Vendor(e));
                    return Err(kept);
                }
            }
        };
        if n > 0 {
            if let Err(e) = (self.send)(&buf[..n]) {
                self.cut = Some(Cut::Caller);
                return Err(e);
            }
        }
        Ok(n)
    }
}

/// Copies the rest of `reader`'s body.
fn drain<R: Read, F: FnMut(&[u8]) -> io::Result<()>>(
    reader: &mut BufReader<Tee<R, F>>,
) -> Result<(), Cut> {
    match io::copy(reader, &mut io::sink()) {
        Ok(_) => Ok(()),
        Err(_) => Err(cut_of(reader)),
    }
}

/// The failure a read of `reader` met.
fn cut_of<R, F>(reader: &mut BufReader<Tee<R, F>>) -> Cut {
    reader
        .get_mut()
        .cut
        .take()
        .expect("a read error of a tee is the cut it records")
}

/// One line of the vendor's results body, the fields the settlement reads.
#[derive(Deserialize)]
struct ResultLine {
    custom_id: String,
    result: VendorResult,
}

/// Derived field by field, not as a tagged enum, so serde skips the message text it reads past
/// instead of buffering it.
#[derive(Deserialize)]
struct VendorResult {
    #[serde(rename = "type")]
    kind: ResultKind,
    #[serde(default)]
    message: Option<BilledMessage>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ResultKind {
    Succeeded,
    Errored,
    Canceled,
    Expired,
}

#[derive(Deserialize)]
struct BilledMessage {
    #[serde(default)]
    stop_reason: Option<String>,
    usage: WireUsage,
}

/// A succeeded request of a batch: what its usage line holds besides the record's fields.
struct Billed {
    custom_id: String,
    stop: Option<StopReason>,
    usage: Usage,
}

/// The succeeded requests of the results body `reader`, in its order, read to its end, or the
/// number, from 1, of its first line that is not a result.
///
/// # Errors
/// The read failed.
fn read_results(reader: &mut impl Read) -> io::Result<Result<Vec<Billed>, usize>> {
    let mut billed = Vec::new();
    let lines = serde_json::Deserializer::from_reader(reader).into_iter::<ResultLine>();
    for (i, line) in lines.enumerate() {
        let line = match line {
            Ok(line) => line,
            Err(e) if e.is_io() => return Err(e.into()),
            Err(e) => return Ok(Err(e.line())),
        };
        match (line.result.kind, line.result.message) {
            (ResultKind::Succeeded, Some(m)) => billed.push(Billed {
                custom_id: line.custom_id,
                stop: m.stop_reason.as_deref().map(stream::stop_reason),
                usage: stream::usage(&m.usage),
            }),
            (ResultKind::Succeeded, None) => return Ok(Err(i + 1)),
            (ResultKind::Errored | ResultKind::Canceled | ResultKind::Expired, _) => {}
        }
    }
    Ok(Ok(billed))
}

/// Settles the batch `batch_id` of `record`, whose settlement `hold` holds, from its succeeded
/// requests `billed`, priced at half the model's `[prices]` entry: adds their cost to the
/// login's spend once, marks the record settled, which releases its reserve, reports the login's
/// spend window, then appends their usage lines. A crash or failed write before the mark leaves
/// the batch unsettled for the next read; one after it loses the lines not yet appended.
fn settle(
    gateway: &Gateway,
    (record, hold): (&Record, &Settling<'_>),
    batch_id: &str,
    billed: Vec<Billed>,
) {
    let config = gateway.config();
    let price = config.price(&record.model);
    let usd = |usage: &Usage| price.map(|p| 0.5 * spend::priced(usage, p));
    let total = price.map(|_| billed.iter().filter_map(|b| usd(&b.usage)).sum::<f64>());
    let (login, model) = (record.login.as_str(), record.model.as_str());
    if let Err(e) = gateway.count_batch(&config, (login, model), batch_id, total) {
        log::error(&format!(
            "gateway: spend of {login}: {e}; batch {batch_id} stays unsettled"
        ));
        return;
    }
    let now = gateway.now();
    let settlement = Settlement {
        at: now,
        usd: total,
    };
    if let Err(e) = hold.settle(settlement) {
        log::error(&format!(
            "gateway: batch store: {e}; batch {batch_id} stays unsettled"
        ));
        return;
    }
    publish_spend(gateway, &config, login);
    log::info(&format!(
        "gateway: batch {batch_id} of {} settled on {login}: {} succeeded",
        record.client,
        billed.len()
    ));
    let Some(ledger) = gateway.usage() else {
        return;
    };
    for b in billed {
        let usd = usd(&b.usage);
        let line = UsageLine {
            at: now,
            duration_ms: 0,
            request_id: batch_id.to_owned(),
            custom_id: Some(b.custom_id),
            batch: true,
            client: record.client.clone(),
            route: record.route.clone(),
            step: 0,
            login: login.to_owned(),
            model: model.to_owned(),
            outcome: Outcome::Ok,
            stop: b.stop,
            error: None,
            usage: b.usage,
            usd,
            usd_source: usd.map(|_| UsdSource::Prices),
            tools: Vec::new(),
            tag: None,
        };
        ledger.append(&line, now);
    }
}

/// Answers `POST /v1/model/batches/{batch_id}/cancel` of `client`, the gateway's own uid when
/// `own`: asks the vendor through the login that created the batch to cancel it.
///
/// # Errors
/// As [`owned`] and [`read`].
pub(super) fn cancel(
    gateway: &Gateway,
    client: &str,
    own: bool,
    batch_id: &str,
) -> Result<BatchStatus, Refused> {
    let record = owned(gateway, client, own, batch_id)?;
    let config = gateway.config();
    let entry = batch_login(&config, &record)?;
    let path = format!("{BATCHES_PATH}/{batch_id}/cancel");
    let sent = call(gateway, entry, &path, Some(Vec::new()), &CancelToken::new());
    let status = answered(gateway, (entry, &record), sent)?;
    log::info(&format!(
        "gateway: batch {batch_id} of {client} cancel asked on {}",
        record.login
    ));
    Ok(status)
}

/// The vendor's status of the batch `batch_id` of `record`, read through its login without a
/// pick on a connection that `cancel` shuts down.
///
/// # Errors
/// As [`batch_login`] and [`answered`].
fn read(
    gateway: &Gateway,
    record: &Record,
    batch_id: &str,
    cancel: &CancelToken,
) -> Result<BatchStatus, Refused> {
    let config = gateway.config();
    let entry = batch_login(&config, record)?;
    let path = format!("{BATCHES_PATH}/{batch_id}");
    let sent = call(gateway, entry, &path, None, cancel);
    answered(gateway, (entry, record), sent)
}

/// The login of `config` that created the batch of `record`.
///
/// # Errors
/// 409 a login no longer in the config or no longer an `api_key` Anthropic login.
fn batch_login<'c>(
    config: &'c GatewayConfig,
    record: &Record,
) -> Result<&'c GatewayLogin, Refused> {
    let login = &record.login;
    config.login(login).filter(|l| runs_batches(l)).ok_or_else(|| {
        let message = format!(
            "login `{login}` of the batch is no longer an `api_key` Anthropic login of the config"
        );
        refused(409, ErrorClass::Unavailable, message)
    })
}

/// The status of `record`'s batch from the vendor's answer `sent` through `entry`.
///
/// # Errors
/// As [`fault_refused`]; 502 an answer without a batch.
fn answered(
    gateway: &Gateway,
    (entry, record): (&GatewayLogin, &Record),
    sent: Sent,
) -> Result<BatchStatus, Refused> {
    let (batch, _) = sent.map_err(|f| fault_refused(gateway, entry, f))?;
    status(record, batch).map_err(|e| refused(502, ErrorClass::Unavailable, e))
}

/// The answer of a vendor request through `entry` without a lease that ended in `fault`: the
/// vendor's refusal, 500 a credential that could not be loaded, 502 no answer.
fn fault_refused(gateway: &Gateway, entry: &GatewayLogin, fault: Fault) -> Refused {
    match fault {
        Fault::Failed(f) | Fault::TimedOut(f) => {
            let e = refusal(&f).1;
            (e.class.http_status(), e)
        }
        Fault::Credential(e) => {
            let fp = creds::fingerprint(&entry.credentials);
            unloaded(gateway, None, &entry.name, &fp, &e)
        }
        Fault::Unsent(message) | Fault::Lost(message) => {
            refused(502, ErrorClass::Unavailable, message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_keeps_its_records_across_opens() {
        let dir = crate::testdir::new("batches");
        let file = dir.join("batches.json");
        let store = Store::open(&file, 1_800_000_000).unwrap();
        let Ok(Found::Claimed(claim)) = store.claim("client-a", "key-1", "aa") else {
            panic!("a fresh key is claimed");
        };
        let record = Record {
            batch_id: None,
            client: "client-a".into(),
            route: "batch".into(),
            login: "key-1".into(),
            model: "model-large".into(),
            idempotency_key: "key-1".into(),
            body_sha256: "aa".into(),
            created_at: 1_800_000_000,
            reserve_usd: None,
            settled: None,
        };
        assert_eq!(claim.pending(record.clone(), |_| true), Ok(true));
        claim.bind("msgbatch_1", 1_800_000_000).unwrap();
        drop(claim);
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&file).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        let again = Store::open(&file, 1_800_000_000).unwrap();
        let bound = Record {
            batch_id: Some("msgbatch_1".into()),
            ..record
        };
        assert_eq!(again.find("msgbatch_1"), Some(bound.clone()));
        assert!(matches!(
            again.claim("client-a", "key-1", "aa"),
            Ok(Found::Batch(id, r)) if id == "msgbatch_1" && r == bound
        ));
        assert!(matches!(
            again.claim("client-b", "key-1", "bb"),
            Ok(Found::Claimed(_))
        ));
        std::fs::write(&file, "{}").unwrap();
        let e = Store::open(&file, 1_800_000_000).err().unwrap();
        assert!(e.contains("not a batch store"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lost_create_reserves_for_a_day_or_until_a_release_and_a_running_one_until_it_ends() {
        let dir = crate::testdir::new("batches-lost");
        let at = 1_800_000_000;
        let store = Store::open(&dir.join("batches.json"), at).unwrap();
        let record = |key: &str, usd: f64| Record {
            batch_id: None,
            client: "client-a".into(),
            route: "batch".into(),
            login: "login-1".into(),
            model: "model-large".into(),
            idempotency_key: key.into(),
            body_sha256: "aa".into(),
            created_at: at,
            reserve_usd: Some(usd),
            settled: None,
        };
        let Ok(Found::Claimed(lost)) = store.claim("client-a", "key-1", "aa") else {
            panic!("a fresh key is claimed");
        };
        assert_eq!(lost.pending(record("key-1", 2.5), |_| true), Ok(true));
        assert_eq!(store.reserved("login-1", at + LOST_RESERVE_S + 1), 2.5);
        store.release_lost("login-1", at).unwrap();
        assert_eq!(
            store.reserved("login-1", at),
            2.5,
            "a running submit keeps its reserve"
        );
        drop(lost);
        assert_eq!(store.reserved("login-1", at + LOST_RESERVE_S), 2.5);
        assert_eq!(store.reserved("login-1", at + LOST_RESERVE_S + 1), 0.0);

        let Ok(Found::Claimed(created)) = store.claim("client-a", "key-2", "aa") else {
            panic!("a fresh key is claimed");
        };
        assert_eq!(created.pending(record("key-2", 1.0), |_| true), Ok(true));
        created.bind("msgbatch_1", at).unwrap();
        drop(created);
        assert_eq!(store.reserved("login-1", at + LOST_RESERVE_S), 3.5);
        assert_eq!(
            store.reserved("login-1", at + LOST_RESERVE_S + 1),
            1.0,
            "a created batch reserves until it settles"
        );
        store.release_lost("login-1", at).unwrap();
        assert_eq!(store.reserved("login-1", at), 1.0);
        let again = Store::open(&dir.join("batches.json"), at).unwrap();
        assert_eq!(again.reserved("login-1", at), 1.0, "the release is stored");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_expiry_of_a_lost_create_is_the_first_second_its_reserve_stops_counting() {
        let dir = crate::testdir::new("batches-expiry");
        let at = 1_800_000_000;
        let store = Store::open(&dir.join("batches.json"), at).unwrap();
        let Ok(Found::Claimed(claim)) = store.claim("client-a", "key-1", "aa") else {
            panic!("a fresh key is claimed");
        };
        let record = Record {
            batch_id: None,
            client: "client-a".into(),
            route: "batch".into(),
            login: "login-1".into(),
            model: "model-large".into(),
            idempotency_key: "key-1".into(),
            body_sha256: "aa".into(),
            created_at: at,
            reserve_usd: Some(2.5),
            settled: None,
        };
        assert_eq!(claim.pending(record, |_| true), Ok(true));
        drop(claim);
        let end = store.next_expiry(at).unwrap();
        assert_eq!(store.reserved("login-1", end - 1), 2.5);
        assert_eq!(store.reserved("login-1", end), 0.0);
        assert_eq!(store.expired(at, end - 1), Vec::<String>::new());
        assert_eq!(store.expired(at, end), ["login-1"]);
        assert_eq!(store.next_expiry(end), None);
        assert_eq!(store.expired(end, u64::MAX), Vec::<String>::new());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn records_past_the_retention_go_on_open_and_on_save_and_free_their_keys() {
        const DAY: u64 = 86_400;
        let dir = crate::testdir::new("batches-retention");
        let file = dir.join("batches.json");
        let now = 1_800_000_000;
        let record =
            |key: &str, batch_id: Option<&str>, created_at: u64, settled: Option<u64>| Record {
                batch_id: batch_id.map(str::to_owned),
                client: "client-a".into(),
                route: "batch".into(),
                login: "login-1".into(),
                model: "model-large".into(),
                idempotency_key: key.into(),
                body_sha256: "aa".into(),
                created_at,
                reserve_usd: None,
                settled: settled.map(|at| Settlement { at, usd: Some(1.0) }),
            };
        let stored = Stored {
            batches: vec![
                record(
                    "settled-old",
                    Some("b1"),
                    now - 40 * DAY,
                    Some(now - 30 * DAY - 1),
                ),
                record(
                    "settled-new",
                    Some("b2"),
                    now - 70 * DAY,
                    Some(now - 29 * DAY),
                ),
                record("open-old", Some("b3"), now - 60 * DAY - 1, None),
                record("lost-old", None, now - 60 * DAY - 1, None),
                record("lost-new", None, now - 59 * DAY, None),
                record("open-new", Some("b5"), now - DAY, None),
            ],
        };
        std::fs::write(&file, serde_json::to_vec(&stored).unwrap()).unwrap();

        let store = Store::open(&file, now).unwrap();
        assert_eq!(store.find("b1"), None);
        assert_eq!(store.find("b3"), None);
        assert!(store.find("b2").is_some() && store.find("b5").is_some());
        for pruned in ["settled-old", "open-old", "lost-old"] {
            assert!(
                matches!(store.claim("client-a", pruned, "bb"), Ok(Found::Claimed(_))),
                "{pruned} is free for another body"
            );
        }
        assert!(matches!(
            store.claim("client-a", "settled-new", "aa"),
            Ok(Found::Batch(id, _)) if id == "b2"
        ));
        let Err((409, e)) = store.claim("client-a", "settled-new", "bb") else {
            panic!("a kept key refuses another body");
        };
        assert!(e.message.unwrap().contains("another body"));
        let Err((409, e)) = store.claim("client-a", "lost-new", "aa") else {
            panic!("a kept lost create refuses its key");
        };
        assert!(e.message.unwrap().contains("is unknown"));

        let later = now + 2 * DAY;
        let Ok(Found::Claimed(claim)) = store.claim("client-a", "fresh", "aa") else {
            panic!("a fresh key is claimed");
        };
        assert_eq!(
            claim.pending(record("fresh", None, later, None), |_| true),
            Ok(true)
        );
        drop(claim);
        let written: Stored = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        let keys: Vec<&str> = written
            .batches
            .iter()
            .map(|r| r.idempotency_key.as_str())
            .collect();
        assert_eq!(keys, ["open-new", "fresh"]);
        assert_eq!(store.find("b2"), None);
        assert!(matches!(
            store.claim("client-a", "lost-new", "bb"),
            Ok(Found::Claimed(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
