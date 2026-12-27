//! Model families: `opus`, `sonnet` or `haiku` as the model of a login of the `anthropic` API
//! family, or `astra`, `sol`, `terra` or `luna` on one of the `openai` API family, runs the newest
//! version that login serves (ADR 0003). Each login starts on a version
//! this build knows. The vendor's models list, read after a turn at most once per `refresh_s`,
//! names newer ones; a version is taken after a trial request on the login succeeded, and a turn
//! it refuses runs on the version before it.

use std::collections::BTreeMap;
use std::io::{BufReader, ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use qb_anthropic::limits;
use qb_anthropic::request::AuthMode;
use qb_openai::limits as openai_limits;
use qb_openai::request::{AuthMode as OpenaiAuth, identity};
use qb_proto::{Block, Effort, Message, Role, StreamEvent, Tool, TurnRequest, Usage};
use serde::{Deserialize, Serialize};

use super::anthropic::{self, DEFAULT_BASE_URL};
use super::config::{Api, Families as Settings, GatewayConfig, GatewayLogin};
use super::core::{Gateway, lock, redact};
use super::openai_upstream;
use super::upstream::{
    CancelToken, Credential, Failure, FailureKind, Flow, Picked, Trace, Upstream,
};
use super::vendor::{self, Request};
use crate::log;
use crate::rewrite::write_atomic;
use crate::server::unix_now;

/// Seconds between two reads of a login's models list without `families.refresh_s`.
pub(super) const REFRESH_S: u64 = 6 * 3600;

/// Seconds after a models list that could not be read, or a trial that told nothing, before the
/// next; doubled by each further one up to the refresh period.
const RETRY_S: u64 = 900;

/// Seconds a version that failed its trial is not tried again.
const REJECTED_S: u64 = 24 * 3600;

/// Seconds a version that was rolled back is not tried again.
const ROLLED_BACK_S: u64 = 7 * 24 * 3600;

/// Turns a version has to serve before a turn it answers `bad_request` is no longer run on the
/// version before it.
const PROBATION: u32 = 20;

/// Turns in a row that only the version before served, after which it is rolled back to; one is
/// enough while the new version has served none.
const STRIKES: u32 = 3;

/// Newer versions tried in one refresh.
const TRIALS: usize = 3;

/// Bound of a models list request, and of its body in bytes: the ChatGPT backend's entries carry
/// each model's instructions. It is parsed as it arrives and only its ids are kept.
const LIST_TIMEOUT: Duration = Duration::from_secs(30);
const LIST_BYTES: u64 = 8 << 20;

/// Path of the models list below the base URL of the `anthropic` API family, with the largest
/// page.
const MODELS_PATH: &str = "/v1/models?limit=1000";

/// The families of each API family and the versions this build knows, newest first: what a login
/// runs until its models list was read, and when it cannot be read.
const KNOWN: [(Api, &str, &[&str]); 7] = [
    (
        Api::Anthropic,
        "opus",
        &["claude-opus-5-6", "claude-opus-5-5"],
    ),
    (
        Api::Anthropic,
        "sonnet",
        &["claude-sonnet-5-6", "claude-sonnet-5-5"],
    ),
    // Not claude-haiku-4-5 before it: the adapter's adaptive thinking is a 400 there.
    (Api::Anthropic, "haiku", &["claude-haiku-5-5"]),
    (Api::Openai, "astra", &["gpt-6-astra"]),
    (Api::Openai, "sol", &["gpt-6-sol", "gpt-5.6-sol"]),
    (Api::Openai, "terra", &["gpt-6.1-terra", "gpt-5.6-terra"]),
    (Api::Openai, "luna", &["gpt-6-luna", "gpt-5.6-luna"]),
];

/// The family `model` names on `login`, if it names one.
pub(super) fn of(login: &GatewayLogin, model: &str) -> Option<&'static str> {
    KNOWN
        .iter()
        .find(|(api, f, _)| *api == login.api && *f == model)
        .map(|(_, f, _)| *f)
}

fn known(family: &str) -> &'static [&'static str] {
    KNOWN
        .iter()
        .find(|(_, f, _)| *f == family)
        .map_or(&[], |(_, _, ids)| ids)
}

/// The version of `family` that `id` names, `claude-<family>-<major>[-<minor>][-<yyyymmdd>]` or
/// `gpt-<major>[.<minor>]-<family>[-<yyyy>-<mm>-<dd>]`, and its date, the largest number without
/// one; `None` for any other id.
fn version(family: &str, id: &str) -> Option<((u32, u32), u32)> {
    if let Some(rest) = id.strip_prefix("gpt-") {
        return gpt_version(family, rest);
    }
    let rest = id.strip_prefix("claude-")?.strip_prefix(family)?;
    let mut numbers = Vec::new();
    for part in rest.strip_prefix('-')?.split('-') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        numbers.push((part.len(), part.parse::<u32>().ok()?));
    }
    let date = match numbers.last() {
        Some((8, date)) if numbers.len() > 1 => {
            let date = *date;
            numbers.pop();
            date
        }
        _ => u32::MAX,
    };
    match numbers[..] {
        [(1..=3, major)] => Some(((major, 0), date)),
        [(1..=3, major), (1..=3, minor)] => Some(((major, minor), date)),
        _ => None,
    }
}

/// [`version`] of the id `gpt-<rest>`.
fn gpt_version(family: &str, rest: &str) -> Option<((u32, u32), u32)> {
    let number = |s: &str, len: std::ops::RangeInclusive<usize>| {
        let digits = len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| s.parse::<u32>().ok()).flatten()
    };
    let (numbers, rest) = rest.split_once('-')?;
    let (major, minor) = numbers.split_once('.').unwrap_or((numbers, "0"));
    let date = match rest.strip_prefix(family)? {
        "" => u32::MAX,
        dated => {
            let parts: Vec<&str> = dated.strip_prefix('-')?.split('-').collect();
            let [y, m, d] = parts[..] else {
                return None;
            };
            number(y, 4..=4)? * 10_000 + number(m, 2..=2)? * 100 + number(d, 2..=2)?
        }
    };
    Some(((number(major, 1..=3)?, number(minor, 1..=3)?), date))
}

/// What one login runs for one family.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Standing {
    /// The model id its turns run.
    current: String,
    /// The version before `current`, which serves the turns `current` refuses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<String>,
    /// Turns `current` served, up to [`PROBATION`].
    #[serde(default)]
    served: u32,
    /// Versions not to try, each until a Unix time.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    rejected: BTreeMap<String, u64>,
    /// Turns in a row that only `previous` served.
    #[serde(skip)]
    strikes: u32,
    /// `current` answered that the login has no such model, and nothing else served the turn.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dead: bool,
    /// A turn ran on it since the last refresh.
    #[serde(skip)]
    wanted: bool,
    /// Unix time before which it is not refreshed.
    #[serde(skip)]
    next: u64,
    /// Refreshes in a row that told nothing.
    #[serde(skip)]
    failures: u32,
}

impl Standing {
    /// The first versions this build knows of `family` that `usable` takes.
    fn first(family: &str, usable: impl Fn(&str) -> bool) -> Self {
        let ids = known(family);
        let mut fit = ids.iter().filter(|id| usable(id));
        let current = fit.next().or(ids.first()).copied().unwrap_or(family);
        Self {
            current: current.to_owned(),
            previous: fit.next().map(|id| (*id).to_owned()),
            served: 0,
            rejected: BTreeMap::new(),
            strikes: 0,
            dead: false,
            wanted: false,
            next: 0,
            failures: 0,
        }
    }

    /// Runs `model` from now on, with the version before it at hand unless that one is dead.
    fn switch(&mut self, model: String) {
        let old = std::mem::replace(&mut self.current, model);
        self.previous = (!self.dead).then_some(old);
        self.served = 0;
        self.strikes = 0;
        self.dead = false;
    }
}

type Standings = BTreeMap<String, BTreeMap<String, Standing>>;

/// The state file's contents.
#[derive(Serialize, Deserialize)]
struct Stored<T> {
    /// Version of the `qb` that wrote it: another one may speak to a model this one could not,
    /// so it tries the rejected versions again.
    qb: String,
    logins: T,
}

/// The versions the gateway's logins run, by login and family.
pub(super) struct Families {
    file: Option<PathBuf>,
    refresh_s: u64,
    logins: Mutex<Standings>,
    /// Held for a whole refresh, so only one runs.
    refreshing: Mutex<()>,
}

impl Families {
    /// The standings of the file of `settings`; without a file, or with one that cannot be
    /// read, every login starts on a version this build knows.
    pub(super) fn open(settings: Option<&Settings>) -> Self {
        let file = settings.map(|s| s.file.clone());
        let logins = file.as_deref().map(read).unwrap_or_default();
        Self {
            file,
            refresh_s: settings.map_or(REFRESH_S, |s| s.refresh_s),
            logins: Mutex::new(logins),
            refreshing: Mutex::new(()),
        }
    }

    /// The model id a turn on `login` runs for `family`; the login's next refresh covers it.
    fn resolve(&self, config: &GatewayConfig, login: &GatewayLogin, family: &str) -> String {
        let mut logins = lock(&self.logins);
        let standing = logins
            .entry(login.name.clone())
            .or_default()
            .entry(family.to_owned())
            .or_insert_with(|| Standing::first(family, |id| usable(config, login, id)));
        // The login got a cap, or the version lost its price, since it was taken.
        let mut moved = false;
        if !usable(config, login, &standing.current) {
            let known = known(family).iter().map(|id| (*id).to_owned());
            let mut others = standing.previous.take().into_iter().chain(known);
            if let Some(other) = others.find(|id| usable(config, login, id)) {
                log::warn(&format!(
                    "gateway: family {family} on {}: {} has no price for the login's spend_cap, \
                     {other} runs",
                    login.name, standing.current
                ));
                standing.switch(other);
                standing.previous = None;
                moved = true;
            }
        }
        standing.wanted = true;
        let current = standing.current.clone();
        if moved {
            self.save(&logins);
        }
        current
    }

    /// The model id `model` runs as on `login`: a family's version, else `model` itself.
    pub(super) fn runs(&self, config: &GatewayConfig, login: &GatewayLogin, model: &str) -> String {
        match of(login, model) {
            Some(family) => self.resolve(config, login, family),
            None => model.to_owned(),
        }
    }

    /// `model` as an answer about `login` names it: the id a turn would run now.
    pub(super) fn shown(
        &self,
        config: &GatewayConfig,
        login: &GatewayLogin,
        model: &str,
    ) -> Option<String> {
        let family = of(login, model)?;
        let logins = lock(&self.logins);
        let standing = logins.get(&login.name).and_then(|f| f.get(family));
        Some(standing.map_or_else(
            || Standing::first(family, |id| usable(config, login, id)).current,
            |s| s.current.clone(),
        ))
    }

    /// The version to run a turn on that `model` refused as `kind`: the one before it, for a
    /// model the login does not have, and for a `bad_request` during the probation; the running
    /// one when another turn or a refresh left `model` meanwhile.
    pub(super) fn rescue(
        &self,
        config: &GatewayConfig,
        login: &GatewayLogin,
        family: &str,
        model: &str,
        kind: FailureKind,
    ) -> Option<String> {
        if !matches!(
            kind,
            FailureKind::ModelUnavailable | FailureKind::BadRequest
        ) {
            return None;
        }
        let logins = lock(&self.logins);
        let standing = logins.get(&login.name)?.get(family)?;
        let other = if standing.current != model {
            Some(&standing.current)
        } else if kind == FailureKind::ModelUnavailable || standing.served < PROBATION {
            standing.previous.as_ref()
        } else {
            None
        };
        other.filter(|id| usable(config, login, id)).cloned()
    }

    /// `model` served a turn.
    pub(super) fn served(&self, login: &str, family: &str, model: &str) {
        let mut logins = lock(&self.logins);
        let Some(standing) = running(&mut logins, login, family, model) else {
            return;
        };
        standing.strikes = 0;
        let revived = std::mem::take(&mut standing.dead);
        if standing.served < PROBATION {
            standing.served += 1;
            // The first tells a restart that the version works, the last that it is settled.
            if revived || matches!(standing.served, 1 | PROBATION) {
                self.save(&logins);
            }
        } else if revived {
            self.save(&logins);
        }
    }

    /// The login has no `model`, and no version before it served the turn either.
    pub(super) fn dead(&self, login: &str, family: &str, model: &str) {
        let mut logins = lock(&self.logins);
        if let Some(standing) = running(&mut logins, login, family, model) {
            if !standing.dead {
                standing.dead = true;
                standing.next = 0;
                self.save(&logins);
            }
        }
    }

    /// The version before `model` served a turn that `model` refused as `why`: rolls back to it
    /// once that is more than a request `model` alone does not take. The log gets the kind only:
    /// the vendor's message may quote the client's request.
    pub(super) fn rescued(
        &self,
        login: &str,
        family: &str,
        model: &str,
        why: FailureKind,
        now: u64,
    ) {
        let mut logins = lock(&self.logins);
        let Some(standing) = running(&mut logins, login, family, model) else {
            return;
        };
        standing.strikes += 1;
        if standing.served > 0 && standing.strikes < STRIKES {
            return;
        }
        let Some(previous) = standing.previous.take() else {
            return;
        };
        standing
            .rejected
            .insert(model.to_owned(), now.saturating_add(ROLLED_BACK_S));
        log::warn(&format!(
            "gateway: family {family} on {login}: rolled back from {model} to {previous}: {}",
            why.as_str()
        ));
        standing.current = previous;
        standing.served = PROBATION;
        standing.strikes = 0;
        standing.dead = false;
        self.save(&logins);
    }

    /// Takes the logins and families that are due at `now`: those that ran a turn since their
    /// last refresh, and those whose version is dead, which `qbd` gives no turn.
    fn due(&self, now: u64) -> Vec<(String, String)> {
        let mut due = Vec::new();
        for (login, families) in lock(&self.logins).iter_mut() {
            for (family, standing) in families {
                if (standing.wanted || standing.dead) && standing.next <= now {
                    standing.wanted = false;
                    due.push((login.clone(), family.clone()));
                }
            }
        }
        due
    }

    /// Sets when `family` on `login` is refreshed next; true for the first of a row of refreshes
    /// that told nothing. A dead version is looked at again soon, whatever the refresh told.
    fn schedule(&self, login: &str, family: &str, told: bool, now: u64) -> bool {
        let mut logins = lock(&self.logins);
        let Some(standing) = logins.get_mut(login).and_then(|f| f.get_mut(family)) else {
            return false;
        };
        let wait = if told && !standing.dead {
            standing.failures = 0;
            self.refresh_s
        } else {
            standing.failures = (standing.failures + 1).min(16);
            (RETRY_S << (standing.failures - 1)).min(self.refresh_s)
        };
        standing.next = now.saturating_add(wait);
        standing.failures == 1
    }

    /// The ids of `offered` to try on `login` for `family` at `now`, newest first: newer than
    /// the running version, or any other once that one is dead.
    fn candidates(
        &self,
        (login, family): (&str, &str),
        offered: &[String],
        now: u64,
        usable: impl Fn(&str) -> bool,
    ) -> Vec<String> {
        let logins = lock(&self.logins);
        let Some(standing) = logins.get(login).and_then(|f| f.get(family)) else {
            return Vec::new();
        };
        let running = version(family, &standing.current).map_or((0, 0), |(v, _)| v);
        let mut newest: BTreeMap<(u32, u32), (u32, &String)> = BTreeMap::new();
        for id in offered {
            let Some((v, date)) = version(family, id) else {
                continue;
            };
            let newer = if standing.dead {
                *id != standing.current
            } else {
                v > running
            };
            // The version, not the id: a dated id names the same model as the one without.
            let rejected = standing
                .rejected
                .iter()
                .any(|(id, until)| *until > now && version(family, id).is_some_and(|r| r.0 == v));
            if !newer || rejected || !usable(id) {
                continue;
            }
            let best = newest.entry(v).or_insert((date, id));
            if date > best.0 {
                *best = (date, id);
            }
        }
        let ids = newest.into_values().rev().take(TRIALS);
        ids.map(|(_, id)| id.clone()).collect()
    }

    /// Runs `model`, whose trial on `login` succeeded, for `family`, unless `from` no longer
    /// runs. True when it replaces a dead version.
    fn take(&self, (login, family): (&str, &str), from: &str, model: &str) -> bool {
        let mut logins = lock(&self.logins);
        let Some(standing) = running(&mut logins, login, family, from) else {
            return false;
        };
        let revived = standing.dead;
        standing.switch(model.to_owned());
        standing.rejected.remove(model);
        log::info(&format!(
            "gateway: family {family} on {login}: {model} replaces {from}"
        ));
        self.save(&logins);
        revived
    }

    /// Does not try `model` again for a while: its trial on `login` failed with `message`.
    fn reject(&self, (login, family): (&str, &str), model: &str, message: &str, now: u64) {
        let mut logins = lock(&self.logins);
        let Some(standing) = logins.get_mut(login).and_then(|f| f.get_mut(family)) else {
            return;
        };
        standing.rejected.retain(|_, until| *until > now);
        standing
            .rejected
            .insert(model.to_owned(), now.saturating_add(REJECTED_S));
        log::warn(&format!(
            "gateway: family {family} on {login}: {model} failed its trial, {} stays: {message}",
            standing.current
        ));
        self.save(&logins);
    }

    /// The model `family` runs on `login`.
    fn current(&self, login: &str, family: &str) -> Option<String> {
        let logins = lock(&self.logins);
        Some(logins.get(login)?.get(family)?.current.clone())
    }

    fn save(&self, logins: &Standings) {
        let Some(file) = &self.file else {
            return;
        };
        let stored = Stored {
            qb: env!("CARGO_PKG_VERSION").to_owned(),
            logins,
        };
        let written = serde_json::to_vec(&stored)
            .map_err(|e| e.to_string())
            .and_then(|bytes| write_atomic(file, &bytes).map_err(|e| e.to_string()));
        if let Err(e) = written {
            log::error(&format!("gateway: {}: {e}", file.display()));
        }
    }
}

/// The standing of `family` on `login` while it runs `model`: a turn that ends after a switch
/// says nothing about the new version.
fn running<'s>(
    logins: &'s mut Standings,
    login: &str,
    family: &str,
    model: &str,
) -> Option<&'s mut Standing> {
    logins
        .get_mut(login)?
        .get_mut(family)
        .filter(|s| s.current == model)
}

/// The standings in `file`; none when it is missing or unreadable, which must not keep the
/// gateway from starting.
fn read(file: &Path) -> Standings {
    let bytes = match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Standings::new(),
        Err(e) => {
            log::warn(&format!("gateway: {}: {e}", file.display()));
            return Standings::new();
        }
    };
    let stored: Stored<Standings> = match serde_json::from_slice(&bytes) {
        Ok(stored) => stored,
        Err(e) => {
            log::warn(&format!(
                "gateway: {}: not a families file, starting anew: {e}",
                file.display()
            ));
            return Standings::new();
        }
    };
    let mut logins = stored.logins;
    if stored.qb != env!("CARGO_PKG_VERSION") {
        for standing in logins.values_mut().flat_map(BTreeMap::values_mut) {
            standing.rejected.clear();
        }
    }
    logins
}

/// Whether `login` may run `model`: a login with a `spend_cap` needs its price to count it.
fn usable(config: &GatewayConfig, login: &GatewayLogin, model: &str) -> bool {
    login.spend_cap.is_none() || config.price(model).is_some()
}

/// A models list: `data` of `id`s, or the ChatGPT backend's `models` of `slug`s.
#[derive(Deserialize)]
struct ModelsList {
    data: Option<Vec<Model>>,
    models: Option<Vec<Model>>,
}

#[derive(Deserialize)]
struct Model {
    id: Option<String>,
    slug: Option<String>,
    /// `hide` or `none` of a model the ChatGPT backend serves and does not offer.
    visibility: Option<String>,
}

impl Model {
    fn offered(self) -> Option<String> {
        let hidden = matches!(self.visibility.as_deref(), Some("hide" | "none"));
        self.id.or(self.slug).filter(|_| !hidden)
    }
}

/// The URL of the models list of `login`, its headers without the secret, and the secret's.
type ListRequest = (
    String,
    Vec<(&'static str, String)>,
    (&'static str, &'static str),
);

fn list_request(login: &GatewayLogin, credential: &Credential) -> ListRequest {
    let base = login.base_url.as_deref();
    if login.api != Api::Openai {
        let auth = match credential {
            Credential::OauthAnthropic { .. } => AuthMode::Oauth,
            _ => AuthMode::ApiKey,
        };
        let url = format!("{}{MODELS_PATH}", base.unwrap_or(DEFAULT_BASE_URL));
        return (url, auth.headers(), auth.secret_header());
    }
    let (auth, base, query) = match credential {
        Credential::ChatgptOauth { .. } => (
            OpenaiAuth::ChatgptOauth,
            base.unwrap_or(identity::CHATGPT_BASE_URL),
            identity::MODELS_QUERY,
        ),
        _ => (
            OpenaiAuth::ApiKey,
            base.unwrap_or(identity::API_KEY_BASE_URL),
            "",
        ),
    };
    let mut headers = auth.headers(None);
    if let (Some(name), Some(account)) = (auth.account_header(), credential.account_id()) {
        headers.push((name, account.to_owned()));
    }
    (
        format!("{base}/models{query}"),
        headers,
        auth.secret_header(),
    )
}

/// The ids of the models list of `login`.
fn list(login: &GatewayLogin, credential: &Credential) -> Result<Vec<String>, Failure> {
    let (url, headers, secret_header) = list_request(login, credential);
    let request = Request {
        url: &url,
        headers: headers
            .iter()
            .filter(|(n, _)| !matches!(*n, "accept" | "content-type"))
            .map(|(n, v)| (*n, v.as_str()))
            .collect(),
        secret_header,
        body: Vec::new(),
    };
    let cancel = CancelToken::new();
    let config = vendor::attempt_within(LIST_TIMEOUT);
    let mut answer =
        vendor::get(&config, &request, credential.secret(), &cancel).map_err(|b| b.failure)?;
    if answer.status != 200 {
        let body = answer.short_body(&cancel)?;
        let (status, headers) = (answer.status, answer.headers());
        return Err(if login.api == Api::Openai {
            let failure = openai_limits::classify_response(status, &headers, &body, unix_now());
            openai_upstream::failure(failure)
        } else {
            anthropic::failure(limits::classify_response(status, &headers, &body))
        });
    }
    let no_list = |e: &str| {
        let message = format!("not a models list: {e}");
        Failure::new(FailureKind::Unavailable, message)
    };
    let body = BufReader::new(answer.into_reader().take(LIST_BYTES));
    let list: ModelsList = serde_json::from_reader(body).map_err(|e| no_list(&e.to_string()))?;
    let models = list.data.or(list.models);
    let models = models.ok_or_else(|| no_list("it has neither `data` nor `models`"))?;
    Ok(models.into_iter().filter_map(Model::offered).collect())
}

/// A turn as agents send them, in small: a system prompt, a tool and an effort.
fn trial() -> TurnRequest {
    let mut schema = serde_json::Map::new();
    schema.insert("type".to_owned(), "object".into());
    TurnRequest {
        route: "trial".to_owned(),
        system: Some("Answer with one word.".to_owned()),
        messages: vec![Message {
            role: Role::User,
            content: vec![Block::Text {
                text: "Say ok.".to_owned(),
            }],
        }],
        tools: vec![Tool {
            name: "noop".to_owned(),
            description: "Does nothing.".to_owned(),
            input_schema: schema,
            native: None,
        }],
        max_tokens: 1024,
        effort: Some(Effort::Low),
        session_key: None,
        cache: None,
        request_id: "trial".to_owned(),
        tag: None,
    }
}

impl Gateway {
    /// Reads the models list of each login whose family ran a turn and is due, tries the newer
    /// versions it names and takes the newest that answers. A connection's thread calls it once
    /// its client has the answer and its slot is free; while one refresh runs, others return.
    pub(super) fn refresh_families(&self) {
        let Ok(_one) = self.families.refreshing.try_lock() else {
            return;
        };
        let now = self.now();
        let mut read: Option<(String, Result<Vec<String>, Failure>)> = None;
        for (login, family) in self.families.due(now) {
            let config = self.config();
            let Some(entry) = config.login(&login) else {
                continue;
            };
            let (Some((_, upstream)), Ok(credential)) = (
                self.upstreams.iter().find(|(api, _)| *api == entry.api),
                self.credential(entry, now),
            ) else {
                self.families.schedule(&login, &family, false, now);
                continue;
            };
            if read.as_ref().is_none_or(|(of, _)| *of != login) {
                let ids = list(entry, &credential).map_err(|f| redact(f, &credential));
                read = Some((login.clone(), ids));
            }
            let listed = read.as_ref().map(|(_, ids)| ids);
            let mut told = matches!(listed, Some(Ok(_)));
            // A list that cannot be read leaves the versions this build knows: an upgrade of qb
            // brings a login without one a new version.
            let offered = match listed {
                Some(Ok(ids)) => ids.clone(),
                _ => known(&family).iter().map(|id| (*id).to_owned()).collect(),
            };
            let at = (login.as_str(), family.as_str());
            let ids = self
                .families
                .candidates(at, &offered, now, |id| usable(&config, entry, id));
            for id in ids {
                let Some(from) = self.families.current(&login, &family) else {
                    break;
                };
                match self.try_model(&config, entry, &credential, upstream.as_ref(), &id) {
                    Ok(()) => {
                        if self.families.take(at, &from, &id) {
                            self.report_model_works(&login, &family);
                        }
                        break;
                    }
                    Err(f) if refuses_model(f.kind) => {
                        self.families.reject(at, &id, &f.message, now);
                    }
                    Err(f) => {
                        log::warn(&format!(
                            "gateway: family {family} on {login}: the trial of {id} told \
                             nothing, {from} stays: {}",
                            f.message
                        ));
                        told = false;
                        break;
                    }
                }
            }
            let first = self.families.schedule(&login, &family, told, now);
            if let (true, Some(Err(f))) = (first, listed) {
                log::warn(&format!(
                    "gateway: family {family} on {login}: no models list: {}",
                    f.message
                ));
            }
        }
    }

    /// One trial request of `model` on `login`, its cost counted on a capped login.
    fn try_model(
        &self,
        config: &GatewayConfig,
        login: &GatewayLogin,
        credential: &Credential,
        upstream: &dyn Upstream,
        model: &str,
    ) -> Result<(), Failure> {
        if self.over_cap(login, self.now()).is_some() {
            let kind = FailureKind::UsageLimit { resets_at: None };
            return Err(Failure::new(kind, "the login reached its spend cap"));
        }
        let at = Picked {
            vendor: "trial",
            model,
            effort: None,
            reasoning: false,
            login: &login.name,
            base_url: login.base_url.as_deref(),
            referer: None,
            title: None,
        };
        let mut usage: Option<Usage> = None;
        let mut sink = |event: StreamEvent| {
            if let StreamEvent::Usage { usage: u } = event {
                usage = Some(u);
            }
            Flow::Continue
        };
        let (cancel, mut trace) = (CancelToken::new(), Trace::default());
        let ended = upstream.turn(&at, credential, &trial(), &mut sink, &cancel, &mut trace);
        let cost = match &ended {
            Ok(done) => done.cost,
            Err(f) => f.cost,
        };
        if self
            .count(config, &login.name, model, cost, usage.as_ref())
            .is_some()
        {
            self.publish_spend(&login.name, login.spend_cap);
        }
        ended.map(|_| ()).map_err(|f| redact(f, credential))
    }
}

/// Whether a failure of `kind` says the login does not serve the model or this build cannot
/// speak to it, and not that the vendor or the login has trouble for a while.
fn refuses_model(kind: FailureKind) -> bool {
    matches!(
        kind,
        FailureKind::BadRequest | FailureKind::ModelUnavailable | FailureKind::ContextTooLong
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_a_version_of_its_family_only() {
        let undated = u32::MAX;
        for (id, want) in [
            ("claude-opus-5-6", Some(((5, 6), undated))),
            ("claude-opus-6", Some(((6, 0), undated))),
            ("claude-opus-4-1-20250805", Some(((4, 1), 20_250_805))),
            ("claude-opus-4-20250514", Some(((4, 0), 20_250_514))),
            ("claude-opus-5-10", Some(((5, 10), undated))),
            ("claude-opus-5-6-preview", None),
            ("claude-opus-20250514", None),
            ("claude-opus", None),
            ("claude-opus-", None),
            ("claude-opus-5-6-7", None),
            ("claude-opusplan-5", None),
            ("claude-sonnet-5-6", None),
            ("claude-3-opus-20240229", None),
            ("opus", None),
        ] {
            assert_eq!(version("opus", id), want, "{id}");
        }
    }

    #[test]
    fn a_gpt_id_is_a_version_of_its_family_only() {
        let undated = u32::MAX;
        for (id, want) in [
            ("gpt-6-sol", Some(((6, 0), undated))),
            ("gpt-6.2-sol", Some(((6, 2), undated))),
            ("gpt-6.10-sol", Some(((6, 10), undated))),
            ("gpt-6.2-sol-2026-12-20", Some(((6, 2), 20_261_220))),
            ("gpt-6.2-sol-preview", None),
            ("gpt-6.2-sol-2026-12", None),
            ("gpt-6.2-solar", None),
            ("gpt-6.2-terra", None),
            ("gpt-6.2", None),
            ("gpt-sol", None),
            ("gpt-6.-sol", None),
            ("sol", None),
        ] {
            assert_eq!(version("sol", id), want, "{id}");
        }
    }

    #[test]
    fn every_known_id_is_a_version_newest_first() {
        for (_, family, ids) in KNOWN {
            let versions: Vec<_> = ids.iter().map(|id| version(family, id).unwrap()).collect();
            assert!(versions.is_sorted_by(|a, b| a > b), "{family}");
        }
    }

    fn standings(current: &str) -> Families {
        let f = Families::open(None);
        let mut s = Standing::first("opus", |_| true);
        current.clone_into(&mut s.current);
        lock(&f.logins).insert("l".into(), BTreeMap::from([("opus".into(), s)]));
        f
    }

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|id| (*id).to_owned()).collect()
    }

    #[test]
    fn candidates_are_the_newer_versions_newest_first() {
        let f = standings("claude-opus-5-6");
        let offered = ids(&[
            "claude-opus-5-6-20261220",
            "claude-opus-5-5",
            "claude-opus-5-10-20270301",
            "claude-opus-5-10",
            "claude-opus-5-9",
            "claude-sonnet-7",
        ]);
        let at = ("l", "opus");
        assert_eq!(
            f.candidates(at, &offered, 0, |_| true),
            ["claude-opus-5-10", "claude-opus-5-9"]
        );
        assert_eq!(
            f.candidates(at, &offered, 0, |id| id.ends_with('9')),
            ["claude-opus-5-9"],
            "an unpriced model is left out on a capped login"
        );
        f.reject(at, "claude-opus-5-10", "no", 0);
        assert_eq!(
            f.candidates(at, &offered, 1, |_| true),
            ["claude-opus-5-9"],
            "a dated id of a rejected version is that version"
        );
        let later = REJECTED_S;
        assert_eq!(
            f.candidates(at, &offered, later, |_| true)[0],
            "claude-opus-5-10"
        );
    }

    #[test]
    fn a_dead_version_gives_way_to_an_older_one() {
        let f = standings("claude-opus-5-6");
        let offered = ids(&["claude-opus-5-6", "claude-opus-4-8"]);
        let found = f.candidates(("l", "opus"), &offered, 0, |_| true);
        assert_eq!(found, Vec::<String>::new());
        f.dead("l", "opus", "claude-opus-5-6");
        assert_eq!(
            f.candidates(("l", "opus"), &offered, 0, |_| true),
            ["claude-opus-4-8"]
        );
    }

    #[test]
    fn a_version_that_served_is_rolled_back_after_a_row_of_strikes() {
        let f = standings("claude-opus-5-6");
        let at = ("l", "opus");
        f.take(at, "claude-opus-5-6", "claude-opus-5-7");
        let strike =
            |f: &Families| f.rescued("l", "opus", "claude-opus-5-7", FailureKind::BadRequest, 0);
        f.served("l", "opus", "claude-opus-5-7");
        strike(&f);
        strike(&f);
        f.served("l", "opus", "claude-opus-5-7");
        strike(&f);
        strike(&f);
        assert_eq!(f.current("l", "opus").unwrap(), "claude-opus-5-7");
        strike(&f);
        assert_eq!(f.current("l", "opus").unwrap(), "claude-opus-5-6");
        let offered = ids(&["claude-opus-5-7"]);
        let found = f.candidates(at, &offered, 1, |_| true);
        assert_eq!(found, Vec::<String>::new());
    }

    /// A config whose login `l` has a `spend_cap` when `capped`, with a price for Opus 5.5 only.
    fn config(capped: bool) -> GatewayConfig {
        let cap = if capped { "spend_cap = 5\n" } else { "" };
        let text = format!(
            "socket = \"/run/gw/gateway.sock\"\nspend_file = \"/var/lib/gw/spend.json\"\n\
             [[logins]]\nname = \"l\"\nkind = \"api_key\"\napi = \"anthropic\"\n\
             credentials = \"/var/lib/gw/l.json\"\n{cap}\
             [[routes]]\nalias = \"chat\"\nrole = \"gateway\"\ndifficulty = 1\n\
             [prices.\"claude-opus-5-5\"]\n\
             input = 1\noutput = 1\ncache_read = 1\ncache_write = 1\n"
        );
        super::super::config::parse(Path::new("gw.toml"), &text).unwrap()
    }

    #[test]
    fn a_bad_request_is_rescued_during_the_probation_only() {
        let f = standings("claude-opus-5-6");
        let c = config(false);
        let l = c.login("l").unwrap();
        let kinds = [FailureKind::BadRequest, FailureKind::ModelUnavailable];
        let rescues =
            |f: &Families| kinds.map(|k| f.rescue(&c, l, "opus", "claude-opus-5-6", k).is_some());
        assert_eq!(rescues(&f), [true, true]);
        for _ in 0..PROBATION {
            f.served("l", "opus", "claude-opus-5-6");
        }
        assert_eq!(rescues(&f), [false, true]);
    }

    #[test]
    fn a_turn_on_a_version_another_turn_rolled_back_runs_on_the_running_one() {
        let f = standings("claude-opus-5-6");
        let c = config(false);
        let l = c.login("l").unwrap();
        f.take(("l", "opus"), "claude-opus-5-6", "claude-opus-5-7");
        f.rescued("l", "opus", "claude-opus-5-7", FailureKind::BadRequest, 0);
        let rescue = |kind| f.rescue(&c, l, "opus", "claude-opus-5-7", kind);
        for kind in [FailureKind::BadRequest, FailureKind::ModelUnavailable] {
            assert_eq!(rescue(kind).as_deref(), Some("claude-opus-5-6"));
        }
        assert_eq!(rescue(FailureKind::Unavailable), None);
    }

    #[test]
    fn a_capped_login_leaves_a_version_without_a_price() {
        let c = config(true);
        let l = c.login("l").unwrap();
        let f = standings("claude-opus-5-6");
        f.take(("l", "opus"), "claude-opus-5-6", "claude-opus-5-7");
        let gone = f.rescue(
            &c,
            l,
            "opus",
            "claude-opus-5-7",
            FailureKind::ModelUnavailable,
        );
        assert_eq!(gone, None, "the version before has no price either");
        assert_eq!(f.resolve(&c, l, "opus"), "claude-opus-5-5");
        assert_eq!(f.current("l", "opus").unwrap(), "claude-opus-5-5");
    }

    #[test]
    fn a_dead_version_is_due_without_a_turn_and_soon_again() {
        let f = standings("claude-opus-5-6");
        let at = ("l", "opus");
        let none: Vec<(String, String)> = Vec::new();
        assert_eq!(f.due(0), none);
        f.dead("l", "opus", "claude-opus-5-6");
        assert_eq!(f.due(0), [("l".to_owned(), "opus".to_owned())]);
        f.schedule("l", "opus", true, 0);
        assert_eq!(f.due(RETRY_S - 1), none);
        assert_eq!(f.due(RETRY_S).len(), 1);
        assert!(f.take(at, "claude-opus-5-6", "claude-opus-5-5"));
        assert!(!f.take(at, "claude-opus-5-5", "claude-opus-5-7"));
        assert_eq!(f.due(RETRY_S), none);
    }

    #[test]
    fn refreshes_that_tell_nothing_back_off_up_to_the_period() {
        let f = standings("claude-opus-5-6");
        let next = |f: &Families| lock(&f.logins)["l"]["opus"].next;
        assert!(f.schedule("l", "opus", false, 0));
        assert_eq!(next(&f), RETRY_S);
        assert!(!f.schedule("l", "opus", false, 0));
        assert_eq!(next(&f), 2 * RETRY_S);
        for _ in 0..40 {
            f.schedule("l", "opus", false, 0);
        }
        assert_eq!(next(&f), REFRESH_S);
        f.schedule("l", "opus", true, 0);
        assert!(f.schedule("l", "opus", false, 0));
    }
}
