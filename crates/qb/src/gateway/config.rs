//! The gateway's TOML config: its socket, qbd, callers, limits, credential files and route
//! aliases. The format is in `docs/config.md`; [`load`] is the only way `qb gateway` obtains a
//! [`GatewayConfig`].
//!
//! The file is read by walking toml's parsed tree rather than through serde: per-type serde code
//! would not fit the binary budget. Errors still name the field path and the line.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use qb_core::MAX_LOGINS;
use qb_openai::chat_upstream;
use qb_proto::{ON_BEHALF_OF_MAX, PICK_LOGINS_MAX, Pin};
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::config::{
    BEARER_HASH_EXPECTED, BearerHash, Error, Fault, declare, line, offset, read, toml_error,
    too_many,
};

/// Most turns one gateway runs at once.
pub const MAX_TURNS: u32 = 16;
/// Largest `max_request_bytes`.
pub const MAX_REQUEST_BYTES: u32 = 32 << 20;
/// Most route aliases.
pub const MAX_ROUTES: usize = 64;
/// Most steps of a route's `chain`.
pub const MAX_CHAIN: usize = 8;
/// Most attempts `max_attempts` may allow.
pub const MAX_ATTEMPTS: u32 = 16;
/// Most entries of `fronts.models`, of `openai_models` and of `prices`.
pub const MAX_MODELS: usize = 256;
/// Default of `fronts.ping_interval_s`.
pub const PING_INTERVAL_S: u32 = 10;
/// Largest `fronts.ping_interval_s`.
pub const MAX_PING_INTERVAL_S: u32 = 30;
/// Caller name of the loopback requests that carry the token of `fronts.token_sha256`.
pub const TOKEN_CALLER: &str = "client-token";
/// Default of `usage.rotate_bytes`.
pub const USAGE_ROTATE_BYTES: u64 = 16 << 20;
/// Smallest `usage.rotate_bytes`.
pub const MIN_USAGE_ROTATE_BYTES: u64 = 1 << 10;
/// Largest `usage.rotate_bytes`.
pub const MAX_USAGE_ROTATE_BYTES: u64 = 1 << 30;
/// Largest `usage.keep_days`.
pub const MAX_USAGE_KEEP_DAYS: u32 = 3660;
/// Shortest `families.refresh_s`.
pub const MIN_REFRESH_S: u64 = 300;
/// Longest `families.refresh_s`, a week.
pub const MAX_REFRESH_S: u64 = 7 * 24 * 3600;
/// Default of `fronts.rotate_grace_s`.
pub const ROTATE_GRACE_S: u32 = 3600;
/// Largest `fronts.rotate_grace_s`.
pub const MAX_ROTATE_GRACE_S: u32 = 604_800;

/// A validated gateway config. Top-level keys come before the `[[clients]]`, `[[logins]]`,
/// `[[routes]]`, `[tags]`, `[openai_models]`, `[prices]`, `[usage]`, `[batches]` and `[fronts]`
/// tables.
#[derive(Debug, Clone, PartialEq)]
pub struct GatewayConfig {
    /// The file the config was read from; a reload reads it again.
    pub file: PathBuf,
    /// SHA-256 of the text the config was parsed from.
    pub sha256: [u8; 32],
    /// Absolute path of the gateway's unix socket.
    pub socket: PathBuf,
    /// Mode of the socket file: 0o600 (the gateway's own user only) or 0o660 (its group too).
    pub socket_mode: u32,
    /// qbd's socket.
    pub qbd_socket: PathBuf,
    /// File with the gateway's bearer token for qbd; without it qbd knows the gateway by uid.
    pub qbd_bearer_file: Option<PathBuf>,
    /// Turns running at once, 1 to [`MAX_TURNS`].
    pub max_turns: u32,
    /// Largest request body in bytes, at most [`MAX_REQUEST_BYTES`].
    pub max_request_bytes: u32,
    /// Picks per turn, 1 to [`MAX_ATTEMPTS`].
    pub max_attempts: u32,
    /// Callers besides the gateway's own uid.
    pub clients: Vec<GatewayClient>,
    /// Logins this gateway holds credentials for, 1 to [`MAX_LOGINS`].
    pub logins: Vec<GatewayLogin>,
    /// Route aliases.
    pub routes: Vec<Route>,
    /// Tags a turn may name, each with the logins of this config its turns are limited to.
    pub tags: Vec<Tag>,
    /// Settings of models of the `openai` API family, at most [`MAX_MODELS`].
    pub openai_models: Vec<OpenaiModel>,
    /// Absolute path of the file that counts the spend of the logins with a `spend_cap`; set
    /// when any login has one.
    pub spend_file: Option<PathBuf>,
    /// Absolute path of the file the admin actions are appended to, one JSON line each.
    pub audit_file: Option<PathBuf>,
    /// Token prices by model id, at most [`MAX_MODELS`].
    pub prices: Vec<Price>,
    /// The usage ledger; without it no attempt is recorded.
    pub usage: Option<UsageLedger>,
    /// The batch store; without it the batch endpoints answer 404.
    pub batches: Option<Batches>,
    /// Where the versions of the model families are kept; without it only in memory.
    pub families: Option<Families>,
    /// The HTTP fronts; without it their endpoints answer 404.
    pub fronts: Option<Fronts>,
}

/// The settings of one model id on every route and login of the `openai` API family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenaiModel {
    /// Model id as qbd picks it.
    pub model: String,
    /// Whether its Responses requests carry `reasoning` and `include`.
    pub reasoning: bool,
}

/// USD per million tokens of one model id; it prices a turn whose vendor reports no cost.
#[derive(Debug, Clone, PartialEq)]
pub struct Price {
    /// Model id as qbd picks it.
    pub model: String,
    /// Input tokens not read from cache.
    pub input: f64,
    /// Output tokens.
    pub output: f64,
    /// Input tokens read from the prompt cache.
    pub cache_read: f64,
    /// Input tokens written to the prompt cache.
    pub cache_write: f64,
}

/// Where the usage ledger is kept: one JSON line per adapter attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageLedger {
    /// Absolute path of the live file; rotated files are `<file>.<unix s>` beside it.
    pub file: PathBuf,
    /// Size the live file stays within before it is rotated.
    pub rotate_bytes: u64,
    /// Days a rotated file is kept after its stamp, 1 to [`MAX_USAGE_KEEP_DAYS`].
    pub keep_days: u32,
}

/// Where the gateway keeps the batches it created, each bound to its login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batches {
    /// Absolute path of the batch store, mode 0600, replaced by rename on each change.
    pub file: PathBuf,
}

/// Where the gateway keeps the version each login runs for a model family, and how often it looks
/// for a newer one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Families {
    /// Absolute path of the state file, mode 0600, replaced by rename on each change.
    pub file: PathBuf,
    /// Seconds between two reads of a login's models list, [`MIN_REFRESH_S`] to
    /// [`MAX_REFRESH_S`].
    pub refresh_s: u64,
}

/// The settings the HTTP fronts share and the fronts this gateway serves; at least one is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fronts {
    /// Client `model` names and the route alias each runs on.
    pub models: Vec<(String, String)>,
    /// Loopback TCP address that serves the fronts besides the unix socket.
    pub listen: Option<SocketAddr>,
    /// SHA-256 of the unnamed client token, whose requests run as [`TOKEN_CALLER`]; only with
    /// `listen`.
    pub token_sha256: Option<BearerHash>,
    /// Named client tokens of the loopback listener; only with `listen`, which needs this or
    /// `token_sha256`.
    pub clients: Vec<FrontClient>,
    /// Seconds a rotated client's previous token stays accepted, 0 to [`MAX_ROTATE_GRACE_S`].
    pub rotate_grace_s: u32,
    /// Absolute path of the file of the previous tokens' hashes; set when a client has a
    /// `token_file`.
    pub grace_file: Option<PathBuf>,
    /// Seconds of silence in a started stream before a keep-alive, 1 to [`MAX_PING_INTERVAL_S`].
    pub ping_interval_s: u32,
    /// `/v1/messages`; without it that endpoint answers 404.
    pub messages: Option<MessagesFront>,
    /// `/v1/chat/completions` and `/v1/responses`; without it they answer 404.
    pub openai: Option<OpenaiFront>,
}

/// A named client of the loopback listener, known by its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontClient {
    /// Caller name of its turns.
    pub name: String,
    /// Where the hash of its token comes from.
    pub token: ClientToken,
    /// Route aliases it may run on; `None` for every route.
    pub routes: Option<Vec<String>>,
}

/// The source of a named client's token hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientToken {
    /// `token_sha256`: the hash itself.
    Sha256(BearerHash),
    /// `token_file`: the absolute path of the file that holds the token, which the gateway
    /// hashes at start and reload and rewrites on a rotation.
    File(PathBuf),
}

/// The `/v1/messages` front's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagesFront {
    /// `qbd` vendor whose thinking blocks are Anthropic blocks: they pass to clients as such, and
    /// clients' thinking blocks come back as this vendor's.
    pub vendor: String,
}

/// The settings of the `/v1/chat/completions` and `/v1/responses` fronts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenaiFront {
    /// `qbd` vendor whose thinking is an OpenAI reasoning item: it passes to Responses clients as
    /// such, and their reasoning items come back as this vendor's.
    pub vendor: String,
    /// Output bound of a request that names none, at least 1.
    pub max_tokens: u32,
}

/// A caller of the gateway by peer uid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayClient {
    /// Name in logs.
    pub name: String,
    /// Peer uid (`SO_PEERCRED`).
    pub uid: u32,
}

/// The type of a credential file; it selects the adapter's auth mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    /// Anthropic subscription OAuth tokens.
    OauthAnthropic,
    /// A vendor API key.
    ApiKey,
    /// ChatGPT subscription OAuth access token and account id.
    ChatgptOauth,
}

impl CredentialKind {
    /// The name in the config and the credential file, e.g. `oauth_anthropic`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OauthAnthropic => "oauth_anthropic",
            Self::ApiKey => "api_key",
            Self::ChatgptOauth => "chatgpt_oauth",
        }
    }
}

/// The vendor API family a login speaks; it selects the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    /// The Anthropic Messages API.
    Anthropic,
    /// The OpenAI APIs.
    Openai,
    /// The Chat Completions API of an OpenAI-compatible vendor.
    ChatCompletions,
}

impl Api {
    /// The name in the config, e.g. `anthropic`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::ChatCompletions => "chat_completions",
        }
    }
}

/// A login and its credential file.
#[derive(Debug, Clone, PartialEq)]
pub struct GatewayLogin {
    /// Login name as declared in qbd's config.
    pub name: String,
    /// Credential type.
    pub kind: CredentialKind,
    /// API family; `anthropic` for an `oauth_anthropic` login, `openai` for a `chatgpt_oauth` one.
    pub api: Api,
    /// Base URL of the vendor API without a trailing `/`; `None` for the adapter's public
    /// endpoint. Always set on a `chat_completions` login.
    pub base_url: Option<String>,
    /// `http-referer` header of a `chat_completions` login; non-empty printable ASCII.
    pub referer: Option<String>,
    /// `x-title` header of a `chat_completions` login; non-empty printable ASCII.
    pub title: Option<String>,
    /// URL of the OAuth token endpoint of an `oauth_anthropic` or `chatgpt_oauth` login, for its
    /// refreshes and `qb login` sign-ins; `None` for the vendor's endpoints.
    pub token_url: Option<String>,
    /// Absolute path of the credential file, mode 0600.
    pub credentials: PathBuf,
    /// USD an `api_key` login may spend per UTC calendar month; more than 0.
    pub spend_cap: Option<f64>,
}

/// A route alias and what to ask qbd for: a ladder step of a role, a pin, or a chain of pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Alias clients name in `route`.
    pub alias: String,
    /// qbd role of the pick.
    pub role: String,
    /// Ladder step of the role; exclusive with `vendor` and `model`.
    pub difficulty: Option<u8>,
    /// Pinned vendor; goes with `model`.
    pub vendor: Option<String>,
    /// Pinned model; goes with `vendor`.
    pub model: Option<String>,
    /// Reasoning effort of the pin.
    pub effort: Option<String>,
    /// Pins a turn tries in order, 1 to [`MAX_CHAIN`]; empty unless the route is a chain.
    pub chain: Vec<Step>,
    /// Expected minutes of a turn, for the lease's cost estimate.
    pub expected_minutes: Option<u32>,
    /// Whose effort a turn sends; `None` when the file has no key, which acts as
    /// [`ClientEffort::Use`].
    pub client_effort: Option<ClientEffort>,
    /// Logins of this config every pick of a turn is limited to, 1 to [`PICK_LOGINS_MAX`];
    /// `None` for every login.
    pub logins: Option<Vec<String>>,
}

/// A tag of `[tags]`: the logins a turn that names it may run on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// Name a turn gives as `tag`.
    pub name: String,
    /// 1 to [`PICK_LOGINS_MAX`] distinct logins of this config.
    pub logins: Vec<String>,
}

/// Whose reasoning effort a route's turns send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEffort {
    /// The client's effort, else the pick's.
    Use,
    /// The pick's effort only; the client's is dropped.
    Ignore,
}

impl ClientEffort {
    /// The name in the config, e.g. `ignore`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Use => "use",
            Self::Ignore => "ignore",
        }
    }
}

/// One pin of a chain route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Pinned vendor.
    pub vendor: String,
    /// Pinned model.
    pub model: String,
    /// Reasoning effort.
    pub effort: Option<String>,
}

impl Route {
    /// The pin of step `step` of a chain route, or of a pinned route.
    pub fn pin(&self, step: usize) -> Option<Pin> {
        if let Some(s) = self.chain.get(step) {
            return Some(Pin {
                vendor: s.vendor.clone(),
                model: s.model.clone(),
                effort: s.effort.clone(),
                login: None,
            });
        }
        Some(Pin {
            vendor: self.vendor.clone()?,
            model: self.model.clone()?,
            effort: self.effort.clone(),
            login: None,
        })
    }
}

/// Reads and validates the gateway config in `file`.
///
/// # Errors
/// The file cannot be read, is not valid TOML of this schema, or breaks a rule of
/// `docs/config.md`.
pub fn load(file: &Path) -> Result<GatewayConfig, Error> {
    parse(file, &read(file)?)
}

/// Parses and validates `text` as the gateway config named `file` in errors.
///
/// # Errors
/// As [`load`], without the read.
pub fn parse(file: &Path, text: &str) -> Result<GatewayConfig, Error> {
    let doc = DeTable::parse(text).map_err(|e| toml_error(file, text, String::new(), &e))?;
    let fail = |(field, reason): Fault| Error {
        file: file.to_owned(),
        field,
        reason,
    };
    let at_line = |(field, reason, at): WalkError| {
        let reason = match at {
            Some(at) => format!("{reason} (line {})", line(text, at)),
            None => reason,
        };
        fail((field, reason))
    };
    let mut config = walk_config(doc.get_ref()).map_err(at_line)?;
    config.validate().map_err(|(field, reason)| {
        let at = offset(doc.get_ref(), &field);
        at_line((field, reason, at))
    })?;
    file.clone_into(&mut config.file);
    config.sha256 = crate::sha256::digest(text.as_bytes());
    Ok(config)
}

/// A field error with the byte offset of the value, for the line number.
type WalkError = (String, String, Option<usize>);

type Value<'i> = Spanned<DeValue<'i>>;

fn wrong(at: &str, v: &Value<'_>, expected: &str) -> WalkError {
    (
        at.to_owned(),
        format!("expected {expected}, found {}", v.get_ref().type_str()),
        Some(v.span().start),
    )
}

/// Calls `field` with each key of `table`, refusing keys outside `known` and requiring the keys
/// in `required`.
fn fields<'v, 'i>(
    at: &str,
    table: &'v DeTable<'i>,
    known: &[&str],
    required: &[&str],
    mut field: impl FnMut(&str, &str, &'v Value<'i>) -> Result<(), WalkError>,
) -> Result<(), WalkError> {
    let path = |key: &str| {
        if at.is_empty() {
            key.to_owned()
        } else {
            format!("{at}.{key}")
        }
    };
    for (key, value) in table {
        let key = key.get_ref().as_ref();
        if !known.contains(&key) {
            return Err((
                path(key),
                format!("unknown field, expected one of {}", known.join(", ")),
                Some(value.span().start),
            ));
        }
        field(key, &path(key), value)?;
    }
    for key in required {
        if table.get(*key).is_none() {
            return Err((path(key), "is missing".into(), None));
        }
    }
    Ok(())
}

fn string(at: &str, v: &Value<'_>) -> Result<String, WalkError> {
    v.get_ref()
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| wrong(at, v, "a string"))
}

fn strings(at: &str, v: &Value<'_>) -> Result<Vec<String>, WalkError> {
    let items = v
        .get_ref()
        .as_array()
        .ok_or_else(|| wrong(at, v, "an array of strings"))?;
    items.iter().map(|item| string(at, item)).collect()
}

fn boolean(at: &str, v: &Value<'_>) -> Result<bool, WalkError> {
    v.get_ref()
        .as_bool()
        .ok_or_else(|| wrong(at, v, "a boolean"))
}

fn integer<T: TryFrom<i64>>(at: &str, v: &Value<'_>) -> Result<T, WalkError> {
    let n = v
        .get_ref()
        .as_integer()
        .ok_or_else(|| wrong(at, v, "an integer"))?;
    i64::from_str_radix(n.as_str(), n.radix())
        .ok()
        .and_then(|n| T::try_from(n).ok())
        .ok_or_else(|| {
            (
                at.to_owned(),
                "is out of range".into(),
                Some(v.span().start),
            )
        })
}

/// Each element of the array of tables `v` with its path `at[i]`.
fn tables<'v, 'i>(at: &str, v: &'v Value<'i>) -> Result<Vec<(String, &'v DeTable<'i>)>, WalkError> {
    let items = v
        .get_ref()
        .as_array()
        .ok_or_else(|| wrong(at, v, "an array of tables"))?;
    items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let at = format!("{at}[{i}]");
            match item.get_ref().as_table() {
                Some(t) => Ok((at, t)),
                None => Err(wrong(&at, item, "a table")),
            }
        })
        .collect()
}

/// The config's fields out of the parsed TOML tree.
fn walk_config(doc: &DeTable<'_>) -> Result<GatewayConfig, WalkError> {
    let mut c = GatewayConfig {
        file: PathBuf::new(),
        sha256: [0; 32],
        socket: PathBuf::new(),
        socket_mode: 0o600,
        qbd_socket: PathBuf::from(crate::DEFAULT_SOCKET),
        qbd_bearer_file: None,
        max_turns: 16,
        max_request_bytes: 8 << 20,
        max_attempts: 4,
        clients: Vec::new(),
        logins: Vec::new(),
        routes: Vec::new(),
        tags: Vec::new(),
        openai_models: Vec::new(),
        spend_file: None,
        audit_file: None,
        prices: Vec::new(),
        usage: None,
        batches: None,
        families: None,
        fronts: None,
    };
    let known = [
        "socket",
        "socket_mode",
        "qbd_socket",
        "qbd_bearer_file",
        "max_turns",
        "max_request_bytes",
        "max_attempts",
        "clients",
        "logins",
        "routes",
        "tags",
        "openai_models",
        "spend_file",
        "audit_file",
        "prices",
        "usage",
        "batches",
        "families",
        "fronts",
    ];
    let required = ["socket", "logins", "routes"];
    fields("", doc, &known, &required, |key, at, v| {
        match key {
            "socket" => c.socket = string(at, v)?.into(),
            "socket_mode" => c.socket_mode = integer(at, v)?,
            "qbd_socket" => c.qbd_socket = string(at, v)?.into(),
            "qbd_bearer_file" => c.qbd_bearer_file = Some(string(at, v)?.into()),
            "max_turns" => c.max_turns = integer(at, v)?,
            "max_request_bytes" => c.max_request_bytes = integer(at, v)?,
            "max_attempts" => c.max_attempts = integer(at, v)?,
            "clients" => {
                for (at, t) in tables(at, v)? {
                    c.clients.push(walk_client(&at, t)?);
                }
            }
            "logins" => {
                for (at, t) in tables(at, v)? {
                    c.logins.push(walk_login(&at, t)?);
                }
            }
            "routes" => {
                for (at, t) in tables(at, v)? {
                    c.routes.push(walk_route(&at, t)?);
                }
            }
            "tags" => c.tags = walk_tags(at, table(at, v)?)?,
            "openai_models" => c.openai_models = walk_openai_models(at, table(at, v)?)?,
            "spend_file" => c.spend_file = Some(string(at, v)?.into()),
            "audit_file" => c.audit_file = Some(string(at, v)?.into()),
            "prices" => c.prices = walk_prices(at, table(at, v)?)?,
            "usage" => c.usage = Some(walk_usage(at, table(at, v)?)?),
            "batches" => c.batches = Some(walk_batches(at, table(at, v)?)?),
            "families" => c.families = Some(walk_families(at, table(at, v)?)?),
            _ => c.fronts = Some(walk_fronts(at, table(at, v)?)?),
        }
        Ok(())
    })?;
    Ok(c)
}

fn walk_tags(at: &str, t: &DeTable<'_>) -> Result<Vec<Tag>, WalkError> {
    let mut tags = Vec::new();
    for (name, logins) in t {
        let name = name.get_ref().as_ref();
        let at = format!("{at}.\"{name}\"");
        tags.push(Tag {
            name: name.to_owned(),
            logins: strings(&at, logins)?,
        });
    }
    Ok(tags)
}

fn walk_openai_models(at: &str, t: &DeTable<'_>) -> Result<Vec<OpenaiModel>, WalkError> {
    let mut models = Vec::new();
    for (model, settings) in t {
        let model = model.get_ref().as_ref();
        let at = format!("{at}.\"{model}\"");
        let mut m = OpenaiModel {
            model: model.to_owned(),
            reasoning: true,
        };
        let keys = ["reasoning"];
        fields(&at, table(&at, settings)?, &keys, &keys, |_, at, v| {
            m.reasoning = boolean(at, v)?;
            Ok(())
        })?;
        models.push(m);
    }
    Ok(models)
}

fn walk_prices(at: &str, t: &DeTable<'_>) -> Result<Vec<Price>, WalkError> {
    let mut prices = Vec::new();
    for (model, rates) in t {
        let model = model.get_ref().as_ref();
        let at = format!("{at}.\"{model}\"");
        let mut p = Price {
            model: model.to_owned(),
            input: 0.0,
            output: 0.0,
            cache_read: 0.0,
            cache_write: 0.0,
        };
        let keys = ["input", "output", "cache_read", "cache_write"];
        fields(&at, table(&at, rates)?, &keys, &keys, |key, at, v| {
            let usd = usd(at, v)?;
            match key {
                "input" => p.input = usd,
                "output" => p.output = usd,
                "cache_read" => p.cache_read = usd,
                _ => p.cache_write = usd,
            }
            Ok(())
        })?;
        prices.push(p);
    }
    Ok(prices)
}

fn walk_usage(at: &str, t: &DeTable<'_>) -> Result<UsageLedger, WalkError> {
    let mut u = UsageLedger {
        file: PathBuf::new(),
        rotate_bytes: USAGE_ROTATE_BYTES,
        keep_days: 0,
    };
    let keys = ["file", "rotate_bytes", "keep_days"];
    fields(at, t, &keys, &["file", "keep_days"], |key, at, v| {
        let bad = |reason: String| (at.to_owned(), reason, Some(v.span().start));
        match key {
            "file" => u.file = string(at, v)?.into(),
            "rotate_bytes" => {
                u.rotate_bytes = integer(at, v)?;
                let range = MIN_USAGE_ROTATE_BYTES..=MAX_USAGE_ROTATE_BYTES;
                if !range.contains(&u.rotate_bytes) {
                    let (min, max) = range.into_inner();
                    return Err(bad(format!("must be {min} to {max}")));
                }
            }
            _ => {
                u.keep_days = integer(at, v)?;
                if !(1..=MAX_USAGE_KEEP_DAYS).contains(&u.keep_days) {
                    return Err(bad(format!("must be 1 to {MAX_USAGE_KEEP_DAYS}")));
                }
            }
        }
        Ok(())
    })?;
    Ok(u)
}

fn walk_batches(at: &str, t: &DeTable<'_>) -> Result<Batches, WalkError> {
    let mut b = Batches {
        file: PathBuf::new(),
    };
    fields(at, t, &["file"], &["file"], |_, at, v| {
        b.file = string(at, v)?.into();
        Ok(())
    })?;
    Ok(b)
}

fn walk_families(at: &str, t: &DeTable<'_>) -> Result<Families, WalkError> {
    let mut f = Families {
        file: PathBuf::new(),
        refresh_s: super::families::REFRESH_S,
    };
    fields(at, t, &["file", "refresh_s"], &["file"], |key, at, v| {
        if key == "file" {
            f.file = string(at, v)?.into();
            return Ok(());
        }
        f.refresh_s = integer(at, v)?;
        if !(MIN_REFRESH_S..=MAX_REFRESH_S).contains(&f.refresh_s) {
            let reason = format!("must be {MIN_REFRESH_S} to {MAX_REFRESH_S}");
            return Err((at.to_owned(), reason, Some(v.span().start)));
        }
        Ok(())
    })?;
    Ok(f)
}

/// A finite amount of USD of at least 0, written as an integer or a float.
fn usd(at: &str, v: &Value<'_>) -> Result<f64, WalkError> {
    let amount = match v.get_ref() {
        DeValue::Integer(_) => f64::from(integer::<u32>(at, v)?),
        DeValue::Float(f) => f.as_str().parse().unwrap_or(f64::NAN),
        _ => return Err(wrong(at, v, "a number")),
    };
    if amount.is_finite() && amount >= 0.0 {
        Ok(amount)
    } else {
        let reason = "must be a finite amount of at least 0".into();
        Err((at.to_owned(), reason, Some(v.span().start)))
    }
}

/// A [`usd`] amount of more than 0.
fn positive_usd(at: &str, v: &Value<'_>) -> Result<f64, WalkError> {
    let amount = usd(at, v)?;
    if amount > 0.0 {
        Ok(amount)
    } else {
        Err((
            at.to_owned(),
            "must be more than 0".into(),
            Some(v.span().start),
        ))
    }
}

fn table<'v, 'i>(at: &str, v: &'v Value<'i>) -> Result<&'v DeTable<'i>, WalkError> {
    v.get_ref()
        .as_table()
        .ok_or_else(|| wrong(at, v, "a table"))
}

fn walk_fronts(at: &str, t: &DeTable<'_>) -> Result<Fronts, WalkError> {
    let mut f = Fronts {
        models: Vec::new(),
        listen: None,
        token_sha256: None,
        clients: Vec::new(),
        rotate_grace_s: ROTATE_GRACE_S,
        grace_file: None,
        ping_interval_s: PING_INTERVAL_S,
        messages: None,
        openai: None,
    };
    let (mut listen_at, mut token_at, mut clients_at) = (None, None, None);
    let keys = [
        "models",
        "listen",
        "token_sha256",
        "clients",
        "rotate_grace_s",
        "grace_file",
        "ping_interval_s",
        "messages",
        "openai",
    ];
    fields(at, t, &keys, &[], |key, at, v| {
        let bad = |reason: &str| (at.to_owned(), reason.to_owned(), Some(v.span().start));
        match key {
            "listen" => {
                let addr: SocketAddr = string(at, v)?
                    .parse()
                    .map_err(|_| bad("expected `127.0.0.1:<port>` or `[::1]:<port>`"))?;
                if !addr.ip().is_loopback() {
                    return Err(bad("must be a loopback address"));
                }
                if addr.port() == 0 {
                    return Err(bad("needs a port other than 0"));
                }
                f.listen = Some(addr);
                listen_at = Some(v.span().start);
            }
            "token_sha256" => {
                let hash = BearerHash::from_hex(&string(at, v)?);
                f.token_sha256 = Some(hash.ok_or_else(|| bad(BEARER_HASH_EXPECTED))?);
                token_at = Some(v.span().start);
            }
            "clients" => {
                for (at, t) in tables(at, v)? {
                    f.clients.push(walk_front_client(&at, t)?);
                }
                if f.clients.is_empty() {
                    return Err(bad("is empty; name a client or leave it out"));
                }
                clients_at = Some(v.span().start);
            }
            "rotate_grace_s" => {
                f.rotate_grace_s = integer(at, v)?;
                if f.rotate_grace_s > MAX_ROTATE_GRACE_S {
                    return Err(bad(&format!("must be 0 to {MAX_ROTATE_GRACE_S}")));
                }
            }
            "grace_file" => f.grace_file = Some(string(at, v)?.into()),
            "ping_interval_s" => {
                f.ping_interval_s = integer(at, v)?;
                if !(1..=MAX_PING_INTERVAL_S).contains(&f.ping_interval_s) {
                    return Err(bad(&format!("must be 1 to {MAX_PING_INTERVAL_S}")));
                }
            }
            "messages" => {
                let mut m = MessagesFront {
                    vendor: String::new(),
                };
                fields(at, table(at, v)?, &["vendor"], &["vendor"], |_, at, v| {
                    m.vendor = string(at, v)?;
                    Ok(())
                })?;
                f.messages = Some(m);
            }
            "openai" => f.openai = Some(walk_openai_front(at, table(at, v)?)?),
            _ => {
                for (model, alias) in table(at, v)? {
                    let model = model.get_ref().as_ref();
                    let alias = string(&format!("{at}.\"{model}\""), alias)?;
                    f.models.push((model.to_owned(), alias));
                }
            }
        }
        Ok(())
    })?;
    tokens_need_listen(at, listen_at, token_at, clients_at)?;
    Ok(f)
}

fn walk_openai_front(at: &str, t: &DeTable<'_>) -> Result<OpenaiFront, WalkError> {
    let mut o = OpenaiFront {
        vendor: String::new(),
        max_tokens: 0,
    };
    let keys = ["vendor", "max_tokens"];
    fields(at, t, &keys, &keys, |key, at, v| {
        match key {
            "vendor" => o.vendor = string(at, v)?,
            _ => o.max_tokens = integer(at, v)?,
        }
        Ok(())
    })?;
    Ok(o)
}

/// `listen` needs `token_sha256` or `clients`, and each of them needs `listen`; the arguments are
/// the offsets of the keys present.
fn tokens_need_listen(
    at: &str,
    listen: Option<usize>,
    token: Option<usize>,
    clients: Option<usize>,
) -> Result<(), WalkError> {
    let (key, reason, line) = match (listen, token, clients) {
        (Some(line), None, None) => (
            "token_sha256",
            "is missing; `listen` needs the client token's hash",
            line,
        ),
        (None, Some(line), _) => ("token_sha256", "belongs to a `listen` address", line),
        (None, None, Some(line)) => ("clients", "belongs to a `listen` address", line),
        _ => return Ok(()),
    };
    Err((format!("{at}.{key}"), reason.into(), Some(line)))
}

fn walk_front_client(at: &str, t: &DeTable<'_>) -> Result<FrontClient, WalkError> {
    let (mut name, mut routes) = (String::new(), None);
    let (mut hash, mut file) = (None, None);
    let keys = ["name", "token_sha256", "token_file", "routes"];
    fields(at, t, &keys, &keys[..1], |key, at, v| {
        match key {
            "name" => name = string(at, v)?,
            "token_sha256" => {
                let bad = || {
                    (
                        at.to_owned(),
                        BEARER_HASH_EXPECTED.into(),
                        Some(v.span().start),
                    )
                };
                hash = Some(BearerHash::from_hex(&string(at, v)?).ok_or_else(bad)?);
            }
            "token_file" => file = Some((string(at, v)?, v.span().start)),
            _ => routes = Some(strings(at, v)?),
        }
        Ok(())
    })?;
    let token = match (hash, file) {
        (Some(hash), None) => ClientToken::Sha256(hash),
        (None, Some((file, _))) => ClientToken::File(file.into()),
        (Some(_), Some((_, at_file))) => {
            let reason = "`token_sha256` and `token_file` exclude each other";
            return Err((format!("{at}.token_file"), reason.into(), Some(at_file)));
        }
        (None, None) => {
            let reason = "is missing; a named client needs it or `token_file`";
            return Err((format!("{at}.token_sha256"), reason.into(), None));
        }
    };
    Ok(FrontClient {
        name,
        token,
        routes,
    })
}

fn walk_client(at: &str, t: &DeTable<'_>) -> Result<GatewayClient, WalkError> {
    let mut c = GatewayClient {
        name: String::new(),
        uid: 0,
    };
    let keys = ["name", "uid"];
    fields(at, t, &keys, &keys, |key, at, v| {
        match key {
            "name" => c.name = string(at, v)?,
            _ => c.uid = integer(at, v)?,
        }
        Ok(())
    })?;
    Ok(c)
}

fn walk_login(at: &str, t: &DeTable<'_>) -> Result<GatewayLogin, WalkError> {
    let mut l = GatewayLogin {
        name: String::new(),
        kind: CredentialKind::ApiKey,
        api: Api::Anthropic,
        base_url: None,
        referer: None,
        title: None,
        token_url: None,
        credentials: PathBuf::new(),
        spend_cap: None,
    };
    let mut api = None;
    let mut token_url_at = None;
    let mut cap_at = None;
    let mut header_at = None;
    let keys = [
        "name",
        "kind",
        "api",
        "base_url",
        "referer",
        "title",
        "token_url",
        "credentials",
        "spend_cap",
    ];
    let required = ["name", "kind", "credentials"];
    fields(at, t, &keys, &required, |key, at, v| {
        match key {
            "name" => l.name = string(at, v)?,
            "api" => {
                let family = match string(at, v)?.as_str() {
                    "anthropic" => Api::Anthropic,
                    "openai" => Api::Openai,
                    "chat_completions" => Api::ChatCompletions,
                    _ => {
                        let reason = "expected `anthropic`, `openai` or `chat_completions`".into();
                        return Err((at.to_owned(), reason, Some(v.span().start)));
                    }
                };
                api = Some((family, v.span().start));
            }
            "base_url" => l.base_url = Some(url(at, v)?),
            "referer" | "title" => {
                let value = string(at, v)?;
                if chat_upstream::headers(Some(&value), None).is_err() {
                    let reason = "must be non-empty printable ASCII".into();
                    return Err((at.to_owned(), reason, Some(v.span().start)));
                }
                header_at.get_or_insert((at.to_owned(), v.span().start));
                match key {
                    "referer" => l.referer = Some(value),
                    _ => l.title = Some(value),
                }
            }
            "token_url" => {
                l.token_url = Some(url(at, v)?);
                token_url_at = Some(v.span().start);
            }
            "spend_cap" => {
                l.spend_cap = Some(positive_usd(at, v)?);
                cap_at = Some(v.span().start);
            }
            "kind" => {
                l.kind = match string(at, v)?.as_str() {
                    "oauth_anthropic" => CredentialKind::OauthAnthropic,
                    "api_key" => CredentialKind::ApiKey,
                    "chatgpt_oauth" => CredentialKind::ChatgptOauth,
                    _ => {
                        let reason =
                            "expected `oauth_anthropic`, `chatgpt_oauth` or `api_key`".into();
                        return Err((at.to_owned(), reason, Some(v.span().start)));
                    }
                };
            }
            _ => l.credentials = string(at, v)?.into(),
        }
        Ok(())
    })?;
    l.api = family(at, l.kind, api)?;
    if let (CredentialKind::ApiKey, Some(span)) = (l.kind, token_url_at) {
        let reason = "belongs to an `oauth_anthropic` or `chatgpt_oauth` login".into();
        return Err((format!("{at}.token_url"), reason, Some(span)));
    }
    if let (false, Some(span)) = (l.kind == CredentialKind::ApiKey, cap_at) {
        let reason = "belongs to an `api_key` login".into();
        return Err((format!("{at}.spend_cap"), reason, Some(span)));
    }
    if l.api == Api::ChatCompletions {
        if l.base_url.is_none() {
            let span = api.map(|(_, span)| span);
            let reason = "is missing; a `chat_completions` login names its vendor's URL".into();
            return Err((format!("{at}.base_url"), reason, span));
        }
    } else if let Some((field, span)) = header_at {
        let reason = "belongs to a `chat_completions` login".into();
        return Err((field, reason, Some(span)));
    }
    Ok(l)
}

/// The API family of a login of `kind` whose `api` key, if given, names `api` at its span.
fn family(at: &str, kind: CredentialKind, api: Option<(Api, usize)>) -> Result<Api, WalkError> {
    match (kind, api) {
        (CredentialKind::OauthAnthropic, None | Some((Api::Anthropic, _))) => Ok(Api::Anthropic),
        (CredentialKind::OauthAnthropic, Some((_, span))) => {
            let reason = "an `oauth_anthropic` login is `anthropic`".into();
            Err((format!("{at}.api"), reason, Some(span)))
        }
        (CredentialKind::ChatgptOauth, None | Some((Api::Openai, _))) => Ok(Api::Openai),
        (CredentialKind::ChatgptOauth, Some((_, span))) => {
            let reason = "a `chatgpt_oauth` login is `openai`".into();
            Err((format!("{at}.api"), reason, Some(span)))
        }
        (CredentialKind::ApiKey, Some((family, _))) => Ok(family),
        (CredentialKind::ApiKey, None) => {
            let reason = "is missing; an `api_key` login names its API".into();
            Err((format!("{at}.api"), reason, None))
        }
    }
}

/// A URL without its trailing `/`: `https://` with port 443, or `http://` with a loopback host,
/// then an optional path; no user, query or fragment.
fn url(at: &str, v: &Value<'_>) -> Result<String, WalkError> {
    let url = string(at, v)?;
    let bad = |reason: &str| (at.to_owned(), reason.to_owned(), Some(v.span().start));
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        (None, None) => return Err(bad("must start with `https://` or `http://`")),
    };
    if rest.contains(['@', '?', '#']) || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("must have no user, query, fragment or blank"));
    }
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !port.contains(']') => (host, Some(port)),
        _ => (authority, None),
    };
    if host.is_empty() {
        return Err(bad("has no host"));
    }
    let port = match port.map(str::parse::<u16>) {
        None => None,
        Some(Ok(p)) => Some(p),
        Some(Err(_)) => return Err(bad("has an invalid port")),
    };
    if https && port.is_some_and(|p| p != 443) {
        return Err(bad(
            "an `https` URL uses port 443, the only one the sandbox connects to",
        ));
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = bare == "localhost" || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !https && !loopback {
        return Err(bad("plain `http` is accepted only for a loopback host"));
    }
    Ok(url.trim_end_matches('/').to_owned())
}

fn walk_route(at: &str, t: &DeTable<'_>) -> Result<Route, WalkError> {
    let mut r = Route {
        alias: String::new(),
        role: String::new(),
        difficulty: None,
        vendor: None,
        model: None,
        effort: None,
        chain: Vec::new(),
        expected_minutes: None,
        client_effort: None,
        logins: None,
    };
    let mut chain_at = None;
    let known = [
        "alias",
        "role",
        "difficulty",
        "vendor",
        "model",
        "effort",
        "chain",
        "expected_minutes",
        "client_effort",
        "logins",
    ];
    fields(at, t, &known, &["alias", "role"], |key, at, v| {
        match key {
            "alias" => r.alias = string(at, v)?,
            "role" => r.role = string(at, v)?,
            "difficulty" => r.difficulty = Some(integer(at, v)?),
            "vendor" => r.vendor = Some(string(at, v)?),
            "model" => r.model = Some(string(at, v)?),
            "effort" => r.effort = Some(string(at, v)?),
            "chain" => {
                r.chain = walk_chain(at, v)?;
                chain_at = Some(v.span().start);
            }
            "client_effort" => {
                r.client_effort = Some(match string(at, v)?.as_str() {
                    "use" => ClientEffort::Use,
                    "ignore" => ClientEffort::Ignore,
                    _ => {
                        let reason = "expected `use` or `ignore`".into();
                        return Err((at.to_owned(), reason, Some(v.span().start)));
                    }
                });
            }
            "logins" => r.logins = Some(strings(at, v)?),
            _ => r.expected_minutes = Some(integer(at, v)?),
        }
        Ok(())
    })?;
    let pinned = r.difficulty.is_some() || r.vendor.is_some() || r.model.is_some();
    if let Some(span) = chain_at.filter(|_| pinned || r.effort.is_some()) {
        let reason = "excludes `difficulty`, `vendor`, `model` and `effort`".into();
        return Err((format!("{at}.chain"), reason, Some(span)));
    }
    Ok(r)
}

/// The steps of the `chain` array `v`; a missing key's error carries its step's line.
fn walk_chain(at: &str, v: &Value<'_>) -> Result<Vec<Step>, WalkError> {
    let items = v
        .get_ref()
        .as_array()
        .ok_or_else(|| wrong(at, v, "an array of tables"))?;
    if items.is_empty() || items.len() > MAX_CHAIN {
        let reason = format!("must have 1 to {MAX_CHAIN} steps, found {}", items.len());
        return Err((at.to_owned(), reason, Some(v.span().start)));
    }
    let mut steps = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("{at}[{i}]");
        let t = table(&at, item)?;
        let mut s = Step {
            vendor: String::new(),
            model: String::new(),
            effort: None,
        };
        let keys = ["vendor", "model", "effort"];
        fields(&at, t, &keys, &["vendor", "model"], |key, at, v| {
            match key {
                "vendor" => s.vendor = string(at, v)?,
                "model" => s.model = string(at, v)?,
                _ => s.effort = Some(string(at, v)?),
            }
            Ok(())
        })
        .map_err(|(field, reason, span)| (field, reason, span.or(Some(item.span().start))))?;
        steps.push(s);
    }
    Ok(steps)
}

/// A caller name fits the `on_behalf_of` of the picks its turns make, is one path segment of
/// `/v1/model/clients/{name}/rotate` as it stands, and is not of the form `uid:<digits>`, the
/// caller name of the gateway's own uid.
fn caller_name(field: &str, name: &str) -> Result<(), Fault> {
    if name.len() > ON_BEHALF_OF_MAX {
        let reason = format!("is longer than {ON_BEHALF_OF_MAX} bytes");
        return Err((field.into(), reason));
    }
    let path_safe = |b: u8| b.is_ascii_alphanumeric() || b".-_:".contains(&b);
    if !name.bytes().all(path_safe) {
        let reason = "may hold only ASCII letters, digits, `.`, `-`, `_` and `:`".into();
        return Err((field.into(), reason));
    }
    if name == "." || name == ".." {
        return Err((field.into(), "is a dot segment of a URL path".into()));
    }
    let uid_form = name.strip_prefix("uid:");
    if uid_form.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
        let reason = "`uid:<n>` is the caller name of a unix socket peer".into();
        return Err((field.into(), reason));
    }
    Ok(())
}

fn absolute(field: &str, path: &Path) -> Result<(), Fault> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err((field.into(), "must be an absolute path".into()))
    }
}

impl GatewayConfig {
    fn validate(&self) -> Result<(), Fault> {
        absolute("socket", &self.socket)?;
        if ![0o600, 0o660].contains(&self.socket_mode) {
            return Err(("socket_mode".into(), "must be 0o600 or 0o660".into()));
        }
        absolute("qbd_socket", &self.qbd_socket)?;
        if let Some(f) = &self.qbd_bearer_file {
            absolute("qbd_bearer_file", f)?;
        }
        for (key, value, max) in [
            ("max_turns", self.max_turns, MAX_TURNS),
            (
                "max_request_bytes",
                self.max_request_bytes,
                MAX_REQUEST_BYTES,
            ),
            ("max_attempts", self.max_attempts, MAX_ATTEMPTS),
        ] {
            if value == 0 || value > max {
                return Err((key.into(), format!("must be 1 to {max}")));
            }
        }
        declare("clients", self.clients.iter().map(|c| c.name.as_str()))?;
        for (i, c) in self.clients.iter().enumerate() {
            caller_name(&format!("clients[{i}].name"), &c.name)?;
            if self.clients[..i].iter().any(|o| o.uid == c.uid) {
                return Err((format!("clients[{i}].uid"), "duplicate uid".into()));
            }
        }
        if self.logins.is_empty() {
            return Err(("logins".into(), "is empty".into()));
        }
        if self.logins.len() > MAX_LOGINS {
            return Err(too_many("logins".into(), self.logins.len(), MAX_LOGINS));
        }
        declare("logins", self.logins.iter().map(|l| l.name.as_str()))?;
        for (i, login) in self.logins.iter().enumerate() {
            absolute(&format!("logins[{i}].credentials"), &login.credentials)?;
            if login.spend_cap.is_some() && self.spend_file.is_none() {
                let reason = "needs a top-level `spend_file` to count in".into();
                return Err((format!("logins[{i}].spend_cap"), reason));
            }
        }
        if let Some(f) = &self.spend_file {
            absolute("spend_file", f)?;
        }
        if let Some(f) = &self.audit_file {
            absolute("audit_file", f)?;
        }
        if let Some(u) = &self.usage {
            absolute("usage.file", &u.file)?;
        }
        if let Some(b) = &self.batches {
            absolute("batches.file", &b.file)?;
        }
        if let Some(f) = &self.families {
            absolute("families.file", &f.file)?;
        }
        self.validate_routes()?;
        for t in &self.tags {
            let at = format!("tags.\"{}\"", t.name);
            if !qb_proto::gateway::is_alias(&t.name) {
                return Err((at, "must match ^[a-z][a-z0-9_-]{0,63}$".into()));
            }
            self.validate_logins(&at, &t.logins)?;
        }
        if self.openai_models.len() > MAX_MODELS {
            let n = self.openai_models.len();
            return Err(too_many("openai_models".into(), n, MAX_MODELS));
        }
        if self.openai_models.iter().any(|m| m.model.is_empty()) {
            return Err(("openai_models".into(), "an empty model id".into()));
        }
        if self.prices.len() > MAX_MODELS {
            return Err(too_many("prices".into(), self.prices.len(), MAX_MODELS));
        }
        if self.prices.iter().any(|p| p.model.is_empty()) {
            return Err(("prices".into(), "an empty model id".into()));
        }
        self.validate_fronts()
    }

    fn validate_fronts(&self) -> Result<(), Fault> {
        let Some(f) = &self.fronts else {
            return Ok(());
        };
        if f.messages.is_none() && f.openai.is_none() {
            return Err((
                "fronts".into(),
                "serves no front: needs `[fronts.messages]` or `[fronts.openai]`".into(),
            ));
        }
        if f.messages
            .as_ref()
            .is_some_and(|m| m.vendor.trim().is_empty())
        {
            return Err(("fronts.messages.vendor".into(), "is empty".into()));
        }
        if let Some(o) = &f.openai {
            if o.vendor.trim().is_empty() {
                return Err(("fronts.openai.vendor".into(), "is empty".into()));
            }
            if o.max_tokens == 0 {
                return Err((
                    "fronts.openai.max_tokens".into(),
                    "must be at least 1".into(),
                ));
            }
        }
        if f.models.len() > MAX_MODELS {
            return Err(too_many("fronts.models".into(), f.models.len(), MAX_MODELS));
        }
        for (model, alias) in &f.models {
            let at = format!("fronts.models.\"{model}\"");
            if model.is_empty() {
                return Err((at, "an empty model name".into()));
            }
            if self.route(model).is_some() {
                return Err((at, "is a route alias, which needs no entry".into()));
            }
            if self.route(alias).is_none() {
                return Err((at, format!("unknown route alias `{alias}`")));
            }
        }
        self.validate_front_clients(f)
    }

    /// The named clients of `f`: their names apart from every other caller name, their hashes
    /// apart from each other and the unnamed token's, their token files absolute with a grace
    /// file, their routes declared.
    fn validate_front_clients(&self, f: &Fronts) -> Result<(), Fault> {
        declare("fronts.clients", f.clients.iter().map(|c| c.name.as_str()))?;
        if let Some(file) = &f.grace_file {
            absolute("fronts.grace_file", file)?;
        }
        for (i, c) in f.clients.iter().enumerate() {
            let at = |key: &str| format!("fronts.clients[{i}].{key}");
            caller_name(&at("name"), &c.name)?;
            if self.clients.iter().any(|o| o.name == c.name) {
                return Err((at("name"), format!("`{}` is a `[[clients]]` name", c.name)));
            }
            if c.name == TOKEN_CALLER {
                let reason =
                    format!("`{TOKEN_CALLER}` is the caller name of `fronts.token_sha256`");
                return Err((at("name"), reason));
            }
            match &c.token {
                ClientToken::Sha256(hash) => {
                    let same = |o: &FrontClient| o.token == c.token;
                    if let Some(j) = f.clients[..i].iter().position(same) {
                        let reason = format!("is the hash of `fronts.clients[{j}]` too");
                        return Err((at("token_sha256"), reason));
                    }
                    if f.token_sha256 == Some(*hash) {
                        let reason = "is the hash of `fronts.token_sha256` too".into();
                        return Err((at("token_sha256"), reason));
                    }
                }
                ClientToken::File(file) => {
                    absolute(&at("token_file"), file)?;
                    if f.grace_file.is_none() {
                        let reason = "needs `fronts.grace_file` for the previous token's hash";
                        return Err((at("token_file"), reason.into()));
                    }
                }
            }
            let Some(routes) = &c.routes else {
                continue;
            };
            if routes.is_empty() {
                let reason = "is empty; leave it out to allow every route".into();
                return Err((at("routes"), reason));
            }
            if let Some(alias) = routes.iter().find(|a| self.route(a).is_none()) {
                return Err((at("routes"), format!("unknown route alias `{alias}`")));
            }
        }
        Ok(())
    }

    fn validate_routes(&self) -> Result<(), Fault> {
        if self.routes.is_empty() {
            return Err(("routes".into(), "is empty".into()));
        }
        if self.routes.len() > MAX_ROUTES {
            return Err(too_many("routes".into(), self.routes.len(), MAX_ROUTES));
        }
        for (i, r) in self.routes.iter().enumerate() {
            let at = format!("routes[{i}]");
            if !qb_proto::gateway::is_alias(&r.alias) {
                return Err((
                    format!("{at}.alias"),
                    "must match ^[a-z][a-z0-9_-]{0,63}$".into(),
                ));
            }
            if self.routes[..i].iter().any(|o| o.alias == r.alias) {
                return Err((format!("{at}.alias"), format!("duplicate `{}`", r.alias)));
            }
            if r.role.trim().is_empty() {
                return Err((format!("{at}.role"), "is empty".into()));
            }
            match (r.difficulty, &r.vendor, &r.model, r.chain.is_empty()) {
                (Some(_), None, None, true)
                | (None, Some(_), Some(_), true)
                | (None, None, None, false) => {}
                _ => {
                    return Err((
                        at,
                        "needs `difficulty`, both `vendor` and `model`, or `chain`".into(),
                    ));
                }
            }
            if r.difficulty.is_some() && r.effort.is_some() {
                return Err((at, "`effort` belongs to a pin".into()));
            }
            if let Some(logins) = &r.logins {
                self.validate_logins(&format!("{at}.logins"), logins)?;
            }
        }
        Ok(())
    }

    /// A route's or a tag's `logins`: 1 to [`PICK_LOGINS_MAX`] distinct names of `[[logins]]`
    /// entries.
    fn validate_logins(&self, field: &str, logins: &[String]) -> Result<(), Fault> {
        if logins.is_empty() || logins.len() > PICK_LOGINS_MAX {
            let reason = format!(
                "must have 1 to {PICK_LOGINS_MAX} names, found {}",
                logins.len()
            );
            return Err((field.into(), reason));
        }
        for (i, name) in logins.iter().enumerate() {
            if logins[..i].contains(name) {
                return Err((field.into(), format!("duplicate name `{name}`")));
            }
            if self.login(name).is_none() {
                return Err((field.into(), format!("`{name}` is no `[[logins]]` name")));
            }
        }
        Ok(())
    }

    /// The route named `alias`.
    pub fn route(&self, alias: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.alias == alias)
    }

    /// The route a front request for `model` runs on: the alias `fronts.models` maps it to, or
    /// the alias `model` itself.
    pub fn route_of_model(&self, model: &str) -> Option<&Route> {
        let models = self.fronts.as_ref().map_or(&[][..], |f| &f.models);
        match models.iter().find(|(name, _)| name == model) {
            Some((_, alias)) => self.route(alias),
            None => self.route(model),
        }
    }

    /// Whether Responses requests for `model` carry reasoning: yes unless `openai_models` turns
    /// it off.
    pub fn reasoning(&self, model: &str) -> bool {
        self.openai_models
            .iter()
            .find(|m| m.model == model)
            .is_none_or(|m| m.reasoning)
    }

    /// The price of `model`, if `prices` has one.
    pub fn price(&self, model: &str) -> Option<&Price> {
        self.prices.iter().find(|p| p.model == model)
    }

    /// The tag named `name`.
    pub fn tag(&self, name: &str) -> Option<&Tag> {
        self.tags.iter().find(|t| t.name == name)
    }

    /// The credential entry of `login`.
    pub fn login(&self, login: &str) -> Option<&GatewayLogin> {
        self.logins.iter().find(|l| l.name == login)
    }
}

/// The entry of `login` in the gateway config `file`.
///
/// # Errors
/// The config is unreadable or invalid, or has no such login.
pub fn load_login(file: &Path, login: &str) -> Result<GatewayLogin, String> {
    load(file)
        .map_err(|e| e.to_string())?
        .login(login)
        .cloned()
        .ok_or_else(|| format!("login `{login}` is not in the gateway config"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
socket = "/run/qb-gateway/gateway.sock"
[[logins]]
name = "login-1"
kind = "api_key"
api = "anthropic"
credentials = "/var/lib/qb-gateway/login-1.json"
[[routes]]
alias = "chat"
role = "gateway"
difficulty = 1
"#;

    fn check(top: &str, extra: &str) -> Result<GatewayConfig, String> {
        parse(Path::new("gw.toml"), &format!("{top}\n{BASE}{extra}")).map_err(|e| e.to_string())
    }

    #[test]
    fn minimal_config_takes_defaults() {
        let c = check("", "").unwrap();
        assert_eq!(c.qbd_socket, Path::new(crate::DEFAULT_SOCKET));
        assert_eq!(
            (
                c.socket_mode,
                c.max_turns,
                c.max_request_bytes,
                c.max_attempts
            ),
            (0o600, 16, 8 << 20, 4)
        );
        let login = c.login("login-1").unwrap();
        assert_eq!(
            (login.kind, login.api, login.base_url.as_deref()),
            (CredentialKind::ApiKey, Api::Anthropic, None)
        );
        assert_eq!(
            login.credentials,
            Path::new("/var/lib/qb-gateway/login-1.json")
        );
        assert_eq!(c.route("chat").and_then(|r| r.difficulty), Some(1));
        for (url, want) in [
            ("https://api.example.com/", "https://api.example.com"),
            (
                "https://api.example.com:443/proxy",
                "https://api.example.com:443/proxy",
            ),
            ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
            ("http://[::1]:9", "http://[::1]:9"),
            ("http://localhost", "http://localhost"),
        ] {
            let extra = format!(
                "[[logins]]\nname = \"login-2\"\nkind = \"oauth_anthropic\"\nbase_url = \"{url}\"\ncredentials = \"/c.json\"\n"
            );
            let c = check("", &extra).unwrap();
            let login = c.login("login-2").unwrap();
            assert_eq!(login.api, Api::Anthropic, "the default of an OAuth login");
            assert_eq!(login.base_url.as_deref(), Some(want));
        }
        let pinned = check(
            "",
            "[[routes]]\nalias = \"fast\"\nrole = \"r\"\nvendor = \"v\"\nmodel = \"m\"\neffort = \"low\"\n",
        )
        .unwrap();
        let pin = pinned.route("fast").unwrap().pin(0).unwrap();
        assert_eq!(
            (pin.vendor.as_str(), pin.effort.as_deref()),
            ("v", Some("low"))
        );
    }

    #[test]
    fn a_chatgpt_login_speaks_openai() {
        let login = |api: &str| {
            format!(
                "[[logins]]\nname = \"login-2\"\nkind = \"chatgpt_oauth\"\n{api}credentials = \"/c.json\"\n"
            )
        };
        for api in ["", "api = \"openai\"\n"] {
            let c = check("", &login(api)).unwrap();
            let l = c.login("login-2").unwrap();
            assert_eq!((l.kind, l.api), (CredentialKind::ChatgptOauth, Api::Openai));
        }
        let err = check("", &login("api = \"anthropic\"\n")).unwrap_err();
        assert!(
            err.contains("logins[1].api: a `chatgpt_oauth` login is `openai` (line 16)"),
            "{err}"
        );
    }

    #[test]
    fn a_chat_completions_login_is_an_api_key_with_a_base_url_and_attribution() {
        let login = |kind: &str, api: &str, rest: &str| {
            format!(
                "[[logins]]\nname = \"login-2\"\nkind = \"{kind}\"\napi = \"{api}\"\n{rest}credentials = \"/c.json\"\n"
            )
        };
        let url = "base_url = \"https://vendor.example.com/api/v1/\"\n";
        let full = login(
            "api_key",
            "chat_completions",
            &format!("{url}referer = \"https://app.example.com\"\ntitle = \"Test App\"\n"),
        );
        let c = check("", &full).unwrap();
        let l = c.login("login-2").unwrap();
        assert_eq!(
            (l.kind, l.api, l.base_url.as_deref()),
            (
                CredentialKind::ApiKey,
                Api::ChatCompletions,
                Some("https://vendor.example.com/api/v1")
            )
        );
        assert_eq!(
            (l.referer.as_deref(), l.title.as_deref()),
            (Some("https://app.example.com"), Some("Test App"))
        );
        let bare = check("", &login("api_key", "chat_completions", url)).unwrap();
        let l = bare.login("login-2").unwrap();
        assert_eq!((l.referer.as_deref(), l.title.as_deref()), (None, None));

        for (extra, want) in [
            (
                login("api_key", "chat_completions", ""),
                "logins[1].base_url: is missing; a `chat_completions` login names its vendor's URL (line 16)",
            ),
            (
                login("oauth_anthropic", "chat_completions", url),
                "logins[1].api: an `oauth_anthropic` login is `anthropic` (line 16)",
            ),
            (
                login("chatgpt_oauth", "chat_completions", url),
                "logins[1].api: a `chatgpt_oauth` login is `openai` (line 16)",
            ),
            (
                login(
                    "api_key",
                    "openai",
                    "referer = \"https://app.example.com\"\n",
                ),
                "logins[1].referer: belongs to a `chat_completions` login (line 17)",
            ),
            (
                login("api_key", "anthropic", "title = \"Test App\"\n"),
                "logins[1].title: belongs to a `chat_completions` login (line 17)",
            ),
            (
                login(
                    "api_key",
                    "chat_completions",
                    &format!("{url}title = \"\"\n"),
                ),
                "logins[1].title: must be non-empty printable ASCII (line 18)",
            ),
            (
                login(
                    "api_key",
                    "chat_completions",
                    &format!("{url}referer = \"https://a.example\\r\\nx: 1\"\n"),
                ),
                "logins[1].referer: must be non-empty printable ASCII (line 18)",
            ),
            (
                login("api_key", "chat", url),
                "logins[1].api: expected `anthropic`, `openai` or `chat_completions` (line 16)",
            ),
        ] {
            let err = check("", &extra).unwrap_err();
            assert!(err.contains(want), "{err}");
        }
    }

    #[test]
    fn rule_violations_name_the_field_and_line() {
        let cases = [
            (
                "",
                "[[routes]]\nalias = \"chat\"\nrole = \"r\"\ndifficulty = 1\n",
                "gw.toml: routes[1].alias: duplicate `chat` (line 14)",
            ),
            (
                "",
                "[[routes]]\nalias = \"Bad\"\nrole = \"r\"\ndifficulty = 1\n",
                "routes[1].alias: must match",
            ),
            (
                "",
                "[[routes]]\nalias = \"two\"\nrole = \"r\"\ndifficulty = 1\nvendor = \"v\"\nmodel = \"m\"\n",
                "routes[1]: needs `difficulty`, both `vendor` and `model`, or `chain` (line 13)",
            ),
            (
                "",
                "[[routes]]\nalias = \"x\"\nrole = \"r\"\nmodle = 1\n",
                "routes[1].modle: unknown field, expected one of alias",
            ),
            (
                "",
                "[[routes]]\nalias = \"x\"\ndifficulty = 1\n",
                "routes[1].role: is missing",
            ),
            (
                "",
                "[[logins]]\nname = \"login-2\"\nkind = \"api_key\"\napi = \"openai\"\ncredentials = \"rel.json\"\n",
                "logins[1].credentials: must be an absolute path",
            ),
            (
                "",
                "[[logins]]\nname = \"login-2\"\nkind = \"api_key\"\ncredentials = \"/c.json\"\n",
                "logins[1].api: is missing; an `api_key` login names its API",
            ),
            (
                "",
                "[[logins]]\nname = \"login-2\"\nkind = \"oauth_anthropic\"\napi = \"openai\"\ncredentials = \"/c.json\"\n",
                "logins[1].api: an `oauth_anthropic` login is `anthropic` (line 16)",
            ),
            (
                "",
                "[[logins]]\nname = \"login-2\"\nkind = \"oauth\"\ncredentials = \"/c.json\"\n",
                "logins[1].kind: expected `oauth_anthropic`, `chatgpt_oauth` or `api_key` (line 15)",
            ),
            (
                "",
                "[[clients]]\nname = \"c\"\n",
                "clients[0].uid: is missing",
            ),
            (
                "",
                "[[clients]]\nname = \"c\"\nuid = \"1000\"\n",
                "clients[0].uid: expected an integer, found string",
            ),
            (
                "",
                "[[logins]]\nname = \"login-2\"\nkind = \"api_key\"\napi = \"openai\"\nbase_url = \"http://example.com\"\ncredentials = \"/c.json\"\n",
                "logins[1].base_url: plain `http` is accepted only for a loopback host",
            ),
            (
                "",
                "[[logins]]\nname = \"login-2\"\nkind = \"api_key\"\napi = \"openai\"\nbase_url = \"https://example.com:8443\"\ncredentials = \"/c.json\"\n",
                "logins[1].base_url: an `https` URL uses port 443",
            ),
            (
                "",
                "[[logins]]\nname = \"login-2\"\nkind = \"api_key\"\napi = \"openai\"\nbase_url = \"https://u@example.com\"\ncredentials = \"/c.json\"\n",
                "logins[1].base_url: must have no user",
            ),
            (
                "",
                "[[logins]]\nname = \"login-2\"\nkind = \"api_key\"\napi = \"openai\"\nbase_url = \"example.com\"\ncredentials = \"/c.json\"\n",
                "logins[1].base_url: must start with `https://` or `http://`",
            ),
            ("max_turns = 17", "", "max_turns: must be 1 to 16"),
            ("max_attempts = 0", "", "max_attempts: must be 1 to 16"),
            (
                "socket_mode = 0o666",
                "",
                "socket_mode: must be 0o600 or 0o660",
            ),
            (
                "qbd_socket = \"qb.sock\"",
                "",
                "qbd_socket: must be an absolute",
            ),
            (
                "max_request_bytes = -1",
                "",
                "max_request_bytes: is out of range (line 1)",
            ),
            ("bogus = 1", "", "bogus: unknown field"),
        ];
        for (top, extra, want) in cases {
            let err = check(top, extra).unwrap_err();
            assert!(err.contains(want), "{top}{extra}: {err}");
        }
    }

    #[test]
    fn a_chain_route_pins_its_steps_in_order() {
        let c = check(
            "",
            "[[routes]]\nalias = \"walk\"\nrole = \"r\"\nchain = [\n  { vendor = \"v1\", model = \"m1\", effort = \"high\" },\n  { vendor = \"v2\", model = \"m2\" },\n]\n",
        )
        .unwrap();
        let route = c.route("walk").unwrap();
        let pins: Vec<_> = (0..3)
            .map(|i| route.pin(i).map(|p| (p.vendor, p.model, p.effort)))
            .collect();
        assert_eq!(
            pins,
            [
                Some(("v1".into(), "m1".into(), Some("high".into()))),
                Some(("v2".into(), "m2".into(), None)),
                None,
            ]
        );
        let tables = check(
            "",
            "[[routes]]\nalias = \"walk\"\nrole = \"r\"\n[[routes.chain]]\nvendor = \"v1\"\nmodel = \"m1\"\n",
        )
        .unwrap();
        assert_eq!(tables.route("walk").unwrap().chain.len(), 1);
    }

    #[test]
    fn a_malformed_chain_names_the_field_and_line() {
        let route = "[[routes]]\nalias = \"walk\"\nrole = \"r\"\n";
        let step = "{ vendor = \"v\", model = \"m\" }";
        let nine = [step; 9].join(", ");
        let cases = [
            (
                "chain = []\n".to_owned(),
                "routes[1].chain: must have 1 to 8 steps, found 0 (line 16)",
            ),
            (
                format!("chain = [{nine}]\n"),
                "routes[1].chain: must have 1 to 8 steps, found 9 (line 16)",
            ),
            (
                "chain = [{ vendor = \"v\", model = \"m\", login = \"l\" }]\n".to_owned(),
                "routes[1].chain[0].login: unknown field, expected one of vendor, model, effort (line 16)",
            ),
            (
                format!("chain = [\n  {step},\n  {{ model = \"m\" }},\n]\n"),
                "routes[1].chain[1].vendor: is missing (line 18)",
            ),
            (
                "chain = [{ vendor = \"v\" }]\n".to_owned(),
                "routes[1].chain[0].model: is missing (line 16)",
            ),
            (
                format!("difficulty = 1\nchain = [{step}]\n"),
                "routes[1].chain: excludes `difficulty`, `vendor`, `model` and `effort` (line 17)",
            ),
            (
                format!("chain = [{step}]\neffort = \"low\"\n"),
                "routes[1].chain: excludes `difficulty`, `vendor`, `model` and `effort` (line 16)",
            ),
            (
                format!("vendor = \"v\"\nmodel = \"m\"\nchain = [{step}]\n"),
                "routes[1].chain: excludes",
            ),
            (
                "[[routes.chain]]\nvendor = \"v\"\n".to_owned(),
                "routes[1].chain[0].model: is missing (line 16)",
            ),
            (
                "chain = \"v\"\n".to_owned(),
                "routes[1].chain: expected an array of tables, found string (line 16)",
            ),
            (
                format!("alias2 = 1\nchain = [{step}]\n"),
                "routes[1].alias2: unknown field",
            ),
        ];
        for (keys, want) in cases {
            let err = check("", &format!("{route}{keys}")).unwrap_err();
            assert!(err.contains(want), "{keys}: {err}");
        }
        let err = check(
            "",
            &format!("[[routes]]\nalias = \"walk\"\nchain = [{step}]\n"),
        )
        .unwrap_err();
        assert!(err.contains("routes[1].role: is missing"), "{err}");
    }

    #[test]
    fn client_effort_is_read_on_ladder_pin_and_chain_routes() {
        let routes = "[[routes]]\nalias = \"pin\"\nrole = \"r\"\nvendor = \"v\"\nmodel = \"m\"\n\
                      client_effort = \"ignore\"\n\
                      [[routes]]\nalias = \"walk\"\nrole = \"r\"\nclient_effort = \"use\"\n\
                      chain = [{ vendor = \"v\", model = \"m\" }]\n";
        let c = check("", routes).unwrap();
        let read: Vec<_> = c.routes.iter().map(|r| r.client_effort).collect();
        assert_eq!(
            read,
            [None, Some(ClientEffort::Ignore), Some(ClientEffort::Use)]
        );
        let err = check("", "client_effort = \"none\"\n").unwrap_err();
        assert_eq!(
            err,
            "gw.toml: routes[0].client_effort: expected `use` or `ignore` (line 13)"
        );
    }

    #[test]
    fn tags_bind_distinct_logins_of_the_file_and_a_bad_tag_is_refused_by_name() {
        let tags = "[[logins]]\nname = \"login-2\"\nkind = \"api_key\"\napi = \"openai\"\n\
                    credentials = \"/c.json\"\n\
                    [tags]\nteam-a = [\"login-1\", \"login-2\"]\nteam-b = [\"login-2\"]\n";
        let c = check("", tags).unwrap();
        let read: Vec<_> = c
            .tags
            .iter()
            .map(|t| (t.name.as_str(), t.logins.join(" ")))
            .collect();
        assert_eq!(
            read,
            [
                ("team-a", "login-1 login-2".to_owned()),
                ("team-b", "login-2".to_owned())
            ]
        );
        assert_eq!(check("", "").unwrap().tags, []);
        for (tag, want) in [
            (
                "team-a = [\"login-9\"]",
                "tags.\"team-a\": `login-9` is no `[[logins]]` name (line 14)",
            ),
            (
                "team-a = []",
                "tags.\"team-a\": must have 1 to 32 names, found 0 (line 14)",
            ),
            (
                "team-a = [\"login-1\", \"login-1\"]",
                "tags.\"team-a\": duplicate name `login-1` (line 14)",
            ),
            (
                "Team-A = [\"login-1\"]",
                "tags.\"Team-A\": must match ^[a-z][a-z0-9_-]{0,63}$ (line 14)",
            ),
            (
                "team-a = \"login-1\"",
                "tags.\"team-a\": expected an array of strings, found string (line 14)",
            ),
        ] {
            let err = check("", &format!("[tags]\n{tag}\n")).unwrap_err();
            assert_eq!(err, format!("gw.toml: {want}"), "{tag}");
        }
    }

    #[test]
    fn route_logins_are_read_on_ladder_pin_and_chain_routes_and_must_name_distinct_logins() {
        let routes = "logins = [\"login-1\"]\n\
                      [[routes]]\nalias = \"pin\"\nrole = \"r\"\nvendor = \"v\"\nmodel = \"m\"\n\
                      logins = [\"login-1\"]\n\
                      [[routes]]\nalias = \"walk\"\nrole = \"r\"\nlogins = [\"login-1\"]\n\
                      chain = [{ vendor = \"v\", model = \"m\" }]\n\
                      [[routes]]\nalias = \"open\"\nrole = \"r\"\ndifficulty = 2\n";
        let c = check("", routes).unwrap();
        let read: Vec<_> = c.routes.iter().map(|r| r.logins.as_deref()).collect();
        let listed = ["login-1".to_owned()];
        let one = Some(&listed[..]);
        assert_eq!(read, [one, one, one, None]);
        for (keys, want) in [
            (
                "logins = [\"login-1\", \"login-1\"]\n",
                "routes[0].logins: duplicate name `login-1` (line 13)",
            ),
            (
                "logins = [\"login-9\"]\n",
                "routes[0].logins: `login-9` is no `[[logins]]` name (line 13)",
            ),
            (
                "logins = []\n",
                "routes[0].logins: must have 1 to 32 names, found 0 (line 13)",
            ),
            (
                "logins = \"login-1\"\n",
                "routes[0].logins: expected an array of strings, found string (line 13)",
            ),
        ] {
            let err = check("", keys).unwrap_err();
            assert_eq!(err, format!("gw.toml: {want}"), "{keys}");
        }
    }

    #[test]
    fn front_models_map_client_model_names_to_route_aliases() {
        let c = check(
            "",
            "[fronts]\nmodels = { \"model-2025-01-01\" = \"chat\" }\n\
             [fronts.messages]\nvendor = \"vendor-a\"\n\
             [fronts.openai]\nvendor = \"vendor-b\"\nmax_tokens = 4096\n",
        )
        .unwrap();
        let alias = |model: &str| c.route_of_model(model).map(|r| r.alias.as_str());
        assert_eq!(alias("model-2025-01-01"), Some("chat"));
        assert_eq!(alias("chat"), Some("chat"), "an alias names itself");
        assert_eq!(alias("model-unknown"), None);
        let fronts = c.fronts.clone().unwrap();
        assert_eq!(fronts.messages.unwrap().vendor, "vendor-a");
        let openai = fronts.openai.unwrap();
        assert_eq!(
            (openai.vendor.as_str(), openai.max_tokens),
            ("vendor-b", 4096)
        );
        assert_eq!(
            check("", "").unwrap().route_of_model("chat").unwrap().alias,
            "chat"
        );
        let only_openai = "[fronts.openai]\nvendor = \"v\"\nmax_tokens = 1\n";
        assert_eq!(
            check("", only_openai).unwrap().fronts.unwrap().messages,
            None
        );

        let messages = "[fronts.messages]\nvendor = \"v\"\n";
        let cases = [
            ("[fronts]\nmodels = {}\n".into(), "fronts: serves no front"),
            (
                "[fronts.messages]\nmodels = {}\n".into(),
                "fronts.messages.models: unknown field",
            ),
            (
                "[fronts.messages]\n".into(),
                "fronts.messages.vendor: is missing",
            ),
            (
                "[fronts.openai]\nvendor = \"v\"\n".into(),
                "fronts.openai.max_tokens: is missing",
            ),
            (
                "[fronts.openai]\nvendor = \"v\"\nmax_tokens = 0\n".into(),
                "fronts.openai.max_tokens: must be at least 1",
            ),
            (
                "[fronts.openai]\nvendor = \"v\"\nmax_tokens = -1\n".into(),
                "fronts.openai.max_tokens: is out of range",
            ),
            (
                "[fronts.openai]\nvendor = \"\"\nmax_tokens = 1\n".into(),
                "fronts.openai.vendor: is empty",
            ),
            (
                format!("[fronts]\nmodels = {{ m = \"nope\" }}\n{messages}"),
                "fronts.models.\"m\": unknown route alias `nope`",
            ),
            (
                format!("[fronts]\nmodels = {{ chat = \"chat\" }}\n{messages}"),
                "fronts.models.\"chat\": is a route alias",
            ),
            (
                format!("[fronts]\nmodels = {{ m = 1 }}\n{messages}"),
                "fronts.models.\"m\": expected a string, found integer (line 14)",
            ),
            (
                format!("[fronts]\nmodels = [\"m\"]\n{messages}"),
                "fronts.models: expected a table, found array",
            ),
            (
                "[fronts.messages]\nvendor = \" \"\n".into(),
                "fronts.messages.vendor: is empty",
            ),
        ];
        for (extra, want) in cases {
            let err = check("", &extra).unwrap_err();
            assert!(err.contains(want), "{extra}: {err}");
        }
    }

    #[test]
    fn a_loopback_listener_needs_the_client_token_hash() {
        let hash = "ab".repeat(32);
        let front =
            |keys: &str| format!("[fronts]\n{keys}\n[fronts.messages]\nvendor = \"vendor-a\"\n");
        let listen = |addr: &str| format!("listen = \"{addr}\"\ntoken_sha256 = \"{hash}\"");
        let f = check(
            "",
            &front(&format!(
                "{}\nping_interval_s = 30",
                listen("127.0.0.1:8080")
            )),
        )
        .unwrap()
        .fronts
        .unwrap();
        assert_eq!(f.listen, Some(SocketAddr::from(([127, 0, 0, 1], 8080))));
        assert_eq!(f.token_sha256, Some(BearerHash([0xab; 32])));
        assert_eq!(f.ping_interval_s, 30);
        let f = check("", &front(&listen("[::1]:8080")))
            .unwrap()
            .fronts
            .unwrap();
        assert_eq!(f.listen.map(|a| a.ip().is_loopback()), Some(true));
        assert_eq!(f.ping_interval_s, 10, "the default");
        let without = check("", &front("")).unwrap().fronts.unwrap();
        assert_eq!((without.listen, without.token_sha256), (None, None));

        let cases = [
            (
                listen("0.0.0.0:8080"),
                "fronts.listen: must be a loopback address (line 14)",
            ),
            (
                listen("192.0.2.1:8080"),
                "fronts.listen: must be a loopback address",
            ),
            (
                listen("localhost:8080"),
                "fronts.listen: expected `127.0.0.1:<port>` or `[::1]:<port>`",
            ),
            (
                listen("127.0.0.1:0"),
                "fronts.listen: needs a port other than 0",
            ),
            (
                "listen = \"127.0.0.1:8080\"".into(),
                "fronts.token_sha256: is missing; `listen` needs the client token's hash (line 14)",
            ),
            (
                listen("127.0.0.1:8080").replace(&hash, "qb-plaintext-token"),
                "fronts.token_sha256: expected the token's SHA-256 as 64 hex characters (line 15)",
            ),
            (
                format!("token_sha256 = \"{hash}\""),
                "fronts.token_sha256: belongs to a `listen` address",
            ),
            (
                "ping_interval_s = 31".into(),
                "fronts.ping_interval_s: must be 1 to 30 (line 14)",
            ),
            (
                "ping_interval_s = 0".into(),
                "fronts.ping_interval_s: must be 1 to 30",
            ),
        ];
        for (keys, want) in cases {
            let err = check("", &front(&keys)).unwrap_err();
            assert!(err.contains(want), "{keys}: {err}");
            assert!(!err.contains("qb-plaintext-token"), "{err}");
        }
    }

    #[test]
    fn named_front_clients_carry_a_name_a_hash_and_optional_routes() {
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let front = |keys: &str, clients: &str| {
            format!("[fronts]\n{keys}\n[fronts.messages]\nvendor = \"vendor-a\"\n{clients}")
        };
        let listen = "listen = \"127.0.0.1:8080\"";
        let client = |name: &str, hash: &str, rest: &str| {
            format!("[[fronts.clients]]\nname = \"{name}\"\ntoken_sha256 = \"{hash}\"\n{rest}")
        };
        let two = format!(
            "{}{}",
            client("client-a", &a, "routes = [\"chat\"]\n"),
            client("client-b", &b, "")
        );
        let f = check("", &front(listen, &two)).unwrap().fronts.unwrap();
        assert_eq!(
            f.token_sha256, None,
            "named clients stand in for the unnamed token"
        );
        assert_eq!(
            f.clients,
            [
                FrontClient {
                    name: "client-a".into(),
                    token: ClientToken::Sha256(BearerHash([0xab; 32])),
                    routes: Some(vec!["chat".into()]),
                },
                FrontClient {
                    name: "client-b".into(),
                    token: ClientToken::Sha256(BearerHash([0xcd; 32])),
                    routes: None,
                },
            ]
        );
        assert_eq!(
            (f.rotate_grace_s, f.grace_file),
            (ROTATE_GRACE_S, None),
            "the defaults"
        );
        let legacy = format!("{listen}\ntoken_sha256 = \"{}\"", "ef".repeat(32));
        let both = check("", &front(&legacy, &two)).unwrap().fronts.unwrap();
        assert_eq!(
            (both.token_sha256, both.clients.len()),
            (Some(BearerHash([0xef; 32])), 2)
        );
        let grace = "rotate_grace_s = 0\ngrace_file = \"/var/lib/qb-gateway/grace.json\"";
        let filed = "[[fronts.clients]]\nname = \"client-c\"\n\
                     token_file = \"/var/lib/qb-gateway/tokens/client-c\"\n";
        let f = check("", &front(&format!("{listen}\n{grace}"), filed))
            .unwrap()
            .fronts
            .unwrap();
        assert_eq!(
            f.clients[0].token,
            ClientToken::File("/var/lib/qb-gateway/tokens/client-c".into())
        );
        assert_eq!(
            (f.rotate_grace_s, f.grace_file),
            (0, Some("/var/lib/qb-gateway/grace.json".into()))
        );
    }

    #[test]
    fn a_named_front_client_error_names_its_field() {
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        let front = |keys: &str, clients: &str| {
            format!("[fronts]\n{keys}\n[fronts.messages]\nvendor = \"vendor-a\"\n{clients}")
        };
        let listen = "listen = \"127.0.0.1:8080\"";
        let client = |name: &str, hash: &str, rest: &str| {
            format!("[[fronts.clients]]\nname = \"{name}\"\ntoken_sha256 = \"{hash}\"\n{rest}")
        };
        let one = |rest: &str| client("client-a", &a, rest);
        let uid_client = "[[clients]]\nname = \"client-a\"\nuid = 1001\n";
        let cases = [
            (
                front(listen, &one("role = \"r\"\n")),
                "fronts.clients[0].role: unknown field, expected one of name, token_sha256, \
                 token_file, routes",
            ),
            (
                front(listen, "[[fronts.clients]]\nname = \"client-a\"\n"),
                "fronts.clients[0].token_sha256: is missing; a named client needs it or \
                 `token_file`",
            ),
            (
                front(
                    listen,
                    &format!("[[fronts.clients]]\ntoken_sha256 = \"{a}\"\n"),
                ),
                "fronts.clients[0].name: is missing",
            ),
            (
                front(listen, &client("", &a, "")),
                "fronts.clients[0].name: is empty",
            ),
            (
                front(
                    listen,
                    &format!("{}{}", one(""), client("client-a", &b, "")),
                ),
                "fronts.clients[1].name: duplicate name `client-a`",
            ),
            (
                format!("{uid_client}{}", front(listen, &one(""))),
                "fronts.clients[0].name: `client-a` is a `[[clients]]` name",
            ),
            (
                front(listen, &client("client-token", &a, "")),
                "fronts.clients[0].name: `client-token` is the caller name of `fronts.token_sha256`",
            ),
            (
                front(listen, &client("client-a", "qb-plaintext-token", "")),
                "fronts.clients[0].token_sha256: expected the token's SHA-256 as 64 hex characters",
            ),
            (
                front(
                    listen,
                    &format!("{}{}", one(""), client("client-b", &a, "")),
                ),
                "fronts.clients[1].token_sha256: is the hash of `fronts.clients[0]` too",
            ),
            (
                front(&format!("{listen}\ntoken_sha256 = \"{a}\""), &one("")),
                "fronts.clients[0].token_sha256: is the hash of `fronts.token_sha256` too",
            ),
            (
                front(listen, &one("routes = [\"chat\", \"nope\"]\n")),
                "fronts.clients[0].routes: unknown route alias `nope`",
            ),
            (
                front(listen, &one("routes = []\n")),
                "fronts.clients[0].routes: is empty; leave it out to allow every route",
            ),
            (
                front(listen, &one("routes = \"chat\"\n")),
                "fronts.clients[0].routes: expected an array of strings, found string",
            ),
            (
                front("", &one("")),
                "fronts.clients: belongs to a `listen` address",
            ),
        ];
        for (text, want) in cases {
            let err = check("", &text).unwrap_err();
            assert!(err.contains(want), "{text}: {err}");
            assert!(
                !err.contains("qb-plaintext-token") && !err.contains(&a),
                "{err}"
            );
        }
    }

    #[test]
    fn a_token_file_client_needs_an_absolute_path_a_grace_file_and_no_hash() {
        let a = "ab".repeat(32);
        let front = |keys: &str, client: &str| {
            format!(
                "[fronts]\nlisten = \"127.0.0.1:8080\"\n{keys}\n\
                 [fronts.messages]\nvendor = \"vendor-a\"\n\
                 [[fronts.clients]]\nname = \"client-a\"\n{client}"
            )
        };
        let hash = format!("token_sha256 = \"{a}\"\n");
        let file = |path: &str| format!("token_file = \"{path}\"\n");
        let cases = [
            (
                front("", &format!("{hash}{}", file("/srv/tokens/client-a"))),
                "fronts.clients[0].token_file: `token_sha256` and `token_file` exclude each other",
            ),
            (
                front("", &file("tokens/client-a")),
                "fronts.clients[0].token_file: must be an absolute path",
            ),
            (
                front("", &file("/srv/tokens/client-a")),
                "fronts.clients[0].token_file: needs `fronts.grace_file` for the previous token's \
                 hash",
            ),
            (
                front("grace_file = \"grace.json\"", &hash),
                "fronts.grace_file: must be an absolute path",
            ),
            (
                front("rotate_grace_s = 604801", &hash),
                "fronts.rotate_grace_s: must be 0 to 604800",
            ),
            (
                front("rotate_grace_s = -1", &hash),
                "fronts.rotate_grace_s: is out of range",
            ),
        ];
        for (text, want) in cases {
            let err = check("", &text).unwrap_err();
            assert!(err.contains(want), "{text}: {err}");
        }
    }

    #[test]
    fn caller_names_fit_on_behalf_of_and_front_clients_are_named_apart_from_uids() {
        let a = "ab".repeat(32);
        let listen = "[fronts]\nlisten = \"127.0.0.1:8080\"\n";
        let messages = "[fronts.messages]\nvendor = \"vendor-a\"\n";
        let named = |name: &str| {
            format!(
                "{listen}{messages}[[fronts.clients]]\nname = \"{name}\"\ntoken_sha256 = \"{a}\"\n"
            )
        };
        let long = "c".repeat(129);
        assert!(check("", &named(&"c".repeat(128))).is_ok());
        assert!(check("", &named("uid:")).is_ok());
        assert!(check("", &named("Client_a.1-b:c")).is_ok());
        let cases = [
            (
                format!("{listen}clients = []\n{messages}"),
                "fronts.clients: is empty; name a client or leave it out (line 15)",
            ),
            (
                named("uid:1001"),
                "fronts.clients[0].name: `uid:<n>` is the caller name of a unix socket peer",
            ),
            (
                named(&long),
                "fronts.clients[0].name: is longer than 128 bytes",
            ),
            (
                format!("[[clients]]\nname = \"{long}\"\nuid = 1001\n"),
                "clients[0].name: is longer than 128 bytes",
            ),
            (
                "[[clients]]\nname = \"uid:1001\"\nuid = 1001\n".into(),
                "clients[0].name: `uid:<n>` is the caller name of a unix socket peer",
            ),
            (
                named("client a"),
                "fronts.clients[0].name: may hold only ASCII letters, digits, `.`, `-`, `_` and `:`",
            ),
            (
                named("client/a"),
                "fronts.clients[0].name: may hold only ASCII letters, digits, `.`, `-`, `_` and `:`",
            ),
            (
                named(".."),
                "fronts.clients[0].name: is a dot segment of a URL path",
            ),
            (
                "[[clients]]\nname = \"caf\u{e9}\"\nuid = 1001\n".into(),
                "clients[0].name: may hold only ASCII letters, digits, `.`, `-`, `_` and `:`",
            ),
            (
                "[[clients]]\nname = \"a?b\"\nuid = 1001\n".into(),
                "clients[0].name: may hold only ASCII letters, digits, `.`, `-`, `_` and `:`",
            ),
        ];
        for (text, want) in cases {
            let err = check("", &text).unwrap_err();
            assert!(err.contains(want), "{text}: {err}");
        }
    }

    #[test]
    fn openai_models_turn_reasoning_off_per_model_id() {
        let c = check(
            "",
            "[openai_models.\"model-plain\"]\nreasoning = false\n\
             [openai_models.\"model-r\"]\nreasoning = true\n",
        )
        .unwrap();
        assert!(!c.reasoning("model-plain"));
        assert!(c.reasoning("model-r"));
        assert!(
            c.reasoning("model-other"),
            "a model without an entry reasons"
        );
        assert!(check("", "").unwrap().reasoning("model-plain"));

        let cases = [
            (
                "[openai_models.\"m\"]\nreasonin = false\n",
                "openai_models.\"m\".reasonin: unknown field, expected one of reasoning (line 14)",
            ),
            (
                "[openai_models.\"m\"]\nreasoning = \"no\"\n",
                "openai_models.\"m\".reasoning: expected a boolean, found string (line 14)",
            ),
            (
                "[openai_models.\"m\"]\n",
                "openai_models.\"m\".reasoning: is missing",
            ),
            (
                "[openai_models]\nm = false\n",
                "openai_models.\"m\": expected a table, found boolean (line 14)",
            ),
            (
                "[openai_models.\"\"]\nreasoning = false\n",
                "openai_models: an empty model id",
            ),
        ];
        for (extra, want) in cases {
            let err = check("", extra).unwrap_err();
            assert!(err.contains(want), "{extra}: {err}");
        }
    }

    #[test]
    fn a_key_login_may_carry_a_spend_cap_counted_in_the_spend_file() {
        let capped = |cap: &str| {
            format!(
                "[[logins]]\nname = \"login-2\"\nkind = \"api_key\"\napi = \"openai\"\nspend_cap = {cap}\ncredentials = \"/c.json\"\n"
            )
        };
        let file = "spend_file = \"/var/lib/qb-gateway/spend.json\"";
        let c = check(file, &capped("25")).unwrap();
        assert_eq!(c.login("login-2").unwrap().spend_cap, Some(25.0));
        assert_eq!(c.login("login-1").unwrap().spend_cap, None);
        assert_eq!(
            c.spend_file.as_deref(),
            Some(Path::new("/var/lib/qb-gateway/spend.json"))
        );
        let c = check(file, &capped("0.5")).unwrap();
        assert_eq!(c.login("login-2").unwrap().spend_cap, Some(0.5));
        assert_eq!(check("", "").unwrap().spend_file, None);

        let oauth = "[[logins]]\nname = \"login-2\"\nkind = \"oauth_anthropic\"\nspend_cap = 5\ncredentials = \"/c.json\"\n";
        let cases = [
            (
                file,
                capped("0"),
                "logins[1].spend_cap: must be more than 0 (line 17)",
            ),
            (
                file,
                capped("-1.5"),
                "logins[1].spend_cap: must be a finite amount of at least 0 (line 17)",
            ),
            (
                file,
                capped("nan"),
                "logins[1].spend_cap: must be a finite amount of at least 0 (line 17)",
            ),
            (
                file,
                capped("\"25\""),
                "logins[1].spend_cap: expected a number, found string (line 17)",
            ),
            (
                "",
                capped("25"),
                "logins[1].spend_cap: needs a top-level `spend_file` to count in (line 17)",
            ),
            (
                file,
                oauth.to_owned(),
                "logins[1].spend_cap: belongs to an `api_key` login (line 16)",
            ),
            (
                "spend_file = \"spend.json\"",
                capped("25"),
                "spend_file: must be an absolute path (line 1)",
            ),
        ];
        for (top, extra, want) in cases {
            let err = check(top, &extra).unwrap_err();
            assert!(err.contains(want), "{top}{extra}: {err}");
        }
    }

    #[test]
    fn the_usage_table_takes_a_file_bounded_rotation_and_retention() {
        let table = "[usage]\nfile = \"/var/lib/qb-gateway/usage.jsonl\"\nkeep_days = 90\n";
        let c = check("", table).unwrap();
        assert_eq!(
            c.usage,
            Some(UsageLedger {
                file: "/var/lib/qb-gateway/usage.jsonl".into(),
                rotate_bytes: USAGE_ROTATE_BYTES,
                keep_days: 90,
            })
        );
        assert_eq!(check("", "").unwrap().usage, None);
        let with = |extra: &str| check("", &format!("{table}{extra}")).map(|c| c.usage.unwrap());
        assert_eq!(with("rotate_bytes = 1024\n").unwrap().rotate_bytes, 1024);
        for (bad, says) in [
            (
                "rotate_bytes = 1023\n",
                "usage.rotate_bytes: must be 1024 to 1073741824",
            ),
            (
                "rotate_bytes = 1073741825\n",
                "usage.rotate_bytes: must be 1024 to 1073741824",
            ),
            ("rotate_bytes = -1\n", "usage.rotate_bytes: is out of range"),
            ("stamp = 1\n", "usage.stamp: unknown field"),
        ] {
            let err = with(bad).unwrap_err();
            assert!(err.contains(says), "{bad}: {err}");
        }
        for (bad, says) in [
            ("keep_days = 0", "usage.keep_days: must be 1 to 3660"),
            ("keep_days = 3661", "usage.keep_days: must be 1 to 3660"),
            ("", "usage.keep_days: is missing"),
        ] {
            let text = format!("[usage]\nfile = \"/var/lib/qb-gateway/usage.jsonl\"\n{bad}\n");
            let err = check("", &text).unwrap_err();
            assert!(err.contains(says), "{bad}: {err}");
        }
        let err = check("", "[usage]\nfile = \"usage.jsonl\"\nkeep_days = 1\n").unwrap_err();
        assert!(
            err.contains("usage.file: must be an absolute path"),
            "{err}"
        );
    }

    #[test]
    fn the_batches_table_takes_an_absolute_file() {
        let table = "[batches]\nfile = \"/var/lib/qb-gateway/batches.json\"\n";
        let c = check("", table).unwrap();
        let file = c.batches.map(|b| b.file);
        assert_eq!(
            file.as_deref(),
            Some(Path::new("/var/lib/qb-gateway/batches.json"))
        );
        assert_eq!(check("", "").unwrap().batches, None);
        for (bad, says) in [
            (
                "[batches]\nfile = \"batches.json\"\n",
                "batches.file: must be an absolute path",
            ),
            ("[batches]\n", "batches.file: is missing"),
            (
                "[batches]\nfile = \"/b.json\"\nkeep_days = 1\n",
                "batches.keep_days: unknown field",
            ),
        ] {
            let err = check("", bad).unwrap_err();
            assert!(err.contains(says), "{bad}: {err}");
        }
    }

    #[test]
    fn the_families_table_takes_an_absolute_file_and_a_refresh_period() {
        let families = |keys: &str| {
            let table =
                format!("[families]\nfile = \"/var/lib/qb-gateway/families.json\"\n{keys}\n");
            check("", &table).map(|c| c.families.map(|f| (f.file, f.refresh_s)))
        };
        let file = PathBuf::from("/var/lib/qb-gateway/families.json");
        assert_eq!(families("").unwrap(), Some((file.clone(), 21_600)));
        assert_eq!(families("refresh_s = 300").unwrap(), Some((file, 300)));
        assert_eq!(check("", "").unwrap().families, None);
        for keys in ["refresh_s = 299", "refresh_s = 604801"] {
            let err = families(keys).unwrap_err();
            let says = "families.refresh_s: must be 300 to 604800";
            assert!(err.contains(says), "{keys}: {err}");
        }
        for (table, says) in [
            ("[families]\nrefresh_s = 300\n", "families.file: is missing"),
            (
                "[families]\nfile = \"f.json\"\n",
                "families.file: must be an absolute path",
            ),
        ] {
            let err = check("", table).unwrap_err();
            assert!(err.contains(says), "{table}: {err}");
        }
    }

    #[test]
    fn the_audit_file_is_an_optional_absolute_path() {
        let c = check("audit_file = \"/var/lib/qb-gateway/audit.jsonl\"", "").unwrap();
        assert_eq!(
            c.audit_file.as_deref(),
            Some(Path::new("/var/lib/qb-gateway/audit.jsonl"))
        );
        assert_eq!(check("", "").unwrap().audit_file, None);
        let err = check("audit_file = \"audit.jsonl\"", "").unwrap_err();
        assert!(
            err.contains("audit_file: must be an absolute path (line 1)"),
            "{err}"
        );
    }

    #[test]
    fn prices_give_usd_per_million_tokens_per_model_id() {
        let c = check(
            "",
            "[prices.\"model-a\"]\ninput = 3\noutput = 15.0\ncache_read = 0.3\ncache_write = 3.75\n",
        )
        .unwrap();
        let p = c.price("model-a").unwrap();
        assert_eq!(
            (p.input, p.output, p.cache_read, p.cache_write),
            (3.0, 15.0, 0.3, 3.75)
        );
        assert_eq!(c.price("model-b"), None);

        let rates = "input = 1\noutput = 2\ncache_read = 0\ncache_write = 0\n";
        let cases = [
            (
                "[prices.\"m\"]\ninput = 1\noutput = 2\ncache_read = 0\n".to_owned(),
                "prices.\"m\".cache_write: is missing",
            ),
            (
                format!("[prices.\"m\"]\n{rates}cache = 1\n"),
                "prices.\"m\".cache: unknown field, expected one of input, output, cache_read, cache_write (line 18)",
            ),
            (
                "[prices.\"m\"]\ninput = -1\noutput = 2\ncache_read = 0\ncache_write = 0\n"
                    .to_owned(),
                "prices.\"m\".input: is out of range (line 14)",
            ),
            (
                "[prices.\"m\"]\ninput = 1\noutput = inf\ncache_read = 0\ncache_write = 0\n"
                    .to_owned(),
                "prices.\"m\".output: must be a finite amount of at least 0 (line 15)",
            ),
            (
                "[prices.\"m\"]\ninput = true\noutput = 2\ncache_read = 0\ncache_write = 0\n"
                    .to_owned(),
                "prices.\"m\".input: expected a number, found boolean (line 14)",
            ),
            (
                "[prices]\nm = 1\n".to_owned(),
                "prices.\"m\": expected a table, found integer (line 14)",
            ),
            (
                format!("[prices.\"\"]\n{rates}"),
                "prices: an empty model id",
            ),
        ];
        for (extra, want) in cases {
            let err = check("", &extra).unwrap_err();
            assert!(err.contains(want), "{extra}: {err}");
        }
    }

    #[test]
    fn a_token_url_follows_the_url_rules_on_oauth_logins_only() {
        let login = |kind: &str, url: &str| {
            format!(
                "[[logins]]\nname = \"login-2\"\n{kind}\ntoken_url = \"{url}\"\ncredentials = \"/c.json\"\n"
            )
        };
        let oauth = "kind = \"oauth_anthropic\"";
        let chatgpt = "kind = \"chatgpt_oauth\"";
        for kind in [oauth, chatgpt] {
            let c = check("", &login(kind, "http://127.0.0.1:443/v1/oauth/token/")).unwrap();
            assert_eq!(
                c.login("login-2").unwrap().token_url.as_deref(),
                Some("http://127.0.0.1:443/v1/oauth/token")
            );
            assert_eq!(c.login("login-1").unwrap().token_url, None);
        }
        let cases = [
            (
                login(oauth, "https://example.com:8443/t"),
                "logins[1].token_url: an `https` URL uses port 443",
            ),
            (
                login(chatgpt, "http://example.com/t"),
                "logins[1].token_url: plain `http` is accepted only for a loopback host",
            ),
            (
                login(
                    "kind = \"api_key\"\napi = \"anthropic\"",
                    "https://example.com/t",
                ),
                "logins[1].token_url: belongs to an `oauth_anthropic` or `chatgpt_oauth` login (line 17)",
            ),
        ];
        for (extra, want) in cases {
            let err = check("", &extra).unwrap_err();
            assert!(err.contains(want), "{extra}: {err}");
        }
    }
}
