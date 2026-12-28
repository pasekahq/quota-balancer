//! Upstream direction, request side: a canonical [`TurnRequest`] becomes a Responses
//! [`CreateResponse`] body and a set of request headers for one of two [`AuthMode`]s.
//!
//! The Responses API serves both an API key (`api_key`) and a ChatGPT subscription login
//! (`chatgpt_oauth`, the endpoint the Codex CLI uses); the body is the same apart from
//! `max_output_tokens`, which the subscription endpoint refuses.

use std::borrow::Cow;
use std::fmt;

use qb_proto::{Block, Effort, MediaType, NativeApi, Role, Tool, TurnRequest};
use serde_json::Value;

use crate::wire::{
    Content, CreateResponse, Item, Part, ReasoningConfig, ResponseTool, SummaryPart, Url,
};

/// Every vendor-identity value the adapter sends, in one place.
pub mod identity {
    /// Responses endpoint of an API key.
    pub const API_KEY_URL: &str = "https://api.openai.com/v1/responses";
    /// Base URL of an API key, below which `/models` lists its models.
    pub const API_KEY_BASE_URL: &str = "https://api.openai.com/v1";
    /// Responses endpoint of a ChatGPT subscription login.
    pub const CHATGPT_URL: &str = "https://chatgpt.com/backend-api/codex/responses";
    /// Base URL of a ChatGPT subscription login, below which `/models` lists its models.
    pub const CHATGPT_BASE_URL: &str = "https://chatgpt.com/backend-api/codex";
    /// Query of the subscription mode's models list, which the endpoint requires. It leaves out
    /// each model whose `minimal_client_version` is above this one, so it names no real version
    /// of the CLI: whether the gateway can speak to a model is what its trial request tells.
    pub const MODELS_QUERY: &str = "?client_version=99.99.99";
    /// `openai-beta` of the subscription mode.
    pub const OPENAI_BETA: &str = "responses=experimental";
    /// `originator` of the subscription mode: the Codex CLI's.
    pub const ORIGINATOR: &str = "codex_cli_rs";
    /// `user-agent` of the subscription mode: the Codex CLI's.
    pub const CHATGPT_USER_AGENT: &str = "codex_cli_rs/0.63.0";
    /// OAuth token endpoint of a ChatGPT subscription login's refreshes.
    pub const OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
    /// The Codex CLI's public OAuth client id, sent with every token refresh.
    pub const OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
    /// The OAuth authorize page of a ChatGPT sign-in.
    pub const OAUTH_AUTHORIZE_URL: &str = "https://auth.openai.com/oauth/authorize";
    /// Redirect URI of a sign-in: the Codex CLI's local callback, which a host without a browser
    /// does not serve; the operator pastes the address the browser fails to load.
    pub const OAUTH_REDIRECT_URI: &str = "http://localhost:1455/auth/callback";
    /// Scopes a sign-in asks for.
    pub const OAUTH_SCOPES: &str = "openid profile email offline_access";
    /// Further authorize parameters of the Codex CLI's sign-in; the first puts the ChatGPT
    /// account claims into the `id_token`.
    pub const OAUTH_AUTHORIZE_EXTRA: [(&str, &str); 3] = [
        ("id_token_add_organizations", "true"),
        ("codex_cli_simplified_flow", "true"),
        ("originator", ORIGINATOR),
    ];
    /// Header that names the ChatGPT account of the subscription mode.
    pub const ACCOUNT_HEADER: &str = "chatgpt-account-id";
    /// Header that carries the session of the subscription mode.
    pub const SESSION_HEADER: &str = "session_id";
    /// `user-agent` of the API key mode.
    pub const API_KEY_USER_AGENT: &str = "qb-gateway";
    /// `include` value that returns reasoning as encrypted content, which `store: false` needs to
    /// pass reasoning on to the next turn.
    pub const INCLUDE_REASONING: &str = "reasoning.encrypted_content";
    /// Header that names the calling application's URL to a Chat Completions vendor (OpenRouter's
    /// `HTTP-Referer`).
    pub const REFERER_HEADER: &str = "http-referer";
    /// Header that names the calling application to a Chat Completions vendor (OpenRouter's
    /// `X-Title`).
    pub const TITLE_HEADER: &str = "x-title";
}

/// How the gateway authenticates to the vendor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// An API key as `Authorization: Bearer`.
    ApiKey,
    /// A ChatGPT subscription OAuth access token as `Authorization: Bearer`, the account id in
    /// [`identity::ACCOUNT_HEADER`], and the Codex CLI's identity headers.
    ChatgptOauth,
}

impl AuthMode {
    /// The endpoint of this mode.
    pub fn url(self) -> &'static str {
        match self {
            Self::ApiKey => identity::API_KEY_URL,
            Self::ChatgptOauth => identity::CHATGPT_URL,
        }
    }

    /// The header that carries the secret and the prefix of its value; the caller appends the
    /// secret, so this crate never holds it.
    pub fn secret_header(self) -> (&'static str, &'static str) {
        ("authorization", "Bearer ")
    }

    /// The header that carries the account id, which the caller reads from the credential file;
    /// `None` when the mode has none.
    pub fn account_header(self) -> Option<&'static str> {
        match self {
            Self::ApiKey => None,
            Self::ChatgptOauth => Some(identity::ACCOUNT_HEADER),
        }
    }

    /// Every request header except the secret and the account id, lowercase names. The
    /// subscription mode sends `session` (the turn's `session_key`) as its session header when
    /// it is visible ASCII.
    pub fn headers(self, session: Option<&str>) -> Vec<(&'static str, String)> {
        let mut out = vec![
            ("content-type", "application/json".to_owned()),
            ("accept", "text/event-stream".to_owned()),
        ];
        match self {
            Self::ApiKey => out.push(("user-agent", identity::API_KEY_USER_AGENT.to_owned())),
            Self::ChatgptOauth => {
                out.push(("openai-beta", identity::OPENAI_BETA.to_owned()));
                out.push(("originator", identity::ORIGINATOR.to_owned()));
                out.push(("user-agent", identity::CHATGPT_USER_AGENT.to_owned()));
                if let Some(s) =
                    session.filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
                {
                    out.push((identity::SESSION_HEADER, s.to_owned()));
                }
            }
        }
        out
    }
}

/// What the core knows about an attempt beyond the request.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// Vendor name of the picked route; `thinking` blocks of other vendors are dropped.
    pub vendor: &'a str,
    /// Model id to request.
    pub model: &'a str,
    /// Effort of the ladder candidate (`none` … `xhigh`, or `max`); the request's effort wins.
    pub effort: Option<&'a str>,
    /// Authentication mode of the login.
    pub auth: AuthMode,
    /// The model reasons: send `reasoning` and ask for its encrypted content; off for models
    /// that refuse the parameter.
    pub reasoning: bool,
}

/// Why a request cannot be sent; the core reports it as `bad_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// An image given by `path`: the gateway reads no file a client names.
    ImagePath(String),
    /// A tool of another vendor API that this vendor cannot offer and the client cannot do
    /// without.
    Tool(String),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImagePath(path) => write!(f, "image `{path}` is a path; send it as base64"),
            Self::Tool(name) => write!(
                f,
                "tool `{name}` is a tool of another vendor API that this vendor cannot run"
            ),
        }
    }
}

impl std::error::Error for BuildError {}

/// The one argument a canonical call of a `custom` tool carries: the tool's free-text input.
pub const CUSTOM_INPUT: &str = "input";

/// Separator of a call's namespace and name in a canonical tool name, `namespace/name`: a tool
/// that a client-run tool search loaded inside a namespace is called by both, and `/` occurs
/// in neither.
pub const NAMESPACE_SEP: char = '/';

/// The canonical name of a call of `name` in `namespace`.
pub fn join_namespace(namespace: Option<String>, name: String) -> String {
    match namespace.filter(|n| !n.is_empty()) {
        Some(ns) => format!("{ns}{NAMESPACE_SEP}{name}"),
        None => name,
    }
}

/// The namespace and name of a canonical tool name; see [`join_namespace`].
pub fn split_namespace(name: &str) -> (Option<String>, String) {
    match name.split_once(NAMESPACE_SEP) {
        Some((ns, n)) if !ns.is_empty() && !n.is_empty() => (Some(ns.to_owned()), n.to_owned()),
        _ => (None, name.to_owned()),
    }
}

/// The canonical name of a `tool_search` tool, which has no name of its own.
pub const TOOL_SEARCH: &str = "tool_search";

/// The Responses `type` of a tool the client declared in this API's own form; `None` for
/// plain function tools.
pub fn native_kind(t: &Tool) -> Option<&str> {
    let n = t.native.as_ref()?;
    match n.api {
        NativeApi::OpenaiResponses => n.spec.get("type").and_then(Value::as_str),
    }
}

/// Names of the tools whose calls have an item type of their own, with their Responses type
/// `custom` or `tool_search`: those the request declares, also inside a namespace, and those a
/// client-run tool search loaded in the history.
pub fn native_tools(req: &TurnRequest) -> Vec<(String, String)> {
    let mut kinds: Vec<(String, String)> = Vec::new();
    let mut add = |name: String, kind: &str| {
        // The vendor runs a hosted tool itself, so a call by its label is of another tool.
        let declared = req.tools.iter().find(|t| t.name == name);
        let function = declared.is_some_and(|t| matches!(native_kind(t), None | Some("function")));
        if !function && !kinds.iter().any(|(n, _)| *n == name) {
            kinds.push((name, kind.to_owned()));
        }
    };
    let mut search = false;
    for tool in &req.tools {
        match (native_kind(tool), &tool.native) {
            (Some(kind @ ("custom" | "tool_search")), _) => {
                search |= kind == "tool_search";
                add(tool.name.clone(), kind);
            }
            (Some("namespace"), Some(native)) => custom_tools(&native.spec, None, &mut add),
            _ => {}
        }
    }
    let mut searches: Vec<&str> = Vec::new();
    for block in req.messages.iter().flat_map(|m| &m.content) {
        match block {
            Block::ToolUse { id, name, .. } if search && name == TOOL_SEARCH => searches.push(id),
            Block::ToolResult { id, content, .. } if searches.contains(&id.as_str()) => {
                let loaded = serde_json::from_str::<Vec<Value>>(content).unwrap_or_default();
                for tool in loaded.iter().filter_map(Value::as_object) {
                    custom_tools(tool, None, &mut add);
                }
            }
            _ => {}
        }
    }
    kinds
}

/// Hands `add` the canonical name of `tool` when it is a `custom` tool, or those of the
/// `custom` tools in it when it is a namespace.
fn custom_tools(
    tool: &qb_proto::Object,
    namespace: Option<&str>,
    add: &mut dyn FnMut(String, &str),
) {
    let Some(name) = tool.get("name").and_then(Value::as_str) else {
        return;
    };
    match tool.get("type").and_then(Value::as_str) {
        Some("custom") => add(
            join_namespace(namespace.map(str::to_owned), name.to_owned()),
            "custom",
        ),
        Some("namespace") if namespace.is_none() => {
            let inner = tool.get("tools").and_then(Value::as_array);
            for tool in inner.into_iter().flatten().filter_map(Value::as_object) {
                custom_tools(tool, Some(name), add);
            }
        }
        _ => {}
    }
}

/// Smallest `max_output_tokens` the vendor accepts.
pub const MIN_OUTPUT_TOKENS: u32 = 16;

/// Effort values the vendor accepts in `reasoning.effort`.
const EFFORTS: &[&str] = &["none", "minimal", "low", "medium", "high", "xhigh"];

/// The vendor effort of a canonical effort; `max` is the vendor's highest, `xhigh`.
pub fn effort_name(e: Effort) -> &'static str {
    match e {
        Effort::Low => "low",
        Effort::Medium => "medium",
        Effort::High => "high",
        Effort::Max => "xhigh",
    }
}

/// The wire name of a media type.
pub fn media_type_name(m: MediaType) -> &'static str {
    match m {
        MediaType::Png => "image/png",
        MediaType::Jpeg => "image/jpeg",
        MediaType::Gif => "image/gif",
        MediaType::Webp => "image/webp",
    }
}

/// A `data:` URL of base64 image bytes.
pub fn data_url(media_type: MediaType, base64: &str) -> Url<'_> {
    Url::Data {
        media_type: media_type_name(media_type),
        base64,
    }
}

/// The upstream body of `req` on `at`, always streaming and never stored.
///
/// User text and images become `message` items, assistant text an assistant `message` item,
/// tool uses `function_call` items and tool results `function_call_output` items, in order.
/// Empty text, thinking of another vendor and own thinking whose payload is not a reasoning item
/// are dropped. Item ids are never sent: with `store: false` the vendor keeps none.
///
/// # Errors
/// [`BuildError::ImagePath`] for an image given by path.
pub fn build<'a>(req: &'a TurnRequest, at: &Target<'_>) -> Result<CreateResponse<'a>, BuildError> {
    let input = input_items(req, at.vendor)?;
    let effort = req
        .effort
        .map(effort_name)
        .or_else(|| at.effort.map(|e| if e == "max" { "xhigh" } else { e }))
        .filter(|e| EFFORTS.contains(e));
    let tools: Vec<Value> = req
        .tools
        .iter()
        .map(|t| match &t.native {
            Some(n) if n.api == NativeApi::OpenaiResponses => Value::Object(n.spec.clone()),
            _ => serde_json::to_value(ResponseTool {
                kind: "function".into(),
                name: Some(t.name.clone()),
                description: Some(t.description.clone()),
                parameters: Some(t.input_schema.clone()),
                strict: Some(false),
            })
            .unwrap_or_default(),
        })
        .collect();
    let has_tools = !tools.is_empty();
    Ok(CreateResponse {
        model: at.model.into(),
        instructions: match at.auth {
            AuthMode::ChatgptOauth => Some(req.system.as_deref().unwrap_or_default().into()),
            AuthMode::ApiKey => req
                .system
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(Cow::Borrowed),
        },
        input: Some(crate::wire::Input::Items(input)),
        tools: has_tools.then_some(tools),
        tool_choice: has_tools.then(|| Value::String("auto".into())),
        parallel_tool_calls: has_tools.then_some(true),
        max_output_tokens: match at.auth {
            AuthMode::ApiKey => Some(req.max_tokens.max(MIN_OUTPUT_TOKENS)),
            AuthMode::ChatgptOauth => None,
        },
        reasoning: at.reasoning.then(|| ReasoningConfig {
            effort: effort.map(str::to_owned),
            summary: Some("auto".into()),
        }),
        include: at
            .reasoning
            .then(|| vec![identity::INCLUDE_REASONING.to_owned()]),
        store: Some(false),
        stream: Some(true),
        prompt_cache_key: req.session_key.clone(),
        ..CreateResponse::default()
    })
}

/// The input items of the conversation, in order. Calls of a `custom` or `tool_search` tool
/// (see [`native_tools`]) and their results take that tool's item types.
fn input_items<'a>(req: &'a TurnRequest, vendor: &str) -> Result<Vec<Item<'a>>, BuildError> {
    let natives = native_tools(req);
    let kind_of = |name: &str| {
        natives
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, kind)| kind.clone())
    };
    let mut call_kinds: Vec<(String, String)> = Vec::new();
    let mut input: Vec<Item<'a>> = Vec::with_capacity(req.messages.len());
    for m in &req.messages {
        let role = match m.role {
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::System => "developer",
        };
        let mut parts: Vec<Part<'a>> = Vec::new();
        for b in &m.content {
            match b {
                Block::Text { text } if text.is_empty() => {}
                Block::Text { text } => parts.push(match m.role {
                    Role::User | Role::System => text_part("input_text", text.as_str()),
                    Role::Assistant => output_text(text.as_str()),
                }),
                Block::Image {
                    media_type,
                    path,
                    base64,
                } => match (base64, path) {
                    (Some(b), _) => parts.push(Part {
                        kind: "input_image".into(),
                        image_url: Some(data_url(*media_type, b)),
                        detail: Some("auto".into()),
                        ..Part::default()
                    }),
                    (None, p) => return Err(BuildError::ImagePath(p.clone().unwrap_or_default())),
                },
                Block::ToolUse {
                    id,
                    name,
                    input: args,
                } => {
                    flush(&mut input, role, &mut parts);
                    let kind = kind_of(name);
                    input.push(call_item(kind.as_deref(), id, name, args));
                    if let Some(k) = kind {
                        call_kinds.push((id.clone(), k));
                    }
                }
                Block::ToolResult { id, content, .. } => {
                    flush(&mut input, role, &mut parts);
                    let kind = call_kinds
                        .iter()
                        .find(|(c, _)| c == id)
                        .map(|(_, k)| k.as_str());
                    input.push(result_item(kind, id, content));
                }
                Block::Thinking {
                    vendor: from,
                    opaque,
                } => {
                    if from != vendor {
                        continue;
                    }
                    if let Some(item) = reasoning_from_opaque(opaque) {
                        flush(&mut input, role, &mut parts);
                        input.push(item);
                    }
                }
            }
        }
        flush(&mut input, role, &mut parts);
    }

    Ok(input)
}

/// The input item of a tool call, by the Responses type `kind` of the tool it calls.
fn call_item(kind: Option<&str>, id: &str, name: &str, args: &qb_proto::Object) -> Item<'static> {
    let (namespace, name) = split_namespace(name);
    match kind {
        Some("custom") => Item {
            kind: Some("custom_tool_call".into()),
            call_id: Some(id.into()),
            name: Some(name),
            namespace,
            input: Some(custom_input(args)),
            ..Item::default()
        },
        Some("tool_search") => Item {
            kind: Some("tool_search_call".into()),
            status: Some("completed".into()),
            call_id: Some(id.into()),
            execution: Some("client".into()),
            arguments: Some(Value::Object(args.clone())),
            ..Item::default()
        },
        _ => Item {
            kind: Some("function_call".into()),
            call_id: Some(id.into()),
            name: Some(name),
            namespace,
            arguments: Some(Value::String(arguments_json(args))),
            ..Item::default()
        },
    }
}

/// The input item of a tool result, by the Responses type `kind` of the tool whose call it
/// answers; a `tool_search` result is the loaded tools as a JSON array.
fn result_item<'a>(kind: Option<&str>, id: &str, content: &'a str) -> Item<'a> {
    match kind {
        Some("custom") => Item {
            kind: Some("custom_tool_call_output".into()),
            call_id: Some(id.into()),
            output: Some(Content::Text(content.into())),
            ..Item::default()
        },
        Some("tool_search") => Item {
            kind: Some("tool_search_output".into()),
            status: Some("completed".into()),
            call_id: Some(id.into()),
            execution: Some("client".into()),
            tools: Some(serde_json::from_slice(content.as_bytes()).unwrap_or_default()),
            ..Item::default()
        },
        _ => Item {
            kind: Some("function_call_output".into()),
            call_id: Some(id.into()),
            output: Some(Content::Text(content.into())),
            ..Item::default()
        },
    }
}

/// The free-text input of a canonical `custom` tool call: its [`CUSTOM_INPUT`] string, else
/// all arguments as JSON.
pub fn custom_input(args: &qb_proto::Object) -> String {
    match args.get(CUSTOM_INPUT) {
        Some(Value::String(s)) if args.len() == 1 => s.clone(),
        _ => arguments_json(args),
    }
}

/// Tool arguments as JSON text.
pub(crate) fn arguments_json(args: &qb_proto::Object) -> String {
    serde_json::to_string(args).unwrap_or_default()
}

fn text_part<'a>(kind: &str, text: impl Into<Cow<'a, str>>) -> Part<'a> {
    Part {
        kind: kind.into(),
        text: Some(text.into()),
        ..Part::default()
    }
}

/// An `output_text` part with no annotations.
pub(crate) fn output_text<'a>(text: impl Into<Cow<'a, str>>) -> Part<'a> {
    Part {
        annotations: Some(Vec::new()),
        ..text_part("output_text", text)
    }
}

fn flush<'a>(input: &mut Vec<Item<'a>>, role: &str, parts: &mut Vec<Part<'a>>) {
    if parts.is_empty() {
        return;
    }
    input.push(Item {
        kind: Some("message".into()),
        role: Some(role.into()),
        content: Some(Content::Parts(std::mem::take(parts))),
        ..Item::default()
    });
}

/// The reasoning item an opaque payload of this adapter holds: `type`, `summary` and
/// `encrypted_content`, without id or status. `None` for any other payload.
pub fn reasoning_from_opaque(opaque: &str) -> Option<Item<'static>> {
    let item: Item<'_> = serde_json::from_slice(opaque.as_bytes()).ok()?;
    normal_reasoning(&item)
}

/// A reasoning item reduced to what the vendor needs back: `type`, `summary` and
/// `encrypted_content`. `None` when it is not a reasoning item or has no encrypted content.
pub fn normal_reasoning(item: &Item<'_>) -> Option<Item<'static>> {
    if item.kind.as_deref() != Some("reasoning") {
        return None;
    }
    let encrypted = item.encrypted_content.clone().filter(|e| !e.is_empty())?;
    Some(Item {
        kind: Some("reasoning".into()),
        summary: Some(
            item.summary
                .iter()
                .flatten()
                .map(|s| SummaryPart {
                    kind: "summary_text".into(),
                    text: s.text.clone(),
                })
                .collect(),
        ),
        encrypted_content: Some(encrypted),
        ..Item::default()
    })
}

/// The opaque payload of a reasoning item: its normal form as JSON; `None` when the item has no
/// encrypted content and so cannot be passed back.
pub fn reasoning_to_opaque(item: &Item<'_>) -> Option<String> {
    serde_json::to_string(&normal_reasoning(item)?).ok()
}
