//! Gateway contract fixtures: valid ones decode, validate and re-encode to the same JSON; invalid
//! ones fail to decode or to validate.

#![allow(clippy::unwrap_used)]

use qb_proto::{
    ApiFamily, AuditAction, AuditAnswer, AuditResult, BatchCounts, BatchProcessing, BatchStatus,
    BatchSubmit, Block, CacheMode, CancelAnswer, CancelRequest, ClientRotateAnswer,
    ConfigRoutePatch, ConfigRoutes, ConfigRoutesPut, ConfigRoutesWritten, Effort, Elsewhere,
    ErrorClass, GatewayError, HealthStatus, LadderAnswer, LoginKey, LoginKeyAnswer, LoginOauthCode,
    LoginOauthSigned, LoginOauthStarted, LoginStatus, MediaType, Message, NativeApi, OauthPaste,
    Object, Outcome, ReloadAnswer, Role, RolesSource, RouteInfo, RouteState, RoutesAnswer,
    SpendAnswer, SpendReset, StopReason, StreamEvent, Thinking, ToolCall, TurnRequest, Usage,
    UsageAnswer, UsageBucket, UsageGroupBy, UsageLine, UsageQuery, UsdSource,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn same<T: Serialize>(name: &str, raw: &str, value: &T) {
    let original: Value = serde_json::from_str(raw).expect("fixture is JSON");
    let again = serde_json::to_value(value).expect("encode");
    assert_eq!(original, again, "{name} does not round-trip");
}

fn roundtrip<T: Serialize + DeserializeOwned>(name: &str) -> T {
    let raw = fixture(name);
    let value: T = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{name}: {e}"));
    same(name, &raw, &value);
    value
}

#[test]
fn tool_result_with_an_image_keeps_its_parts() {
    let r: TurnRequest = roundtrip("gateway_turn_request_tool_result_image.json");
    assert_eq!(r.validate(), Ok(()));
    let Block::ToolResult { content, parts, .. } = &r.messages[2].content[0] else {
        panic!("not a tool_result");
    };
    assert_eq!(content, "screenshot taken\n[image omitted: image/png]");
    assert!(matches!(parts[1], Block::Image { .. }));
}

#[test]
fn turn_requests() {
    let all: TurnRequest = roundtrip("gateway_turn_request_all_blocks.json");
    assert_eq!(all.validate(), Ok(()));
    let kinds: Vec<&str> = all
        .messages
        .iter()
        .flat_map(|m| &m.content)
        .map(|b| match b {
            Block::Text { .. } => "text",
            Block::Image { .. } => "image",
            Block::ToolUse { .. } => "tool_use",
            Block::ToolResult { .. } => "tool_result",
            Block::Thinking { .. } => "thinking",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "text",
            "image",
            "image",
            "thinking",
            "text",
            "tool_use",
            "tool_result"
        ]
    );
    let min: TurnRequest = roundtrip("gateway_turn_request_minimal.json");
    assert_eq!(min.validate(), Ok(()));
    assert_eq!(min.route, "compact");
    let hour: TurnRequest = roundtrip("gateway_turn_request_cache_1h.json");
    assert_eq!(hour.validate(), Ok(()));
    assert_eq!(hour.cache, Some(CacheMode::Auto1h));
    let tagged: TurnRequest = roundtrip("gateway_turn_request_tag.json");
    assert_eq!(tagged.validate(), Ok(()));
    assert_eq!(tagged.tag.as_deref(), Some("team-a"));
    let native: TurnRequest = roundtrip("gateway_turn_request_native.json");
    assert_eq!(native.validate(), Ok(()));
    assert_eq!(native.messages[1].role, Role::System);
    assert_eq!(
        native
            .tools
            .iter()
            .map(|t| t.native.as_ref().map(|n| n.elsewhere))
            .collect::<Vec<_>>(),
        [Some(Elsewhere::Function), Some(Elsewhere::Omit)]
    );
}

#[test]
fn stream_events_in_order() {
    let raw = fixture("gateway_stream.ndjson");
    let mut types = Vec::new();
    for line in raw.lines() {
        let event: StreamEvent = serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}"));
        same(line, line, &event);
        let v: Value = serde_json::from_str(line).unwrap();
        types.push(v["type"].as_str().unwrap().to_owned());
    }
    assert_eq!(
        types,
        [
            "route",
            "thinking",
            "text_delta",
            "tool_call",
            "usage",
            "stop"
        ]
    );
    let last: StreamEvent = serde_json::from_str(raw.lines().last().unwrap()).unwrap();
    assert_eq!(
        last,
        StreamEvent::Stop {
            reason: StopReason::ToolUse,
            refusal_category: None,
            model: None,
        }
    );
}

#[test]
fn a_stop_carries_the_refusal_category_and_the_model_that_answered() {
    let stop: StreamEvent = roundtrip("gateway_stop_refusal.json");
    assert_eq!(
        stop,
        StreamEvent::Stop {
            reason: StopReason::Refusal,
            refusal_category: Some("cyber".into()),
            model: Some("model-a".into()),
        }
    );
}

#[test]
fn stream_events_ignore_fields_a_later_version_adds() {
    let line = r#"{"type":"text_delta","text":"Hi","index":0}"#;
    let event: StreamEvent = serde_json::from_str(line).unwrap();
    assert_eq!(event, StreamEvent::TextDelta { text: "Hi".into() });
}

#[test]
fn errors_routes_cancel() {
    let StreamEvent::Error { error } = roundtrip("gateway_error_quota_exhausted.json") else {
        panic!("not an error event");
    };
    assert_eq!(
        (error.class, error.resets_at, error.tried.len()),
        (ErrorClass::QuotaExhausted, Some(1_800_018_000), 2)
    );
    let StreamEvent::Error { error } = roundtrip("gateway_error_overloaded.json") else {
        panic!("not an error event");
    };
    assert_eq!(error.retry_after, Some(30));
    for (name, class) in [
        ("gateway_error_cancelled.json", ErrorClass::Cancelled),
        ("gateway_error_no_route.json", ErrorClass::NoRoute),
        (
            "gateway_error_no_login_for_tag.json",
            ErrorClass::NoLoginForTag,
        ),
    ] {
        let StreamEvent::Error { error } = roundtrip(name) else {
            panic!("not an error event");
        };
        assert_eq!(error.class, class);
    }
    let body: GatewayError = roundtrip("gateway_error_body.json");
    assert_eq!(body.class, ErrorClass::BadRequest);
    let routes: RoutesAnswer = roundtrip("gateway_routes_answer.json");
    assert_eq!(routes.routes[1].state, RouteState::Exhausted);
    let ladder: LadderAnswer = roundtrip("gateway_ladder_answer.json");
    let first = &ladder.steps[0].candidates;
    assert_eq!(
        (first[1].api, first[1].state, first[1].resets_at),
        (
            Some(ApiFamily::ChatCompletions),
            RouteState::Exhausted,
            Some(1_800_018_000)
        )
    );
    assert_eq!(ladder.steps[1].candidates[0].api, None);
    let cancel: CancelRequest = roundtrip("gateway_cancel_request.json");
    assert_eq!(cancel.request_id, "turn-0001");
    let answer: CancelAnswer = roundtrip("gateway_cancel_answer.json");
    assert!(answer.cancelled);
    let reloaded: ReloadAnswer = roundtrip("gateway_reload_answer.json");
    assert_eq!((reloaded.routes, reloaded.logins), (3, 2));
    let spend: SpendAnswer = roundtrip("gateway_spend_answer.json");
    assert_eq!(spend.logins[0].period_end, 1_800_000_000);
    assert_eq!(spend.logins[0].reserved_usd, Some(7.5));
    let reset: SpendReset = roundtrip("gateway_spend_reset_request.json");
    assert_eq!(reset.login, "key-1");
    let rotated: ClientRotateAnswer = roundtrip("gateway_client_rotate_answer.json");
    assert_eq!(
        (rotated.client.as_str(), rotated.grace_until),
        ("client-a", 1_800_003_600)
    );
    let key: LoginKey = roundtrip("gateway_login_key_request.json");
    assert_eq!(key.validate(), Ok(()));
    let replaced: LoginKeyAnswer = roundtrip("gateway_login_key_answer.json");
    assert_eq!(
        replaced.backup.as_deref(),
        Some("/etc/qb/credentials/key-1.json.bak-1800000480")
    );
    let first: LoginKeyAnswer = roundtrip("gateway_login_key_answer_first.json");
    assert_eq!(first.backup, None);
}

#[test]
fn audit_lines() {
    let audit: AuditAnswer = roundtrip("gateway_audit_answer.json");
    let lines: Vec<_> = audit
        .entries
        .iter()
        .map(|e| (e.actor.as_str(), e.action, e.result, e.object.as_deref()))
        .collect();
    assert_eq!(
        lines,
        [
            (
                "uid:1000",
                AuditAction::Reload,
                AuditResult::Ok,
                Some("/etc/qb/gateway.toml")
            ),
            (
                "signal",
                AuditAction::Reload,
                AuditResult::Refused,
                Some("/etc/qb/gateway.toml")
            ),
            (
                "uid:1000",
                AuditAction::SpendReset,
                AuditResult::Ok,
                Some("key-1")
            ),
            (
                "uid:1001",
                AuditAction::SpendReset,
                AuditResult::Refused,
                None
            ),
            (
                "uid:1000",
                AuditAction::ClientRotate,
                AuditResult::Ok,
                Some("client-a")
            ),
            (
                "uid:1000",
                AuditAction::ClientRotate,
                AuditResult::Refused,
                Some("client-b")
            ),
            (
                "uid:1000",
                AuditAction::ConfigRoutes,
                AuditResult::Ok,
                Some("/etc/qb/gateway.toml")
            ),
            (
                "uid:1000",
                AuditAction::ConfigSpendCaps,
                AuditResult::Refused,
                Some("/etc/qb/gateway.toml")
            ),
            (
                "uid:1000",
                AuditAction::LoginKey,
                AuditResult::Ok,
                Some("key-1")
            ),
            (
                "uid:1000",
                AuditAction::LoginKey,
                AuditResult::Refused,
                Some("login-1")
            ),
        ]
    );
    let prefixes: Vec<_> = audit
        .entries
        .iter()
        .map(|e| e.token_sha256_prefix.as_deref())
        .collect();
    assert_eq!(
        prefixes,
        [
            None,
            None,
            None,
            None,
            Some("5d35a058cf51"),
            None,
            None,
            None,
            None,
            None
        ]
    );
    let edit = &audit.entries[6];
    assert_eq!(
        edit.backup.as_deref(),
        Some("/etc/qb/gateway.toml.bak-1800000360")
    );
    assert_eq!(audit.skipped, 1);
}

#[test]
fn audit_lines_of_key_replacements() {
    let audit: AuditAnswer = roundtrip("gateway_audit_answer.json");
    let keys: Vec<_> = audit
        .entries
        .iter()
        .map(|e| (e.key_sha256_prefix.as_deref(), e.backup.as_deref()))
        .collect();
    assert_eq!(
        keys[8..],
        [
            (
                Some("5bcc977b51d5"),
                Some("/etc/qb/credentials/key-1.json.bak-1800000480")
            ),
            (None, None)
        ]
    );
}

#[test]
fn sign_ins() {
    let started: LoginOauthStarted = roundtrip("gateway_login_oauth_started.json");
    assert_eq!(
        (started.paste, started.expires_at),
        (OauthPaste::CodeState, 1_800_000_600)
    );
    let redirect: LoginOauthStarted = roundtrip("gateway_login_oauth_started_redirect.json");
    assert_eq!(redirect.paste, OauthPaste::RedirectUrl);
    let code: LoginOauthCode = roundtrip("gateway_login_oauth_code_request.json");
    assert!(code.pasted.starts_with("synthetic-code-0001#"));
    let signed: LoginOauthSigned = roundtrip("gateway_login_oauth_signed.json");
    assert_eq!(
        signed.backup.as_deref(),
        Some("/etc/qb/credentials/login-1.json.bak-1800000300")
    );
    let first: LoginOauthSigned = roundtrip("gateway_login_oauth_signed_first.json");
    assert_eq!(first.backup, None);
    let audit: AuditAnswer = roundtrip("gateway_audit_answer_sign_in.json");
    let lines: Vec<_> = audit
        .entries
        .iter()
        .map(|e| (e.action, e.result, e.object.as_deref(), e.backup.as_deref()))
        .collect();
    assert_eq!(
        lines,
        [
            (
                AuditAction::LoginOauthStart,
                AuditResult::Ok,
                Some("login-1"),
                None
            ),
            (
                AuditAction::LoginOauthCode,
                AuditResult::Refused,
                Some("login-1"),
                None
            ),
            (
                AuditAction::LoginOauthCode,
                AuditResult::Ok,
                Some("login-1"),
                Some("/etc/qb/credentials/login-1.json.bak-1800000300")
            ),
            (
                AuditAction::LoginOauthStart,
                AuditResult::Refused,
                Some("login-2"),
                None
            ),
        ]
    );
}

#[test]
fn config_routes() {
    let read: ConfigRoutes = roundtrip("gateway_config_routes.json");
    let shapes: Vec<_> = read
        .routes
        .iter()
        .map(|r| {
            (
                r.difficulty,
                r.vendor.is_some(),
                r.chain.as_ref().map(Vec::len),
                r.client_effort.as_deref(),
                r.logins.as_ref().map(Vec::len),
            )
        })
        .collect();
    assert_eq!(
        shapes,
        [
            (Some(1), false, None, Some("ignore"), None),
            (None, true, None, None, Some(2)),
            (None, false, Some(2), None, None)
        ]
    );
    let caps: Vec<_> = read.spend_caps.into_iter().collect();
    assert_eq!(caps, [("key-1".into(), Some(25.0)), ("key-2".into(), None)]);
    let put: ConfigRoutesPut = roundtrip("gateway_config_routes_put.json");
    let routes = put.routes.unwrap();
    let chain = routes[0].chain.clone().unwrap();
    assert_eq!(chain[1].effort.as_deref(), Some("low"));
    assert_eq!(routes[1].client_effort.as_deref(), Some("use"));
    assert_eq!(routes[1].logins, Some(vec!["login-2".into()]));
    assert_eq!(put.spend_caps, None);
    let put: ConfigRoutesPut = roundtrip("gateway_config_spend_caps_put.json");
    assert_eq!(put.routes, None);
    let caps: Vec<_> = put.spend_caps.unwrap().into_iter().collect();
    assert_eq!(caps, [("key-1".into(), Some(40.5)), ("key-2".into(), None)]);
    let written: ConfigRoutesWritten = roundtrip("gateway_config_routes_written.json");
    assert_eq!(
        written.backup.as_deref(),
        Some("/etc/qb/gateway.toml.bak-1800000360")
    );
    let unchanged: ConfigRoutesWritten = roundtrip("gateway_config_routes_unchanged.json");
    assert_eq!(unchanged.backup, None);
    let patch: ConfigRoutePatch = roundtrip("gateway_config_route_patch.json");
    let steps: Vec<_> = patch
        .chain
        .unwrap()
        .into_iter()
        .map(|s| (s.vendor, s.effort))
        .collect();
    assert_eq!(
        (patch.effort, steps),
        (
            None,
            vec![
                ("vendor-a".into(), None),
                ("vendor-b".into(), Some("high".into()))
            ]
        )
    );
    let patch: ConfigRoutePatch = roundtrip("gateway_config_route_patch_effort.json");
    assert_eq!((patch.effort.as_deref(), patch.chain), (Some("low"), None));
}

#[test]
fn usage_lines() {
    let lines: Vec<UsageLine> = roundtrip("gateway_usage_lines.json");
    let ends: Vec<_> = lines
        .iter()
        .map(|l| (l.step, l.outcome, l.stop, l.error, l.usd_source))
        .collect();
    assert_eq!(
        ends,
        [
            (
                0,
                Outcome::UsageLimit,
                None,
                Some(ErrorClass::QuotaExhausted),
                None
            ),
            (
                1,
                Outcome::Ok,
                Some(StopReason::ToolUse),
                None,
                Some(UsdSource::Prices)
            ),
            (
                0,
                Outcome::Error,
                None,
                Some(ErrorClass::Cancelled),
                Some(UsdSource::Vendor)
            ),
            (
                0,
                Outcome::Ok,
                Some(StopReason::End),
                None,
                Some(UsdSource::Prices)
            ),
        ]
    );
    assert_eq!(lines[1].usage.cache_read, 8000);
    assert_eq!(lines[1].tools, ["read_file", "search"]);
    let batch: Vec<_> = lines
        .iter()
        .map(|l| (l.custom_id.as_deref(), l.batch))
        .collect();
    assert_eq!(
        batch,
        [
            (None, false),
            (None, false),
            (None, false),
            (Some("item-3"), true)
        ]
    );
    assert_eq!(lines[0].usd, None);
    let tags: Vec<_> = lines.iter().map(|l| l.tag.as_deref()).collect();
    assert_eq!(tags, [Some("team-a"), Some("team-a"), None, None]);
}

#[test]
fn usage_query_and_answer() {
    let query: UsageQuery = roundtrip("gateway_usage_query.json");
    assert_eq!(
        (query.from, query.to, query.group_by, query.bucket),
        (
            1_800_000_000,
            Some(1_800_172_800),
            Some(UsageGroupBy::Login),
            Some(UsageBucket::Day)
        )
    );
    let unknown = serde_json::from_str::<UsageQuery>(r#"{"from":1,"limit":2}"#);
    assert!(unknown.is_err(), "{unknown:?}");
    let answer: UsageAnswer = roundtrip("gateway_usage_answer.json");
    let rows: Vec<_> = answer
        .rows
        .iter()
        .map(|r| {
            (
                r.start,
                r.group.as_deref(),
                r.attempts,
                r.failed,
                r.unpriced,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (1_799_971_200, Some("login-1"), 12, 1, 2),
            (1_799_971_200, Some("login-2"), 3, 3, 3),
            (1_800_057_600, Some("login-1"), 4, 0, 0),
        ]
    );
    assert_eq!(answer.skipped, 1);
}

#[test]
fn batches() {
    let submit: BatchSubmit = roundtrip("gateway_batch_submit.json");
    assert_eq!(submit.validate(), Ok(()));
    let ids: Vec<&str> = submit
        .requests
        .iter()
        .map(|r| r.custom_id.as_str())
        .collect();
    assert_eq!(ids, ["item-1", "item-2"]);
    let running: BatchStatus = roundtrip("gateway_batch_status.json");
    assert_eq!(
        (running.processing_status, running.ended_at),
        (BatchProcessing::InProgress, None)
    );
    let canceling: BatchStatus = roundtrip("gateway_batch_status_canceling.json");
    assert_eq!(canceling.processing_status, BatchProcessing::Canceling);
    let ended: BatchStatus = roundtrip("gateway_batch_status_ended.json");
    assert_eq!(ended.processing_status, BatchProcessing::Ended);
    assert_eq!(ended.ended_at, Some(1_800_003_600));
    assert_eq!(
        ended.request_counts,
        BatchCounts {
            processing: 0,
            succeeded: 1,
            errored: 1,
            canceled: 0,
            expired: 0
        }
    );
}

#[test]
fn a_batch_refusal_names_the_request_it_refuses() {
    for (name, want) in [
        (
            "params_model",
            "request `a`: `params` must not hold `model`",
        ),
        (
            "params_stream",
            "request `a`: `params` must not hold `stream`",
        ),
        ("repeated_custom_id", "`custom_id` `a` is repeated"),
        ("bad_custom_id", "`requests[0].custom_id` must match"),
        (
            "max_tokens_zero",
            "request `b`: `params.max_tokens` must be a positive integer",
        ),
        (
            "max_tokens_not_integer",
            "request `a`: `params.max_tokens` must be a positive integer",
        ),
        (
            "max_tokens_missing",
            "request `a`: `params.max_tokens` must be a positive integer",
        ),
    ] {
        let raw = fixture(&format!("gateway/invalid/BatchSubmit.{name}.json"));
        let submit: BatchSubmit = serde_json::from_str(&raw).unwrap();
        let e = submit.validate().unwrap_err();
        assert!(e.starts_with(want), "{name}: {e}");
    }
}

#[test]
fn a_batch_request_alone_names_itself_or_its_bad_custom_id() {
    for (name, want) in [
        ("bad_custom_id", "`custom_id` must match"),
        (
            "params_model",
            "request `a`: `params` must not hold `model`",
        ),
        (
            "max_tokens_zero",
            "request `b`: `params.max_tokens` must be a positive integer",
        ),
    ] {
        let raw = fixture(&format!("gateway/invalid/BatchSubmit.{name}.json"));
        let submit: BatchSubmit = serde_json::from_str(&raw).unwrap();
        let e = submit
            .requests
            .iter()
            .find_map(|r| r.validate().err())
            .unwrap();
        assert!(e.starts_with(want), "{name}: {e}");
    }
    let raw = fixture("gateway/invalid/BatchSubmit.repeated_custom_id.json");
    let submit: BatchSubmit = serde_json::from_str(&raw).unwrap();
    for r in &submit.requests {
        assert_eq!(r.validate(), Ok(()), "a repeat is the submit's to refuse");
    }
}

/// A turn request around one block, for the block fixtures.
fn around(block: Block) -> TurnRequest {
    TurnRequest {
        route: "chat".into(),
        system: None,
        messages: vec![Message {
            role: Role::User,
            content: vec![block],
        }],
        tools: Vec::new(),
        max_tokens: 1,
        effort: None,
        session_key: None,
        cache: None,
        request_id: "turn-1".into(),
        tag: None,
    }
}

/// Whether the fixture fails to decode as `T` or, when it decodes, fails `valid`.
fn rejected<T: DeserializeOwned>(raw: &str, valid: impl Fn(T) -> bool) -> bool {
    serde_json::from_str::<T>(raw).map_or(true, |v| !valid(v))
}

#[test]
fn invalid_fixtures_are_rejected() {
    let dir = format!(
        "{}/tests/fixtures/gateway/invalid",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let raw = std::fs::read_to_string(&path).unwrap();
        let kind = name.split('.').next().unwrap();
        let refused = match kind {
            "TurnRequest" => rejected(&raw, |r: TurnRequest| r.validate().is_ok()),
            "Block" => rejected(&raw, |b: Block| around(b).validate().is_ok()),
            // The decoder ignores fields a later version adds, so the rule that an event
            // carries only its own payload is checked here: it must re-encode to itself.
            "StreamEvent" => rejected(&raw, |e: StreamEvent| {
                serde_json::to_value(e).unwrap() == serde_json::from_str::<Value>(&raw).unwrap()
            }),
            "CancelRequest" => rejected(&raw, |_: CancelRequest| true),
            "BatchSubmit" => rejected(&raw, |b: BatchSubmit| b.validate().is_ok()),
            "ConfigRoutesPut" => rejected(&raw, |_: ConfigRoutesPut| true),
            "ConfigRoutePatch" => rejected(&raw, |_: ConfigRoutePatch| true),
            "LoginKey" => rejected(&raw, |k: LoginKey| k.validate().is_ok()),
            "LoginOauthCode" => rejected(&raw, |_: LoginOauthCode| true),
            "Error" => rejected(&raw, |_: GatewayError| true),
            other => panic!("{name}: no type {other}"),
        };
        assert!(refused, "{name} was accepted");
        seen += 1;
    }
    assert!(seen >= 15, "only {seen} invalid fixtures");
}

/// The names `values` serialize to.
fn names<T: Serialize>(values: &[T]) -> Vec<String> {
    values
        .iter()
        .map(|v| {
            serde_json::to_value(v)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// The `type` tags `values` serialize with.
fn tags<T: Serialize>(values: &[T]) -> Vec<String> {
    values
        .iter()
        .map(|v| {
            serde_json::to_value(v).unwrap()["type"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// The JSON pointer and the values of every `enum` in `v` at `at`.
fn enums(at: &str, v: &Value, out: &mut Vec<(String, Vec<String>)>) {
    match v {
        Value::Object(map) => {
            if let Some(values) = map.get("enum") {
                let values = values.as_array().unwrap();
                let values = values.iter().map(|v| v.as_str().unwrap().to_owned());
                out.push((at.to_owned(), values.collect()));
            }
            for (key, v) in map {
                enums(&format!("{at}/{key}"), v, out);
            }
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                enums(&format!("{at}/{i}"), v, out);
            }
        }
        _ => {}
    }
}

/// Every variant of the enum `$t`, built as given: the `match` stops compiling when `$t` gains a
/// variant the listing lacks, and a variant listed twice is an unreachable pattern.
macro_rules! every {
    ($t:ident: $($v:ident $({ $($field:tt)* })?),+ $(,)?) => {{
        let _exhaustive = |x: &$t| match x {
            $($t::$v { .. } => ()),+
        };
        [$($t::$v $({ $($field)* })?),+]
    }};
}

/// One block of each kind.
fn every_block() -> [Block; 5] {
    let text = || "t".to_owned();
    every!(Block:
            Text { text: text() },
            Image {
                media_type: MediaType::Png,
                path: None,
                base64: Some(text()),
            },
            ToolUse {
                id: text(),
                name: text(),
                input: Object::new(),
            },
            ToolResult {
                id: text(),
                content: text(),
                is_error: None,
    parts: Vec::new(),
            },
            Thinking {
                vendor: text(),
                opaque: text(),
            },
        )
}

/// One event of each kind.
fn every_event() -> [StreamEvent; 7] {
    let text = || "t".to_owned();
    every!(StreamEvent:
        Route {
            route: RouteInfo {
                vendor: text(),
                model: text(),
                login_label: text(),
                lease: text(),
            },
        },
        TextDelta { text: text() },
        Thinking {
            thinking: Thinking {
                vendor: text(),
                opaque: text(),
            },
        },
        ToolCall {
            tool_call: ToolCall {
                id: text(),
                name: text(),
                input: Object::new(),
            },
        },
        Usage {
            usage: Usage::default(),
        },
        Stop {
            reason: StopReason::End,
            refusal_category: None,
            model: None,
        },
        Error {
            error: GatewayError::new(ErrorClass::Auth, false, text()),
        },
    )
}

/// The JSON pointer of each `enum` of `docs/openapi-gateway.json` and the names of every variant
/// of its qb-proto type.
fn typed_enums() -> Vec<(String, Vec<String>)> {
    let schema = |name: &str| format!("/components/schemas/{name}");
    let group_by = every!(UsageGroupBy: Client, Login, Model, Route, Tool, Tag);
    assert_eq!(group_by, UsageGroupBy::ALL, "`ALL` lists every grouping");
    let bucket = every!(UsageBucket: Hour, Day, Month);
    assert_eq!(bucket, UsageBucket::ALL, "`ALL` lists every bucket");
    vec![
        (
            schema("Effort"),
            names(&every!(Effort: Low, Medium, High, Max)),
        ),
        (schema("CacheMode"), names(&every!(CacheMode: Auto, Auto1h))),
        (
            schema("Role"),
            names(&every!(Role: User, Assistant, System)),
        ),
        (schema("BlockType"), tags(&every_block())),
        (
            schema("MediaType"),
            names(&every!(MediaType: Png, Jpeg, Gif, Webp)),
        ),
        (
            schema("NativeTool/properties/api"),
            names(&every!(NativeApi: OpenaiResponses)),
        ),
        (
            schema("NativeTool/properties/elsewhere"),
            names(&every!(Elsewhere: Function, Omit, Refuse)),
        ),
        (schema("EventType"), tags(&every_event())),
        (
            schema("StopReason"),
            names(&every!(StopReason: End, ToolUse, MaxTokens, Refusal)),
        ),
        (schema("ErrorClass"), names(&every_class())),
        (
            schema("BatchProcessing"),
            names(&every!(BatchProcessing: InProgress, Canceling, Ended)),
        ),
        (
            schema("RouteState"),
            names(&every!(RouteState: Ready, Degraded, Exhausted, Unavailable)),
        ),
        (
            schema("ApiFamily"),
            names(&every!(ApiFamily: Anthropic, Openai, ChatCompletions)),
        ),
        (
            schema("OauthPaste"),
            names(&every!(OauthPaste: CodeState, RedirectUrl)),
        ),
        (
            schema("AuditAction"),
            names(&every!(AuditAction:
                Reload,
                SpendReset,
                ClientRotate,
                ConfigRoutes,
                ConfigSpendCaps,
                LoginKey,
                LoginOauthStart,
                LoginOauthCode,
                AdminRoles,
                AdminReload,
                AdminLoginsReset,
            )),
        ),
        (
            schema("AdminRoles/properties/source"),
            names(&every!(RolesSource: RolesFile, Config)),
        ),
        (
            schema("AdminLoginsResetAnswer/properties/logins/items/properties/status"),
            names(&every!(LoginStatus:
                Ok,
                RateLimited,
                Exhausted,
                AuthStale,
                AuthDead,
                Unknown,
            )),
        ),
        (
            schema("AuditResult"),
            names(&every!(AuditResult: Ok, Refused)),
        ),
        (schema("UsageGroupBy"), names(&group_by)),
        (schema("UsageBucket"), names(&bucket)),
        (
            schema("Health/properties/status"),
            names(&every!(HealthStatus: Ok)),
        ),
        // A string of `ConfigRoute`, whose values the gateway's config parser judges.
        (
            schema("ConfigRoute/properties/client_effort"),
            vec!["use".into(), "ignore".into()],
        ),
    ]
}

/// Every [`ErrorClass`].
fn every_class() -> [ErrorClass; 9] {
    every!(ErrorClass:
        QuotaExhausted,
        Auth,
        Unavailable,
        Overloaded,
        BadRequest,
        ContextTooLong,
        Cancelled,
        NoRoute,
        NoLoginForTag,
    )
}

#[test]
fn openapi_enums_match_the_types() {
    let path = format!(
        "{}/../../docs/openapi-gateway.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for c in every_class() {
        assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
    }
    for p in every!(BatchProcessing: InProgress, Canceling, Ended) {
        assert_eq!(serde_json::to_value(p).unwrap(), p.as_str());
    }
    let typed = typed_enums();
    let mut found = Vec::new();
    enums("", &doc, &mut found);
    for (at, values) in &found {
        let (_, want) = typed
            .iter()
            .find(|(path, _)| path == at)
            .unwrap_or_else(|| panic!("the enum at {at} maps to no qb-proto type"));
        assert_eq!(values, want, "{at}");
    }
    let mut paths: Vec<&str> = found.iter().map(|(at, _)| at.as_str()).collect();
    let mut mapped: Vec<&str> = typed.iter().map(|(at, _)| at.as_str()).collect();
    paths.sort_unstable();
    mapped.sort_unstable();
    assert_eq!(paths, mapped, "every mapped type has its enum");
}

#[test]
fn audit_lines_of_forwarded_admin_requests() {
    let audit: AuditAnswer = roundtrip("gateway_audit_answer_admin.json");
    let lines: Vec<_> = audit
        .entries
        .iter()
        .map(|e| (e.action, e.result, e.backup.as_deref()))
        .collect();
    assert_eq!(
        lines,
        [
            (
                AuditAction::AdminRoles,
                AuditResult::Ok,
                Some("/var/lib/qb/roles.toml.bak-1800000000")
            ),
            (AuditAction::AdminRoles, AuditResult::Refused, None),
            (AuditAction::AdminReload, AuditResult::Ok, None),
        ]
    );
}
