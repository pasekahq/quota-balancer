//! Upstream direction: canonical request to Anthropic body and headers, recorded Anthropic
//! streams to canonical events, and vendor answers to failures and quota windows.

mod common;

use common::{Answer, NOW, VENDOR, fixture, run};
use qb_anthropic::limits::{FailureKind, RateLimits, classify_response, rate_limits};
use qb_anthropic::request::{
    AuthMode, BuildError, Target, build, identity, tool_id, wire_tool_names,
};
use qb_anthropic::stream::Reader;
use qb_proto::{
    Block, CacheMode, Effort, Elsewhere, ErrorClass, Message, NativeApi, NativeTool, Object,
    Outcome, Role, StopReason, StreamEvent, Thinking, Tool, ToolCall, TurnRequest, Usage,
    WindowReport,
};
use serde_json::{Value, json};

fn obj(v: Value) -> Object {
    match v {
        Value::Object(m) => m,
        _ => panic!("not an object"),
    }
}

fn text(s: &str) -> StreamEvent {
    StreamEvent::TextDelta { text: s.into() }
}

fn usage(input: u64, output: u64) -> StreamEvent {
    StreamEvent::Usage {
        usage: Usage {
            input,
            output,
            cache_read: 2000,
            cache_write: 100,
        },
    }
}

fn thinking(opaque: &str) -> StreamEvent {
    StreamEvent::Thinking {
        thinking: Thinking {
            vendor: VENDOR.into(),
            opaque: opaque.into(),
        },
    }
}

#[test]
fn text_stream() {
    let got = run(&fixture("upstream_text.sse"));
    assert_eq!(got.end, Ok(StopReason::End));
    assert_eq!(
        got.events,
        vec![
            usage(25, 1),
            text("Hello"),
            text(", wor"),
            text("ld — ünïcode!"),
            usage(25, 12)
        ]
    );
}

#[test]
fn crlf_comments_and_unknown_events_change_nothing() {
    assert_eq!(
        run(&fixture("upstream_text_crlf.sse")),
        run(&fixture("upstream_text.sse"))
    );
}

#[test]
fn tool_use_with_split_input_json() {
    let got = run(&fixture("upstream_tool_use.sse"));
    assert_eq!(got.end, Ok(StopReason::ToolUse));
    assert_eq!(
        got.events,
        vec![
            usage(25, 1),
            text("Reading the file first."),
            StreamEvent::ToolCall {
                tool_call: ToolCall {
                    id: "toolu_test_1".into(),
                    name: "read".into(),
                    input: obj(json!({"path": "notes.txt", "lines": [1, 2]})),
                }
            },
            StreamEvent::ToolCall {
                tool_call: ToolCall {
                    id: "toolu_test_2".into(),
                    name: "list".into(),
                    input: Object::new(),
                }
            },
            usage(25, 48)
        ]
    );
}

#[test]
fn thinking_with_signature_and_redacted_thinking() {
    let got = run(&fixture("upstream_thinking.sse"));
    assert_eq!(got.end, Ok(StopReason::End));
    assert_eq!(
        got.events,
        vec![
            usage(25, 1),
            thinking(
                r#"{"type":"thinking","thinking":"The user wants a greeting.","signature":"c2lnbmF0dXJlLXRlc3QtMQ=="}"#
            ),
            thinking(r#"{"type":"redacted_thinking","data":"cmVkYWN0ZWQtdGVzdC0x"}"#),
            text("Hi!"),
            usage(25, 30)
        ]
    );
}

#[test]
fn max_tokens_stop() {
    let got = run(&fixture("upstream_max_tokens.sse"));
    assert_eq!(got.end, Ok(StopReason::MaxTokens));
    assert_eq!(got.events[1], text("A very long ans"));
}

/// The stop, the answering model and the refusal category of the stream fixture `name`.
fn ending(name: &str) -> (StopReason, Option<String>, Option<String>) {
    let mut reader = Reader::new(VENDOR, RateLimits::default());
    let mut events = Vec::new();
    reader.feed(&fixture(name), &mut events).expect("decodes");
    let stop = reader.finish().expect("message_stop");
    let model = reader.model().map(str::to_owned);
    (stop, model, reader.refusal_category().map(str::to_owned))
}

#[test]
fn a_refusal_reports_the_category_of_its_stop_details() {
    assert_eq!(
        ending("upstream_refusal_cyber.sse"),
        (
            StopReason::Refusal,
            Some("model-a".into()),
            Some("cyber".into())
        )
    );
}

#[test]
fn a_refusal_with_a_null_category_reports_none() {
    assert_eq!(
        ending("upstream_refusal_no_category.sse"),
        (StopReason::Refusal, Some("model-a".into()), None)
    );
}

#[test]
fn an_end_turn_reports_the_model_of_message_start_and_no_category() {
    assert_eq!(
        ending("upstream_other_model.sse"),
        (StopReason::End, Some("model-small".into()), None)
    );
}

#[test]
fn stop_details_on_a_stop_other_than_refusal_give_no_category() {
    let s = String::from_utf8(fixture("upstream_refusal_cyber.sse")).expect("utf-8");
    let s = s.replace(r#""stop_reason":"refusal""#, r#""stop_reason":"end_turn""#);
    let mut reader = Reader::new(VENDOR, RateLimits::default());
    reader.feed(s.as_bytes(), &mut Vec::new()).expect("decodes");
    assert_eq!(reader.finish(), Ok(StopReason::End));
    assert_eq!(reader.refusal_category(), None);
}

/// The tool-use fixture without its second call, the first call's input cut mid-JSON and the
/// message stopping for `stop`.
fn cut_tool_use(stop: &str) -> Vec<u8> {
    let s = String::from_utf8(fixture("upstream_tool_use.sse")).expect("utf-8");
    let second =
        s.find("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2");
    let delta = s.find("event: message_delta").expect("message_delta");
    let s = format!("{}{}", &s[..second.expect("second call")], &s[delta..]);
    let s = s.replacen(r#""partial_json":"]}"}"#, r#""partial_json":", 3"}"#, 1);
    let s = s.replacen(
        r#""stop_reason":"tool_use""#,
        &format!(r#""stop_reason":"{stop}""#),
        1,
    );
    s.into_bytes()
}

#[test]
fn a_tool_call_cut_by_max_tokens_is_dropped_and_the_turn_stops_for_max_tokens() {
    let got = run(&cut_tool_use("max_tokens"));
    assert_eq!(got.end, Ok(StopReason::MaxTokens));
    let calls: Vec<_> = got
        .events
        .iter()
        .filter_map(|e| match e {
            StreamEvent::ToolCall { tool_call } => Some(tool_call.id.as_str()),
            _ => None,
        })
        .collect();
    assert!(calls.is_empty(), "the cut call is dropped: {calls:?}");
    assert_eq!(got.events[1], text("Reading the file first."));
}

#[test]
fn unparsable_tool_input_without_max_tokens_is_unavailable() {
    let failure = run(&cut_tool_use("tool_use")).end.expect_err("malformed");
    assert_eq!(failure.kind, FailureKind::Unavailable);
    assert!(
        failure.message.contains("tool input"),
        "{}",
        failure.message
    );
}

/// A stream that starts block 0 as `block`, sends `delta` and goes straight to a `message_delta`
/// with `stop` and `message_stop`, the block never stopped.
fn unclosed(block: &Value, delta: &Value, stop: &str) -> Vec<u8> {
    let details = (stop == "refusal").then(|| json!({"type": "refusal", "category": "cyber"}));
    let events = [
        json!({"type": "message_start", "message": {
            "id": "msg_test_1", "type": "message", "role": "assistant", "model": "model-a",
            "content": [], "stop_reason": null, "stop_sequence": null,
            "usage": {"input_tokens": 25, "output_tokens": 1}
        }}),
        json!({"type": "content_block_start", "index": 0, "content_block": block}),
        json!({"type": "content_block_delta", "index": 0, "delta": delta}),
        json!({"type": "message_delta", "usage": {"output_tokens": 7}, "delta": {
            "stop_reason": stop, "stop_sequence": null, "stop_details": details
        }}),
        json!({"type": "message_stop"}),
    ];
    let frame = |e: &Value| {
        format!(
            "event: {}\ndata: {e}\n\n",
            e["type"].as_str().expect("type")
        )
    };
    events.iter().map(frame).collect::<String>().into_bytes()
}

/// A block of each type an answer streams, with one delta that leaves it incomplete.
fn incomplete_blocks() -> [(&'static str, Value, Value); 3] {
    [
        (
            "text",
            json!({"type": "text", "text": ""}),
            json!({"type": "text_delta", "text": "Partial"}),
        ),
        (
            "thinking",
            json!({"type": "thinking", "thinking": "", "signature": ""}),
            json!({"type": "thinking_delta", "thinking": "Partial"}),
        ),
        (
            "tool_use",
            json!({"type": "tool_use", "id": "toolu_test_1", "name": "read", "input": {}}),
            json!({"type": "input_json_delta", "partial_json": "{\"path\": \"no"}),
        ),
    ]
}

#[test]
fn a_refusal_inside_a_block_stops_with_refusal_and_drops_what_the_block_held() {
    for (kind, block, delta) in incomplete_blocks() {
        let stream = unclosed(&block, &delta, "refusal");
        let got = run(&stream);
        assert_eq!(got.end, Ok(StopReason::Refusal), "{kind}");
        let content: Vec<_> = got
            .events
            .iter()
            .filter(|e| !matches!(e, StreamEvent::Usage { .. }))
            .collect();
        if kind == "text" {
            assert_eq!(content, [&text("Partial")]);
        } else {
            assert!(content.is_empty(), "{kind}: {content:?}");
        }

        let mut reader = Reader::new(VENDOR, RateLimits::default());
        reader.feed(&stream, &mut Vec::new()).expect("a refusal");
        assert_eq!(reader.vendor_stop(), Some("refusal"));
        assert_eq!(reader.refusal_category(), Some("cyber"));
        assert_eq!(reader.open_block(), Some((0, kind)));

        // The connection may also end right after the refusal.
        let cut = stream.len() - "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".len();
        assert_eq!(run(&stream[..cut]).end, Ok(StopReason::Refusal), "{kind}");
    }
}

#[test]
fn message_stop_inside_a_block_without_a_refusal_is_malformed_and_names_the_block() {
    for (kind, block, delta) in incomplete_blocks() {
        for stop in ["end_turn", "tool_use", "max_tokens"] {
            let mut reader = Reader::new(VENDOR, RateLimits::default());
            let failure = reader
                .feed(&unclosed(&block, &delta, stop), &mut Vec::new())
                .expect_err("malformed");
            assert_eq!(failure.kind, FailureKind::Unavailable, "{kind} {stop}");
            assert!(failure.message.contains("message_stop inside a block"));
            assert_eq!(reader.open_block(), Some((0, kind)));
            assert_eq!(reader.vendor_stop(), Some(stop));
            assert_eq!(
                reader.events().to_string(),
                "message_start,content_block_start,content_block_delta,message_delta,message_stop"
            );
        }
    }
}

#[test]
fn an_open_block_of_an_unknown_type_is_named_too() {
    let block = json!({"type": "new_block"});
    let mut reader = Reader::new(VENDOR, RateLimits::default());
    let stream = unclosed(&block, &json!({"type": "new_delta"}), "end_turn");
    reader.feed(&stream, &mut Vec::new()).expect_err("open");
    assert_eq!(reader.open_block(), Some((0, "new_block")));
}

#[test]
fn a_tool_call_cut_by_a_refusal_is_dropped_and_the_turn_is_refused() {
    let got = run(&cut_tool_use("refusal"));
    assert_eq!(got.end, Ok(StopReason::Refusal));
    let called = |e: &StreamEvent| matches!(e, StreamEvent::ToolCall { .. });
    assert!(!got.events.iter().any(called), "{:?}", got.events);
}

#[test]
fn error_mid_stream_keeps_delivered_events() {
    let got = run(&fixture("upstream_error_overloaded.sse"));
    assert_eq!(got.events, vec![usage(25, 1), text("Partial")]);
    let failure = got.end.expect_err("error event");
    assert_eq!(failure.kind, FailureKind::Overloaded { retry_after: None });
    assert!(
        failure.message.contains("Overloaded"),
        "{}",
        failure.message
    );
}

#[test]
fn stream_cut_before_message_stop_is_unavailable() {
    let bytes = fixture("upstream_text.sse");
    let cut = &bytes[..bytes.len() - 40];
    let failure = run(cut).end.expect_err("cut");
    assert_eq!(failure.kind, FailureKind::Unavailable);
}

fn turn() -> TurnRequest {
    TurnRequest {
        route: "chat".into(),
        system: Some("You are a helpful assistant.".into()),
        messages: vec![
            Message {
                role: Role::User,
                content: vec![
                    Block::Text {
                        text: "Look at this.".into(),
                    },
                    Block::Image {
                        media_type: qb_proto::MediaType::Png,
                        path: Some("/media/photo-1.png".into()),
                        base64: None,
                    },
                ],
            },
            Message {
                role: Role::Assistant,
                content: vec![
                    Block::Thinking {
                        vendor: "vendor-b".into(),
                        opaque: "foreign".into(),
                    },
                    Block::Thinking {
                        vendor: VENDOR.into(),
                        opaque: json!({"type": "thinking", "thinking": "t", "signature": "s"})
                            .to_string(),
                    },
                    Block::Thinking {
                        vendor: VENDOR.into(),
                        opaque: "c3ludGhldGljLW9wYXF1ZQ==".into(),
                    },
                    Block::ToolUse {
                        id: "call_01".into(),
                        name: "read".into(),
                        input: obj(json!({"path": "notes.txt"})),
                    },
                ],
            },
            Message {
                role: Role::User,
                content: vec![Block::ToolResult {
                    id: "call_01".into(),
                    content: "no such file".into(),
                    is_error: Some(true),
                    parts: Vec::new(),
                }],
            },
        ],
        tools: vec![Tool {
            name: "read".into(),
            description: "Read a text file.".into(),
            input_schema: obj(json!({"type": "object"})),
            native: None,
        }],
        max_tokens: 4096,
        effort: Some(Effort::Medium),
        session_key: None,
        cache: Some(CacheMode::Auto),
        request_id: "turn-0001".into(),
        tag: None,
    }
}

fn target(auth: AuthMode) -> Target<'static> {
    Target {
        vendor: VENDOR,
        model: "model-a",
        effort: Some("xhigh"),
        auth,
        adaptive_thinking: true,
    }
}

fn load(path: &str) -> Option<String> {
    (path == "/media/photo-1.png").then(|| "iVBORw0K".to_owned())
}

#[test]
fn request_body_in_api_key_mode() {
    let req = turn();
    let body = build(&req, &target(AuthMode::ApiKey), &mut load).expect("builds");
    let got = serde_json::to_value(&body).expect("serialises");
    let want = json!({
        "model": "model-a",
        "max_tokens": 4096,
        "system": [{
            "type": "text",
            "text": "You are a helpful assistant.",
            "cache_control": {"type": "ephemeral"}
        }],
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "Look at this."},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0K"},
                 "cache_control": {"type": "ephemeral"}}
            ]},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "t", "signature": "s"},
                {"type": "tool_use", "id": "call_01", "name": "read", "input": {"path": "notes.txt"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "call_01", "content": "no such file", "is_error": true,
                 "cache_control": {"type": "ephemeral"}}
            ]}
        ],
        "tools": [{"name": "read", "description": "Read a text file.", "input_schema": {"type": "object"}}],
        "stream": true,
        "thinking": {"type": "adaptive"},
        "output_config": {"effort": "medium"}
    });
    assert_eq!(got, want);
}

#[test]
fn oauth_mode_adds_the_identity_prefix_and_headers() {
    let req = turn();
    let body = build(&req, &target(AuthMode::Oauth), &mut load).expect("builds");
    let system = serde_json::to_value(&body.system).expect("serialises");
    assert_eq!(
        system,
        json!([
            {"type": "text", "text": identity::OAUTH_SYSTEM_PREFIX},
            {"type": "text", "text": "You are a helpful assistant.", "cache_control": {"type": "ephemeral"}}
        ])
    );
    let headers = AuthMode::Oauth.headers();
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(
        get("anthropic-beta"),
        Some("oauth-2025-04-20,claude-code-20250219")
    );
    assert_eq!(get("x-app"), Some("cli"));
    assert_eq!(get("anthropic-version"), Some(identity::ANTHROPIC_VERSION));
    assert!(get("user-agent").is_some_and(|ua| ua.starts_with("claude-cli/")));
    assert_eq!(
        AuthMode::Oauth.secret_header(),
        ("authorization", "Bearer ")
    );
    assert_eq!(AuthMode::ApiKey.secret_header(), ("x-api-key", ""));
    let api = AuthMode::ApiKey.headers();
    assert!(
        api.iter()
            .all(|(k, _)| *k != "anthropic-beta" && *k != "x-app")
    );
}

#[test]
fn oauth_mode_prefixes_client_tool_names_and_maps_them_back() {
    // Bare tool names on a subscription login are billed as a third-party app: 400 "You're
    // out of extra usage" (19.11.2026, Hermes' tool set); `mcp__` names go against the plan.
    let mut req = turn();
    req.tools.push(Tool {
        name: "mcp__linear_get".into(),
        description: "Already prefixed.".into(),
        input_schema: obj(json!({"type": "object"})),
        native: None,
    });
    let body =
        serde_json::to_value(build(&req, &target(AuthMode::Oauth), &mut load).expect("builds"))
            .expect("serialises");
    let names: Vec<&str> = body["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    assert_eq!(names, ["mcp__read", "mcp__linear_get"]);
    assert_eq!(body["messages"][1]["content"][1]["name"], "mcp__read");

    let api =
        serde_json::to_value(build(&req, &target(AuthMode::ApiKey), &mut load).expect("builds"))
            .expect("serialises");
    assert_eq!(api["tools"][0]["name"], "read");
    assert_eq!(api["messages"][1]["content"][1]["name"], "read");
    assert!(wire_tool_names(&req, AuthMode::ApiKey).is_empty());

    // A client tool that already holds the prefixed name keeps both names as they are.
    req.tools.push(Tool {
        name: "mcp__read".into(),
        description: "Clash.".into(),
        input_schema: obj(json!({"type": "object"})),
        native: None,
    });
    assert!(wire_tool_names(&req, AuthMode::Oauth).is_empty());

    // A name the prefix would take past the vendor's 64 characters stays bare.
    let mut long = turn();
    long.tools[0].name = "t".repeat(60);
    assert!(wire_tool_names(&long, AuthMode::Oauth).is_empty());

    let sse = fixture("upstream_tool_use.sse");
    let sse = String::from_utf8(sse)
        .expect("utf-8")
        .replace("\"name\":\"read\"", "\"name\":\"mcp__read\"");
    let back = wire_tool_names(&turn(), AuthMode::Oauth)
        .into_iter()
        .map(|(client, wire)| (wire, client))
        .collect();
    let mut reader = Reader::new(VENDOR, RateLimits::default()).with_tool_names(back);
    let mut events = Vec::new();
    reader.feed(sse.as_bytes(), &mut events).expect("feeds");
    let called: Vec<&str> = events
        .iter()
        .filter_map(|e| match e {
            StreamEvent::ToolCall { tool_call } => Some(tool_call.name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(called, ["read", "list"]);
}

#[test]
fn oauth_user_agent_meets_the_subscription_endpoint_minimum() {
    // The subscription endpoint refuses newer models for older CLI versions with HTTP 400
    // "version 2.1.280 or newer is required" (claude-opus-5-5, November 2026).
    let version = identity::OAUTH_USER_AGENT
        .strip_prefix("claude-cli/")
        .and_then(|rest| rest.split(' ').next())
        .expect("claude-cli/<version> user agent");
    let parts: Vec<u32> = version
        .split('.')
        .map(|p| p.parse().expect("numeric version part"))
        .collect();
    assert!(parts >= vec![2, 1, 280], "{version} is below 2.1.280");
}

#[test]
fn ladder_effort_applies_without_a_request_effort_and_unknown_efforts_are_dropped() {
    let mut req = turn();
    req.effort = None;
    let body = build(&req, &target(AuthMode::ApiKey), &mut load).expect("builds");
    assert_eq!(
        body.output_config.and_then(|o| o.effort).as_deref(),
        Some("xhigh")
    );
    let t = Target {
        effort: Some("turbo"),
        adaptive_thinking: false,
        ..target(AuthMode::ApiKey)
    };
    let body = build(&req, &t, &mut load).expect("builds");
    assert!(body.output_config.is_none());
    assert!(body.thinking.is_none());
}

#[test]
fn without_cache_auto_no_breakpoints_and_without_system_the_last_tool_is_marked() {
    let mut req = turn();
    req.cache = None;
    let body = build(&req, &target(AuthMode::ApiKey), &mut load).expect("builds");
    assert!(
        !serde_json::to_string(&body)
            .expect("json")
            .contains("cache_control")
    );

    req.cache = Some(CacheMode::Auto);
    req.system = None;
    let body = build(&req, &target(AuthMode::ApiKey), &mut load).expect("builds");
    assert!(body.tools[0].cache_control.is_some());
    assert!(body.system.is_none());
}

fn signed_thinking(vendor: &str) -> Block {
    Block::Thinking {
        vendor: vendor.into(),
        opaque: json!({"type": "thinking", "thinking": "t", "signature": "s"}).to_string(),
    }
}

fn call(id: &str) -> Block {
    Block::ToolUse {
        id: id.into(),
        name: "read".into(),
        input: obj(json!({"path": "notes.txt"})),
    }
}

fn result(id: &str) -> Block {
    Block::ToolResult {
        id: id.into(),
        content: "line one".into(),
        is_error: None,
        parts: Vec::new(),
    }
}

fn says(text: &str) -> Block {
    Block::Text { text: text.into() }
}

/// `turn()` with the history `user: Hi`, then each assistant message followed by a user message.
fn history(rounds: Vec<(Vec<Block>, Block)>) -> TurnRequest {
    let mut messages = vec![Message {
        role: Role::User,
        content: vec![says("Hi")],
    }];
    for (assistant, user) in rounds {
        messages.push(Message {
            role: Role::Assistant,
            content: assistant,
        });
        messages.push(Message {
            role: Role::User,
            content: vec![user],
        });
    }
    TurnRequest { messages, ..turn() }
}

#[test]
fn thinking_is_requested_unless_the_last_assistant_tool_call_lost_its_thinking() {
    let cases = [
        (
            "tool loop with the last assistant thinking",
            history(vec![(
                vec![signed_thinking(VENDOR), call("c1")],
                result("c1"),
            )]),
            true,
        ),
        (
            "stripped last assistant",
            history(vec![(vec![call("c1")], result("c1"))]),
            false,
        ),
        (
            "last assistant with thinking of another vendor only",
            history(vec![(
                vec![signed_thinking("vendor-b"), call("c1")],
                result("c1"),
            )]),
            false,
        ),
        (
            "last assistant with thinking after its text",
            history(vec![(
                vec![says("Let me look."), signed_thinking(VENDOR), call("c1")],
                result("c1"),
            )]),
            false,
        ),
        (
            "stripped earlier assistant only",
            history(vec![
                (vec![call("c1")], result("c1")),
                (vec![signed_thinking(VENDOR), call("c2")], result("c2")),
            ]),
            true,
        ),
        (
            "no tool calls",
            history(vec![(vec![says("(thinking elided)")], says("Go on."))]),
            true,
        ),
    ];
    for (name, req, kept) in cases {
        let body = build(&req, &target(AuthMode::ApiKey), &mut load).expect("builds");
        assert_eq!(body.thinking.is_some(), kept, "{name}");
        assert_eq!(body.messages.len(), req.messages.len(), "{name}");
    }
}

#[test]
fn tool_ids_outside_the_vendor_pattern_are_rewritten_alike_in_call_and_result() {
    let req = history(vec![
        (vec![call("toolu_01-ok")], result("toolu_01-ok")),
        (vec![call("functions.read:0")], result("functions.read:0")),
        (vec![call("functions.read_0")], result("functions.read_0")),
    ]);
    let body = build(&req, &target(AuthMode::ApiKey), &mut load).expect("builds");
    let body = serde_json::to_value(&body).unwrap();
    let ids: Vec<(&str, &str)> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|m| m["content"].as_array().unwrap())
        .filter_map(|b| match b["type"].as_str()? {
            "tool_use" => Some(("call", b["id"].as_str()?)),
            "tool_result" => Some(("result", b["tool_use_id"].as_str()?)),
            _ => None,
        })
        .collect();
    let mapped = "qbx_66756e6374696f6e732e726561643a30";
    let other = "qbx_66756e6374696f6e732e726561645f30";
    assert_eq!(
        ids,
        [
            ("call", "toolu_01-ok"),
            ("result", "toolu_01-ok"),
            ("call", mapped),
            ("result", mapped),
            ("call", other),
            ("result", other),
        ]
    );
    assert_eq!(tool_id(""), "qbx_");
}

#[test]
fn unreadable_image_is_a_build_error() {
    let mut none = |_: &str| None;
    assert_eq!(
        build(&turn(), &target(AuthMode::ApiKey), &mut none),
        Err(BuildError::Image("/media/photo-1.png".into()))
    );
}

fn window(name: &str, utilization: f64, resets_at: u64, length_s: u32) -> WindowReport {
    WindowReport {
        name: name.into(),
        utilization,
        resets_at: Some(resets_at),
        length_s: Some(length_s),
    }
}

#[test]
fn unified_headers_become_windows() {
    let a = Answer::load("answer_200_allowed.json");
    let limits = rate_limits(&a.pairs());
    assert_eq!(limits.status.as_deref(), Some("allowed"));
    assert_eq!(limits.resets_at, Some(1_800_003_600));
    assert_eq!(limits.representative_claim.as_deref(), Some("five_hour"));
    assert_eq!(
        limits.windows,
        vec![
            window("five_hour", 0.42, 1_800_003_600, 18_000),
            window("seven_day", 0.1, 1_800_500_000, 604_800),
            window("seven_day_opus", 0.25, 1_800_500_000, 604_800),
        ]
    );
}

/// The mapping the gateway core applies to its seam's `FailureKind`, by the seam's names: the
/// binary converts this crate's mirror by name, so the names and both columns must agree.
#[test]
fn failure_kinds_map_as_the_gateway_core_does() {
    let cases = [
        (
            FailureKind::UsageLimit { resets_at: None },
            "usage_limit",
            ErrorClass::QuotaExhausted,
            Outcome::UsageLimit,
        ),
        (
            FailureKind::Auth,
            "auth",
            ErrorClass::Auth,
            Outcome::Http401,
        ),
        (
            FailureKind::RateLimited { retry_after: None },
            "rate_limited",
            ErrorClass::Overloaded,
            Outcome::Http429,
        ),
        (
            FailureKind::ModelUnavailable,
            "model_unavailable",
            ErrorClass::Unavailable,
            Outcome::ModelUnavailable,
        ),
        (
            FailureKind::Overloaded { retry_after: None },
            "overloaded",
            ErrorClass::Overloaded,
            Outcome::Error,
        ),
        (
            FailureKind::Unavailable,
            "unavailable",
            ErrorClass::Unavailable,
            Outcome::Error,
        ),
        (
            FailureKind::BadRequest,
            "bad_request",
            ErrorClass::BadRequest,
            Outcome::Error,
        ),
        (
            FailureKind::ContextTooLong,
            "context_too_long",
            ErrorClass::ContextTooLong,
            Outcome::Error,
        ),
    ];
    for (kind, name, class, outcome) in cases {
        assert_eq!(
            (kind.as_str(), kind.error_class(), kind.outcome()),
            (name, class, outcome)
        );
    }
}

#[test]
fn vendor_answers_classify() {
    let cases: &[(&str, FailureKind, ErrorClass, Outcome)] = &[
        (
            "answer_429_usage_limit.json",
            FailureKind::UsageLimit {
                resets_at: Some(1_800_018_000),
            },
            ErrorClass::QuotaExhausted,
            Outcome::UsageLimit,
        ),
        (
            "answer_429_limit_message.json",
            FailureKind::UsageLimit { resets_at: None },
            ErrorClass::QuotaExhausted,
            Outcome::UsageLimit,
        ),
        (
            "answer_429_short.json",
            FailureKind::RateLimited {
                retry_after: Some(30),
            },
            ErrorClass::Overloaded,
            Outcome::Http429,
        ),
        (
            "answer_401.json",
            FailureKind::Auth,
            ErrorClass::Auth,
            Outcome::Http401,
        ),
        (
            "answer_403.json",
            FailureKind::Auth,
            ErrorClass::Auth,
            Outcome::Http401,
        ),
        (
            "answer_404_model.json",
            FailureKind::ModelUnavailable,
            ErrorClass::Unavailable,
            Outcome::ModelUnavailable,
        ),
        (
            "answer_529.json",
            FailureKind::Overloaded {
                retry_after: Some(5),
            },
            ErrorClass::Overloaded,
            Outcome::Error,
        ),
        (
            "answer_400_too_long.json",
            FailureKind::ContextTooLong,
            ErrorClass::ContextTooLong,
            Outcome::Error,
        ),
        (
            "answer_400_invalid.json",
            FailureKind::BadRequest,
            ErrorClass::BadRequest,
            Outcome::Error,
        ),
        (
            "answer_400_credit_balance.json",
            FailureKind::UsageLimit { resets_at: None },
            ErrorClass::QuotaExhausted,
            Outcome::UsageLimit,
        ),
        (
            "answer_400_out_of_extra_usage.json",
            FailureKind::UsageLimit { resets_at: None },
            ErrorClass::QuotaExhausted,
            Outcome::UsageLimit,
        ),
        (
            "answer_500_html.json",
            FailureKind::Unavailable,
            ErrorClass::Unavailable,
            Outcome::Error,
        ),
    ];
    for (name, kind, class, outcome) in cases {
        let a = Answer::load(name);
        let f = classify_response(a.status, &a.pairs(), &a.body);
        assert_eq!(f.kind, *kind, "{name}");
        assert_eq!(f.kind.error_class(), *class, "{name}");
        assert_eq!(f.kind.outcome(), *outcome, "{name}");
        assert!(f.message.contains(&a.status.to_string()), "{name}");
    }
}

#[test]
fn a_usage_limit_reports_the_rejected_window_as_full() {
    let a = Answer::load("answer_429_usage_limit.json");
    let f = classify_response(a.status, &a.pairs(), &a.body);
    assert_eq!(
        f.windows,
        vec![
            window("five_hour", 1.0, 1_800_018_000, 18_000),
            window("seven_day", 0.8, 1_800_500_000, 604_800),
        ]
    );
    assert!(f.windows.iter().all(|w| w.resets_at > Some(NOW)));
}

fn msg(role: Role, text: &str) -> Message {
    Message {
        role,
        content: vec![Block::Text { text: text.into() }],
    }
}

/// A target on `model`.
fn on(model: &'static str) -> Target<'static> {
    Target {
        model,
        ..target(AuthMode::ApiKey)
    }
}

/// A model that takes mid-conversation system messages.
const SYSTEM_MODEL: &str = "claude-opus-5-5";

fn roles_and_system(req: &TurnRequest) -> (Vec<String>, Vec<String>) {
    roles_and_system_on(req, SYSTEM_MODEL)
}

fn roles_and_system_on(req: &TurnRequest, model: &'static str) -> (Vec<String>, Vec<String>) {
    let body =
        serde_json::to_value(build(req, &on(model), &mut load).expect("builds")).expect("json");
    let roles = body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .map(|m| m["role"].as_str().unwrap_or_default().to_owned())
        .collect();
    let system = body["system"]
        .as_array()
        .map(|b| {
            b.iter()
                .map(|x| x["text"].as_str().unwrap_or_default().to_owned())
                .collect()
        })
        .unwrap_or_default();
    (roles, system)
}

#[test]
fn a_system_message_after_a_user_turn_stays_in_place() {
    let mut req = turn();
    req.cache = None;
    req.messages = vec![
        msg(Role::User, "Hi"),
        msg(Role::System, "Be brief."),
        msg(Role::System, "Use metric units."),
    ];
    let (roles, system) = roles_and_system(&req);
    assert_eq!(roles, ["user", "system", "system"]);
    assert_eq!(system, ["You are a helpful assistant."]);
    let body = serde_json::to_value(build(&req, &on(SYSTEM_MODEL), &mut load).expect("builds"))
        .expect("json");
    assert_eq!(
        body["messages"][1],
        json!({"role": "system", "content": [{"type": "text", "text": "Be brief."}]})
    );

    req.messages.push(msg(Role::Assistant, "Done."));
    req.messages.push(msg(Role::User, "Again"));
    let (roles, _) = roles_and_system(&req);
    assert_eq!(roles, ["user", "system", "system", "assistant", "user"]);
}

#[test]
fn a_misplaced_system_message_joins_the_system_prompt() {
    let mut req = turn();
    req.cache = None;
    req.messages = vec![
        msg(Role::System, "First of all."),
        msg(Role::User, "Hi"),
        msg(Role::Assistant, "Hello."),
        msg(Role::System, "After the model."),
        msg(Role::User, "Bye"),
    ];
    let (roles, system) = roles_and_system(&req);
    assert_eq!(roles, ["user", "assistant", "user"]);
    assert_eq!(
        system,
        [
            "You are a helpful assistant.",
            "First of all.",
            "After the model."
        ]
    );

    // After a user turn but followed by another user turn: also lifted.
    req.messages = vec![
        msg(Role::User, "Hi"),
        msg(Role::System, "Between users."),
        msg(Role::User, "Again"),
    ];
    let (roles, system) = roles_and_system(&req);
    assert_eq!(roles, ["user", "user"]);
    assert_eq!(system, ["You are a helpful assistant.", "Between users."]);
}

#[test]
fn a_cached_turn_marks_the_trailing_system_message() {
    let mut req = turn();
    req.messages = vec![msg(Role::User, "Hi"), msg(Role::System, "Context.")];
    let body = serde_json::to_value(build(&req, &on(SYSTEM_MODEL), &mut load).expect("builds"))
        .expect("json");
    assert_eq!(body["messages"][1]["role"], "system");
    assert_eq!(
        body["messages"][1]["content"][0]["cache_control"],
        json!({"type": "ephemeral"})
    );
    assert_eq!(
        body["messages"][0]["content"][0]["cache_control"],
        json!({"type": "ephemeral"})
    );
}

fn native(name: &str, spec: Value, elsewhere: Elsewhere) -> Tool {
    Tool {
        name: name.into(),
        description: format!("{name} tool"),
        input_schema: obj(json!({"type": "object", "properties": {"input": {"type": "string"}}})),
        native: Some(NativeTool {
            api: NativeApi::OpenaiResponses,
            spec: obj(spec),
            elsewhere,
        }),
    }
}

#[test]
fn native_tools_of_another_api_become_functions_are_left_out_or_refused() {
    let mut req = turn();
    req.tools.push(native(
        "apply_patch",
        json!({"type": "custom", "name": "apply_patch"}),
        Elsewhere::Function,
    ));
    req.tools.push(native(
        "web_search",
        json!({"type": "web_search"}),
        Elsewhere::Omit,
    ));
    let body =
        serde_json::to_value(build(&req, &target(AuthMode::ApiKey), &mut load).expect("builds"))
            .expect("json");
    let names: Vec<&str> = body["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(names, ["read", "apply_patch"]);
    assert_eq!(body["tools"][1]["description"], "apply_patch tool");
    assert!(body["tools"][1].get("type").is_none());

    req.tools.push(native(
        "local_shell",
        json!({"type": "local_shell"}),
        Elsewhere::Refuse,
    ));
    let e = build(&req, &target(AuthMode::ApiKey), &mut load).expect_err("refused");
    assert_eq!(e, BuildError::Tool("local_shell".into()));
    assert!(e.to_string().contains("local_shell"));
}

#[test]
fn models_without_mid_conversation_system_messages_get_them_in_the_system_prompt() {
    let mut req = turn();
    req.cache = None;
    req.messages = vec![msg(Role::User, "Hi"), msg(Role::System, "Be brief.")];
    for model in [
        "claude-opus-5-5",
        "claude-sonnet-5-5",
        "claude-sonnet-5-6",
        "claude-haiku-5-5",
        "claude-fable-5-1",
    ] {
        assert_eq!(
            roles_and_system_on(&req, model).0,
            ["user", "system"],
            "{model}"
        );
    }
    for model in ["claude-sonnet-5", "claude-sonnet-4-5-20250929", "model-a"] {
        let (roles, system) = roles_and_system_on(&req, model);
        assert_eq!(roles, ["user"], "{model}");
        assert_eq!(
            system,
            ["You are a helpful assistant.", "Be brief."],
            "{model}"
        );
    }
}

#[test]
fn cache_auto_1h_puts_the_one_hour_ttl_on_every_breakpoint() {
    // A client that asks for a one-hour cache must get it upstream: with the default five
    // minutes every pause longer than that rewrites the whole prefix.
    let mut req = turn();
    req.cache = Some(CacheMode::Auto1h);
    for mode in [AuthMode::ApiKey, AuthMode::Oauth] {
        let body = serde_json::to_value(build(&req, &target(mode), &mut load).expect("builds"))
            .expect("json");
        let one_hour = json!({"type": "ephemeral", "ttl": "1h"});
        let system = body["system"].as_array().expect("system blocks");
        assert_eq!(system.last().expect("block")["cache_control"], one_hour);
        assert_eq!(body["messages"][0]["content"][1]["cache_control"], one_hour);
        assert_eq!(body["messages"][2]["content"][0]["cache_control"], one_hour);
        let marks = body.to_string().matches("cache_control").count();
        let hours = body.to_string().matches("\"ttl\":\"1h\"").count();
        assert_eq!((marks, hours), (3, 3), "{mode:?}");
    }
}

/// The turn of `turn_every_block.json`: every block kind, every place of a system message and
/// text that JSON escapes.
fn every_block() -> TurnRequest {
    serde_json::from_slice(&fixture("turn_every_block.json")).expect("a canonical turn")
}

/// `req` without thinking of another vendor than [`VENDOR`] and the messages this empties.
fn without_foreign_thinking(mut req: TurnRequest) -> TurnRequest {
    for m in &mut req.messages {
        m.content
            .retain(|b| !matches!(b, Block::Thinking { vendor, .. } if vendor != VENDOR));
    }
    req.messages.retain(|m| !m.content.is_empty());
    req
}

/// The vendor's prompt cache matches bytes, and the gateway builds the body in place of the client.
#[test]
fn the_body_keeps_its_bytes_and_leaves_out_foreign_thinking() {
    for (name, target) in [
        ("turn_every_block_api_key.json", on(SYSTEM_MODEL)),
        ("turn_every_block_oauth.json", target(AuthMode::Oauth)),
    ] {
        let body = |req: &TurnRequest| {
            let built = build(req, &target, &mut load).expect("builds");
            serde_json::to_string(&built).expect("json") + "\n"
        };
        let sent = body(&every_block());
        assert_eq!(sent.as_bytes(), fixture(name), "{name}: {sent}");
        assert_eq!(
            sent,
            body(&without_foreign_thinking(every_block())),
            "{name}"
        );
    }
}
