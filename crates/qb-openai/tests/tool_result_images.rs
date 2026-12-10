//! A `tool_result` holding an image reaches an OpenAI upstream, which takes no image in a tool
//! output, as its text with an `[image omitted: <media_type>]` marker: no image part, no refusal.

mod common;

use common::{VENDOR, object};
use qb_openai::request::{AuthMode, Target};
use qb_proto::{Block, MediaType, Message, Role, TurnRequest};
use serde_json::json;

const MARKED: &str = "screenshot taken\n[image omitted: image/png]";

fn turn() -> TurnRequest {
    TurnRequest {
        route: "chat".into(),
        system: None,
        messages: vec![
            Message {
                role: Role::User,
                content: vec![Block::Text {
                    text: "Take a screenshot.".into(),
                }],
            },
            Message {
                role: Role::Assistant,
                content: vec![Block::ToolUse {
                    id: "call_1".into(),
                    name: "screenshot".into(),
                    input: object(json!({})),
                }],
            },
            Message {
                role: Role::User,
                content: vec![Block::ToolResult {
                    id: "call_1".into(),
                    content: MARKED.into(),
                    is_error: None,
                    parts: vec![
                        Block::Text {
                            text: "screenshot taken".into(),
                        },
                        Block::Image {
                            media_type: MediaType::Png,
                            path: None,
                            base64: Some("iVBORw0KGgo=".into()),
                        },
                    ],
                }],
            },
        ],
        tools: Vec::new(),
        max_tokens: 1024,
        effort: None,
        session_key: None,
        cache: None,
        request_id: "turn-1".into(),
        tag: None,
    }
}

#[test]
fn chat_completions_gets_the_marked_text() {
    let req = turn();
    req.validate().expect("valid");
    let body = serde_json::to_value(qb_openai::chat_upstream::build(&req, "m").expect("builds"))
        .expect("json");
    let tool = body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .find(|m| m["role"] == "tool")
        .expect("a tool message");
    assert_eq!(tool["tool_call_id"], "call_1");
    assert_eq!(tool["content"], MARKED);
    assert!(!body.to_string().contains("iVBORw0KGgo="));
}

#[test]
fn responses_gets_the_marked_text() {
    let at = Target {
        vendor: VENDOR,
        model: "model-o",
        effort: None,
        auth: AuthMode::ApiKey,
        reasoning: true,
    };
    let body = serde_json::to_value(qb_openai::request::build(&turn(), &at).expect("builds"))
        .expect("json");
    let output = body["input"]
        .as_array()
        .expect("input")
        .iter()
        .find(|i| i["type"] == "function_call_output")
        .expect("a function_call_output");
    assert_eq!(output["call_id"], "call_1");
    assert_eq!(output["output"], MARKED);
    assert!(!body.to_string().contains("iVBORw0KGgo="));
}
