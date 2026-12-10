//! A `tool_result` holding an image (a screenshot tool's output): the front accepts it and the
//! Anthropic upstream gets its blocks back unchanged.

mod common;

use common::VENDOR;
use qb_anthropic::front::decode_request;
use qb_anthropic::request::{AuthMode, Target, build};
use qb_proto::{Block, ErrorClass, MediaType};
use serde_json::{Value, json};

const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

fn route_of(model: &str) -> Option<String> {
    (model == "claude-opus-5-5").then(|| "chat".to_owned())
}

fn request(output: &Value) -> Vec<u8> {
    json!({
        "model": "claude-opus-5-5",
        "max_tokens": 1024,
        "messages": [
            {"role": "user", "content": "Take a screenshot."},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_1", "name": "screenshot", "input": {}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": output},
                {"type": "text", "text": "What is on it?"}
            ]}
        ],
        "tools": [{"name": "screenshot", "input_schema": {"type": "object"}}]
    })
    .to_string()
    .into_bytes()
}

fn no_file(_: &str) -> Option<String> {
    None
}

#[test]
fn text_and_image_reach_the_anthropic_upstream_unchanged() {
    let output = json!([
        {"type": "text", "text": "screenshot taken"},
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": PNG}},
        {"type": "text", "text": "1 x 1 px"}
    ]);
    let got = decode_request(&request(&output), "msg-1", VENDOR, &route_of)
        .expect("a tool_result with an image decodes");
    let Block::ToolResult { content, parts, .. } = &got.turn.messages[2].content[0] else {
        panic!("not a tool_result");
    };
    assert_eq!(
        content,
        "screenshot taken\n[image omitted: image/png]\n1 x 1 px"
    );
    assert_eq!(parts.len(), 3);
    assert!(matches!(
        &parts[1],
        Block::Image { media_type: MediaType::Png, path: None, base64: Some(b) } if b == PNG
    ));
    got.turn.validate().expect("valid canonical turn");

    let target = Target {
        vendor: VENDOR,
        model: "model-a",
        effort: None,
        auth: AuthMode::ApiKey,
        adaptive_thinking: false,
    };
    let body = build(&got.turn, &target, &mut no_file).expect("builds");
    let body = serde_json::to_value(&body).expect("serialises");
    let sent = &body["messages"][2]["content"][0];
    assert_eq!(sent["type"], "tool_result");
    assert_eq!(sent["tool_use_id"], "toolu_1");
    assert_eq!(sent["content"], output);
}

#[test]
fn a_text_only_tool_result_stays_a_string() {
    let got = decode_request(
        &request(&json!([{"type": "text", "text": "a"}, {"type": "text", "text": "b"}])),
        "msg-1",
        VENDOR,
        &route_of,
    )
    .expect("decodes");
    let Block::ToolResult { content, parts, .. } = &got.turn.messages[2].content[0] else {
        panic!("not a tool_result");
    };
    assert_eq!(content, "a\nb");
    assert_eq!(parts, &Vec::<Block>::new());
}

#[test]
fn documents_and_url_images_become_markers_not_errors() {
    let got = decode_request(
        &request(&json!([
            {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0="}},
            {"type": "image", "source": {"type": "url", "url": "https://example.invalid/a.png"}}
        ])),
        "msg-1",
        VENDOR,
        &route_of,
    )
    .expect("decodes");
    let Block::ToolResult { content, parts, .. } = &got.turn.messages[2].content[0] else {
        panic!("not a tool_result");
    };
    assert_eq!(
        content,
        "[document omitted: application/pdf]\n[image omitted: non-base64 source]"
    );
    assert_eq!(parts, &Vec::<Block>::new());
}

#[test]
fn an_unsupported_image_type_in_a_tool_result_is_still_a_bad_request() {
    let e = decode_request(
        &request(&json!([
            {"type": "image", "source": {"type": "base64", "media_type": "image/bmp", "data": "Qk0="}}
        ])),
        "msg-1",
        VENDOR,
        &route_of,
    )
    .expect_err("bmp");
    assert_eq!(e.class, ErrorClass::BadRequest);
}
