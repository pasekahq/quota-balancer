//! Upstream direction, answer side: Anthropic stream events become canonical C4 content events.
//!
//! [`Translator`] is the stateful mapping of decoded [`Event`]s; [`Reader`] puts the SSE parser
//! in front of it so the caller feeds raw response bytes. Neither emits `route`, `stop` or
//! `error`: the core owns those, and gets the stop reason or a [`Failure`] back instead.

use std::collections::HashMap;

use qb_proto::tail::EventTail;
use qb_proto::{Object, StopReason, StreamEvent, Thinking, ToolCall, Usage};
use serde::Deserialize;
use serde_json::Value;

use crate::limits::{Failure, FailureKind, RateLimits, classify_stream_error};
use crate::request::thinking_to_opaque;
use crate::sse::{self, Frame};
use crate::wire::{ContentBlock, Delta, Event, ToolInput, WireUsage};

/// Bound of the bytes one open block accumulates (tool input JSON, thinking text and signature).
/// About 190 000 characters, beyond the longest output a model writes into one block.
pub const MAX_BLOCK_BYTES: usize = 768 << 10;

/// Where a stream is after an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// More events are expected.
    Continue,
    /// `message_stop` arrived; the stream is complete.
    Finished(StopReason),
}

/// The canonical stop reason of a vendor `stop_reason`; unknown reasons end normally.
pub fn stop_reason(s: &str) -> StopReason {
    match s {
        "tool_use" => StopReason::ToolUse,
        "max_tokens" | "model_context_window_exceeded" => StopReason::MaxTokens,
        "refusal" => StopReason::Refusal,
        _ => StopReason::End,
    }
}

/// The vendor `stop_reason` of a canonical one.
pub fn stop_reason_name(r: StopReason) -> &'static str {
    match r {
        StopReason::End => "end_turn",
        StopReason::ToolUse => "tool_use",
        StopReason::MaxTokens => "max_tokens",
        StopReason::Refusal => "refusal",
    }
}

/// Canonical counts from vendor counts.
pub fn usage(u: &WireUsage) -> Usage {
    Usage {
        input: u.input_tokens.unwrap_or(0),
        output: u.output_tokens.unwrap_or(0),
        cache_read: u.cache_read_input_tokens.unwrap_or(0),
        cache_write: u.cache_creation_input_tokens.unwrap_or(0),
    }
}

#[derive(Debug)]
enum Open {
    Text,
    ToolUse {
        id: String,
        name: String,
        json: String,
    },
    Thinking {
        text: String,
        signature: String,
    },
    Redacted(String),
    Skipped,
}

/// Translates one Anthropic stream into canonical events.
#[derive(Debug)]
pub struct Translator {
    vendor: String,
    limits: RateLimits,
    open: Option<(u32, Open)>,
    usage: WireUsage,
    stop: Option<StopReason>,
    /// The vendor's own name of `stop`.
    stop_name: Option<String>,
    started: bool,
    finished: Option<StopReason>,
    model: Option<String>,
    refusal_category: Option<String>,
    tool_names: HashMap<String, String>,
    /// A `tool_use` block's input was not a JSON object: an error unless the message stops for
    /// `max_tokens` or `refusal`, which cut it.
    cut_tool: bool,
    /// The type of the stream's `error` event.
    error: Option<String>,
}

/// Whether a stop for `reason` may cut a tool call's input mid-JSON: the call is dropped.
fn cuts(reason: StopReason) -> bool {
    matches!(reason, StopReason::MaxTokens | StopReason::Refusal)
}

fn malformed(what: &str) -> Failure {
    Failure::new(
        FailureKind::Unavailable,
        format!("malformed vendor stream: {what}"),
    )
}

impl Translator {
    /// A translator for a stream of the vendor named `vendor`, whose response headers carried
    /// `limits` (used to classify an `error` event).
    pub fn new(vendor: &str, limits: RateLimits) -> Self {
        Self {
            vendor: vendor.to_owned(),
            limits,
            open: None,
            usage: WireUsage::default(),
            stop: None,
            stop_name: None,
            started: false,
            finished: None,
            model: None,
            refusal_category: None,
            tool_names: HashMap::new(),
            cut_tool: false,
            error: None,
        }
    }

    /// The same translator, giving a tool call named by a key of `wire_to_client` the value
    /// instead: the inverse of [`crate::request::wire_tool_names`].
    #[must_use]
    pub fn with_tool_names(mut self, wire_to_client: HashMap<String, String>) -> Self {
        self.tool_names = wire_to_client;
        self
    }

    /// Translates one event, appending canonical events to `out`.
    ///
    /// # Errors
    /// The stream's `error` event, classified, or [`FailureKind::Unavailable`] for events out of
    /// order, tool input that is not a JSON object, a block over [`MAX_BLOCK_BYTES`], or events
    /// after `message_stop`.
    pub fn push(&mut self, event: Event, out: &mut Vec<StreamEvent>) -> Result<Progress, Failure> {
        if self.finished.is_some() {
            return match event {
                Event::Ping | Event::Other => Ok(Progress::Continue),
                _ => Err(malformed("event after message_stop")),
            };
        }
        match event {
            Event::MessageStart { message } => {
                if self.started {
                    return Err(malformed("second message_start"));
                }
                self.started = true;
                self.merge_usage(&message.usage);
                self.model = Some(message.model).filter(|m| !m.is_empty());
                out.push(StreamEvent::Usage {
                    usage: usage(&self.usage),
                });
            }
            Event::ContentBlockStart {
                index,
                content_block,
            } => self.start_block(index, content_block, out)?,
            Event::ContentBlockDelta { index, delta } => self.delta(index, delta, out)?,
            Event::ContentBlockStop { index } => {
                // A block stays open on a failure, for `open_index`.
                let Some((_, open)) = self.open.take_if(|(at, _)| *at == index) else {
                    return Err(malformed(if self.open.is_some() {
                        "stop for another block"
                    } else {
                        "stop outside a block"
                    }));
                };
                self.close(open, out);
            }
            Event::MessageDelta { delta, usage: u } => {
                self.require_started()?;
                self.merge_usage(&u);
                if let Some(reason) = delta.stop_reason.as_deref() {
                    let stop = stop_reason(reason);
                    self.stop = Some(stop);
                    self.stop_name = Some(reason.to_owned());
                    self.refusal_category = delta
                        .stop_details
                        .and_then(|d| d.category)
                        .filter(|c| stop == StopReason::Refusal && !c.is_empty());
                }
                if self.cut_tool && !self.stop.is_some_and(cuts) {
                    return Err(malformed("tool input is not a JSON object"));
                }
                out.push(StreamEvent::Usage {
                    usage: usage(&self.usage),
                });
            }
            Event::MessageStop => {
                self.require_started()?;
                let stop = self.stop.unwrap_or(StopReason::End);
                // The vendor may refuse in the middle of a block and leave it open: the turn is
                // refused, and what the block held is dropped.
                if self.open.is_some() && stop != StopReason::Refusal {
                    return Err(malformed("message_stop inside a block"));
                }
                if self.cut_tool && !cuts(stop) {
                    return Err(malformed("tool input is not a JSON object"));
                }
                self.finished = Some(stop);
                return Ok(Progress::Finished(stop));
            }
            Event::Error { error } => {
                let failure = classify_stream_error(&error, &self.limits);
                self.error = Some(error.kind);
                return Err(failure);
            }
            Event::Ping | Event::Other => {}
        }
        Ok(Progress::Continue)
    }

    /// How the stream ended once the vendor closed it: a `refusal` stands without `message_stop`.
    ///
    /// # Errors
    /// [`FailureKind::Unavailable`] when `message_stop` never arrived.
    pub fn finish(&self) -> Result<StopReason, Failure> {
        self.finished
            .or(self.stop.filter(|s| *s == StopReason::Refusal))
            .ok_or_else(|| malformed("stream ended before message_stop"))
    }

    /// The quota windows of the response headers, for qbd's report.
    pub fn windows(&self) -> &[qb_proto::WindowReport] {
        &self.limits.windows
    }

    /// The model `message_start` named; `None` before it or when it was empty.
    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    /// The `stop_details.category` of a `refusal`; `None` for any other stop or a null category.
    pub fn refusal_category(&self) -> Option<&str> {
        self.refusal_category.as_deref()
    }

    /// The `stop_reason` of the last `message_delta` that had one, as the vendor named it.
    pub fn vendor_stop(&self) -> Option<&str> {
        self.stop_name.as_deref()
    }

    /// The type of the `error` event that failed the stream.
    pub fn vendor_error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// The index of the block that is open, also after the stream ended inside it.
    pub fn open_index(&self) -> Option<u32> {
        self.open.as_ref().map(|(at, _)| *at)
    }

    fn start_block(
        &mut self,
        index: u32,
        content_block: ContentBlock,
        out: &mut Vec<StreamEvent>,
    ) -> Result<(), Failure> {
        self.require_started()?;
        if self.open.is_some() {
            return Err(malformed("block started before the previous one stopped"));
        }
        if self.cut_tool {
            return Err(malformed("tool input is not a JSON object"));
        }
        let open = match content_block {
            ContentBlock::Text { text, .. } => {
                if !text.is_empty() {
                    out.push(StreamEvent::TextDelta {
                        text: text.into_owned(),
                    });
                }
                Open::Text
            }
            ContentBlock::ToolUse {
                id, name, input, ..
            } => Open::ToolUse {
                id,
                name,
                json: match input {
                    ToolInput::Owned(Value::Object(m)) if !m.is_empty() => {
                        Value::Object(m).to_string()
                    }
                    _ => String::new(),
                },
            },
            ContentBlock::Thinking {
                thinking,
                signature,
            } => Open::Thinking {
                text: thinking,
                signature,
            },
            ContentBlock::RedactedThinking { data } => Open::Redacted(data),
            _ => Open::Skipped,
        };
        self.open = Some((index, open));
        Ok(())
    }

    fn delta(
        &mut self,
        index: u32,
        delta: Delta,
        out: &mut Vec<StreamEvent>,
    ) -> Result<(), Failure> {
        let Some((at, open)) = self.open.as_mut() else {
            return Err(malformed("delta outside a block"));
        };
        if *at != index {
            return Err(malformed("delta for another block"));
        }
        let held = match open {
            Open::ToolUse { json, .. } => json.len(),
            Open::Thinking { text, signature } => text.len() + signature.len(),
            Open::Text | Open::Redacted(_) | Open::Skipped => 0,
        };
        let added = match &delta {
            Delta::InputJsonDelta { partial_json: s }
            | Delta::ThinkingDelta { thinking: s }
            | Delta::SignatureDelta { signature: s } => s.len(),
            Delta::TextDelta { .. } | Delta::Other => 0,
        };
        if held + added > MAX_BLOCK_BYTES {
            return Err(malformed("a content block exceeds the size bound"));
        }
        match (open, delta) {
            (Open::Text, Delta::TextDelta { text }) => {
                if !text.is_empty() {
                    out.push(StreamEvent::TextDelta { text });
                }
            }
            (Open::ToolUse { json, .. }, Delta::InputJsonDelta { partial_json }) => {
                json.push_str(&partial_json);
            }
            (Open::Thinking { text, .. }, Delta::ThinkingDelta { thinking }) => {
                text.push_str(&thinking);
            }
            (Open::Thinking { signature, .. }, Delta::SignatureDelta { signature: s }) => {
                signature.push_str(&s);
            }
            (Open::Skipped, _) | (_, Delta::Other) => {}
            _ => return Err(malformed("delta of the wrong type for its block")),
        }
        Ok(())
    }

    fn require_started(&self) -> Result<(), Failure> {
        if self.started {
            Ok(())
        } else {
            Err(malformed("event before message_start"))
        }
    }

    fn merge_usage(&mut self, u: &WireUsage) {
        let keep = |new: Option<u64>, old: Option<u64>| new.or(old);
        self.usage = WireUsage {
            input_tokens: keep(u.input_tokens, self.usage.input_tokens),
            cache_creation_input_tokens: keep(
                u.cache_creation_input_tokens,
                self.usage.cache_creation_input_tokens,
            ),
            cache_read_input_tokens: keep(
                u.cache_read_input_tokens,
                self.usage.cache_read_input_tokens,
            ),
            output_tokens: keep(u.output_tokens, self.usage.output_tokens),
        };
    }

    fn close(&mut self, open: Open, out: &mut Vec<StreamEvent>) {
        match open {
            Open::Text | Open::Skipped => {}
            Open::ToolUse { id, name, json } => {
                let name = self.tool_names.get(&name).cloned().unwrap_or(name);
                let input = if json.trim().is_empty() {
                    Object::new()
                } else {
                    let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(json.as_bytes())
                    else {
                        // `max_tokens` cuts the input mid-JSON; the `message_delta` after this
                        // block brings the stop reason that decides.
                        self.cut_tool = true;
                        return;
                    };
                    m
                };
                out.push(StreamEvent::ToolCall {
                    tool_call: ToolCall { id, name, input },
                });
            }
            Open::Thinking { text, signature } => {
                let block = ContentBlock::Thinking {
                    thinking: text,
                    signature,
                };
                out.push(self.thinking(&block));
            }
            Open::Redacted(data) => {
                out.push(self.thinking(&ContentBlock::RedactedThinking { data }));
            }
        }
    }

    fn thinking(&self, block: &ContentBlock) -> StreamEvent {
        StreamEvent::Thinking {
            thinking: Thinking {
                vendor: self.vendor.clone(),
                opaque: thinking_to_opaque(block),
            },
        }
    }
}

/// SSE bytes in, canonical events out: [`sse::Parser`] plus [`Translator`].
#[derive(Debug)]
pub struct Reader {
    parser: sse::Parser,
    frames: Vec<Frame>,
    translator: Translator,
    events: EventTail,
    /// The type of the block that started last.
    block: String,
}

/// The type of the block a `content_block_start` starts, also one this crate skips.
#[derive(Deserialize)]
struct Started {
    content_block: Typed,
}

#[derive(Deserialize)]
struct Typed {
    #[serde(rename = "type")]
    kind: String,
}

impl Reader {
    /// A reader for one response of `vendor` with `limits` from its headers.
    pub fn new(vendor: &str, limits: RateLimits) -> Self {
        Self {
            parser: sse::Parser::default(),
            frames: Vec::new(),
            translator: Translator::new(vendor, limits),
            events: EventTail::default(),
            block: String::new(),
        }
    }

    /// The same reader, mapping tool call names back as [`Translator::with_tool_names`].
    #[must_use]
    pub fn with_tool_names(mut self, wire_to_client: HashMap<String, String>) -> Self {
        self.translator = self.translator.with_tool_names(wire_to_client);
        self
    }

    /// Feeds response bytes, appending canonical events to `out`.
    ///
    /// # Errors
    /// As [`Translator::push`], plus [`FailureKind::Unavailable`] for an oversized event or event
    /// data that is not a JSON event object.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<StreamEvent>) -> Result<Progress, Failure> {
        self.parser
            .feed(chunk, &mut self.frames)
            .map_err(|e| malformed(&e.to_string()))?;
        let mut progress = Progress::Continue;
        for frame in self.frames.drain(..) {
            self.events.push(&frame.event);
            let Some(event) = decode(&frame)? else {
                continue;
            };
            if matches!(event, Event::ContentBlockStart { .. })
                && self.translator.open_index().is_none()
            {
                self.block = serde_json::from_slice::<Started>(frame.data.as_bytes())
                    .map(|s| s.content_block.kind)
                    .unwrap_or_default();
            }
            if let Progress::Finished(stop) = self.translator.push(event, out)? {
                progress = Progress::Finished(stop);
            }
        }
        Ok(progress)
    }

    /// How the stream ended once the vendor closed it; see [`Translator::finish`].
    ///
    /// # Errors
    /// [`FailureKind::Unavailable`] when `message_stop` never arrived.
    pub fn finish(&self) -> Result<StopReason, Failure> {
        self.translator.finish()
    }

    /// The quota windows of the response headers.
    pub fn windows(&self) -> &[qb_proto::WindowReport] {
        self.translator.windows()
    }

    /// The answering model; see [`Translator::model`].
    pub fn model(&self) -> Option<&str> {
        self.translator.model()
    }

    /// The refusal category; see [`Translator::refusal_category`].
    pub fn refusal_category(&self) -> Option<&str> {
        self.translator.refusal_category()
    }

    /// The vendor's stop reason; see [`Translator::vendor_stop`].
    pub fn vendor_stop(&self) -> Option<&str> {
        self.translator.vendor_stop()
    }

    /// Whether the vendor stopped the answer with a `refusal`, also before the stream's end.
    pub fn refused(&self) -> bool {
        self.translator.stop == Some(StopReason::Refusal)
    }

    /// The type of the stream's `error` event; see [`Translator::vendor_error`].
    pub fn vendor_error(&self) -> Option<&str> {
        self.translator.vendor_error()
    }

    /// Index and type of the block that is open, also after the stream ended inside it.
    pub fn open_block(&self) -> Option<(u32, &str)> {
        let at = self.translator.open_index()?;
        Some((at, self.block.as_str()))
    }

    /// The types of the events read so far, up to the one that ended the stream.
    pub fn events(&self) -> &EventTail {
        &self.events
    }
}

/// Event names of the Messages stream.
const KNOWN: &[&str] = &[
    "message_start",
    "content_block_start",
    "content_block_delta",
    "content_block_stop",
    "message_delta",
    "message_stop",
    "ping",
    "error",
];

/// Decodes one frame; `Ok(None)` for a frame that is not an Anthropic event (unknown type or no
/// JSON object with a `type`, or non-JSON data of an unknown event).
///
/// # Errors
/// [`FailureKind::Unavailable`] for a known event type whose payload does not decode.
pub fn decode(frame: &Frame) -> Result<Option<Event>, Failure> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(frame.data.as_bytes()) else {
        return if KNOWN.contains(&frame.event.as_str()) && frame.event != "ping" {
            Err(malformed("event data is not a JSON object"))
        } else {
            Ok(None)
        };
    };
    if !map.get("type").is_some_and(Value::is_string) {
        return Ok(None);
    }
    match serde_json::from_value::<Event>(Value::Object(map)) {
        Ok(Event::Other) => Ok(None),
        Ok(event) => Ok(Some(event)),
        Err(_) => Err(malformed("event payload does not match its type")),
    }
}
