//! Upstream direction, answer side: Responses stream events become canonical C4 content events.
//!
//! [`Translator`] is the stateful mapping of decoded [`ResponseEvent`]s; [`Reader`] puts the SSE
//! parser in front of it so the caller feeds raw response bytes. Neither emits `route`, `stop` or
//! `error`: the core owns those, and gets the stop reason or a [`Failure`] back instead.

use qb_proto::tail::EventTail;
use qb_proto::{Object, StopReason, StreamEvent, Thinking, ToolCall, Usage, WindowReport};
use serde_json::Value;

use crate::limits::{Failure, FailureKind, RateLimits, classify_stream_error};
use crate::request::{CUSTOM_INPUT, TOOL_SEARCH, join_namespace, reasoning_to_opaque};
use crate::sse::{self, Frame};
use crate::wire::{Content, Item, ResponseEvent, ResponseObject, ResponsesUsage, event};

/// Bound of the bytes the open items of a stream accumulate (function call arguments). About
/// 190 000 characters, beyond the longest output a model writes into one call.
pub const MAX_BLOCK_BYTES: usize = 768 << 10;

/// The event bound for an answer to an upstream body of `request_bytes`: the vendor repeats the
/// request's instructions and tools in every lifecycle event, and `response.completed` the whole
/// output too, so the bound is the body plus [`sse::MAX_EVENT_BYTES`].
pub fn event_bound(request_bytes: usize) -> usize {
    request_bytes.saturating_add(sse::MAX_EVENT_BYTES)
}

/// Bound of the items open at once.
pub(crate) const MAX_OPEN_ITEMS: usize = 64;

/// Where a stream is after an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// More events are expected.
    Continue,
    /// `response.completed` or `response.incomplete` arrived; the stream is complete.
    Finished(StopReason),
}

/// The canonical stop reason of an `incomplete_details.reason`.
pub fn incomplete_reason(reason: &str) -> StopReason {
    match reason {
        "content_filter" => StopReason::Refusal,
        _ => StopReason::MaxTokens,
    }
}

/// Canonical counts from vendor counts: `input` excludes the cached tokens, which the vendor
/// counts inside `input_tokens`.
pub fn usage(u: &ResponsesUsage) -> Usage {
    let cached = u.input_tokens_details.map_or(0, |d| d.cached_tokens);
    counts(u.input_tokens, cached, u.output_tokens)
}

/// Canonical counts of an OpenAI answer's input (cached included), cached and output tokens.
pub(crate) fn counts(input: u64, cached: u64, output: u64) -> Usage {
    Usage {
        input: input.saturating_sub(cached),
        output,
        cache_read: cached,
        cache_write: 0,
    }
}

/// The input of a function call's arguments string: empty is `{}`; `None` unless a JSON object.
pub(crate) fn call_input(args: &str) -> Option<Object> {
    if args.trim().is_empty() {
        return Some(Object::new());
    }
    match serde_json::from_slice::<Value>(args.as_bytes()) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

#[derive(Debug)]
enum Open {
    Message {
        streamed: bool,
    },
    Function {
        call_id: String,
        name: String,
        args: String,
    },
    Reasoning,
    Skipped,
}

/// Translates one Responses stream into canonical events.
#[derive(Debug)]
pub struct Translator {
    vendor: String,
    limits: RateLimits,
    open: Vec<(u32, Open)>,
    held: usize,
    started: bool,
    tool_calls: bool,
    refused: bool,
    /// The `call_id` of a function call whose arguments were not a JSON object: an error unless
    /// the response ends incomplete for its output token limit, which cut them.
    cut_call: Option<String>,
    finished: Option<StopReason>,
    model: Option<String>,
    /// The code of the stream's `error` or `response.failed`.
    error: Option<String>,
}

impl Open {
    fn kind(&self) -> &'static str {
        match self {
            Self::Message { .. } => "message",
            Self::Function { .. } => "function_call",
            Self::Reasoning => "reasoning",
            Self::Skipped => "other",
        }
    }
}

pub(crate) fn malformed(what: &str) -> Failure {
    Failure::new(
        FailureKind::Unavailable,
        format!("malformed vendor stream: {what}"),
    )
}

/// The event types the translator acts on; others are skipped.
const KNOWN: &[&str] = &[
    event::CREATED,
    event::IN_PROGRESS,
    event::OUTPUT_ITEM_ADDED,
    event::OUTPUT_ITEM_DONE,
    event::OUTPUT_TEXT_DELTA,
    event::REFUSAL_DELTA,
    event::FUNCTION_CALL_ARGUMENTS_DELTA,
    event::FUNCTION_CALL_ARGUMENTS_DONE,
    event::COMPLETED,
    event::INCOMPLETE,
    event::FAILED,
    event::ERROR,
];

impl Translator {
    /// A translator for a stream of the vendor named `vendor`, whose response headers carried
    /// `limits` (used to classify an error event).
    pub fn new(vendor: &str, limits: RateLimits) -> Self {
        Self {
            vendor: vendor.to_owned(),
            limits,
            open: Vec::new(),
            held: 0,
            started: false,
            tool_calls: false,
            refused: false,
            cut_call: None,
            finished: None,
            model: None,
            error: None,
        }
    }

    /// Translates one event, appending canonical events to `out`.
    ///
    /// # Errors
    /// The stream's `error` or `response.failed`, classified, or [`FailureKind::Unavailable`]
    /// for events out of order, arguments that are not a JSON object, open items over
    /// [`MAX_BLOCK_BYTES`], or events after the end.
    pub fn push(
        &mut self,
        ev: ResponseEvent,
        out: &mut Vec<StreamEvent>,
    ) -> Result<Progress, Failure> {
        let kind = ev.kind.as_str();
        if !KNOWN.contains(&kind) {
            return Ok(Progress::Continue);
        }
        if self.finished.is_some() {
            return Err(malformed("event after the response ended"));
        }
        if let Some(r) = ev.response.as_ref().filter(|r| !r.model.is_empty()) {
            self.model = Some(r.model.clone());
        }
        match kind {
            event::CREATED => {
                if self.started {
                    return Err(malformed("second response.created"));
                }
                self.started = true;
            }
            event::IN_PROGRESS => self.started = true,
            event::ERROR => {
                let code = ev.code.unwrap_or_default();
                let message = ev.message.as_deref().unwrap_or_default();
                let failure = classify_stream_error(&code, message, &self.limits);
                self.error = Some(code);
                return Err(failure);
            }
            event::FAILED => {
                let e = ev.response.and_then(|r| r.error).unwrap_or_default();
                let code = e.code.unwrap_or_default();
                let message = e.message.as_deref().unwrap_or_default();
                let failure = classify_stream_error(&code, message, &self.limits);
                self.error = Some(code);
                return Err(failure);
            }
            _ => {
                self.require_started()?;
                return self.content(ev, out);
            }
        }
        Ok(Progress::Continue)
    }

    fn content(
        &mut self,
        ev: ResponseEvent,
        out: &mut Vec<StreamEvent>,
    ) -> Result<Progress, Failure> {
        match ev.kind.as_str() {
            event::OUTPUT_ITEM_ADDED => {
                if self.cut_call.is_some() {
                    return Err(malformed("function arguments are not a JSON object"));
                }
                let index = index(&ev)?;
                let item = ev
                    .item
                    .ok_or_else(|| malformed("item event without item"))?;
                self.add(index, item)?;
            }
            event::OUTPUT_TEXT_DELTA | event::REFUSAL_DELTA => {
                let refusal = ev.kind == event::REFUSAL_DELTA;
                let at = index(&ev)?;
                match self.find(at) {
                    Some(Open::Message { streamed }) => *streamed = true,
                    _ => return Err(malformed("text delta outside a message")),
                }
                self.refused |= refusal;
                if let Some(text) = ev.delta.filter(|t| !t.is_empty()) {
                    out.push(StreamEvent::TextDelta { text });
                }
            }
            event::FUNCTION_CALL_ARGUMENTS_DELTA | event::FUNCTION_CALL_ARGUMENTS_DONE => {
                let at = index(&ev)?;
                let done = ev.kind == event::FUNCTION_CALL_ARGUMENTS_DONE;
                let piece = if done { ev.arguments } else { ev.delta }.unwrap_or_default();
                let held = self.held;
                let Some(Open::Function { args, .. }) = self.find(at) else {
                    return Err(malformed("arguments outside a function call"));
                };
                let before = args.len();
                let after = if done {
                    piece.len()
                } else {
                    before + piece.len()
                };
                if held - before + after > MAX_BLOCK_BYTES {
                    return Err(malformed("open items exceed the size bound"));
                }
                if done {
                    *args = piece;
                } else {
                    args.push_str(&piece);
                }
                self.held = held - before + after;
            }
            event::OUTPUT_ITEM_DONE => {
                let at = index(&ev)?;
                let item = ev
                    .item
                    .ok_or_else(|| malformed("item event without item"))?;
                self.done(at, item, out)?;
            }
            event::COMPLETED | event::INCOMPLETE => {
                let progress = self.end(&ev, out);
                if self.cut_call.is_some() && self.finished != Some(StopReason::MaxTokens) {
                    return Err(malformed("function arguments are not a JSON object"));
                }
                return Ok(progress);
            }
            _ => {}
        }
        Ok(Progress::Continue)
    }

    fn add(&mut self, at: u32, item: Item) -> Result<(), Failure> {
        if self.open.iter().any(|(i, _)| *i == at) {
            return Err(malformed("item added twice"));
        }
        if self.open.len() >= MAX_OPEN_ITEMS {
            return Err(malformed("too many open items"));
        }
        let open = match item.kind.as_deref() {
            Some("message") => Open::Message { streamed: false },
            Some("function_call") => {
                let args = item.arguments_text();
                if self.held + args.len() > MAX_BLOCK_BYTES {
                    return Err(malformed("open items exceed the size bound"));
                }
                self.held += args.len();
                Open::Function {
                    call_id: item.call_id.unwrap_or_default(),
                    name: item.name.unwrap_or_default(),
                    args,
                }
            }
            Some("reasoning") => Open::Reasoning,
            _ => Open::Skipped,
        };
        self.open.push((at, open));
        Ok(())
    }

    fn find(&mut self, at: u32) -> Option<&mut Open> {
        self.open.iter_mut().find(|(i, _)| *i == at).map(|(_, o)| o)
    }

    /// Closes the item at `at`. The done item is authoritative; an item that was never added is
    /// taken from it alone.
    fn done(&mut self, at: u32, item: Item, out: &mut Vec<StreamEvent>) -> Result<(), Failure> {
        let open = match self.open.iter().position(|(i, _)| *i == at) {
            Some(p) => Some(self.open.remove(p).1),
            None => None,
        };
        if let Some(Open::Function { args, .. }) = &open {
            self.held -= args.len();
        }
        match item.kind.as_deref() {
            Some("function_call") => {
                let (call_id, name, args) = match open {
                    Some(Open::Function {
                        call_id,
                        name,
                        args,
                    }) => (call_id, name, args),
                    None => Default::default(),
                    Some(_) => return Err(malformed("item changed its type")),
                };
                let done_args = item.arguments_text();
                let id = item.call_id.filter(|s| !s.is_empty()).unwrap_or(call_id);
                let name = item.name.filter(|s| !s.is_empty()).unwrap_or(name);
                let args = if done_args.is_empty() {
                    args
                } else {
                    done_args
                };
                if id.is_empty() || name.is_empty() {
                    return Err(malformed("function call without call_id or name"));
                }
                let Some(input) = call_input(&args) else {
                    // Arguments cut by the output token limit; `end` decides.
                    self.cut_call = Some(id);
                    return Ok(());
                };
                let name = join_namespace(item.namespace, name);
                self.tool_calls = true;
                out.push(StreamEvent::ToolCall {
                    tool_call: ToolCall { id, name, input },
                });
            }
            Some("custom_tool_call") => {
                let (Some(id), Some(name)) = (
                    item.call_id.filter(|s| !s.is_empty()),
                    item.name.filter(|s| !s.is_empty()),
                ) else {
                    return Err(malformed("custom tool call without call_id or name"));
                };
                let mut input = Object::new();
                input.insert(
                    CUSTOM_INPUT.into(),
                    Value::String(item.input.unwrap_or_default()),
                );
                let name = join_namespace(item.namespace, name);
                self.tool_calls = true;
                out.push(StreamEvent::ToolCall {
                    tool_call: ToolCall { id, name, input },
                });
            }
            // A search the client runs; the vendor runs a `server` one itself.
            Some("tool_search_call") if item.execution.as_deref() == Some("client") => {
                let Some(id) = item.call_id.clone().filter(|s| !s.is_empty()) else {
                    return Err(malformed("tool search call without call_id"));
                };
                let input = match item.arguments {
                    Some(Value::Object(m)) => m,
                    None | Some(Value::Null) => Object::new(),
                    Some(other) => call_input(
                        &other
                            .as_str()
                            .map_or_else(|| other.to_string(), str::to_owned),
                    )
                    .ok_or_else(|| malformed("tool search arguments are not a JSON object"))?,
                };
                self.tool_calls = true;
                out.push(StreamEvent::ToolCall {
                    tool_call: ToolCall {
                        id,
                        name: TOOL_SEARCH.into(),
                        input,
                    },
                });
            }
            Some("reasoning") => {
                if let Some(opaque) = reasoning_to_opaque(&item) {
                    out.push(StreamEvent::Thinking {
                        thinking: Thinking {
                            vendor: self.vendor.clone(),
                            opaque,
                        },
                    });
                }
            }
            Some("message") => {
                let streamed = matches!(open, Some(Open::Message { streamed: true }));
                if !streamed {
                    self.unstreamed_text(&item, out);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The text of a message item whose deltas never came.
    fn unstreamed_text(&mut self, item: &Item, out: &mut Vec<StreamEvent>) {
        let Some(Content::Parts(parts)) = &item.content else {
            return;
        };
        for p in parts {
            let text = match p.kind.as_str() {
                "output_text" => p.text.as_deref(),
                "refusal" => {
                    self.refused = true;
                    p.refusal.as_deref()
                }
                _ => None,
            };
            if let Some(text) = text.filter(|t| !t.is_empty()) {
                out.push(StreamEvent::TextDelta { text: text.into() });
            }
        }
    }

    fn end(&mut self, ev: &ResponseEvent, out: &mut Vec<StreamEvent>) -> Progress {
        let response = ev.response.as_deref().cloned().unwrap_or_default();
        if let Some(u) = &response.usage {
            out.push(StreamEvent::Usage { usage: usage(u) });
        }
        let stop = stop_of(
            ev.kind == event::INCOMPLETE,
            &response,
            self.tool_calls,
            self.refused,
        );
        self.open.clear();
        self.held = 0;
        self.finished = Some(stop);
        Progress::Finished(stop)
    }

    /// How the stream ended once the vendor closed it.
    ///
    /// # Errors
    /// [`FailureKind::Unavailable`] when `response.completed` never arrived.
    pub fn finish(&self) -> Result<StopReason, Failure> {
        self.finished
            .ok_or_else(|| malformed("stream ended before response.completed"))
    }

    /// The quota windows of the response headers, for qbd's report.
    pub fn windows(&self) -> &[WindowReport] {
        &self.limits.windows
    }

    /// The `model` of the latest `response` that named one; `None` before any did.
    pub fn model(&self) -> Option<&str> {
        self.model.as_deref()
    }

    /// The code of the `error` or `response.failed` that failed the stream; empty without one.
    pub fn vendor_error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Index and type of the oldest item that is open.
    pub fn open_item(&self) -> Option<(u32, &'static str)> {
        self.open.first().map(|(at, open)| (*at, open.kind()))
    }

    fn require_started(&self) -> Result<(), Failure> {
        if self.started {
            Ok(())
        } else {
            Err(malformed("event before response.created"))
        }
    }
}

fn index(ev: &ResponseEvent) -> Result<u32, Failure> {
    ev.output_index
        .ok_or_else(|| malformed("event without output_index"))
}

fn stop_of(incomplete: bool, r: &ResponseObject, tool_calls: bool, refused: bool) -> StopReason {
    if incomplete || r.status == "incomplete" {
        let reason = r
            .incomplete_details
            .as_ref()
            .map_or("", |d| d.reason.as_str());
        return incomplete_reason(reason);
    }
    if tool_calls {
        StopReason::ToolUse
    } else if refused {
        StopReason::Refusal
    } else {
        StopReason::End
    }
}

/// SSE bytes in, canonical events out: [`sse::Parser`] plus [`Translator`].
#[derive(Debug)]
pub struct Reader {
    parser: sse::Parser,
    frames: Vec<Frame>,
    translator: Translator,
    events: EventTail,
}

impl Reader {
    /// A reader for one response of `vendor` with `limits` from its headers, with the default
    /// event bound [`sse::MAX_EVENT_BYTES`].
    pub fn new(vendor: &str, limits: RateLimits) -> Self {
        Self::with_event_bound(vendor, limits, sse::MAX_EVENT_BYTES)
    }

    /// As [`Reader::new`] with an event bound of `max_event` bytes; see [`event_bound`].
    pub fn with_event_bound(vendor: &str, limits: RateLimits, max_event: usize) -> Self {
        Self {
            parser: sse::Parser::new(max_event),
            frames: Vec::new(),
            translator: Translator::new(vendor, limits),
            events: EventTail::default(),
        }
    }

    /// Feeds response bytes, appending canonical events to `out`.
    ///
    /// # Errors
    /// As [`Translator::push`], plus [`FailureKind::Unavailable`] for an oversized event or event
    /// data of a known type that does not decode.
    pub fn feed(&mut self, chunk: &[u8], out: &mut Vec<StreamEvent>) -> Result<Progress, Failure> {
        self.parser
            .feed(chunk, &mut self.frames)
            .map_err(|e| malformed(&e.to_string()))?;
        let mut progress = Progress::Continue;
        for frame in self.frames.drain(..) {
            self.events.push(&frame.event);
            let Some(ev) = decode(&frame)? else {
                continue;
            };
            if let Progress::Finished(stop) = self.translator.push(ev, out)? {
                progress = Progress::Finished(stop);
            }
        }
        Ok(progress)
    }

    /// How the stream ended once the vendor closed it; see [`Translator::finish`].
    ///
    /// # Errors
    /// [`FailureKind::Unavailable`] when `response.completed` never arrived.
    pub fn finish(&self) -> Result<StopReason, Failure> {
        self.translator.finish()
    }

    /// The quota windows of the response headers.
    pub fn windows(&self) -> &[WindowReport] {
        self.translator.windows()
    }

    /// The answering model; see [`Translator::model`].
    pub fn model(&self) -> Option<&str> {
        self.translator.model()
    }

    /// The code of the stream's error; see [`Translator::vendor_error`].
    pub fn vendor_error(&self) -> Option<&str> {
        self.translator.vendor_error()
    }

    /// The oldest open item; see [`Translator::open_item`].
    pub fn open_item(&self) -> Option<(u32, &'static str)> {
        self.translator.open_item()
    }

    /// The types of the events read so far, up to the one that ended the stream.
    pub fn events(&self) -> &EventTail {
        &self.events
    }
}

/// Decodes one frame; `Ok(None)` for a frame that is not a Responses event this crate reads
/// (unknown type, no JSON object with a `type`, `[DONE]`, or non-JSON data of an unknown event).
///
/// # Errors
/// [`FailureKind::Unavailable`] for a known event type whose payload does not decode.
pub fn decode(frame: &Frame) -> Result<Option<ResponseEvent>, Failure> {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(frame.data.as_bytes()) else {
        return if KNOWN.contains(&frame.event.as_str()) {
            Err(malformed("event data is not a JSON object"))
        } else {
            Ok(None)
        };
    };
    let Some(kind) = map.get("type").and_then(Value::as_str) else {
        return Ok(None);
    };
    if !KNOWN.contains(&kind) {
        return Ok(None);
    }
    match serde_json::from_value::<ResponseEvent>(Value::Object(map)) {
        Ok(ev) => Ok(Some(ev)),
        Err(_) => Err(malformed("event payload does not match its type")),
    }
}
