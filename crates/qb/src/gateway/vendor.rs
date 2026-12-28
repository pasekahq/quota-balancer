//! What the vendor adapters share: one ureq agent with rustls per attempt, which the turn's
//! cancel hook shuts down so a blocked connect, write or read returns at once, and which resolves
//! host names on the calling thread and tells a failure before any request byte left from one
//! after; the secret header built in a zeroizing string; the bounded short body; the read loop
//! that feeds a stream parser and hands its events to the sink.

use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use qb_proto::{StopReason, StreamEvent};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport,
};
use zeroize::Zeroizing;

use super::upstream::{CancelToken, Cause, Failure, FailureKind, Flow, Sink, Trace};

/// Bound of the TCP connect of an attempt.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound of one attempt, from connect to the end of the stream.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(600);

/// Bound of the silence of a batch results body: a read that gets no byte for this long fails.
pub const RESULTS_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Largest short body read: an error's, or a small JSON answer's.
const MAX_SHORT_BODY: u64 = 64 << 10;

/// Size of one read of the stream.
const READ_BYTES: usize = 16 << 10;

/// The ureq config of an attempt: [`CONNECT_TIMEOUT`], [`ATTEMPT_TIMEOUT`], no proxy, no
/// redirects, every status as an answer, and the hybrid post-quantum TLS of [`crate::tls`].
pub fn attempt_config() -> ureq::config::Config {
    attempt_within(ATTEMPT_TIMEOUT)
}

/// [`attempt_config`] bounded by `attempt` instead of [`ATTEMPT_TIMEOUT`].
pub(super) fn attempt_within(attempt: Duration) -> ureq::config::Config {
    builder().timeout_global(Some(attempt)).build()
}

/// The config of a request whose body may flow for any time: [`attempt_config`] whose request
/// and answer head are bounded by `attempt` each, and whose every read, of the head as of the
/// body, by `idle` of silence.
pub(super) fn streaming_config(attempt: Duration, idle: Duration) -> ureq::config::Config {
    builder()
        .timeout_send_request(Some(attempt))
        .timeout_recv_response(Some(attempt))
        .timeout_per_read(Some(idle))
        .build()
}

fn builder() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .proxy(None)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .tls_config(crate::tls::tls_config())
}

/// ureq's resolver with no deadline, so a lookup runs on the calling thread: given one, it
/// spawns a thread per lookup, and a failed spawn aborts the process under `panic = "abort"`.
/// The system resolver's own timeouts bound the lookup.
#[derive(Debug, Default)]
struct OnCaller(DefaultResolver);

impl Resolver for OnCaller {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        self.0.resolve(uri, config, NextTimeout::default())
    }
}

/// An agent of `config` that resolves host names on the calling thread.
pub(super) fn agent(config: &ureq::config::Config) -> ureq::Agent {
    ureq::Agent::with_parts(
        config.clone(),
        DefaultConnector::default(),
        OnCaller::default(),
    )
}

/// [`DefaultConnector`] that marks `connected` once it hands over a connection. Its TLS
/// connector completes the handshake before that and an agent of one attempt never reuses a
/// connection, so a request that fails while `connected` is unset sent no byte of itself.
#[derive(Debug)]
struct Placing {
    inner: DefaultConnector,
    connected: Arc<AtomicBool>,
}

impl Connector for Placing {
    type Out = Box<dyn Transport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let out = self.inner.connect(details, chained)?;
        if out.is_some() {
            self.connected.store(true, Ordering::Relaxed);
        }
        Ok(out)
    }
}

fn cancelled() -> Failure {
    Failure::new(FailureKind::Cancelled, "cancelled")
}

/// A transport failure, or the cancel that caused it.
fn broken(cancel: &CancelToken, what: &str, e: &dyn std::fmt::Display) -> Failure {
    if cancel.is_cancelled() {
        cancelled()
    } else {
        Failure::new(FailureKind::Unavailable, format!("{what}: {e}"))
    }
}

/// The cause of a transport failure: a time bound that ran out, or the connection.
fn transport_cause(timed_out: bool) -> Cause {
    if timed_out {
        Cause::Timeout
    } else {
        Cause::Network
    }
}

/// Whether a read of the body failed for a time bound; ureq hands its own error on inside.
fn read_timed_out(e: &io::Error) -> bool {
    let inner = e.get_ref().and_then(|e| e.downcast_ref::<ureq::Error>());
    e.kind() == io::ErrorKind::TimedOut || matches!(inner, Some(ureq::Error::Timeout(_)))
}

/// The headers in which vendors name their id of a request.
const REQUEST_ID_HEADERS: [&str; 2] = ["request-id", "x-request-id"];

/// Type, else code, of the error object in the error body `body`.
fn error_type(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let error = v.get("error")?;
    let name = |key: &str| error.get(key).and_then(serde_json::Value::as_str);
    name("type").or_else(|| name("code")).map(Trace::name)
}

/// The error object that the start of a longer JSON body shows: its `type`, `code` and `message`
/// as far as they arrived. A cut body does not parse, and searching its text for the words of a
/// limit would also find them in a request the vendor quotes. `None` for a body that is whole
/// or no JSON object.
fn cut_error(body: &[u8]) -> Option<Vec<u8>> {
    if serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok() {
        return None;
    }
    let text = String::from_utf8_lossy(body);
    let text = text.trim_start().strip_prefix('{')?;
    let object = value_of(text, "error")
        .and_then(|v| v.strip_prefix('{'))
        .unwrap_or(text);
    let mut error = serde_json::Map::new();
    for key in ["type", "code", "message"] {
        let Some(value) = value_of(object, key).filter(|v| v.starts_with('"')) else {
            continue;
        };
        let whole = serde_json::Deserializer::from_str(value)
            .into_iter::<String>()
            .next();
        let value = match whole {
            Some(Ok(value)) => value,
            _ => value[1..].to_owned(),
        };
        error.insert(key.to_owned(), value.into());
    }
    Some(
        serde_json::json!({ "type": "error", "error": error })
            .to_string()
            .into_bytes(),
    )
}

/// The JSON text from the value of the first `key` on. A quote inside a string is escaped, so
/// only a key matches.
fn value_of<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let key = format!("\"{key}\"");
    json.match_indices(&key).find_map(|(at, _)| {
        let rest = json[at + key.len()..].trim_start().strip_prefix(':')?;
        Some(rest.trim_start())
    })
}

/// One upstream request: the URL, every header but the secret, and the body.
pub(super) struct Request<'a> {
    pub(super) url: &'a str,
    pub(super) headers: Vec<(&'a str, &'a str)>,
    /// Name of the secret's header and the prefix of its value.
    pub(super) secret_header: (&'static str, &'static str),
    pub(super) body: Vec<u8>,
}

/// A request that got no answer, and whether it failed before any of its bytes left the
/// gateway: in the host name lookup, the connect or the TLS handshake.
pub(super) struct Broke {
    pub(super) failure: Failure,
    pub(super) unsent: bool,
    /// [`Cause::Timeout`] or [`Cause::Network`].
    cause: Cause,
}

/// The vendor's answer once its head arrived.
pub(super) struct Answer {
    pub(super) status: u16,
    headers: Vec<(String, String)>,
    response: ureq::http::Response<ureq::Body>,
}

/// An agent of `config` with its own connection that `cancel` shuts down, the flag its
/// [`Placing`] connector sets, and the value of the secret header `prefix` + `secret`.
fn armed(
    config: &ureq::config::Config,
    (prefix, secret): (&str, &str),
    cancel: &CancelToken,
) -> (ureq::Agent, Arc<AtomicBool>, Zeroizing<String>) {
    let connected = Arc::new(AtomicBool::new(false));
    let connector = Placing {
        inner: DefaultConnector::default(),
        connected: Arc::clone(&connected),
    };
    let agent = ureq::Agent::with_parts(config.clone(), connector, OnCaller::default());
    let stop = agent.clone();
    cancel.on_cancel(Box::new(move || stop.shutdown()));
    let mut value = Zeroizing::new(String::with_capacity(prefix.len() + secret.len()));
    value.push_str(prefix);
    value.push_str(secret);
    (agent, connected, value)
}

/// Sends `req` as a `POST` with `secret` on a fresh agent of `config` that `cancel` shuts down.
/// The secret header value and the body are dropped once the request is sent. `trace` gets the
/// answer's status and request id, or why there is none.
pub(super) fn send(
    config: &ureq::config::Config,
    req: Request<'_>,
    secret: &str,
    cancel: &CancelToken,
    trace: &mut Trace,
) -> Result<Answer, Failure> {
    let answer = post(config, req, secret, cancel).map_err(|b| {
        trace.cause = b.cause;
        b.failure
    })?;
    trace.status = Some(answer.status);
    trace.vendor_request_id = REQUEST_ID_HEADERS
        .iter()
        .find_map(|id| answer.headers.iter().find(|(n, _)| n == id))
        .map(|(_, v)| Trace::name(v));
    Ok(answer)
}

/// [`send`] that tells whether a request without an answer left the gateway.
pub(super) fn post(
    config: &ureq::config::Config,
    req: Request<'_>,
    secret: &str,
    cancel: &CancelToken,
) -> Result<Answer, Broke> {
    let (name, prefix) = req.secret_header;
    let (agent, connected, value) = armed(config, (prefix, secret), cancel);
    let mut call = agent.post(req.url);
    for (header, v) in &req.headers {
        call = call.header(*header, *v);
    }
    let sent = call.header(name, value.as_str()).send(&req.body[..]);
    drop(value);
    drop(req.body);
    answer(sent, &connected, cancel)
}

/// [`post`] of a `GET` of `req`, whose body is not sent.
pub(super) fn get(
    config: &ureq::config::Config,
    req: &Request<'_>,
    secret: &str,
    cancel: &CancelToken,
) -> Result<Answer, Broke> {
    let (name, prefix) = req.secret_header;
    let (agent, connected, value) = armed(config, (prefix, secret), cancel);
    let mut call = agent.get(req.url);
    for (header, v) in &req.headers {
        call = call.header(*header, *v);
    }
    let sent = call.header(name, value.as_str()).call();
    drop(value);
    answer(sent, &connected, cancel)
}

/// The answer of a sent request, or the failure that kept it and whether a connection was made.
fn answer(
    sent: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    connected: &AtomicBool,
    cancel: &CancelToken,
) -> Result<Answer, Broke> {
    let response = sent.map_err(|e| Broke {
        failure: broken(cancel, "vendor request failed", &e),
        unsent: !connected.load(Ordering::Relaxed),
        cause: transport_cause(matches!(e, ureq::Error::Timeout(_))),
    })?;
    let headers = response
        .headers()
        .iter()
        .filter_map(|(n, v)| Some((n.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    Ok(Answer {
        status: response.status().as_u16(),
        headers,
        response,
    })
}

impl Answer {
    /// The response headers whose values are text, names in lowercase.
    pub(super) fn headers(&self) -> Vec<(&str, &str)> {
        self.headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect()
    }

    /// The first 64 KiB of the body of an error or another short answer; empty when it cannot
    /// be read. Of a longer JSON error only the error itself is kept, see [`cut_error`].
    ///
    /// # Errors
    /// The turn was cancelled while reading.
    pub(super) fn short_body(&mut self, cancel: &CancelToken) -> Result<Vec<u8>, Failure> {
        let mut body = Vec::new();
        let read = self
            .response
            .body_mut()
            .as_reader()
            .take(MAX_SHORT_BODY)
            .read_to_end(&mut body);
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        if read.is_err() {
            return Ok(Vec::new());
        }
        if self.status != 200 && body.len() as u64 == MAX_SHORT_BODY {
            return Ok(cut_error(&body).unwrap_or(body));
        }
        Ok(body)
    }

    /// [`Self::short_body`] of an error answer, whose type `trace` gets.
    pub(super) fn error_body(
        &mut self,
        cancel: &CancelToken,
        trace: &mut Trace,
    ) -> Result<Vec<u8>, Failure> {
        trace.cause = Cause::VendorError;
        let body = self.short_body(cancel)?;
        trace.vendor_error = error_type(&body);
        Ok(body)
    }

    /// The body, read as it arrives.
    pub(super) fn into_reader(self) -> impl Read {
        self.response.into_body().into_reader()
    }

    /// Reads the body into `feed` until it reports the stream's stop reason, handing the events
    /// it makes to `sink` after each read, also when `feed` fails. `feed` gets an empty chunk at
    /// the end of the body. `trace` counts the bytes and gets the cause of a failure; one the
    /// vendor reported in the stream is for the caller to tell.
    ///
    /// # Errors
    /// A broken read, a `feed` failure, or [`FailureKind::Cancelled`] once the sink says stop.
    pub(super) fn stream(
        self,
        cancel: &CancelToken,
        sink: &mut Sink<'_>,
        trace: &mut Trace,
        mut feed: impl FnMut(&[u8], &mut Vec<StreamEvent>) -> Result<Option<StopReason>, Failure>,
    ) -> Result<StopReason, Failure> {
        let mut stream = self.into_reader();
        let mut buf = vec![0u8; READ_BYTES];
        let mut events = Vec::new();
        loop {
            let n = match stream.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    trace.cause = transport_cause(read_timed_out(&e));
                    return Err(broken(cancel, "vendor stream broke", &e));
                }
            };
            trace.bytes += n as u64;
            let progress = feed(&buf[..n], &mut events);
            for event in events.drain(..) {
                if sink(event) == Flow::Stop {
                    return Err(cancelled());
                }
            }
            let progress = progress.inspect_err(|_| {
                trace.cause = if n == 0 {
                    Cause::StreamCut
                } else {
                    Cause::MalformedStream
                };
            });
            if let Some(stop) = progress? {
                return Ok(stop);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use ureq::Timeout;
    use ureq::unversioned::transport::time;

    use super::*;

    #[test]
    fn a_lookup_ends_on_the_calling_thread_with_no_time_left() {
        let uri: ureq::http::Uri = "http://127.0.0.1:443/v1/messages".parse().unwrap();
        let spent = NextTimeout {
            after: time::Duration::Exact(Duration::ZERO),
            reason: Timeout::Resolve,
            per_read: None,
            per_write: None,
        };
        let found = OnCaller::default().resolve(&uri, &attempt_config(), spent);
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        assert_eq!(found.unwrap().to_vec(), [at]);
    }

    fn short_body(status: u16, body: &str) -> String {
        let response = ureq::http::Response::builder()
            .status(status)
            .body(ureq::Body::builder().data(body))
            .unwrap();
        let mut answer = Answer {
            status,
            headers: Vec::new(),
            response,
        };
        String::from_utf8(answer.short_body(&CancelToken::new()).unwrap()).unwrap()
    }

    #[test]
    fn a_longer_error_body_is_cut_not_dropped() {
        for len in [65_536, 65_537, 200_000] {
            let body = "x".repeat(len);
            assert_eq!(short_body(502, &body), "x".repeat(65_536), "{len}");
        }
    }

    #[test]
    fn a_cut_json_error_keeps_its_reason_and_not_the_quoted_request() {
        use qb_openai::limits;
        let quoted = "the usage limit \\\"message\\\": \\\"no\\\" ".repeat(4000);
        let long = [
            format!(
                r#"{{"error": {{"message": "This model's maximum context length is 9 \"tokens\".", "type": "invalid_request_error", "code": null, "input": "{quoted}"}}}}"#
            ),
            format!(
                r#"{{"type":"error","error":{{"type":"invalid_request_error","message":"prompt is too long: {quoted}"}}}}"#
            ),
        ];
        for body in &long {
            let kept = short_body(400, body);
            for kind in [
                limits::classify_response(400, &[], kept.as_bytes(), 0).kind,
                limits::classify_chat_response(400, &[], kept.as_bytes(), 0).kind,
            ] {
                assert_eq!(kind, limits::FailureKind::ContextTooLong, "{kept:.200}");
            }
            let kind = qb_anthropic::limits::classify_response(400, &[], kept.as_bytes()).kind;
            assert_eq!(kind, qb_anthropic::limits::FailureKind::ContextTooLong);
            assert_eq!(
                error_type(kept.as_bytes()).as_deref(),
                Some("invalid_request_error")
            );
        }
        assert!(short_body(400, &long[0]).contains(r#"is 9 \"tokens\"."#));

        // No reason of its own: the words in the quoted request classify nothing.
        let body =
            format!(r#"{{"detail":[{{"type":"missing","msg":"required","input":"{quoted}"}}]}}"#);
        let kept = short_body(400, &body);
        let kind = limits::classify_response(400, &[], kept.as_bytes(), 0).kind;
        assert_eq!(kind, limits::FailureKind::BadRequest);

        // An answer that is no error, and a whole body, stay as they are.
        let whole = r#"{"error":{"message":"no"},"id":1}"#;
        assert_eq!(short_body(400, whole), whole);
        assert_eq!(short_body(200, &long[0]), long[0][..65_536]);
    }
}
