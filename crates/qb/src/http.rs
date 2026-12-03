//! Minimal HTTP/1.1 framing over a byte stream: one request per connection, bounded sizes.
//!
//! The balancer serves a handful of small JSON calls per second. A blocking reader with hard
//! limits is all it needs; keep-alive and pipelining can come later without changing callers.

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// Maximum size of the request line plus headers.
pub const MAX_HEAD: usize = 8 * 1024;
/// Maximum request body size.
pub const MAX_BODY: usize = 64 * 1024;
const MAX_HEADERS: usize = 32;
/// Most bytes one read takes from the stream: a head buffer of capacity
/// `MAX_HEAD + READ_CHUNK` never reallocates.
pub const READ_CHUNK: usize = 2048;

/// Request method. Only `GET`, `POST`, `PUT` and `PATCH` are routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `PATCH`
    Patch,
    /// Anything else.
    Other,
}

impl Method {
    /// The method of the request line's `name`.
    fn of(name: Option<&str>) -> Self {
        match name {
            Some("GET") => Self::Get,
            Some("POST") => Self::Post,
            Some("PUT") => Self::Put,
            Some("PATCH") => Self::Patch,
            _ => Self::Other,
        }
    }

    /// The method's name in a log line.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Other => "other",
        }
    }
}

/// A parsed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Method.
    pub method: Method,
    /// Path without the query string.
    pub path: String,
    /// The query string after `?`, if any.
    pub query: Option<String>,
    /// Bearer token from `Authorization`, if any.
    pub bearer: Option<String>,
    /// Value of `If-Match`, if any.
    pub if_match: Option<String>,
    /// Body (`Content-Length` bytes), zeroized on drop since it may carry a credential.
    pub body: Zeroizing<Vec<u8>>,
}

/// Why a request could not be read.
#[derive(Debug)]
pub enum ReadError {
    /// Socket error or timeout.
    Io(io::Error),
    /// Peer closed before sending anything.
    Closed,
    /// Not valid HTTP/1.x, or unsupported framing (e.g. chunked bodies).
    Malformed,
    /// Head over [`MAX_HEAD`] or too many headers.
    HeadTooLarge,
    /// Body over [`MAX_BODY`].
    BodyTooLarge {
        /// Declared body bytes not read yet.
        unread: usize,
    },
    /// `POST`, `PUT` or `PATCH` without `Content-Length`.
    LengthRequired,
    /// The head was refused by the caller's check; the body is not read.
    Refused {
        /// Declared body bytes not read yet.
        unread: usize,
    },
}

/// What a request's head says before its body is read.
#[derive(Debug, Clone, Copy)]
pub struct Head<'a> {
    /// Method.
    pub method: Method,
    /// Path without the query string.
    pub path: &'a str,
    /// Bearer token from `Authorization`, if any.
    pub bearer: Option<&'a str>,
    /// Value of `x-api-key`, if any.
    pub api_key: Option<&'a str>,
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Reads one request with a body of at most [`MAX_BODY`]. `buf` is a scratch buffer reused
/// across connections.
///
/// # Errors
/// See [`ReadError`].
pub fn read_request<R: Read>(r: &mut R, buf: &mut Vec<u8>) -> Result<Request, ReadError> {
    read_request_limited(r, buf, &|_| Some(MAX_BODY))
}

/// [`read_request`] with a body of at most `max_body(head)` bytes; `None` refuses the request
/// before its body is read.
///
/// # Errors
/// See [`ReadError`].
pub fn read_request_limited<R: Read>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max_body: &dyn Fn(&Head<'_>) -> Option<usize>,
) -> Result<Request, ReadError> {
    buf.clear();
    let mut chunk = Zeroizing::new([0u8; READ_CHUNK]);
    loop {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(buf) {
            Ok(httparse::Status::Complete(head_len)) => {
                let method = Method::of(req.method);
                let raw_path = req.path.unwrap_or("/");
                let (path, query) = match raw_path.split_once('?') {
                    Some((path, query)) => (path, Some(query)),
                    None => (raw_path, None),
                };
                let mut content_length = None;
                let mut bearer = None;
                let mut api_key = None;
                let mut if_match = None;
                for h in req.headers.iter() {
                    if h.name.eq_ignore_ascii_case("content-length") {
                        let v = std::str::from_utf8(h.value).map_err(|_| ReadError::Malformed)?;
                        let n: usize = v.trim().parse().map_err(|_| ReadError::Malformed)?;
                        if content_length.is_some_and(|prev| prev != n) {
                            return Err(ReadError::Malformed);
                        }
                        content_length = Some(n);
                    } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                        return Err(ReadError::Malformed);
                    } else if h.name.eq_ignore_ascii_case("authorization") {
                        let v = std::str::from_utf8(h.value).map_err(|_| ReadError::Malformed)?;
                        if let Some(token) = v.strip_prefix("Bearer ") {
                            bearer = Some(token.trim());
                        }
                    } else if h.name.eq_ignore_ascii_case("x-api-key") {
                        let v = std::str::from_utf8(h.value).map_err(|_| ReadError::Malformed)?;
                        api_key = Some(v.trim());
                    } else if h.name.eq_ignore_ascii_case("if-match") {
                        let v = std::str::from_utf8(h.value).map_err(|_| ReadError::Malformed)?;
                        if_match = Some(v.trim());
                    }
                }
                if matches!(method, Method::Post | Method::Put | Method::Patch)
                    && content_length.is_none()
                {
                    return Err(ReadError::LengthRequired);
                }
                let want = content_length.unwrap_or(0);
                let unread = want.saturating_sub(buf.len() - head_len);
                let head = Head {
                    method,
                    path,
                    bearer,
                    api_key,
                };
                match max_body(&head) {
                    None => return Err(ReadError::Refused { unread }),
                    Some(max) if want > max => return Err(ReadError::BodyTooLarge { unread }),
                    Some(_) => {}
                }
                let mut body = Zeroizing::new(Vec::with_capacity(want));
                let already = &buf[head_len..];
                body.extend_from_slice(&already[..already.len().min(want)]);
                while body.len() < want {
                    let n = r.read(&mut *chunk)?;
                    if n == 0 {
                        return Err(ReadError::Malformed);
                    }
                    let take = n.min(want - body.len());
                    body.extend_from_slice(&chunk[..take]);
                }
                return Ok(Request {
                    method,
                    path: path.to_owned(),
                    query: query.map(str::to_owned),
                    bearer: bearer.map(str::to_owned),
                    if_match: if_match.map(str::to_owned),
                    body,
                });
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() >= MAX_HEAD {
                    return Err(ReadError::HeadTooLarge);
                }
                let n = r.read(&mut *chunk)?;
                if n == 0 {
                    return Err(if buf.is_empty() {
                        ReadError::Closed
                    } else {
                        ReadError::Malformed
                    });
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(httparse::Error::TooManyHeaders) => return Err(ReadError::HeadTooLarge),
            Err(_) => return Err(ReadError::Malformed),
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        529 => "Overloaded",
        _ => "Unknown",
    }
}

/// Writes a complete JSON response and asks the peer to close.
///
/// # Errors
/// Socket errors.
pub fn write_response<W: Write>(w: &mut W, status: u16, body: &[u8]) -> io::Result<()> {
    write_response_with(w, status, &[], body)
}

/// [`write_response`] with the further headers `headers`.
///
/// # Errors
/// Socket errors.
pub fn write_response_with<W: Write>(
    w: &mut W,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut out = Vec::with_capacity(128 + body.len());
    write!(
        out,
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        reason_phrase(status),
        body.len()
    )?;
    for (name, value) in headers {
        write!(out, "{name}: {value}\r\n")?;
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    w.write_all(&out)?;
    w.flush()
}

/// Starts a `200` response whose body follows in chunks of `content_type`; the connection
/// closes after the last chunk.
///
/// # Errors
/// Socket errors.
pub fn write_stream_head<W: Write>(w: &mut W, content_type: &str) -> io::Result<()> {
    write!(
        w,
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )?;
    w.flush()
}

/// Writes `data` as one chunk and flushes; empty data writes nothing, since a zero-size chunk
/// would end the body.
///
/// # Errors
/// Socket errors.
pub fn write_chunk<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let mut out = Vec::with_capacity(data.len() + 12);
    write!(out, "{:x}\r\n", data.len())?;
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    w.write_all(&out)?;
    w.flush()
}

/// Ends a chunked body.
///
/// # Errors
/// Socket errors.
pub fn write_stream_end<W: Write>(w: &mut W) -> io::Result<()> {
    w.write_all(b"0\r\n\r\n")?;
    w.flush()
}

/// The values of query string `query` in the order of `keys`, each key at most once; a pair
/// without `=` has an empty value.
///
/// # Errors
/// A message naming the parameter that is not one of `keys` or is given twice.
pub fn query_params<'a, const N: usize>(
    query: Option<&'a str>,
    keys: [&str; N],
) -> Result<[Option<&'a str>; N], String> {
    let mut values = [None; N];
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(i) = keys.iter().position(|k| *k == key) else {
            let mut takes = String::new();
            for (n, k) in keys.iter().enumerate() {
                let separator = match n {
                    0 => "",
                    n if n + 1 == N => " and ",
                    _ => ", ",
                };
                takes.extend([separator, "`", k, "`"]);
            }
            return Err(format!(
                "unknown parameter `{key}`: the query takes {takes}"
            ));
        };
        if values[i].replace(value).is_some() {
            return Err(format!("`{key}` is given twice"));
        }
    }
    Ok(values)
}

/// `value` of query parameter `key` as a whole number.
///
/// # Errors
/// A message naming `key` when `value` is not a whole number.
pub fn whole_number(key: &str, value: &str) -> Result<u64, String> {
    value
        .parse()
        .map_err(|_| format!("`{key}` must be a whole number"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[u8]) -> Result<Request, ReadError> {
        let mut buf = Vec::new();
        read_request(&mut &raw[..], &mut buf)
    }

    #[test]
    fn parses_get_and_splits_off_the_query() {
        let r = parse(b"GET /v1/state?x=1 HTTP/1.1\r\nHost: qb\r\n\r\n").expect("valid");
        assert_eq!(r.method, Method::Get);
        assert_eq!(r.path, "/v1/state");
        assert_eq!(r.query.as_deref(), Some("x=1"));
        assert_eq!(*r.body, b"");
    }

    #[test]
    fn parses_post_body_and_bearer() {
        let r = parse(
            b"POST /v1/pick HTTP/1.1\r\nAuthorization: Bearer abc\r\nContent-Length: 2\r\n\r\n{}",
        )
        .expect("valid");
        assert_eq!(r.method, Method::Post);
        assert_eq!(r.bearer.as_deref(), Some("abc"));
        assert_eq!(*r.body, b"{}");
    }

    #[test]
    fn rejects_bad_framing() {
        assert!(matches!(
            parse(b"POST /v1/pick HTTP/1.1\r\n\r\n"),
            Err(ReadError::LengthRequired)
        ));
        assert!(matches!(
            parse(b"POST /v1/pick HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(ReadError::Malformed)
        ));
        assert!(matches!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n{}"),
            Err(ReadError::Malformed)
        ));
        assert!(matches!(parse(b""), Err(ReadError::Closed)));
        assert!(matches!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\n{}"),
            Err(ReadError::Malformed)
        ));
    }

    #[test]
    fn enforces_limits() {
        let big = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert!(matches!(
            parse(big.as_bytes()),
            Err(ReadError::BodyTooLarge { unread }) if unread == MAX_BODY + 1
        ));
        let mut head = b"GET / HTTP/1.1\r\nX: ".to_vec();
        head.extend(std::iter::repeat_n(b'a', MAX_HEAD));
        assert!(matches!(parse(&head), Err(ReadError::HeadTooLarge)));
    }

    #[test]
    fn writes_chunks() {
        let mut out = Vec::new();
        write_stream_head(&mut out, "application/x-ndjson").expect("head");
        write_chunk(&mut out, b"{}\n").expect("chunk");
        write_chunk(&mut out, b"").expect("empty");
        write_chunk(&mut out, &[b'a'; 26]).expect("chunk");
        write_stream_end(&mut out).expect("end");
        let text = String::from_utf8(out).expect("utf8");
        let (head, body) = text.split_once("\r\n\r\n").expect("head");
        assert!(head.contains("Transfer-Encoding: chunked"));
        assert_eq!(
            body,
            format!("3\r\n{{}}\n\r\n1a\r\n{}\r\n0\r\n\r\n", "a".repeat(26))
        );
    }

    #[test]
    fn body_limit_is_a_parameter() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        let mut buf = Vec::new();
        assert!(matches!(
            read_request_limited(&mut &raw[..], &mut buf, &|_| Some(4)),
            Err(ReadError::BodyTooLarge { .. })
        ));
        let r = read_request_limited(&mut &raw[..], &mut buf, &|_| Some(5)).expect("fits");
        assert_eq!(*r.body, b"hello");
    }

    #[test]
    fn a_refused_head_leaves_the_body_unread() {
        let raw = b"POST /v1/messages HTTP/1.1\r\nX-Api-Key: k1\r\nAuthorization: Bearer b1\r\n\
Content-Length: 9\r\n\r\nhel";
        let mut buf = Vec::new();
        let seen = std::cell::RefCell::new(String::new());
        let refuse = |h: &Head<'_>| {
            *seen.borrow_mut() =
                format!("{:?} {} {:?} {:?}", h.method, h.path, h.bearer, h.api_key);
            None
        };
        assert!(matches!(
            read_request_limited(&mut &raw[..], &mut buf, &refuse),
            Err(ReadError::Refused { unread: 6 })
        ));
        assert_eq!(
            seen.into_inner(),
            r#"Post /v1/messages Some("b1") Some("k1")"#
        );
    }

    #[test]
    fn writes_response() {
        let mut out = Vec::new();
        write_response(&mut out, 404, b"{}").expect("write");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
    }
}
