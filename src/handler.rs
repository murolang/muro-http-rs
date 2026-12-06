//! The host-facing request and response types, and the handler trait.

use std::cell::RefCell;
use std::net::SocketAddr;

thread_local! {
    static STRINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static HEADERS: RefCell<Vec<Vec<Header>>> = const { RefCell::new(Vec::new()) };
    static BODIES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn take_string() -> String {
    STRINGS
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_default()
}

fn recycle_string(s: String) {
    if s.capacity() == 0 || s.capacity() > 4096 {
        return;
    }
    STRINGS.with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < 64 {
            pool.push(s);
        }
    });
}

pub(crate) fn pooled_copy(src: &str) -> String {
    let mut s = take_string();
    s.clear();
    s.push_str(src);
    s
}

pub(crate) fn pooled_from_bytes(bytes: &[u8]) -> String {
    let mut s = take_string();
    s.clear();
    match std::str::from_utf8(bytes) {
        Ok(text) => s.push_str(text),
        Err(_) => s.push_str(&String::from_utf8_lossy(bytes)),
    }
    s
}

pub(crate) fn take_headers() -> Vec<Header> {
    HEADERS
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_default()
}

fn recycle_header_vec(v: Vec<Header>) {
    if v.capacity() == 0 || v.capacity() > 128 {
        return;
    }
    HEADERS.with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < 32 {
            pool.push(v);
        }
    });
}

pub(crate) fn take_body() -> Vec<u8> {
    BODIES
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_default()
}

fn recycle_body(mut body: Vec<u8>) {
    if body.capacity() == 0 || body.capacity() > 64 * 1024 {
        return;
    }
    body.clear();
    BODIES.with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < 32 {
            pool.push(body);
        }
    });
}

/// One HTTP header. Names are compared case-insensitively.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

impl Header {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// An HTTP request the host has assembled from a completed protocol
/// image (HTTP/1.1 or HTTP/2).
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub path: String,
    pub query: String,
    pub version: String,
    pub scheme: String,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    pub peer: Option<SocketAddr>,
    /// HTTP/2 stream identifier, or 0 for HTTP/1.1.
    pub stream_id: u64,
}

impl Request {
    pub fn is_head(&self) -> bool {
        self.method.eq_ignore_ascii_case("HEAD")
    }

    pub fn is_http11(&self) -> bool {
        self.version == "HTTP/1.1"
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        recycle_string(std::mem::take(&mut self.method));
        recycle_string(std::mem::take(&mut self.target));
        recycle_string(std::mem::take(&mut self.path));
        recycle_string(std::mem::take(&mut self.query));
        recycle_string(std::mem::take(&mut self.version));
        recycle_string(std::mem::take(&mut self.scheme));
        for mut header in self.headers.drain(..) {
            recycle_string(std::mem::take(&mut header.name));
            recycle_string(std::mem::take(&mut header.value));
        }
        recycle_header_vec(std::mem::take(&mut self.headers));
        recycle_body(std::mem::take(&mut self.body));
    }
}

/// A handler response. The host writes `Connection`, `Content-Length`
/// (or HTTP/2 framing), and `Date` itself; those names in `headers` are
/// dropped.
#[derive(Clone, Debug, Default)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
    /// Force the HTTP/1.1 connection to close after this response.
    pub close: bool,
}

impl Response {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason: String::new(),
            headers: Vec::new(),
            body: body.into(),
            close: false,
        }
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        let body = body.into();
        let resp = Self::bytes(status, "text/plain; charset=utf-8", body.as_bytes());
        recycle_string(body);
        resp
    }

    /// Status, one `content-type` header, and a body copied from `body`.
    /// Buffers come from a per-thread pool after the first response.
    pub fn bytes(status: u16, content_type: &str, body: &[u8]) -> Self {
        let mut owned = take_body();
        owned.clear();
        owned.extend_from_slice(body);
        let mut headers = take_headers();
        headers.clear();
        if !content_type.is_empty() {
            headers.push(Header {
                name: pooled_copy("content-type"),
                value: pooled_copy(content_type),
            });
        }
        Self {
            status,
            reason: String::new(),
            headers,
            body: owned,
            close: false,
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push(Header::new(name, value));
        self
    }

    pub fn reason_phrase(&self) -> &str {
        if self.reason.is_empty() {
            default_reason(self.status)
        } else {
            self.reason.as_str()
        }
    }
}

impl Drop for Response {
    fn drop(&mut self) {
        recycle_string(std::mem::take(&mut self.reason));
        for mut header in self.headers.drain(..) {
            recycle_string(std::mem::take(&mut header.name));
            recycle_string(std::mem::take(&mut header.value));
        }
        recycle_header_vec(std::mem::take(&mut self.headers));
        recycle_body(std::mem::take(&mut self.body));
    }
}

/// A request handler. Must be cheap to clone (or wrap in `Arc`).
pub trait Handler: Clone + Send + Sync + 'static {
    fn handle(&self, req: Request) -> Response;
}

impl<F> Handler for F
where
    F: Fn(Request) -> Response + Clone + Send + Sync + 'static,
{
    fn handle(&self, req: Request) -> Response {
        self(req)
    }
}

pub(crate) fn drop_hop_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("date")
        || name.eq_ignore_ascii_case("te")
}

pub(crate) fn default_reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        421 => "Misdirected Request",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ if (100..200).contains(&status) => "Continue",
        _ if (200..300).contains(&status) => "OK",
        _ if (300..400).contains(&status) => "Redirect",
        _ if (400..500).contains(&status) => "Bad Request",
        _ => "Internal Server Error",
    }
}
