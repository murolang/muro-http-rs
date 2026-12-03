//! The host-facing request and response types, and the handler trait.

use std::net::SocketAddr;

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
        Self {
            status,
            reason: String::new(),
            headers: vec![Header::new("content-type", "text/plain; charset=utf-8")],
            body: body.into_bytes(),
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
