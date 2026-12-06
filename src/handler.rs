//! The host-facing request and response types, and the handler trait.

use std::cell::RefCell;
use std::net::SocketAddr;

thread_local! {
    static STRINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static HEADERS: RefCell<Vec<Vec<Header>>> = const { RefCell::new(Vec::new()) };
    static BODIES: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

fn pool_stats_on() -> bool {
    static ON: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    match ON.load(std::sync::atomic::Ordering::Relaxed) {
        2 => true,
        1 => false,
        _ => {
            let on = std::env::var_os("MURO_HTTP_POOL_STATS").is_some();
            ON.store(if on { 2 } else { 1 }, std::sync::atomic::Ordering::Relaxed);
            on
        }
    }
}

fn pool_take(hit: bool) {
    if !pool_stats_on() {
        return;
    }
    if hit {
        POOL_HIT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else {
        POOL_MISS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

static POOL_HIT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static POOL_MISS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Hits and misses of the request/response buffer pools in this process.
/// Only counted when `MURO_HTTP_POOL_STATS` is set.
pub fn pool_stats() -> (u64, u64) {
    (
        POOL_HIT.load(std::sync::atomic::Ordering::Relaxed),
        POOL_MISS.load(std::sync::atomic::Ordering::Relaxed),
    )
}

fn take_string() -> String {
    let taken = STRINGS.with(|pool| pool.borrow_mut().pop());
    pool_take(taken.is_some());
    taken.unwrap_or_default()
}

pub(crate) fn recycle_string(s: String) {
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
    let taken = HEADERS.with(|pool| pool.borrow_mut().pop());
    pool_take(taken.is_some());
    taken.unwrap_or_default()
}

/// Largest header vector capacity the pool keeps. A vector that grew
/// past this (an HTTP/2 request may carry up to `h2::MAX_FIELDS` fields)
/// is shrunk to this before it is pooled, so the slot is conserved and
/// the memory it holds stays bounded.
pub(crate) const HEADER_POOL_MAX: usize = 128;

/// Most vectors the header pool holds.
const HEADER_POOL_SLOTS: usize = 32;

fn recycle_header_vec(mut v: Vec<Header>) {
    if v.capacity() == 0 {
        return;
    }
    v.clear();
    if v.capacity() > HEADER_POOL_MAX {
        v.shrink_to(HEADER_POOL_MAX);
    }
    HEADERS.with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < HEADER_POOL_SLOTS {
            pool.push(v);
        }
    });
}

/// Number of header vectors in this thread's pool, and the largest
/// capacity among them. For tests.
#[cfg(test)]
fn header_pool_shape() -> (usize, usize) {
    HEADERS.with(|pool| {
        let pool = pool.borrow();
        (
            pool.len(),
            pool.iter().map(Vec::capacity).max().unwrap_or(0),
        )
    })
}

/// Largest body the pool will hold. A larger buffer is not taken from
/// the pool, and if one grows past this, recycle puts a modest empty
/// buffer back so the slot count is conserved.
pub(crate) const BODY_POOL_MAX: usize = 64 * 1024;

pub(crate) fn take_body() -> Vec<u8> {
    let taken = BODIES.with(|pool| pool.borrow_mut().pop());
    pool_take(taken.is_some());
    taken.unwrap_or_default()
}

/// Take a pooled body only when `len` is within [`BODY_POOL_MAX`].
/// Larger sizes allocate a fresh buffer so they do not drain a slot.
pub(crate) fn take_body_for(len: usize) -> Vec<u8> {
    if len > BODY_POOL_MAX {
        return Vec::with_capacity(len);
    }
    let mut body = take_body();
    body.clear();
    if body.capacity() < len {
        body.reserve(len);
    }
    body
}

pub(crate) fn recycle_body(mut body: Vec<u8>) {
    if body.capacity() == 0 {
        return;
    }
    if body.capacity() > BODY_POOL_MAX {
        // Drop the oversized allocation and put a modest empty buffer
        // back so a prior take_body() does not drain the pool.
        body = Vec::with_capacity(128);
    } else {
        body.clear();
    }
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
    /// Avoids a fresh body allocation only when this worker already has
    /// a pooled buffer and `body` is at most 64 KiB (the pool keeps no
    /// larger buffer).
    pub fn bytes(status: u16, content_type: &str, body: &[u8]) -> Self {
        let mut owned = take_body_for(body.len());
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

/// A request handler. Must be cheap to clone (or wrap in `Arc`).
pub trait Handler: Clone + Send + Sync + 'static {
    fn handle(&self, req: Request) -> Response;

    /// Called by the host, which then returns `req`'s buffers to the
    /// pool. The default moves the fields into [`handle`], so the host
    /// can only recycle empty shells. Prefer [`recycling`] for full
    /// request-buffer reuse.
    fn handle_mut(&self, req: &mut Request) -> Response {
        self.handle(Request {
            method: std::mem::take(&mut req.method),
            target: std::mem::take(&mut req.target),
            path: std::mem::take(&mut req.path),
            query: std::mem::take(&mut req.query),
            version: std::mem::take(&mut req.version),
            scheme: std::mem::take(&mut req.scheme),
            headers: std::mem::take(&mut req.headers),
            body: std::mem::take(&mut req.body),
            peer: req.peer,
            stream_id: req.stream_id,
        })
    }
}

impl<F> Handler for F
where
    F: Fn(Request) -> Response + Clone + Send + Sync + 'static,
{
    fn handle(&self, req: Request) -> Response {
        self(req)
    }
}

/// Wraps a handler that borrows the request so the host can return
/// request buffers to the pool after it returns. The default
/// `Fn(Request)` impl moves fields into the closure, so those buffers
/// cannot be reused; use this for full reuse. Closures that move a
/// field should use [`std::mem::take`]. Existing `Fn(Request)` handlers
/// stay valid and need no change.
pub fn recycling<F>(f: F) -> impl Handler
where
    F: Fn(&mut Request) -> Response + Clone + Send + Sync + 'static,
{
    Recycle(f)
}

#[derive(Clone)]
struct Recycle<F>(F);

impl<F> Handler for Recycle<F>
where
    F: Fn(&mut Request) -> Response + Clone + Send + Sync + 'static,
{
    fn handle(&self, mut req: Request) -> Response {
        let resp = (self.0)(&mut req);
        recycle_request(req);
        resp
    }

    fn handle_mut(&self, req: &mut Request) -> Response {
        (self.0)(req)
    }
}

pub(crate) fn recycle_headers(mut headers: Vec<Header>) {
    for header in headers.drain(..) {
        recycle_string(header.name);
        recycle_string(header.value);
    }
    recycle_header_vec(headers);
}

pub(crate) fn recycle_request(req: Request) {
    recycle_string(req.method);
    recycle_string(req.target);
    recycle_string(req.path);
    recycle_string(req.query);
    recycle_string(req.version);
    recycle_string(req.scheme);
    recycle_headers(req.headers);
    recycle_body(req.body);
}

pub(crate) fn recycle_response(resp: Response) {
    recycle_string(resp.reason);
    recycle_headers(resp.headers);
    recycle_body(resp.body);
}

/// Recycles a [`Request`] when dropped, unless [`RecycleRequest::take`]
/// has already handed it off. Used so upgrade and I/O error paths
/// cannot skip a recycle.
pub(crate) struct RecycleRequest {
    req: Option<Request>,
}

impl RecycleRequest {
    pub(crate) fn new(req: Request) -> Self {
        Self { req: Some(req) }
    }

    pub(crate) fn get(&self) -> &Request {
        self.req.as_ref().expect("request already taken")
    }

    pub(crate) fn take(mut self) -> Request {
        self.req.take().expect("request already taken")
    }
}

impl Drop for RecycleRequest {
    fn drop(&mut self) {
        if let Some(req) = self.req.take() {
            recycle_request(req);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_of(n: usize) -> Vec<Header> {
        (0..n).map(|i| Header::new(format!("h{i}"), "v")).collect()
    }

    /// A request with more fields than the pool ceiling must not take a
    /// slot out of the pool for good: the vector goes back, shrunk.
    #[test]
    fn an_oversized_header_vector_is_shrunk_and_pooled() {
        let mut big = take_headers();
        big.extend(headers_of(1_000));
        assert!(big.capacity() > HEADER_POOL_MAX);
        let (before, _) = header_pool_shape();
        recycle_headers(big);
        let (after, widest) = header_pool_shape();
        assert_eq!(after, before + 1, "the oversized vector was dropped");
        assert!(
            widest <= HEADER_POOL_MAX,
            "pooled capacity {widest} is past the ceiling {HEADER_POOL_MAX}"
        );
        let again = take_headers();
        assert!(again.is_empty());
        assert!(again.capacity() > 0, "the pooled vector was not reused");
    }

    /// Repeated large requests keep the pool at a steady size.
    #[test]
    fn many_large_header_sets_do_not_drain_the_pool() {
        for _ in 0..200 {
            let mut v = take_headers();
            v.extend(headers_of(600));
            recycle_headers(v);
        }
        let (n, widest) = header_pool_shape();
        assert_eq!(n, 1, "one vector is in flight at a time");
        assert!(widest <= HEADER_POOL_MAX);
    }
}
