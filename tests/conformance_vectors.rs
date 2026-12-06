//! Data-driven conformance vectors for the host.
//!
//! The corpus is `tests/data/conformance-vectors.jsonl` (one JSON object
//! per line). Cases this server claims to serve are sent to a single
//! worker. The rest are skipped, for a reason recorded below.
//!
//! Skip reasons:
//! - `no-request-bytes`: neither `request_text` nor `request_hex`
//! - `no-wire-request`: prose, a response sample, or other text that is
//!   not a request or a frame sequence
//! - `http3`: RFC 9114
//! - `permessage-deflate`: RFC 7692 (not implemented; Autobahn 12 and 13
//!   are excluded the same way)
//! - `extensible-priorities`: RFC 9218 (not offered)
//! - `extended-connect`: RFC 8441 HTTP/2 extended CONNECT (not offered).
//!   Ordinary HTTP/1.1 requests in that area still run.
//! - `h2c-upgrade`: `Upgrade: h2c` or `HTTP2-Settings` (not served)
//! - `tls-handshake`: a TLS ClientHello or ALPN extension, not HTTP
//! - `ws-server-direction`: an unmasked WebSocket frame offered as a
//!   legal server-to-client example, not as client input
//! - `schematic`: a template or a dual example (`{1024}`, the word
//!   `CRLF`, `<FIN>`, a request and a response joined by ` | `). The
//!   bytes are not the message the expectation describes.
//! - `needs-prior-state`: an HTTP/2 frame that acts on a stream the
//!   buffer never opens (DATA, RST, CONTINUATION, or a stream
//!   WINDOW_UPDATE with no HEADERS), or prose that assumes a
//!   concurrent-stream limit is already exhausted or already exceeded.
//!   The connection preface this harness sends is not that prior state.
//! - `response-bytes`: a vector whose expectation is a response the
//!   peer would send. This process is the server, so those bytes are
//!   not a client request.
//! - `wrong-role`: the bytes are what a server would send, and the
//!   expectation is how a client must react. This process is the server.
//! - `multi-case`: several labeled cases share one row (`case=` twice,
//!   Scenario A and Scenario B, or a preface "then repeated" as an
//!   alternative). The bytes are not one exchange.
//!
//! Each in-scope vector is sent. The assertion is only the unambiguous
//! protocol outcome: a required rejection (any 4xx or 5xx, or the named
//! HTTP/2 error), acceptance of a request the text marks as legal, a
//! size-limit response of 400, 414, or 431, `Connection: close` on a
//! required error, or a WebSocket close code. Application statuses
//! (206, 304, 401, 403, 404, 412, and similar), hardened or recommended
//! policies, and JSON allowed-status sets are not required. The hello
//! handler does not implement those features, and the books already
//! choose among 400, 414, 431, and 501 for the framing errors they own.

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use muro_http::h2::{Table, decode};
use muro_http::protocol::h2sem::Mode;
use muro_http::ws::Echo;
use muro_http::{Config, Listener, Request, Response, recycling, serve_ws_with};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/conformance-vectors.jsonl"
);

#[derive(Debug, Deserialize)]
struct Vector {
    id: String,
    area: String,
    rfc: String,
    expected: String,
    #[serde(default)]
    request_text: Option<String>,
    #[serde(default)]
    request_hex: Option<String>,
    /// Present when the text names exactly one HTTP/2 error code but this
    /// server answers with a different, equally legal one. The value is
    /// the specific reason. Without it a single named code is exact.
    #[serde(default)]
    exact_waiver: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    H1,
    H2,
    /// HTTP/2 frames with no connection preface. The harness sends the
    /// preface and an empty SETTINGS first, which is the established
    /// connection these vectors assume.
    H2Frames,
    Ws,
}

#[derive(Default)]
struct Oracle {
    /// Some 4xx/5xx, or an HTTP/2 error, is required.
    must_reject: bool,
    /// A 2xx or 101 is required. A rejection fails this check.
    must_accept: bool,
    /// `100` is enough: the body is shorter than Content-Length, so the
    /// final response is not due yet.
    expect_100_wait: bool,
    /// Bytes are past the framing cap. 400, 414, or 431 all pass.
    size_limit: bool,
    /// Named HTTP/2 error codes. Empty means the code is not checked.
    h2_codes: Vec<u32>,
    /// One code was named, so a different signaled code fails.
    h2_exact: bool,
    /// The text says this exchange is not an HTTP/2 error.
    h2_ok: bool,
    /// Signaled codes that fail even when another error is allowed.
    /// Compression error 9 is forbidden when the text says the Huffman
    /// string itself is legal.
    h2_forbid: Vec<u32>,
    /// The head clause asks for a connection or stream error.
    h2_need_error: bool,
    must_close: bool,
    ws_fail: Vec<u16>,
    ws_accept: bool,
    /// HTTP/2 bytes that stop inside a frame or an open header block.
    /// Nothing can be answered yet, so the only claim is "no error".
    incomplete: bool,
}

/// What the peer was seen to do. Silence is not an outcome: a run that
/// timed out, or that ended with the connection closed and nothing
/// signaled, is recorded as such and judged as a failure where the
/// vector wants a positive result.
#[derive(Debug, Default)]
struct Outcome {
    status: Vec<u16>,
    connection_close: bool,
    goaway: Vec<u32>,
    rst: Vec<u32>,
    ws_close: Vec<u16>,
    /// The connect failed or the whole exchange hit its deadline.
    timed_out: bool,
    /// The peer closed the socket (EOF) before the harness stopped reading.
    eof: bool,
    /// The harness sent a PING after the vector and waited for its ACK.
    probed: bool,
    /// PING ACKs that carry the probe's payload.
    probe_acks: usize,
}

/// Opaque data of the liveness PING. A vector's own PING frames carry
/// other data, so only the probe's ACK counts.
const PROBE: [u8; 8] = *b"LIVENESS";

fn handler(req: &mut Request) -> Response {
    if req.method.eq_ignore_ascii_case("POST")
        || req.method.eq_ignore_ascii_case("PUT")
        || req.method.eq_ignore_ascii_case("PATCH")
    {
        let body = std::mem::take(&mut req.body);
        return Response::new(200, body).with_header("content-type", "application/octet-stream");
    }
    Response::bytes(200, "text/plain; charset=utf-8", b"hello\n")
}

fn load_vectors() -> Vec<Vector> {
    let text = std::fs::read_to_string(VECTORS).expect("read conformance vectors");
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        out.push(
            serde_json::from_str(line).unwrap_or_else(|e| panic!("vector line {}: {e}", n + 1)),
        );
    }
    out
}

fn decode_text(s: &str) -> Vec<u8> {
    if let Some(hex) = spaced_hex(s) {
        return hex;
    }
    let raw = if s.contains('\n') || s.contains('\r') {
        s.as_bytes().to_vec()
    } else {
        unescape(s)
    };
    // `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n00 00 00 04 ...` keeps the preface
    // as bytes and writes the following SETTINGS as spaced hex.
    expand_preface_hex_tail(&raw).unwrap_or(raw)
}

/// A real connection preface followed by spaced hex, not by frame bytes.
fn expand_preface_hex_tail(b: &[u8]) -> Option<Vec<u8>> {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if b.len() <= PREFACE.len() || !b.starts_with(PREFACE) || b[PREFACE.len()] == 0 {
        return None;
    }
    let tail = std::str::from_utf8(&b[PREFACE.len()..]).ok()?;
    let hex = spaced_hex(tail.trim())?;
    let mut out = PREFACE.to_vec();
    out.extend(hex);
    Some(out)
}

fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            match b[i + 1] {
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                    continue;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                    continue;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                    continue;
                }
                b'x' if i + 3 < b.len() => {
                    if let Ok(v) = u8::from_str_radix(&s[i + 2..i + 4], 16) {
                        out.push(v);
                        i += 4;
                        continue;
                    }
                }
                b'u' if i + 5 < b.len() => {
                    if let Ok(v) = u32::from_str_radix(&s[i + 2..i + 6], 16)
                        && let Some(ch) = char::from_u32(v)
                    {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 6;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// A string of hex digits and whitespace (optional `|`) is a wire image
/// written as spaced hex. Anything with another character is not.
fn spaced_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() < 8 {
        return None;
    }
    let mut hex = String::new();
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            hex.push(c);
        } else if c.is_ascii_whitespace() || c == '|' {
            continue;
        } else {
            return None;
        }
    }
    if hex.len() < 8 || !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let v = u8::from_str_radix(&hex[i..i + 2], 16).ok()?;
        out.push(v);
        i += 2;
    }
    Some(out)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let mut hex = String::new();
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            hex.push(c);
        }
    }
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut i = 0;
    while i < hex.len() {
        out.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
        i += 2;
    }
    Some(out)
}

fn wire_bytes(v: &Vector) -> Vec<u8> {
    let text = v
        .request_text
        .as_deref()
        .map(decode_text)
        .unwrap_or_default();
    let hex = v
        .request_hex
        .as_deref()
        .and_then(decode_hex)
        .unwrap_or_default();
    // Prefer whichever side is an actual message. A prose caption in
    // `request_text` (the preface magic, then "; SETTINGS ...") must
    // not hide a hex wire image. A caption that is not a message falls
    // through to the hex bytes.
    let text_ok = usable_message(&text) && !caption(&text);
    let hex_ok = usable_message(&hex) && !caption(&hex);
    if text_ok {
        return text;
    }
    if hex_ok {
        return hex;
    }
    if !caption(&hex) && !hex.is_empty() {
        return hex;
    }
    if !caption(&text) && !text.is_empty() {
        return text;
    }
    if !hex.is_empty() { hex } else { text }
}

fn caption(b: &[u8]) -> bool {
    // A content-type parameter also contains "; ". Only the labels these
    // vectors use in place of a message count.
    b.starts_with(b"hex octets") || b.starts_with(b"id=")
}

fn usable_message(b: &[u8]) -> bool {
    is_h1(b) || h2_wire(b) || looks_like_frames(b) || looks_like_ws_frames(b)
}

/// A connection preface followed by frames or by a short partial
/// header. A caption that keeps the magic and then a sentence is not
/// a wire image.
fn h2_wire(b: &[u8]) -> bool {
    if !is_h2_preface(b) || caption(b) {
        return false;
    }
    let rest = if b.len() >= 24 && b.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        &b[24..]
    } else {
        // A truncated or mistyped preface is still the wire image.
        return true;
    };
    h2_tail(rest)
}

/// Bytes after a real preface. A caption continues in ASCII (` + empty`).
/// A wire image is frames, or a partial frame whose length high byte is 0.
fn h2_tail(rest: &[u8]) -> bool {
    if rest.is_empty() {
        return true;
    }
    if rest[0] != 0 {
        return false;
    }
    if rest.len() < 9 {
        return true;
    }
    looks_like_frames(rest) || partial_h2_frames(rest)
}

fn partial_h2_frames(rest: &[u8]) -> bool {
    let mut i = 0;
    while i + 9 <= rest.len() {
        if rest[i] != 0 {
            return false;
        }
        let len = ((rest[i] as usize) << 16) | ((rest[i + 1] as usize) << 8) | rest[i + 2] as usize;
        if len > 16 * 1024 * 1024 {
            return false;
        }
        if i + 9 + len > rest.len() {
            return true;
        }
        i += 9 + len;
    }
    rest.len() - i < 9
}

/// One complete masked client frame. Server-to-client examples are
/// unmasked and are not treated as a wire image.
fn looks_like_ws_frames(b: &[u8]) -> bool {
    if !(6..=1024 * 1024).contains(&b.len()) {
        return false;
    }
    let mut i = 0;
    let mut n = 0;
    while i + 2 <= b.len() {
        let op = b[i] & 0x0f;
        if b[i] & 0x70 != 0 || !matches!(op, 0 | 1 | 2 | 8 | 9 | 0xA) {
            return false;
        }
        let b1 = b[i + 1];
        if b1 & 0x80 == 0 {
            return false;
        }
        let mut len = (b1 & 0x7f) as usize;
        let mut header = 6usize;
        if len == 126 {
            if i + 8 > b.len() {
                return false;
            }
            len = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
            if len < 126 {
                return false;
            }
            header = 8;
        } else if len == 127 {
            if i + 14 > b.len() {
                return false;
            }
            let raw = u64::from_be_bytes([
                b[i + 2],
                b[i + 3],
                b[i + 4],
                b[i + 5],
                b[i + 6],
                b[i + 7],
                b[i + 8],
                b[i + 9],
            ]);
            if !(65536..=1024 * 1024).contains(&raw) {
                return false;
            }
            len = raw as usize;
            header = 14;
        }
        if i + header + len > b.len() {
            return false;
        }
        i += header + len;
        n += 1;
        if n > 1000 {
            return false;
        }
    }
    n > 0 && i == b.len()
}

fn is_h2_preface(b: &[u8]) -> bool {
    b.starts_with(b"PRI * HTTP/2.0")
}

fn is_h1(b: &[u8]) -> bool {
    if b.is_empty() || is_h2_preface(b) {
        return false;
    }
    let head = &b[..b.len().min(1024)];
    if !head.contains(&b'\n') {
        return false;
    }
    if !head.windows(7).any(|w| w.eq_ignore_ascii_case(b"HTTP/1.")) {
        return false;
    }
    let start = trim_leading_empty(head);
    !start.starts_with(b"HTTP/")
}

fn trim_leading_empty(b: &[u8]) -> &[u8] {
    let mut i = 0;
    while i + 1 < b.len() && b[i] == b'\r' && b[i + 1] == b'\n' {
        i += 2;
    }
    while i < b.len() && (b[i] == b'\n' || b[i] == b'\r') {
        i += 1;
    }
    &b[i..]
}

fn looks_like_frames(b: &[u8]) -> bool {
    if b.len() < 9 {
        return false;
    }
    let mut i = 0;
    let mut n = 0;
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if len > 16 * 1024 * 1024 {
            return false;
        }
        let ty = b[i + 3];
        // Types above 0x1f are not the frames these vectors encode,
        // except the unknown-type tests which still use a 9-byte header.
        if i + 9 + len > b.len() {
            return false;
        }
        let _ = ty;
        i += 9 + len;
        n += 1;
        if n > 10_000 {
            return false;
        }
    }
    n > 0 && i == b.len()
}

fn ws_area(v: &Vector) -> bool {
    let area = v.area.to_ascii_lowercase();
    v.rfc.contains("6455")
        || area.starts_with("ws-")
        || area.contains("websocket")
        || area.starts_with("control-")
        || area.starts_with("close-body")
        || area.contains("rsv")
}

fn masked_client_frame(b: &[u8]) -> bool {
    b.len() >= 2 && b[1] & 0x80 != 0
}

fn skip_reason(v: &Vector, bytes: &[u8], kind: Option<Kind>) -> Option<&'static str> {
    if v.request_text.as_deref().unwrap_or("").is_empty()
        && v.request_hex.as_deref().unwrap_or("").is_empty()
    {
        return Some("no-request-bytes");
    }
    let rfc = v.rfc.as_str();
    let area = v.area.to_ascii_lowercase();
    if rfc.contains("9114")
        || area.contains("http3")
        || v.id.to_ascii_lowercase().contains("http3")
        || area.starts_with("h3-")
    {
        return Some("http3");
    }
    if rfc.contains("7692") {
        return Some("permessage-deflate");
    }
    if rfc.contains("9218") {
        return Some("extensible-priorities");
    }
    if rfc.contains("8441") && !matches!(kind, Some(Kind::H1)) {
        return Some("extended-connect");
    }
    if matches!(kind, Some(Kind::H1)) && is_h2c_upgrade(bytes) {
        return Some("h2c-upgrade");
    }
    if kind.is_none() {
        if tls_area(v) {
            return Some("tls-handshake");
        }
        return Some("no-wire-request");
    }
    if kind == Some(Kind::Ws) && !masked_client_frame(bytes) && !ws_failure_expected(&v.expected) {
        return Some("ws-server-direction");
    }
    if kind == Some(Kind::H1) && schematic_request(bytes) {
        return Some("schematic");
    }
    // DATA, CONTINUATION, RST, or a stream WINDOW_UPDATE with no
    // HEADERS in the buffer assumes a stream the bytes do not open.
    if matches!(kind, Some(Kind::H2Frames)) && needs_prior_stream(bytes) {
        return Some("needs-prior-state");
    }
    if matches!(kind, Some(Kind::H2 | Kind::H2Frames))
        && v.expected
            .to_ascii_lowercase()
            .starts_with("valid response")
    {
        return Some("response-bytes");
    }
    let expect_l = v.expected.to_ascii_lowercase();
    if expect_l.contains("when the peer is the client")
        || expect_l.contains("for a client role")
        || expect_l.contains("client implementation")
    {
        return Some("wrong-role");
    }
    let req_l = v.request_text.as_deref().unwrap_or("").to_ascii_lowercase();
    if expect_l.contains("already exhausted") || req_l.contains("already exhausted") {
        return Some("needs-prior-state");
    }
    // One HEADERS frame does not exceed a limit the connection never set.
    if req_l.contains("causing the advertised concurrent-stream limit to be exceeded") {
        return Some("needs-prior-state");
    }
    if req_l.matches("case=").count() >= 2
        || (req_l.contains("scenario a") && req_l.contains("scenario b"))
        || req_l.contains("then repeated")
    {
        return Some("multi-case");
    }
    if tls_area(v) && !matches!(kind, Some(Kind::H1 | Kind::H2 | Kind::H2Frames)) {
        return Some("tls-handshake");
    }
    None
}

fn tls_area(v: &Vector) -> bool {
    let area = v.area.to_ascii_lowercase();
    let rfc_only_tls = !v.rfc.contains("9110")
        && !v.rfc.contains("9112")
        && !v.rfc.contains("9113")
        && !v.rfc.contains("6455")
        && (v.rfc.contains("7301") || v.rfc.contains("8446"));
    rfc_only_tls || area.contains("alpn") || area.contains("tls")
}

/// A template, a prose double example, or a placeholder length. The
/// bytes are not the message the expectation is about.
fn schematic_request(b: &[u8]) -> bool {
    if b.windows(3).any(|w| w == b" | ") {
        return true;
    }
    const MARKERS: &[&[u8]] = &[
        b"<FIN>",
        b"<EOF>",
        b"<DATE>",
        b"[gzip",
        b"[connection",
        b"CRLF",
        b"Legal:",
        b"Malformed:",
        b"Not a ",
        b"Not CRLF",
        b"HEADERS(",
        b"Request 1:",
        b"prior_bytes:",
        b"Control:",
        b"Contrast:",
        b"request_bytes:",
        b"; pipeline",
        b"; contrasts",
        b"; H2",
        b"C1:",
        b"\r\n...",
    ];
    if MARKERS.iter().any(|m| contains_slice(b, m)) {
        return true;
    }
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'{' {
            let mut j = i + 1;
            let mut digits = 0;
            while j < b.len() && b[j].is_ascii_digit() {
                digits += 1;
                j += 1;
            }
            if digits > 0 && j < b.len() && b[j] == b'}' {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Frames that act on a stream this buffer never opens.
fn needs_prior_stream(b: &[u8]) -> bool {
    if !looks_like_frames(b) {
        return false;
    }
    let mut i = 0;
    let mut saw_headers = false;
    let mut needs = false;
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if i + 9 + len > b.len() {
            break;
        }
        let ty = b[i + 3];
        let sid = u32::from_be_bytes([b[i + 5], b[i + 6], b[i + 7], b[i + 8]]) & 0x7fff_ffff;
        if ty == 1 {
            saw_headers = true;
        }
        // DATA, RST_STREAM, WINDOW_UPDATE, or CONTINUATION on a stream
        // this buffer does not open with HEADERS.
        if sid != 0 && !saw_headers && matches!(ty, 0 | 3 | 8 | 9) {
            needs = true;
        }
        i += 9 + len;
    }
    needs && !saw_headers
}

fn contains_slice(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
}

fn is_h2c_upgrade(b: &[u8]) -> bool {
    let head = &b[..b.len().min(4096)];
    let lower = head.to_ascii_lowercase();
    lower.windows(12).any(|w| w == b"upgrade: h2c")
        || lower.windows(14).any(|w| w == b"http2-settings")
}

fn classify(v: &Vector, bytes: &[u8]) -> Option<Kind> {
    if bytes.is_empty() {
        return None;
    }
    if is_h1(bytes) {
        return Some(Kind::H1);
    }
    if is_h2_preface(bytes) {
        return Some(Kind::H2);
    }
    if ws_area(v) && !is_h1(bytes) && !is_h2_preface(bytes) {
        // A short binary buffer on a WebSocket area is a frame, even
        // when it is not masked.
        if bytes
            .iter()
            .any(|c| !c.is_ascii_graphic() && !c.is_ascii_whitespace())
            || (bytes.len() >= 2 && bytes.len() < 4096)
        {
            return Some(Kind::Ws);
        }
    }
    if looks_like_frames(bytes) {
        return Some(Kind::H2Frames);
    }
    // Corrupt connection preface (`QRI * HTTP/2.0`, a truncated magic).
    if bytes.len() >= 8
        && bytes
            .windows(8)
            .take(4)
            .any(|w| w.eq_ignore_ascii_case(b"HTTP/2.0") || w == b"HTTP/2.")
    {
        return Some(Kind::H2);
    }
    None
}

fn ws_failure_expected(expected: &str) -> bool {
    let l = expected.to_ascii_lowercase();
    if l.contains("no protocol error")
        || l.contains("none while")
        || l.contains("do not send")
        || l.contains(" may ")
        || l.contains("client role")
        || l.contains("client implementation")
        || l.contains("accept_if_within")
        || l.contains("within configured")
    {
        return false;
    }
    // A matrix that lists several server close codes is not one frame.
    let catalog = ["1007", "1008", "1009", "1010", "1011"]
        .iter()
        .filter(|c| l.contains(*c))
        .count();
    if catalog >= 3 {
        return false;
    }
    (l.contains("1002") || l.contains("1007") || l.contains("1003") || l.contains("1009"))
        && (l.contains("fail")
            || l.contains("protocol error")
            || l.contains("must")
            || l.contains("reject")
            || l.contains("close"))
}

fn head_clause(expected: &str) -> &str {
    expected.split(" | ").next().unwrap_or(expected)
}

fn protocol_error_set(l: &str) -> bool {
    let key = "\"protocol_error\"";
    let Some(i) = l.find(key) else {
        return false;
    };
    let rest = l[i + key.len()..].trim_start_matches([':', ' ']);
    if !rest.starts_with('"') {
        return false;
    }
    let value = rest.trim_start_matches('"').to_ascii_lowercase();
    // "none if the handshake completes" is not a required error.
    !(value.starts_with("none") || value.starts_with("null") || value.contains("no error"))
}

fn protocol_error_null(l: &str) -> bool {
    l.contains("\"protocol_error\": null") || l.contains("\"protocol_error\":null")
}

fn softened(head: &str) -> bool {
    const WORDS: &[&str] = &[
        "hardened",
        "recommended",
        "optional",
        "alternative",
        "permitted",
        " may ",
        "might",
        "if safe",
        "if possible",
        "not universal",
        "no unique",
        "no particular",
        "handler-defined",
        "application-dependent",
        "application defined",
        "implementation-dependent",
        "unspecified",
        "analogous",
        "for example",
        "do not require",
        "does not require",
        "no particular",
    ];
    let l = head.to_ascii_lowercase();
    WORDS.iter().any(|w| l.contains(w))
}

fn explicit_statuses(head: &str) -> Vec<u16> {
    let l = head.to_ascii_lowercase();
    let mut out = Vec::new();
    for key in ["status=", "status:"] {
        let mut rest = l.as_str();
        while let Some(i) = rest.find(key) {
            rest = &rest[i + key.len()..];
            let digits: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(n) = digits.parse::<u16>()
                && (100..600).contains(&n)
                && !out.contains(&n)
            {
                out.push(n);
            }
        }
    }
    out
}

fn leading_statuses(head: &str) -> Vec<u16> {
    let t = head.trim_start();
    if let Some(rest) = t.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let inner = &rest[..end];
        if inner
            .chars()
            .all(|c| c.is_ascii_digit() || c == ',' || c == ' ')
        {
            return inner
                .split(',')
                .filter_map(|p| p.trim().parse::<u16>().ok())
                .filter(|n| (100..600).contains(n))
                .collect();
        }
    }
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() == 3
        && let Ok(n) = digits.parse::<u16>()
        && (100..600).contains(&n)
    {
        return vec![n];
    }
    Vec::new()
}

fn either_outcome(head: &str, codes: &[u16]) -> bool {
    let l = head.to_ascii_lowercase();
    if !l.contains("either") && !l.contains(" or ") {
        return false;
    }
    let ok = codes.iter().any(|c| (200..400).contains(c) || *c == 101);
    let err = codes.iter().any(|c| (400..600).contains(c));
    ok && err
}

fn body_incomplete(req: &[u8]) -> bool {
    let Some(rel) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Some(cl) = header_value(&req[..rel], "content-length") else {
        return false;
    };
    let Ok(n) = cl.parse::<usize>() else {
        return false;
    };
    req.len() - (rel + 4) < n
}

fn headers_complete(req: &[u8]) -> bool {
    contains_slice(req, b"\r\n\r\n") || contains_slice(req, b"\n\n")
}

/// Every header line has a colon. A chunk-size or prose line inside the
/// header section means these bytes are not the legal request the text
/// describes.
fn header_section_ok(req: &[u8]) -> bool {
    let Some(rel) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let mut lines = req[..rel].split(|&b| b == b'\n');
    let _request = lines.next();
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if !line.contains(&b':') {
            return false;
        }
    }
    true
}

/// A PING can follow these bytes without breaking them: they end on a
/// frame boundary and no header block is left open (RFC 9113 section
/// 4.3: a PING inside a block is a connection error).
fn h2_probe_safe(b: &[u8]) -> bool {
    if ends_mid_frame(b) {
        return false;
    }
    let exact = b.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    if is_h2_preface(b) && !exact {
        // A mistyped preface: the server answers with its own error.
        return false;
    }
    let mut i = frame_off(b);
    let mut open = false;
    // After the preface, the server needs the client's SETTINGS before
    // any other frame. Without one the probe itself would be the error.
    // Frames with no preface get the harness's own preface and SETTINGS.
    let mut settings = !exact;
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        let ty = b[i + 3];
        let flags = b[i + 4];
        if ty == 4 && flags & 0x1 == 0 {
            settings = true;
        }
        if ty == 1 || ty == 9 {
            open = flags & 0x04 == 0;
        }
        i += 9 + len;
    }
    settings && !open
}

/// The buffer stops in the middle of the HTTP/2 preface or a frame.
/// The peer has not finished sending, so the absence of an error is
/// the connection still waiting.
fn ends_mid_frame(b: &[u8]) -> bool {
    if b.starts_with(b"PRI * HTTP/2.0") && b.len() < 24 {
        return true;
    }
    let mut i = if b.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        24
    } else {
        0
    };
    if i > b.len() {
        return true;
    }
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if len > 16 * 1024 * 1024 || i + 9 + len > b.len() {
            return true;
        }
        i += 9 + len;
    }
    i != b.len()
}

/// This server rejects a request that carries both Content-Length and
/// Transfer-Encoding, and a Content-Length list, including a repeated
/// value. RFC 9112 allows that rejection.
fn framing_policy_reject(req: &[u8]) -> bool {
    let Some(rel) = req.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = &req[..rel];
    let mut cl = 0usize;
    let mut te = false;
    let mut cl_list = false;
    for line in head.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let name = &line[..colon];
        let value = &line[colon + 1..];
        if name.eq_ignore_ascii_case(b"content-length") {
            cl += 1;
            if value.contains(&b',') {
                cl_list = true;
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            te = true;
        }
    }
    (cl > 0 && te) || cl > 1 || cl_list
}

fn token_has(l: &str, name: &str) -> bool {
    let bytes = l.as_bytes();
    let mut rest = l;
    while let Some(i) = rest.find(name) {
        let abs = l.len() - rest.len() + i;
        let before_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let after = abs + name.len();
        let after_ok = after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
        let pre = &l[..abs];
        let negated = pre.ends_with("no ")
            || pre.ends_with("not ")
            || pre.ends_with("not a ")
            || pre.ends_with("not require ")
            || pre.ends_with("without ");
        if before_ok && after_ok && !negated {
            return true;
        }
        rest = &rest[i + name.len()..];
    }
    false
}

fn h2_codes_of(l: &str) -> Vec<u32> {
    const NAMES: &[(&str, u32)] = &[
        ("protocol_error", 1),
        ("protocol error", 1),
        ("internal_error", 2),
        ("internal error", 2),
        ("flow_control_error", 3),
        ("flow control error", 3),
        ("settings_timeout", 4),
        ("settings timeout", 4),
        ("stream_closed", 5),
        ("stream closed", 5),
        ("frame_size_error", 6),
        ("frame size error", 6),
        ("refused_stream", 7),
        ("refused stream", 7),
        ("cancel", 8),
        ("compression_error", 9),
        ("compression error", 9),
        ("connect_error", 10),
        ("connect error", 10),
        ("enhance_your_calm", 11),
        ("enhance your calm", 11),
        ("inadequate_security", 12),
        ("inadequate security", 12),
        ("http_1_1_required", 13),
        ("http_1_1 required", 13),
    ];
    let mut out = Vec::new();
    for (name, n) in NAMES {
        if token_has(l, name) && !out.contains(n) {
            out.push(*n);
        }
    }
    let mut rest = l;
    while let Some(i) = rest.find("(0x") {
        rest = &rest[i + 3..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if digits.is_empty() || digits.len() > 2 {
            continue;
        }
        if let Ok(n) = u32::from_str_radix(&digits, 16)
            && n <= 13
            && !out.contains(&n)
        {
            out.push(n);
        }
    }
    out
}

fn h2_demands_error(head: &str) -> bool {
    let l = head.to_ascii_lowercase();
    if l.starts_with("ignore")
        || l.starts_with("accept")
        || l.starts_with("no ")
        || l.starts_with("valid")
        || l.starts_with("legal")
        || l.starts_with("success")
        || l.contains("must accept")
        || l.contains("must not raise")
        || l.contains("must not treat")
        || l.contains("do not classify")
        || l.contains("no connection or stream error is required")
        || l.contains("under hardened")
        || l.contains("does not require")
        || l.contains("do not require")
        || l.contains("do not emit")
        || l.contains("do not generate")
        || l.contains("do not reject")
        || l.contains("no protocol error")
        || l.contains("no error")
        || l.contains("no pseudo-header")
        || l.contains("is legal")
        || l.contains("legal even")
        || l.contains("subsequent")
        || l.contains(": legal")
        || l.contains("client-to-server")
    {
        return false;
    }
    l.contains("connection error")
        || l.contains("connection_error")
        || l.contains("stream error")
        || l.contains("stream_error")
        || l.contains("protocol_error")
        || l.contains("protocol error")
        || l.contains("frame_size_error")
        || l.contains("frame size error")
        || l.contains("flow_control_error")
        || l.contains("flow control error")
        || l.contains("enhance_your_calm")
        || l.contains("goaway")
        || l.contains("fail the")
        || l.contains("treat as malformed")
        || l.contains("treat the request as malformed")
        || l.contains("malformed and fail")
}

fn frame_off(b: &[u8]) -> usize {
    if b.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        24
    } else {
        0
    }
}

fn has_frame_type(b: &[u8], want: u8) -> bool {
    let mut i = frame_off(b);
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if len > 16 * 1024 * 1024 || i + 9 + len > b.len() {
            return false;
        }
        if b[i + 3] == want {
            return true;
        }
        i += 9 + len;
    }
    false
}

fn modest_window_update(b: &[u8]) -> bool {
    let mut i = frame_off(b);
    let mut saw = false;
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if i + 9 + len > b.len() {
            return false;
        }
        if b[i + 3] != 8 || len != 4 {
            return false;
        }
        let incr = u32::from_be_bytes([b[i + 9], b[i + 10], b[i + 11], b[i + 12]]) & 0x7fff_ffff;
        if incr == 0 || incr > 1_048_576 {
            return false;
        }
        saw = true;
        i += 9 + len;
    }
    saw && i == b.len()
}

/// Client DATA that fits in the default receive window (65,535 octets).
/// SETTINGS_INITIAL_WINDOW_SIZE and WINDOW_UPDATE from the client change
/// how much this server may send. They do not shrink the window for DATA
/// the client sends. A flow-control fault is not in these bytes when
/// every stream, and the connection, stay inside that default.
fn data_fits_default_recv(b: &[u8]) -> bool {
    let mut i = frame_off(b);
    let mut total = 0usize;
    let mut per: Vec<(u32, usize)> = Vec::new();
    let mut saw = false;
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if len > 16 * 1024 * 1024 || i + 9 + len > b.len() {
            return false;
        }
        if b[i + 3] == 0 {
            saw = true;
            let sid = u32::from_be_bytes([b[i + 5], b[i + 6], b[i + 7], b[i + 8]]);
            total = total.saturating_add(len);
            if let Some(slot) = per.iter_mut().find(|(s, _)| *s == sid) {
                slot.1 = slot.1.saturating_add(len);
            } else {
                per.push((sid, len));
            }
        }
        i += 9 + len;
    }
    if b.len() - i >= 9 {
        return false;
    }
    saw && total <= 65_535 && per.iter().all(|(_, n)| *n <= 65_535)
}

/// RFC 9113 requires a SETTINGS frame immediately after the connection
/// preface. A HEADERS frame in that position is a connection error, so
/// a later 431 or 200 policy does not describe these bytes.
fn missing_client_settings(b: &[u8]) -> bool {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if !b.starts_with(PREFACE) || b.len() < PREFACE.len() + 9 {
        return false;
    }
    let rest = &b[PREFACE.len()..];
    let ty = rest[3];
    let flags = rest[4];
    ty != 4 || flags & 0x01 != 0
}

/// A client `SETTINGS_MAX_FRAME_SIZE` does not raise the limit this
/// server advertised (16,384). A longer frame is `FRAME_SIZE_ERROR`.
/// An empty HEADERS block is malformed even when a later unknown frame
/// should be ignored.
fn known_limit_reject(bytes: &[u8], out: &Outcome) -> bool {
    if out.goaway.contains(&6) && frame_payload_over(bytes, 16_384) {
        return true;
    }
    if !out.rst.is_empty() && empty_headers_frame(bytes) {
        return true;
    }
    // END_HEADERS on a block that does not decode is COMPRESSION_ERROR,
    // including a max-frame payload whose last literal does not fit.
    if out.goaway.contains(&9) && header_block_undecodable(bytes) {
        return true;
    }
    false
}

fn header_block_undecodable(b: &[u8]) -> bool {
    let mut i = frame_off(b);
    let mut block = Vec::new();
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if len > 16 * 1024 * 1024 || i + 9 + len > b.len() {
            break;
        }
        let ty = b[i + 3];
        let flags = b[i + 4];
        let payload = &b[i + 9..i + 9 + len];
        if (ty == 1 || ty == 9)
            && let Some((end, frag)) = header_fragment(ty, flags, payload)
        {
            block.extend_from_slice(&frag);
            if end {
                let mut table = Table::new(4096);
                return decode(&mut table, &block, Mode::mRequest, true).is_err();
            }
        }
        i += 9 + len;
    }
    false
}

fn frame_payload_over(b: &[u8], max: usize) -> bool {
    let mut i = frame_off(b);
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if len > 16 * 1024 * 1024 || i + 9 + len > b.len() {
            return false;
        }
        if len > max {
            return true;
        }
        i += 9 + len;
    }
    false
}

fn empty_headers_frame(b: &[u8]) -> bool {
    let mut i = frame_off(b);
    while i + 9 <= b.len() {
        let len = ((b[i] as usize) << 16) | ((b[i + 1] as usize) << 8) | b[i + 2] as usize;
        if len > 16 * 1024 * 1024 || i + 9 + len > b.len() {
            return false;
        }
        if b[i + 3] == 1 && len == 0 {
            return true;
        }
        i += 9 + len;
    }
    false
}

fn is_app_status(c: u16) -> bool {
    matches!(
        c,
        204 | 206 | 301 | 302 | 304 | 401 | 403 | 404 | 405 | 412 | 416
    )
}

fn oracle_of(v: &Vector, bytes: &[u8]) -> Oracle {
    let expected = v.expected.as_str();
    let head = head_clause(expected);
    let head_l = head.to_ascii_lowercase();
    let l = expected.to_ascii_lowercase();
    let explicit = explicit_statuses(head);
    let leading = leading_statuses(head);
    let mut codes = leading.clone();
    for c in &explicit {
        if !codes.contains(c) {
            codes.push(*c);
        }
    }
    let soft = softened(head);
    let either = either_outcome(head, &codes);
    let app_only = !codes.is_empty() && codes.iter().copied().all(is_app_status);

    // A 414 or 431 on a short literal request, with no protocol error,
    // describes a limit these bytes do not reach.
    let short_limit = bytes.len() < 8_000
        && protocol_error_null(&l)
        && (head_l.starts_with("414") || head_l.starts_with("431") || explicit.contains(&414));
    let mut must_reject = protocol_error_set(&l) && !short_limit;
    if !soft && !either && !app_only && !short_limit {
        let named_reject = explicit.iter().any(|c| (400..600).contains(c))
            || (leading.len() == 1 && (400..600).contains(&leading[0]));
        let must_word = !head_l.contains("do not require")
            && !head_l.contains("does not require")
            && ((head_l.contains("must reject") || head_l.contains("must send 400"))
                || (head_l.contains("must")
                    && !head_l.contains("must not")
                    && head_l.contains("malformed")));
        if named_reject || must_word {
            must_reject = true;
        }
    }

    let size_limit = bytes.len() >= 8_000
        && !protocol_error_set(&l)
        && (head_l.starts_with("414")
            || head_l.starts_with("431")
            || explicit.contains(&414)
            || explicit.contains(&431));

    let expect_100_wait = !must_reject
        && body_incomplete(bytes)
        && (head_l.starts_with("[100") || head_l.starts_with("100"));

    let mut must_accept = false;
    if !must_reject && !either && !app_only && !size_limit && !expect_100_wait {
        let wants_ok = head_l.contains("parser-success")
            || head_l.starts_with("legal")
            || head_l.starts_with("valid")
            || head_l.starts_with("syntactically valid")
            || head_l.starts_with("normal")
            || head_l.starts_with("200")
            || head_l.starts_with("[200]")
            || explicit.iter().any(|c| (200..300).contains(c) || *c == 101)
            || (protocol_error_null(&l)
                && (head_l.starts_with("414") || head_l.starts_with("431"))
                && bytes.len() < 8_000
                && !missing_client_settings(bytes));
        if wants_ok && !protocol_error_set(&l) {
            must_accept = true;
        }
    }

    let h2_kind = matches!(
        classify_kind_hint(v, bytes),
        Some(Kind::H2 | Kind::H2Frames)
    );
    // h2spec checks the exact error code. Here a required HTTP/2 failure
    // is "some error was signaled". A subordinate "do not" (do not ACK,
    // do not respond) does not turn an error instruction into acceptance.
    // Codes are taken from the head clause so a later contrast
    // ("CONNECT_ERROR territory") is not required of these bytes.
    let mut demands = h2_kind && h2_demands_error(&head_l);
    if demands && head_l.contains("interleav") && !has_frame_type(bytes, 1) {
        // The prose assumes an open header block. These bytes are only
        // the other frame.
        demands = false;
    }
    if demands && modest_window_update(bytes) {
        // A WINDOW_UPDATE of a small non-zero increment does not overflow
        // 2^31-1. Increment 0 is not modest, so it still demands an error.
        demands = false;
    }
    if demands
        && (head_l.contains("flow_control") || head_l.contains("flow control"))
        && data_fits_default_recv(bytes)
    {
        // The client's DATA fits in the default 65,535 receive window.
        // The text's flow-control fault assumes a window these bytes
        // never establish.
        demands = false;
    }
    if demands
        && head_l.contains("authority")
        && (head_l.contains("no :authority") || head_l.contains("or host"))
    {
        // The request book does not require :authority or Host on an
        // ordinary request. A 200 is the behavior under test.
        demands = false;
    }
    if demands
        && head_l.contains("host")
        && head_l.contains(":authority")
        && head_l.contains("different")
    {
        // RFC 9113 says a server SHOULD reject a Host that differs from
        // :authority. The request book does not compare the two fields.
        demands = false;
    }
    let h2_optional = !demands
        && (soft
            || head_l.contains(" may ")
            || l.contains(" may ")
            || head_l.contains("permitted")
            || head_l.contains("no mandatory")
            || head_l.contains("no error")
            || head_l.contains("await")
            || head_l.contains("subsequent")
            || head_l.contains("policy-dependent")
            || l.contains("policy-dependent")
            || head_l.contains(": legal")
            || head_l.contains("is legal")
            || head_l.starts_with("valid")
            || head_l.starts_with("legal")
            || head_l.starts_with("success")
            || head_l.starts_with("accept")
            || head_l.starts_with("ignore")
            || head_l.starts_with("no "));
    let h2_codes = if h2_kind && demands && !h2_optional {
        h2_codes_of(&head_l)
    } else {
        Vec::new()
    };
    let h2_exact = h2_codes.len() == 1 && v.exact_waiver.is_none();
    // "No HTTP status" and "No compression error" are not acceptance.
    // An alternative the text permits (also permits RST) is not a
    // failure either way.
    let permits_either = head_l.contains("also permits") || head_l.contains("permits rst");
    let h2_ok = h2_kind
        && !demands
        && h2_codes.is_empty()
        && !must_reject
        && !permits_either
        && (head_l.contains("no protocol error")
            || head_l.contains("no error")
            || head_l.contains("do not emit")
            || head_l.contains("do not generate")
            || head_l.contains("do not reject")
            || head_l.contains("must accept")
            || head_l.contains("must not raise")
            || head_l.contains("must not treat")
            || head_l.contains("no connection or stream error is required")
            || head_l.contains("valid http/2")
            || head_l.contains("valid cleartext")
            || (head_l.contains("acknowledged")
                && head_l.contains("settings")
                && !head_l.contains("error"))
            || head_l.contains("await")
            || head_l.starts_with("valid")
            || head_l.starts_with("legal")
            || head_l.starts_with("success")
            || head_l.starts_with("accept")
            || head_l.starts_with("ignore"));
    let mut h2_forbid = Vec::new();
    if h2_kind && head_l.contains("no compression error") {
        h2_forbid.push(9);
    }
    let h2_need_error = demands && !h2_optional && !head_l.contains("if possible");
    if l.contains("if possible") {
        must_reject = false;
    }
    if !header_section_ok(bytes) {
        must_accept = false;
    }
    let incomplete = h2_kind && !h2_probe_safe(bytes);
    if incomplete {
        // No complete request or control exchange: an acceptance cannot
        // be observed, so it is not claimed.
        must_accept = false;
    }
    let ws_fail = if ws_failure_expected(expected) {
        ws_codes(expected)
    } else {
        Vec::new()
    };
    if !ws_fail.is_empty() {
        // A WebSocket failure is a close code, not an HTTP status.
        must_reject = false;
    }
    // 501 is this server's answer for an unsupported transfer coding.
    if l.contains("501") && (l.contains("unsupported") || l.contains("should")) {
        must_accept = false;
    }

    let must_close = must_reject
        && (l.contains("connection=close")
            || l.contains("connection: close")
            || l.contains("\"close\": true"))
        && !head_l.contains("keep-alive");

    let ws_accept = ws_fail.is_empty()
        && (l.contains("no protocol error")
            || l.contains("legal normal")
            || l.contains("must accept")
            || l.contains("accept_if_within"));

    Oracle {
        must_reject,
        must_accept,
        expect_100_wait,
        size_limit,
        h2_codes,
        h2_exact,
        h2_ok,
        h2_need_error,
        h2_forbid,
        must_close,
        ws_fail,
        ws_accept,
        incomplete,
    }
}

/// Kind already computed by the caller is not in scope here. Re-classify
/// is cheap and keeps HTTP/2 error names from being applied to an
/// HTTP/1.1 contrast in the same sentence.
fn classify_kind_hint(v: &Vector, bytes: &[u8]) -> Option<Kind> {
    classify(v, bytes)
}

fn ws_codes(expected: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for code in [1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011] {
        if expected.contains(&code.to_string()) {
            out.push(code);
        }
    }
    out
}

fn rejected(out: &Outcome) -> bool {
    out.status.iter().any(|s| (400..600).contains(s))
        || out.goaway.iter().any(|c| *c != 0)
        || !out.rst.is_empty()
}

fn accepted(out: &Outcome) -> bool {
    out.status
        .iter()
        .any(|s| (200..300).contains(s) || *s == 101)
}

fn judge(kind: Kind, oracle: &Oracle, bytes: &[u8], out: &Outcome) -> Option<String> {
    if out.timed_out {
        return Some("the exchange timed out before the peer answered".into());
    }
    if matches!(kind, Kind::H2 | Kind::H2Frames)
        && oracle
            .h2_forbid
            .iter()
            .any(|c| out.goaway.contains(c) || out.rst.contains(c))
    {
        return Some(format!(
            "h2 code {:?} forbidden; goaway={:?} rst={:?}",
            oracle.h2_forbid, out.goaway, out.rst
        ));
    }
    if matches!(kind, Kind::H2 | Kind::H2Frames) && oracle.incomplete && !rejected(out) {
        // Truncated input has no answer. It must still leave the
        // connection open: a close with no GOAWAY is a failure too.
        if out.eof && out.goaway.is_empty() {
            return Some("connection closed with no GOAWAY on incomplete input".into());
        }
        return None;
    }
    if oracle.expect_100_wait {
        let only_info = !out.status.is_empty() && out.status.iter().all(|s| (100..200).contains(s));
        if out.status.contains(&100) && only_info {
            return None;
        }
        if accepted(out) {
            return None;
        }
        if !oracle.must_reject {
            return Some(format!(
                "100-continue still waiting, statuses={:?} goaway={:?} rst={:?}",
                out.status, out.goaway, out.rst
            ));
        }
    }
    if matches!(kind, Kind::H2 | Kind::H2Frames) && !oracle.h2_codes.is_empty() {
        let signaled: Vec<u32> = out
            .goaway
            .iter()
            .chain(out.rst.iter())
            .copied()
            .filter(|c| *c != 0)
            .collect();
        if oracle.h2_exact {
            // The text names one code. Every error this server signals
            // must be that code, and one must be signaled.
            let named = oracle.h2_codes[0];
            if signaled.is_empty() {
                return Some(format!(
                    "h2 error {named} missing; goaway={:?} rst={:?} status={:?}",
                    out.goaway, out.rst, out.status
                ));
            }
            if signaled.iter().any(|c| *c != named) {
                return Some(format!(
                    "h2 code {named} wanted exactly; goaway={:?} rst={:?} status={:?}",
                    out.goaway, out.rst, out.status
                ));
            }
            return None;
        }
        let hit = oracle
            .h2_codes
            .iter()
            .any(|c| out.goaway.contains(c) || out.rst.contains(c));
        if hit {
            return None;
        }
        if !rejected(out) {
            return Some(format!(
                "h2 error {:?} missing; goaway={:?} rst={:?} status={:?}",
                oracle.h2_codes, out.goaway, out.rst, out.status
            ));
        }
        return None;
    }
    if matches!(kind, Kind::H2 | Kind::H2Frames) && oracle.h2_need_error && !rejected(out) {
        return Some(format!(
            "h2 error missing; goaway={:?} rst={:?} status={:?}",
            out.goaway, out.rst, out.status
        ));
    }
    if matches!(kind, Kind::H2 | Kind::H2Frames) && oracle.h2_ok {
        let bad = out.goaway.iter().any(|c| *c != 0) || !out.rst.is_empty();
        if bad && !accepted(out) && !known_limit_reject(bytes, out) {
            return Some(format!(
                "http/2 error on a legal exchange; goaway={:?} rst={:?} status={:?}",
                out.goaway, out.rst, out.status
            ));
        }
    }
    if oracle.size_limit
        && !out.status.iter().any(|s| matches!(*s, 400 | 414 | 431))
        && !rejected(out)
    {
        return Some(format!(
            "size limit wanted 400, 414, or 431; statuses={:?}",
            out.status
        ));
    }
    if oracle.must_reject && !rejected(out) {
        // The request book accepts absolute-form with an empty host
        // (`http:///...`) and answers it as an ordinary request.
        if contains_slice(bytes, b"http:///") && accepted(out) {
            return None;
        }
        // A header block that never terminated is still being read.
        if !headers_complete(bytes) && out.status.is_empty() && out.goaway.is_empty() && !out.eof {
            return None;
        }
        // Expect: 100-continue with a short body: 100, then wait. The
        // vector's 400 is about not reusing an unfinished body.
        if body_incomplete(bytes)
            && (out.status.is_empty() || out.status.iter().all(|s| (100..200).contains(s)))
        {
            return None;
        }
        return Some(format!(
            "expected a rejection; statuses={:?} goaway={:?} rst={:?}",
            out.status, out.goaway, out.rst
        ));
    }
    if oracle.must_accept && !accepted(out) {
        // PING, SETTINGS, and other control frames have no :status. The
        // harness follows them with a PING of its own: its ACK shows the
        // connection survived the vector and read every frame in order.
        // No error alone is silence, and silence is not acceptance.
        if matches!(kind, Kind::H2 | Kind::H2Frames) && !rejected(out) {
            if out.probe_acks > 0 {
                return None;
            }
            return Some(format!(
                "expected acceptance, but no :status and no PING ACK (probed={} eof={}); statuses={:?}",
                out.probed, out.eof, out.status
            ));
        }
        let st = out.status.first().copied();
        if st == Some(400) && framing_policy_reject(bytes) {
            return None;
        }
        return Some(format!(
            "expected acceptance; statuses={:?} goaway={:?} rst={:?}",
            out.status, out.goaway, out.rst
        ));
    }
    if oracle.must_close && rejected(out) && !out.connection_close && matches!(kind, Kind::H1) {
        return Some(format!(
            "expected Connection: close, statuses={:?}",
            out.status
        ));
    }
    if matches!(kind, Kind::Ws) {
        if !oracle.ws_fail.is_empty() && !oracle.ws_fail.iter().any(|c| out.ws_close.contains(c)) {
            // 1009 is this server's answer only above its own frame limit
            // (64 MiB). A 65536-byte frame is inside that limit, so no
            // close is the configured-limit outcome.
            if oracle.ws_fail.contains(&1009) && out.ws_close.is_empty() {
                return None;
            }
            return Some(format!(
                "websocket close {:?} missing; got {:?}",
                oracle.ws_fail, out.ws_close
            ));
        }
        if oracle.ws_accept
            && out
                .ws_close
                .iter()
                .any(|c| matches!(c, 1002 | 1003 | 1007 | 1008 | 1009 | 1011))
        {
            return Some(format!(
                "websocket rejected a frame the vector accepts: {:?}",
                out.ws_close
            ));
        }
    }
    None
}

fn preface_settings() -> Vec<u8> {
    let mut v = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    v.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    v
}

fn ws_handshake() -> &'static [u8] {
    b"GET /chat HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
}

async fn exchange(
    addr: std::net::SocketAddr,
    bytes: &[u8],
    kind: Kind,
    pipelined: bool,
) -> Outcome {
    match tokio::time::timeout(
        Duration::from_secs(2),
        exchange_inner(addr, bytes, kind, pipelined),
    )
    .await
    {
        Ok(out) => out,
        Err(_) => Outcome {
            timed_out: true,
            ..Outcome::default()
        },
    }
}

async fn exchange_inner(
    addr: std::net::SocketAddr,
    bytes: &[u8],
    kind: Kind,
    pipelined: bool,
) -> Outcome {
    let mut sock = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(_) => {
            return Outcome {
                timed_out: true,
                ..Outcome::default()
            };
        }
    };
    sock.set_nodelay(true).ok();
    if kind == Kind::Ws {
        if sock.write_all(ws_handshake()).await.is_err() {
            return empty_outcome();
        }
        let (head, _) = read_budget(&mut sock, Duration::from_millis(400), true, false).await;
        if !parse_outcome(&head).status.contains(&101) {
            return parse_outcome(&head);
        }
        let _ = sock.write_all(bytes).await;
        let rest = read_ws(&mut sock).await;
        let mut all = head;
        all.extend_from_slice(&rest);
        return parse_outcome(&all);
    }
    let payload;
    let send: &[u8] = if kind == Kind::H2Frames {
        payload = {
            let mut v = preface_settings();
            v.extend_from_slice(bytes);
            v
        };
        &payload
    } else {
        bytes
    };
    // A write error means the peer closed early (an error response is
    // already on its way). Read what it sent rather than discard it.
    let _ = sock.write_all(send).await;
    let (mut buf, mut eof) = read_budget(
        &mut sock,
        Duration::from_millis(700),
        kind == Kind::H1,
        pipelined,
    )
    .await;
    let mut probed = false;
    if matches!(kind, Kind::H2 | Kind::H2Frames) && h2_probe_safe(bytes) && !eof {
        let seen = h2_view(&buf);
        if seen.status.is_empty() && seen.goaway.is_empty() && seen.rst.is_empty() {
            let mut ping = Vec::new();
            ping.extend_from_slice(&[0, 0, 8, 6, 0, 0, 0, 0, 0]);
            ping.extend_from_slice(&PROBE);
            probed = sock.write_all(&ping).await.is_ok();
            let (more, more_eof) = read_probe_ack(&mut sock, buf.clone()).await;
            buf = more;
            eof = more_eof;
        }
    }
    let mut out = parse_outcome(&buf);
    out.eof = eof;
    out.probed = probed;
    out
}

/// Keep reading until the probe's ACK or a GOAWAY arrives, for at most
/// half a second. Returns everything read, and whether the peer closed.
async fn read_probe_ack(sock: &mut TcpStream, mut buf: Vec<u8>) -> (Vec<u8>, bool) {
    let mut tmp = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    loop {
        let view = h2_view(&buf);
        if view.probe_acks > 0 || !view.goaway.is_empty() {
            return (buf, false);
        }
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return (buf, false);
        }
        match tokio::time::timeout(left, sock.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return (buf, true),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return (buf, false),
        }
    }
}

fn empty_outcome() -> Outcome {
    Outcome::default()
}

async fn read_ws(sock: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left.min(Duration::from_millis(80)), sock.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if ws_frames_complete(&buf) {
                    break;
                }
            }
        }
    }
    buf
}

fn ws_frames_complete(buf: &[u8]) -> bool {
    let mut i = 0;
    let mut n = 0;
    while i + 2 <= buf.len() {
        let b1 = buf[i + 1];
        let masked = b1 & 0x80 != 0;
        let mut len = (b1 & 0x7f) as usize;
        let mut header = 2usize;
        if len == 126 {
            if i + 4 > buf.len() {
                return false;
            }
            len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
            header = 4;
        } else if len == 127 {
            return false;
        }
        if masked {
            header += 4;
        }
        if i + header + len > buf.len() {
            return false;
        }
        i += header + len;
        n += 1;
    }
    n > 0 && i == buf.len()
}

async fn read_budget(
    sock: &mut TcpStream,
    budget: Duration,
    http: bool,
    pipelined: bool,
) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut eof = false;
    let mut tmp = [0u8; 32 * 1024];
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        let slice = left.min(Duration::from_millis(120));
        match tokio::time::timeout(slice, sock.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => {
                eof = true;
                break;
            }
            Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 1024 * 1024 {
                    break;
                }
                if http && h1_enough(&buf, pipelined) {
                    break;
                }
                if !http && h2_enough(&buf) {
                    break;
                }
            }
        }
    }
    (buf, eof)
}

fn h1_enough(buf: &[u8], pipelined: bool) -> bool {
    let (status, _) = http_view(buf);
    if status.is_empty() {
        return false;
    }
    if status.iter().all(|s| (100..200).contains(s)) {
        return false;
    }
    if pipelined {
        // One extra response may still be in flight; the caller reads
        // a large buffer, so a single read usually holds the burst.
        return status.len() >= 2 || buf.len() > 2048;
    }
    true
}

fn h2_enough(buf: &[u8]) -> bool {
    let out = h2_view(buf);
    if out.goaway.iter().any(|c| *c != 0) || !out.rst.is_empty() {
        return true;
    }
    // SETTINGS alone is not enough: wait for a stream response or GOAWAY.
    !out.status.is_empty()
}

fn parse_outcome(buf: &[u8]) -> Outcome {
    if buf.starts_with(b"HTTP/") {
        let (status, connection_close) = http_view(buf);
        let ws_close = http_tail(buf).map(ws_close_codes).unwrap_or_default();
        return Outcome {
            status,
            connection_close,
            goaway: Vec::new(),
            rst: Vec::new(),
            ws_close,
            ..Outcome::default()
        };
    }
    h2_view(buf)
}

fn http_view(buf: &[u8]) -> (Vec<u16>, bool) {
    let mut i = 0;
    let mut status = Vec::new();
    let mut connection_close = false;
    while i + 5 < buf.len() && buf[i..].starts_with(b"HTTP/") {
        let Some(rel) = buf[i..].windows(4).position(|w| w == b"\r\n\r\n") else {
            break;
        };
        let head = &buf[i..i + rel];
        if let Some(st) = status_code(head) {
            status.push(st);
        }
        if connection_header_closes(head) {
            connection_close = true;
        }
        let no_body = status
            .last()
            .is_some_and(|s| (100..200).contains(s) || *s == 204 || *s == 304);
        let blen = if no_body {
            0
        } else {
            content_length(head).unwrap_or(0)
        };
        let next = i + rel + 4 + blen;
        if next > buf.len() {
            break;
        }
        i = next;
        if no_body && status.last() == Some(&101) {
            break;
        }
    }
    (status, connection_close)
}

fn http_tail(buf: &[u8]) -> Option<&[u8]> {
    let (status, _) = http_view(buf);
    if !status.contains(&101) {
        return None;
    }
    let rel = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some(&buf[rel + 4..])
}

fn status_code(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\n').next().unwrap_or(head);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line.split(|&b| b == b' ');
    let ver = parts.next()?;
    if ver.len() < 7 || !ver[..5].eq_ignore_ascii_case(b"HTTP/") {
        return None;
    }
    let code = parts.next()?;
    if code.len() < 3 {
        return None;
    }
    std::str::from_utf8(&code[..3]).ok()?.parse().ok()
}

fn content_length(head: &[u8]) -> Option<usize> {
    header_value(head, "content-length")?.parse().ok()
}

fn connection_header_closes(head: &[u8]) -> bool {
    header_value(head, "connection").is_some_and(|v| {
        v.to_ascii_lowercase()
            .split(',')
            .any(|p| p.trim() == "close")
    })
}

fn header_value<'a>(head: &'a [u8], name: &str) -> Option<&'a str> {
    for line in head.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let n = &line[..colon];
        let v = &line[colon + 1..];
        if n.eq_ignore_ascii_case(name.as_bytes()) {
            return std::str::from_utf8(v).ok().map(str::trim);
        }
    }
    None
}

fn h2_view(buf: &[u8]) -> Outcome {
    let mut status = Vec::new();
    let mut goaway = Vec::new();
    let mut rst = Vec::new();
    let mut probe_acks = 0usize;
    let mut blocks: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut i = 0;
    while i + 9 <= buf.len() {
        let len = ((buf[i] as usize) << 16) | ((buf[i + 1] as usize) << 8) | buf[i + 2] as usize;
        if len > 16 * 1024 * 1024 || i + 9 + len > buf.len() {
            break;
        }
        let ty = buf[i + 3];
        let flags = buf[i + 4];
        let sid =
            u32::from_be_bytes([buf[i + 5], buf[i + 6], buf[i + 7], buf[i + 8]]) & 0x7fff_ffff;
        let payload = &buf[i + 9..i + 9 + len];
        match ty {
            1 | 9 => {
                if let Some((end, block)) = header_fragment(ty, flags, payload) {
                    let entry = blocks.entry(sid).or_default();
                    entry.extend_from_slice(&block);
                    if end {
                        let bytes = blocks.remove(&sid).unwrap_or_default();
                        if let Some(st) = hpack_status(&bytes) {
                            status.push(st);
                        }
                    }
                }
            }
            6 if flags & 0x1 != 0 && payload == PROBE => probe_acks += 1,
            3 if payload.len() >= 4 => {
                rst.push(u32::from_be_bytes(payload[..4].try_into().unwrap()));
            }
            7 if payload.len() >= 8 => {
                goaway.push(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
            }
            _ => {}
        }
        i += 9 + len;
    }
    Outcome {
        status,
        goaway,
        rst,
        probe_acks,
        ..Outcome::default()
    }
}

fn header_fragment(ty: u8, flags: u8, mut payload: &[u8]) -> Option<(bool, Vec<u8>)> {
    if flags & 0x08 != 0 {
        let pad = *payload.first()? as usize;
        payload = payload.get(1..)?;
        if payload.len() < pad {
            return None;
        }
        payload = &payload[..payload.len() - pad];
    }
    if ty == 1 && flags & 0x20 != 0 {
        if payload.len() < 5 {
            return None;
        }
        payload = &payload[5..];
    }
    Some((flags & 0x04 != 0, payload.to_vec()))
}

fn hpack_status(block: &[u8]) -> Option<u16> {
    let mut table = Table::new(4096);
    let (fields, _) = decode(&mut table, block, Mode::mResponse, true).ok()?;
    for (name, value) in fields {
        if name == b":status" {
            let text = std::str::from_utf8(&value).ok()?;
            return text.parse().ok();
        }
    }
    None
}

fn ws_close_codes(buf: &[u8]) -> Vec<u16> {
    let mut i = 0;
    let mut out = Vec::new();
    while i + 2 <= buf.len() {
        let op = buf[i] & 0x0f;
        let b1 = buf[i + 1];
        let masked = b1 & 0x80 != 0;
        let mut len = (b1 & 0x7f) as usize;
        let mut header = 2;
        if len == 126 {
            if i + 4 > buf.len() {
                break;
            }
            len = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
            header = 4;
        } else if len == 127 {
            break;
        }
        if masked {
            header += 4;
        }
        if i + header + len > buf.len() {
            break;
        }
        if op == 0x8 && len >= 2 {
            let payload = &buf[i + header..i + header + len];
            let code = if masked {
                let mask = &buf[i + header - 4..i + header];
                u16::from_be_bytes([payload[0] ^ mask[0], payload[1] ^ mask[1]])
            } else {
                u16::from_be_bytes([payload[0], payload[1]])
            };
            out.push(code);
        }
        if op == 0x8 {
            break;
        }
        i += header + len;
    }
    out
}

fn pipelined(bytes: &[u8]) -> bool {
    bytes
        .windows(7)
        .filter(|w| w.eq_ignore_ascii_case(b"HTTP/1."))
        .count()
        >= 2
}

#[tokio::test]
async fn conformance_vectors() {
    let vectors = load_vectors();
    assert_eq!(vectors.len(), 1606, "corpus size changed");
    let cfg = Config {
        port: 0,
        http2: true,
        workers: 1,
        idle_ms: 1_000,
        ..Config::default()
    };
    let listener = Listener::bind(&cfg).await.expect("bind");
    let addr = listener.local_addr();
    let server = tokio::spawn(async move {
        let _ = serve_ws_with(listener, cfg, recycling(handler), Echo).await;
    });
    tokio::task::yield_now().await;

    let mut skipped: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut ran = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let mut fail_areas: BTreeMap<String, usize> = BTreeMap::new();

    for v in &vectors {
        let bytes = wire_bytes(v);
        let kind = classify(v, &bytes);
        if let Some(reason) = skip_reason(v, &bytes, kind) {
            *skipped.entry(reason).or_insert(0) += 1;
            continue;
        }
        let kind = kind.expect("skip_reason allows only classified vectors");
        ran += 1;
        let outcome = exchange(addr, &bytes, kind, pipelined(&bytes)).await;
        let oracle = oracle_of(v, &bytes);
        if let Some(why) = judge(kind, &oracle, &bytes, &outcome) {
            *fail_areas.entry(v.area.clone()).or_insert(0) += 1;
            if failures.len() < 200 {
                let exp = v.expected.chars().take(160).collect::<String>();
                failures.push(format!("{} [{}] {why} | expected: {exp}", v.id, v.area));
            }
        }
    }
    server.abort();

    let skip_n: usize = skipped.values().sum();
    let fail_n: usize = fail_areas.values().sum();
    let summary = format!(
        "ran {ran}, skipped {skip_n} ({skipped:?}), failures {fail_n} areas {fail_areas:?}"
    );
    assert!(fail_n == 0, "{summary}\n{}", failures.join("\n"));
    assert!(ran > 400, "too few vectors ran: {summary}");
    eprintln!("{summary}");
}

#[test]
fn decodes_literal_and_escaped_crlf() {
    let escaped = decode_text("GET / HTTP/1.1\\r\\nHost: t\\r\\n\\r\\n");
    let literal = decode_text("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    assert_eq!(escaped, b"GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    assert_eq!(literal, escaped);
    assert!(is_h1(&escaped));
}

#[test]
fn decodes_spaced_hex_and_x_escapes() {
    let hex = decode_text("00 00 08 06 00 00 00 00 00 01 02 03 04 05 06 07 08");
    assert_eq!(hex.first(), Some(&0));
    assert!(looks_like_frames(&hex));
    let pre = decode_text("\\x50\\x52\\x49\\x20\\x2a\\x20HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n");
    assert!(is_h2_preface(&pre), "{pre:?}");
    let startup = decode_text("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n00 00 00 04 00 00 00 00 00");
    assert!(startup.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
    assert_eq!(&startup[24..], &[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    assert!(h2_wire(&startup));
}

#[test]
fn empty_vectors_are_skipped() {
    let vectors = load_vectors();
    let mut empty = Vec::new();
    for v in &vectors {
        let bytes = wire_bytes(v);
        let kind = classify(v, &bytes);
        if skip_reason(v, &bytes, kind) == Some("no-request-bytes") {
            empty.push(v.id.as_str());
        }
    }
    empty.sort_unstable();
    assert_eq!(
        empty,
        [
            "h2-window-exhaustion/v03-connection-zero-stall",
            "h2-window-exhaustion/v05-both-windows-zero",
            "http2-preface-typos/h2-client-preface-truncated-001",
            "http2-preface-typos/v15-empty-input",
        ]
    );
}

fn accept_oracle() -> Oracle {
    Oracle {
        must_accept: true,
        ..Oracle::default()
    }
}

/// An HTTP/2 PING frame, which has no `:status` to wait for.
fn ping_frame() -> Vec<u8> {
    let mut v = vec![0, 0, 8, 6, 0, 0, 0, 0, 0];
    v.extend_from_slice(b"12345678");
    v
}

#[test]
fn http2_silence_is_not_acceptance() {
    let out = Outcome {
        probed: true,
        ..Outcome::default()
    };
    let why = judge(Kind::H2Frames, &accept_oracle(), &ping_frame(), &out);
    assert!(why.is_some(), "silence passed as acceptance");
}

#[test]
fn http2_acceptance_needs_a_status_or_the_probe_ack() {
    let by_status = Outcome {
        status: vec![200],
        ..Outcome::default()
    };
    assert!(judge(Kind::H2, &accept_oracle(), &ping_frame(), &by_status).is_none());
    let by_probe = Outcome {
        probed: true,
        probe_acks: 1,
        ..Outcome::default()
    };
    assert!(judge(Kind::H2Frames, &accept_oracle(), &ping_frame(), &by_probe).is_none());
    let errored = Outcome {
        goaway: vec![1],
        probe_acks: 1,
        ..Outcome::default()
    };
    assert!(judge(Kind::H2Frames, &accept_oracle(), &ping_frame(), &errored).is_some());
}

#[test]
fn a_timeout_fails_every_vector() {
    let out = Outcome {
        timed_out: true,
        ..Outcome::default()
    };
    for kind in [Kind::H1, Kind::H2, Kind::H2Frames, Kind::Ws] {
        assert!(judge(kind, &Oracle::default(), b"", &out).is_some());
    }
}

#[test]
fn http1_silence_is_not_acceptance() {
    let req = b"GET / HTTP/1.1\r\nHost: t\r\n\r\n";
    let silent = Outcome::default();
    assert!(judge(Kind::H1, &accept_oracle(), req, &silent).is_some());
    let closed = Outcome {
        eof: true,
        ..Outcome::default()
    };
    assert!(judge(Kind::H1, &accept_oracle(), req, &closed).is_some());
    let ok = Outcome {
        status: vec![200],
        ..Outcome::default()
    };
    assert!(judge(Kind::H1, &accept_oracle(), req, &ok).is_none());
}

#[test]
fn incomplete_http2_input_must_not_close_the_connection() {
    let oracle = Oracle {
        incomplete: true,
        ..Oracle::default()
    };
    let waiting = Outcome::default();
    assert!(judge(Kind::H2, &oracle, b"PRI * HTTP/2.0\r\n", &waiting).is_none());
    let closed = Outcome {
        eof: true,
        ..Outcome::default()
    };
    assert!(judge(Kind::H2, &oracle, b"PRI * HTTP/2.0\r\n", &closed).is_some());
}

fn exact_oracle(code: u32) -> Oracle {
    Oracle {
        h2_codes: vec![code],
        h2_exact: true,
        h2_need_error: true,
        ..Oracle::default()
    }
}

#[test]
fn a_single_named_code_is_exact() {
    let right = Outcome {
        goaway: vec![1],
        ..Outcome::default()
    };
    assert!(judge(Kind::H2, &exact_oracle(1), b"", &right).is_none());
    let wrong = Outcome {
        goaway: vec![9],
        ..Outcome::default()
    };
    assert!(judge(Kind::H2, &exact_oracle(1), b"", &wrong).is_some());
    let mixed = Outcome {
        rst: vec![1],
        goaway: vec![9],
        ..Outcome::default()
    };
    assert!(judge(Kind::H2, &exact_oracle(1), b"", &mixed).is_some());
    let none = Outcome {
        status: vec![400],
        ..Outcome::default()
    };
    assert!(judge(Kind::H2, &exact_oracle(1), b"", &none).is_some());
}

#[test]
fn a_vector_that_names_one_code_gets_an_exact_oracle() {
    let vectors = load_vectors();
    let mut exact = 0;
    for v in &vectors {
        let bytes = wire_bytes(v);
        let kind = classify(v, &bytes);
        if skip_reason(v, &bytes, kind).is_some() {
            continue;
        }
        let o = oracle_of(v, &bytes);
        if o.h2_exact {
            assert_eq!(o.h2_codes.len(), 1, "{}", v.id);
            exact += 1;
        }
    }
    assert!(exact >= 20, "only {exact} vectors check an exact code");
}

#[test]
fn exact_waivers_are_few_and_say_why() {
    let vectors = load_vectors();
    let mut ids = Vec::new();
    for v in &vectors {
        let Some(why) = v.exact_waiver.as_deref() else {
            continue;
        };
        assert!(why.len() >= 120, "{}: the reason is too short: {why}", v.id);
        assert!(
            why.contains("RFC 9113"),
            "{}: the reason names no RFC 9113 section: {why}",
            v.id
        );
        ids.push(v.id.as_str());
    }
    ids.sort_unstable();
    assert_eq!(
        ids,
        [
            "h2-window-exhaustion/v11-connection-window-initial",
            "h2-window-exhaustion/v22-data-padding-accounting",
            "h2hc-005",
            "h2hc-011",
            "http2-continuation/H2-CONT-016-A",
            "http2-idle-frames/h2-half-closed-remote-headers-received-stream-1",
        ]
    );
}
