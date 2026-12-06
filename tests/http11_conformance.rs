//! HTTP/1.1 conformance (RFC 9110 / RFC 9112) over the host: message
//! framing and smuggling defences, request-line and header syntax,
//! chunked coding, persistence, pipelining, HEAD, and large bodies.
//!
//! Every case runs with HTTP/2 enabled on the port (the default), so
//! the plaintext preface sniffer is exercised too.
#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{exchange, spawn_server};
use muro_http::{Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A parsed response.
#[derive(Debug)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn closes(&self) -> bool {
        self.header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
    }
}

/// Parse back-to-back responses. `head[i]` says whether response `i`
/// answers a HEAD (no body despite Content-Length).
fn parse_responses(mut buf: &[u8], head: &[bool]) -> Vec<Resp> {
    let mut out = Vec::new();
    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        let text = String::from_utf8_lossy(&buf[..end]).into_owned();
        let mut lines = text.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        assert!(
            status_line.starts_with("HTTP/1.1 "),
            "bad status line {status_line:?}"
        );
        let status = status_line[9..12].parse().expect("status code");
        let headers: Vec<(String, String)> = lines
            .map(|l| {
                let (n, v) = l.split_once(':').expect("header colon");
                (n.to_string(), v.trim().to_string())
            })
            .collect();
        let cl = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.parse::<usize>().expect("content-length"))
            .unwrap_or(0);
        let is_head = head.get(out.len()).copied().unwrap_or(false);
        let no_body = is_head || status == 204 || status == 304 || (100..200).contains(&status);
        let blen = if no_body { 0 } else { cl };
        let start = end + 4;
        assert!(buf.len() >= start + blen, "truncated body");
        out.push(Resp {
            status,
            headers,
            body: buf[start..start + blen].to_vec(),
        });
        buf = &buf[start + blen..];
    }
    assert!(
        buf.is_empty(),
        "trailing bytes after responses: {:?}",
        String::from_utf8_lossy(buf)
    );
    out
}

/// A handler that answers `path?query` and the body length, and logs
/// every request it sees.
fn recorder() -> (impl muro_http::Handler, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&log);
    let h = move |req: Request| {
        l.lock()
            .unwrap()
            .push(format!("{} {}", req.method, req.target));
        match req.path.as_str() {
            "/204" => Response::new(204, Vec::new()),
            "/304" => Response::new(304, Vec::new()),
            "/echo" => Response::new(200, req.body)
                .with_header("content-type", "application/octet-stream")
                // Hop-by-hop and framing headers from a handler are dropped.
                .with_header("transfer-encoding", "chunked")
                .with_header("content-length", "999"),
            _ => Response::text(
                200,
                format!(
                    "{} {} q={} len={}\n",
                    req.method,
                    req.path,
                    req.query,
                    req.body.len()
                ),
            ),
        }
    };
    (h, log)
}

async fn server() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let (h, log) = recorder();
    let (addr, _jh) = spawn_server(h, true).await;
    (addr, log)
}

/// Send `req`, expect exactly one response with `status`, a closed
/// connection, and that the handler saw nothing.
async fn rejects(req: &[u8], status: u16) {
    let (addr, log) = server().await;
    let out = exchange(addr, req).await;
    let resps = parse_responses(&out, &[]);
    assert_eq!(
        resps.len(),
        1,
        "{:?} -> {:?}",
        String::from_utf8_lossy(req),
        resps
    );
    assert_eq!(
        resps[0].status,
        status,
        "{:?}",
        String::from_utf8_lossy(req)
    );
    assert!(resps[0].closes(), "error responses close: {resps:?}");
    assert!(
        log.lock().unwrap().is_empty(),
        "handler saw {:?}",
        log.lock().unwrap()
    );
}

// ------------------------------------------------- framing and smuggling

#[tokio::test]
async fn content_length_with_transfer_encoding_is_rejected() {
    // RFC 9112 6.1 / 6.3: a server MAY reject; this one always does, so
    // neither CL.TE nor TE.CL desync is possible.
    rejects(
        b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t\r\n\r\n",
        400,
    )
    .await;
    rejects(
        b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n8\r\nSMUGGLED\r\n0\r\n\r\n",
        400,
    )
    .await;
}

#[tokio::test]
async fn duplicate_and_list_content_length_are_rejected() {
    for cl in [
        "Content-Length: 3\r\nContent-Length: 3\r\n",
        "Content-Length: 3\r\nContent-Length: 4\r\n",
        "Content-Length: 3, 4\r\n",
        "Content-Length: 3, 3\r\n",
    ] {
        let req = format!("POST / HTTP/1.1\r\nHost: t\r\n{cl}\r\nabcd");
        rejects(req.as_bytes(), 400).await;
    }
}

#[tokio::test]
async fn invalid_content_length_values_are_rejected() {
    for v in [
        "-1",
        "+3",
        "0x3",
        "3 4",
        "",
        "3a",
        "99999999999999999999999",
    ] {
        let req = format!("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: {v}\r\n\r\nabc");
        let (addr, log) = server().await;
        let out = exchange(addr, req.as_bytes()).await;
        let resps = parse_responses(&out, &[]);
        assert_eq!(resps.len(), 1, "{v:?}");
        assert!(
            matches!(resps[0].status, 400 | 413),
            "{v:?}: {}",
            resps[0].status
        );
        assert!(log.lock().unwrap().is_empty(), "{v:?}");
    }
}

#[tokio::test]
async fn transfer_coding_rules() {
    // Unknown codings: 501 (RFC 9112 6.1).
    rejects(
        b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip\r\n\r\n",
        501,
    )
    .await;
    rejects(
        b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: xchunked\r\n\r\n",
        501,
    )
    .await;
    // chunked must be the final coding (400).
    rejects(
        b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        400,
    )
    .await;
    // Transfer-Encoding in an HTTP/1.0 request is a framing fault.
    rejects(
        b"POST / HTTP/1.0\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        400,
    )
    .await;
    // Obfuscated name: whitespace before the colon (RFC 9112 5.1).
    rejects(
        b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
        400,
    )
    .await;
}

// ------------------------------------------------- syntax

#[tokio::test]
async fn malformed_request_lines_are_rejected() {
    for line in [
        "GET / HTTP/1.2",
        "GET / HTTP/1.1 extra",
        "GET  / HTTP/1.1",
        "GET HTTP/1.1",
        "G@T / HTTP/1.1",
        "GET / http/1.1",
        "/ HTTP/1.1",
    ] {
        let req = format!("{line}\r\nHost: t\r\n\r\n");
        rejects(req.as_bytes(), 400).await;
    }
}

#[tokio::test]
async fn malformed_headers_are_rejected() {
    for h in [
        "Host : t\r\n",                // space before colon
        "Host: t\r\nX: a\r\n b\r\n",   // obs-fold
        "Host: t\r\nBogus\r\n",        // no colon
        "Host: t\r\nX: a\x00b\r\n",    // NUL in value
        "Host: t\rX: y\r\n",           // bare CR
        "Host: t\r\n: empty-name\r\n", // empty field name
        "Host: t\r\nX(y): z\r\n",      // non-token name
    ] {
        let req = format!("GET / HTTP/1.1\r\n{h}\r\n");
        rejects(req.as_bytes(), 400).await;
    }
}

#[tokio::test]
async fn host_is_required_once_in_http11() {
    // RFC 9112 3.2: missing or repeated Host is a 400.
    rejects(b"GET / HTTP/1.1\r\n\r\n", 400).await;
    rejects(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400).await;
}

/// Send a GET with one Host value and expect 200.
async fn accepts_host(host: &str) {
    let (addr, log) = server().await;
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let out = exchange(addr, req.as_bytes()).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 1, "Host: {host} -> {r:?}");
    assert_eq!(r[0].status, 200, "Host: {host} -> {r:?}");
    assert_eq!(
        log.lock().unwrap().as_slice(),
        ["GET /"],
        "Host: {host} reached the handler incorrectly"
    );
}

#[tokio::test]
async fn host_value_is_one_host() {
    // The Host automaton is RFC 3986 uri-host plus an optional port.
    // Rejecting a raw comma in Host is intentional hardening: the book's
    // reg-name excludes ',' from sub-delims (see hoRegC/hoSubNc in
    // src/protocol/request.rs), because a comma-joined value is what an
    // intermediary that wrongly merged duplicate Host lines would
    // produce, and RFC 9112 3.2 already treats multiple Hosts as 400.
    // A percent-encoded %2C stays a single reg-name. Space and tab are
    // not in reg-name, so a whitespace-separated list is also 400.
    rejects(b"GET / HTTP/1.1\r\nHost: a,b\r\n\r\n", 400).await;
    rejects(b"GET / HTTP/1.1\r\nHost: a, b\r\n\r\n", 400).await;
    rejects(b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n", 400).await;
    rejects(b"GET / HTTP/1.1\r\nHost: a\tb\r\n\r\n", 400).await;
    accepts_host("example.com").await;
    accepts_host("example.com:8080").await;
    accepts_host("127.0.0.1").await;
    accepts_host("127.0.0.1:8080").await;
    accepts_host("[::1]").await;
    accepts_host("[::1]:443").await;
    accepts_host("example.com%2Cevil").await;
}

#[tokio::test]
async fn request_target_forms() {
    let (addr, log) = server().await;
    let req = concat!(
        "GET /p/a?x=1&y=2 HTTP/1.1\r\nHost: t\r\n\r\n",
        "OPTIONS * HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET http://t/abs?q=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    let out = exchange(addr, req.as_bytes()).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 3, "{r:?}");
    assert_eq!(
        String::from_utf8_lossy(&r[0].body),
        "GET /p/a q=x=1&y=2 len=0\n"
    );
    assert_eq!(r[1].status, 200);
    let seen = log.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["GET /p/a?x=1&y=2", "OPTIONS *", "GET http://t/abs?q=1"]
    );
}

#[tokio::test]
async fn long_request_lines_on_an_http2_port() {
    // Request lines longer than the 24-byte HTTP/2 preface must still be
    // HTTP/1.1, however they are split across reads.
    let (addr, _) = server().await;
    let path = format!("/{}", "segment/".repeat(40));
    let out = exchange(
        addr,
        format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r[0].status, 200, "{r:?}");

    // One byte per write.
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = b"GET /a/slow/client/request/line HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    for b in req.iter() {
        s.write_all(&[*b]).await.unwrap();
        s.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 1);
    assert_eq!(
        String::from_utf8_lossy(&r[0].body),
        "GET /a/slow/client/request/line q= len=0\n"
    );
}

#[tokio::test]
async fn sniffer_does_not_read_past_its_limit() {
    // Exactly at, just over, and well over the 64 KiB sniff limit with
    // no line end: the HTTP/1.1 book answers 414 every time.
    for n in [64 * 1024 - 20, 64 * 1024 + 1, 70_000, 200_000] {
        let (addr, log) = server().await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET /{} HTTP/1.1\r\nHost: t\r\n\r\n", "a".repeat(n));
        let _ = s.write_all(req.as_bytes()).await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 414 "), "{n}: {text:?}");
        assert!(log.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn overlong_uri_is_414_on_an_http2_port() {
    let (addr, log) = server().await;
    let req = format!("GET /{} HTTP/1.1\r\nHost: t\r\n\r\n", "a".repeat(100_000));
    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 414 "), "{text:?}");
    assert!(log.lock().unwrap().is_empty());
}

// ------------------------------------------------- chunked coding

#[tokio::test]
async fn chunked_body_over_max_body_is_413() {
    let seen = Arc::new(Mutex::new(0usize));
    let s2 = Arc::clone(&seen);
    let cfg = muro_http::Config {
        port: 0,
        max_body: 1024,
        idle_ms: 2_000,
        ..muro_http::Config::default()
    };
    let (addr, _h) = common::spawn_server_cfg(
        move |_req: Request| {
            *s2.lock().unwrap() += 1;
            Response::text(200, "ran\n")
        },
        cfg,
    )
    .await;
    // 8 chunks of 512 bytes = 4096 decoded bytes, over the 1024 limit.
    let mut req = b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..8 {
        req.extend_from_slice(b"200\r\n");
        req.extend_from_slice(&[b'a'; 512]);
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"0\r\n\r\n");
    let out = exchange(addr, &req).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].status, 413);
    assert!(r[0].closes());
    assert_eq!(*seen.lock().unwrap(), 0, "handler must not run");

    // A chunked body at the limit is accepted.
    let mut req =
        b"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            .to_vec();
    req.extend_from_slice(b"400\r\n");
    req.extend_from_slice(&[b'a'; 1024]);
    req.extend_from_slice(b"\r\n0\r\n\r\n");
    let out = exchange(addr, &req).await;
    assert_eq!(parse_responses(&out, &[])[0].status, 200);
}

#[tokio::test]
async fn malformed_chunked_after_large_handoff_is_400() {
    // The book hands the request over once the head (and any already
    // buffered prefix) is complete. A body that starts with more than
    // one 16 KiB read of valid chunks, then a bad size, must still be
    // 400, not a silent close or a 413 from the fill limit.
    let seen = Arc::new(Mutex::new(0usize));
    let s2 = Arc::clone(&seen);
    let (addr, _h) = spawn_server(
        move |_req: Request| {
            *s2.lock().unwrap() += 1;
            Response::text(200, "ran\n")
        },
        true,
    )
    .await;
    let mut req = b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    // Two 16 KiB chunks: well past the host's 16 KiB read buffer, still
    // under the default 8 MiB max_body.
    for _ in 0..2 {
        req.extend_from_slice(b"4000\r\n");
        req.extend_from_slice(&vec![b'a'; 0x4000]);
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"zz\r\nhello\r\n0\r\n\r\n");
    let out = exchange(addr, &req).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].status, 400, "{r:?}");
    assert!(r[0].closes());
    assert_eq!(*seen.lock().unwrap(), 0, "handler must not run");
}

#[tokio::test]
async fn chunked_ext_ows_before_semicolon_is_accepted() {
    // RFC 9112 7.1.1: chunk-ext = *( BWS ";" BWS chunk-ext-name ... ).
    // Optional whitespace before the first semicolon is allowed.
    let (addr, _) = server().await;
    let req = concat!(
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        "5 ;name=value\r\nhello\r\n",
        "0\r\n\r\n",
    );
    let out = exchange(addr, req.as_bytes()).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].status, 200, "{r:?}");
    assert_eq!(r[0].body, b"hello");
}

#[tokio::test]
async fn chunked_extensions_trailers_and_split_writes() {
    let (addr, _) = server().await;
    let req = concat!(
        "POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n",
        "5;name=value\r\nhello\r\n",
        "1;a;b=\"q\"\r\n \r\n",
        "A\r\n0123456789\r\n",
        "0\r\nX-Trailer: 1\r\nY-Trailer: 2\r\n\r\n",
        "GET /after HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .as_bytes();
    // Split into small writes to cross every boundary.
    let mut s = TcpStream::connect(addr).await.unwrap();
    for part in req.chunks(7) {
        s.write_all(part).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!(r[0].body, b"hello 0123456789");
    assert_eq!(String::from_utf8_lossy(&r[1].body), "GET /after q= len=0\n");
}

#[tokio::test]
async fn malformed_chunked_bodies_are_rejected() {
    for body in [
        "zz\r\nhello\r\n0\r\n\r\n",                 // not hex
        "ffffffffffffffffff\r\nhello\r\n0\r\n\r\n", // size overflow
        "5\r\nhelloXX0\r\n\r\n",                    // data not followed by CRLF
        "-5\r\nhello\r\n0\r\n\r\n",                 // signed size
        "0x5\r\nhello\r\n0\r\n\r\n",                // 0x prefix
        "5;\r\nhello\r\n0\r\n\r\n",                 // bare chunk-ext semicolon
        "5\nhello\r\n0\r\n\r\n",                    // bare LF in the size line
        "5 0\r\nhello\r\n0\r\n\r\n",                // space inside the size hex
    ] {
        let req =
            format!("POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
        rejects(req.as_bytes(), 400).await;
    }
}

// ------------------------------------------------- persistence

#[tokio::test]
async fn http11_persists_by_default_and_closes_on_request() {
    let (addr, _) = server().await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    for i in 0..3 {
        s.write_all(format!("GET /k{i} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let r = parse_responses(&buf[..n], &[]);
        assert_eq!(r.len(), 1);
        assert!(!r[0].closes(), "keep-alive response must not close: {r:?}");
        assert_eq!(
            String::from_utf8_lossy(&r[0].body),
            format!("GET /k{i} q= len=0\n")
        );
    }
    s.write_all(b"GET /last HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out))
        .await
        .expect("server must close after Connection: close")
        .unwrap();
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 1);
    assert!(r[0].closes());
}

#[tokio::test]
async fn http10_closes_even_with_keep_alive() {
    let (addr, _) = server().await;
    let out = exchange(
        addr,
        b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /no HTTP/1.0\r\n\r\n",
    )
    .await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].closes());
}

#[tokio::test]
async fn connection_close_stops_the_pipeline() {
    let (addr, log) = server().await;
    let req = concat!(
        "GET /1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        "GET /2 HTTP/1.1\r\nHost: t\r\n\r\n",
    );
    let out = exchange(addr, req.as_bytes()).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r.len(), 1);
    assert_eq!(log.lock().unwrap().clone(), vec!["GET /1"]);
}

// ------------------------------------------------- pipelining

#[tokio::test]
async fn deep_pipeline_with_mixed_bodies_in_order() {
    let (addr, _) = server().await;
    let mut req = String::new();
    let mut expect = Vec::new();
    for i in 0..20 {
        match i % 3 {
            0 => {
                req.push_str(&format!("GET /g{i} HTTP/1.1\r\nHost: t\r\n\r\n"));
                expect.push(format!("GET /g{i} q= len=0\n"));
            }
            1 => {
                let body = "x".repeat(i);
                req.push_str(&format!(
                    "POST /p{i} HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ));
                expect.push(format!("POST /p{i} q= len={i}\n"));
            }
            _ => {
                req.push_str(&format!(
                    "POST /c{i} HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    i,
                    "y".repeat(i)
                ));
                expect.push(format!("POST /c{i} q= len={i}\n"));
            }
        }
    }
    req.push_str("GET /end HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    expect.push("GET /end q= len=0\n".into());
    let out = exchange(addr, req.as_bytes()).await;
    let r = parse_responses(&out, &[]);
    let bodies: Vec<String> = r
        .iter()
        .map(|x| String::from_utf8_lossy(&x.body).into_owned())
        .collect();
    assert_eq!(bodies, expect);
}

#[tokio::test]
async fn pipeline_stops_at_a_bad_request() {
    let (addr, log) = server().await;
    let req = concat!(
        "GET /ok HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /bad HTTP/9.9\r\nHost: t\r\n\r\n",
        "GET /never HTTP/1.1\r\nHost: t\r\n\r\n",
    );
    let out = exchange(addr, req.as_bytes()).await;
    let r = parse_responses(&out, &[]);
    let codes: Vec<u16> = r.iter().map(|x| x.status).collect();
    assert_eq!(codes, vec![200, 400]);
    assert!(r[1].closes());
    assert_eq!(log.lock().unwrap().clone(), vec!["GET /ok"]);
}

// ------------------------------------------------- HEAD, 204, 304

#[tokio::test]
async fn head_matches_get_headers_without_a_body_and_keeps_framing() {
    let (addr, _) = server().await;
    let req = concat!(
        "GET /x HTTP/1.1\r\nHost: t\r\n\r\n",
        "HEAD /x HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /after-head HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    let out = exchange(addr, req.as_bytes()).await;
    let r = parse_responses(&out, &[false, true, false]);
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(r[1].body.is_empty());
    // HEAD's Content-Length is what GET would send ("HEAD /x ..." and
    // "GET /x ..." differ by one byte in this handler).
    let get_len: usize = r[0].header("content-length").unwrap().parse().unwrap();
    let head_len: usize = r[1].header("content-length").unwrap().parse().unwrap();
    assert_eq!(head_len, get_len + 1);
    assert_eq!(
        String::from_utf8_lossy(&r[2].body),
        "GET /after-head q= len=0\n"
    );
}

#[tokio::test]
async fn no_content_and_not_modified_have_no_body() {
    let (addr, _) = server().await;
    let req = concat!(
        "GET /204 HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /304 HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /tail HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    let out = exchange(addr, req.as_bytes()).await;
    let r = parse_responses(&out, &[]);
    assert_eq!(
        r.iter().map(|x| x.status).collect::<Vec<_>>(),
        vec![204, 304, 200]
    );
    assert_eq!(String::from_utf8_lossy(&r[2].body), "GET /tail q= len=0\n");
}

#[tokio::test]
async fn responses_carry_date_and_exact_framing() {
    let (addr, _) = server().await;
    let out = exchange(
        addr,
        b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r[0].body, b"hello");
    assert_eq!(r[0].header("content-length"), Some("5"));
    assert!(r[0].header("transfer-encoding").is_none(), "{r:?}");
    let date = r[0].header("date").expect("Date");
    assert!(
        date.ends_with(" GMT") && date.len() == 29,
        "IMF-fixdate: {date:?}"
    );
}

// ------------------------------------------------- large bodies

#[tokio::test]
async fn large_bodies_content_length_and_chunked() {
    let (addr, _) = server().await;
    let body: Vec<u8> = (0..(1 << 20)).map(|i| (i % 253) as u8).collect();

    let mut req = format!(
        "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    let out = exchange(addr, &req).await;
    assert_eq!(parse_responses(&out, &[])[0].body, body);

    let mut req = b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for c in body.chunks(4093) {
        req.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        req.extend_from_slice(c);
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"0\r\n\r\n");
    let out = exchange(addr, &req).await;
    assert_eq!(parse_responses(&out, &[])[0].body, body);
}

#[tokio::test]
async fn body_over_the_limit_is_413() {
    let (addr, log) = server().await;
    let out = exchange(
        addr,
        b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 9000000\r\n\r\n",
    )
    .await;
    let r = parse_responses(&out, &[]);
    assert_eq!(r[0].status, 413);
    assert!(r[0].closes());
    assert!(log.lock().unwrap().is_empty());
}
