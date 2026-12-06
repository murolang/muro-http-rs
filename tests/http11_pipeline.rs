//! Pipelined HTTP/1.1: order, split reads, a large coalesced write, and
//! a client that does not read.
#![forbid(unsafe_code)]

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream as StdTcp;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{spawn_server, spawn_server_cfg};
use muro_http::{Config, Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn answer(req: Request) -> Response {
    if req.path == "/err" {
        return Response::text(500, "err\n");
    }
    if req.path == "/pad" {
        return Response::new(200, vec![b'x'; 16 * 1024]);
    }
    let mut msg = format!("{} {}", req.method, req.path);
    if !req.body.is_empty() {
        msg.push(' ');
        msg.push_str(&String::from_utf8_lossy(&req.body));
    }
    msg.push('\n');
    Response::text(200, msg)
}

fn strip_dates(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let key = b"Date: ";
    while i < input.len() {
        if input[i..].starts_with(key) {
            out.extend_from_slice(key);
            out.extend_from_slice(b"DATE");
            i += key.len();
            if let Some(rel) = input[i..].windows(2).position(|w| w == b"\r\n") {
                i += rel;
            }
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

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
}

fn parse_responses(mut buf: &[u8], head: &[bool]) -> Vec<Resp> {
    let mut out = Vec::new();
    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        let text = String::from_utf8_lossy(&buf[..end]);
        let mut lines = text.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        assert!(
            status_line.starts_with("HTTP/1.1 "),
            "bad status line {status_line:?}"
        );
        let status = status_line[9..12].parse().expect("status code");
        let headers: Vec<(String, String)> = lines
            .filter(|l| !l.is_empty())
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
        assert!(
            buf.len() >= start + blen,
            "truncated body at response {}: have {} need {}",
            out.len(),
            buf.len(),
            start + blen
        );
        out.push(Resp {
            status,
            headers,
            body: buf[start..start + blen].to_vec(),
        });
        buf = &buf[start + blen..];
    }
    assert!(
        buf.is_empty(),
        "trailing bytes: {:?}",
        String::from_utf8_lossy(buf)
    );
    out
}

async fn read_all(addr: std::net::SocketAddr, first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(first).await.expect("write");
    if !second.is_empty() {
        s.write_all(second).await.expect("write");
    }
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    out
}

#[tokio::test]
async fn pipelined_burst_keeps_order_across_a_split_body() {
    let (addr, _h) = spawn_server(answer, true).await;
    let head = b"HEAD /h HTTP/1.1\r\nHost: t\r\n\r\n";
    let get_a = b"GET /a HTTP/1.1\r\nHost: t\r\n\r\n";
    let post_head = b"POST /p HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\n";
    let get_b = b"GET /b HTTP/1.1\r\nHost: t\r\n\r\n";
    let get_c = b"GET /c HTTP/1.1\r\nHost: t\r\n\r\n";
    let get_d = b"GET /d HTTP/1.1\r\nHost: t\r\n\r\n";
    let get_a2 = b"GET /a HTTP/1.1\r\nHost: t\r\n\r\n";
    let close = b"GET /z HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let mut first = Vec::new();
    first.extend_from_slice(head);
    first.extend_from_slice(get_a);
    first.extend_from_slice(post_head);
    first.extend_from_slice(b"he");
    let mut second = Vec::new();
    second.extend_from_slice(b"llo");
    second.extend_from_slice(get_b);
    second.extend_from_slice(get_c);
    second.extend_from_slice(get_d);
    second.extend_from_slice(get_a2);
    second.extend_from_slice(close);
    let raw = read_all(addr, &first, &second).await;
    let resps = parse_responses(&raw, &[true]);
    assert_eq!(resps.len(), 8, "{:?}", String::from_utf8_lossy(&raw));
    assert_eq!(resps[0].status, 200);
    assert!(resps[0].body.is_empty(), "HEAD carried a body");
    assert_eq!(resps[0].header("content-length"), Some("8"));
    assert_eq!(resps[1].body, b"GET /a\n");
    assert_eq!(resps[2].body, b"POST /p hello\n");
    assert_eq!(resps[3].body, b"GET /b\n");
    assert_eq!(resps[4].body, b"GET /c\n");
    assert_eq!(resps[5].body, b"GET /d\n");
    assert_eq!(resps[6].body, b"GET /a\n");
    assert_eq!(resps[7].body, b"GET /z\n");
    assert_eq!(resps[7].header("connection"), Some("close"));
    assert!(
        resps[1]
            .header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("keep-alive"))
    );
}

#[tokio::test]
async fn error_status_drops_the_rest_of_the_burst() {
    let (addr, _h) = spawn_server(answer, true).await;
    let req = concat!(
        "GET /a HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /err HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /later HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /nope HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    let raw = read_all(addr, req.as_bytes(), b"").await;
    let text = String::from_utf8_lossy(&raw);
    let resps = parse_responses(&raw, &[]);
    assert_eq!(resps.len(), 2, "{text}");
    assert_eq!(resps[0].status, 200);
    assert_eq!(resps[0].body, b"GET /a\n");
    assert_eq!(resps[1].status, 500);
    assert_eq!(resps[1].body, b"err\n");
    assert!(
        resps[1]
            .header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
    );
    assert!(!text.contains("later") && !text.contains("nope"), "{text}");
}

#[tokio::test]
async fn two_request_prefix_split_at_every_byte() {
    let (addr, _h) = spawn_server(answer, true).await;
    let prefix = b"GET /a HTTP/1.1\r\nHost: t\r\n\r\nGET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let expect = strip_dates(&read_all(addr, prefix, b"").await);
    assert!(
        expect.windows(8).filter(|w| *w == b"HTTP/1.1").count() == 2,
        "reference: {}",
        String::from_utf8_lossy(&expect)
    );
    for i in 0..=prefix.len() {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        if i > 0 {
            s.write_all(&prefix[..i]).await.expect("write head");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if i < prefix.len() {
            s.write_all(&prefix[i..]).await.expect("write tail");
        }
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
        assert_eq!(
            strip_dates(&out),
            expect,
            "split at {i}: {}",
            String::from_utf8_lossy(&out)
        );
    }
}

#[tokio::test]
async fn response_larger_than_the_output_bound_is_complete() {
    let body = vec![b'x'; 64 * 1024];
    let (addr, _h) = spawn_server(
        move |_req: Request| {
            Response::new(200, body.clone()).with_header("content-type", "application/octet-stream")
        },
        true,
    )
    .await;
    let raw = read_all(
        addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        b"",
    )
    .await;
    let resps = parse_responses(&raw, &[]);
    assert_eq!(resps.len(), 1, "{}", String::from_utf8_lossy(&raw));
    assert_eq!(resps[0].status, 200);
    assert_eq!(resps[0].body.len(), 64 * 1024);
    assert!(resps[0].body.iter().all(|b| *b == b'x'));
}

fn vm_rss_kb() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    text.lines()
        .find_map(|line| {
            let rest = line.strip_prefix("VmRSS:")?;
            rest.split_whitespace().next()?.parse().ok()
        })
        .unwrap_or(0)
}

#[tokio::test]
async fn identical_short_pipeline_is_answered_in_order() {
    // Frames are under the 2048-byte replay cache, so a burst of
    // identical GETs exercises Drive::Again with typestate kept in
    // sync for frame_end.
    let (addr, _h) = spawn_server(answer, true).await;
    let one = b"GET /a HTTP/1.1\r\nHost: t\r\n\r\n";
    let n = 32usize;
    let mut req = Vec::with_capacity(one.len() * n);
    for _ in 0..n {
        req.extend_from_slice(one);
    }
    req.extend_from_slice(b"GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    let raw = read_all(addr, &req, b"").await;
    let resps = parse_responses(&raw, &[]);
    assert_eq!(resps.len(), n + 1, "{}", String::from_utf8_lossy(&raw));
    for (i, r) in resps.iter().enumerate() {
        assert_eq!(r.status, 200, "response {i}");
        assert_eq!(r.body, b"GET /a\n", "response {i}");
    }
}

#[tokio::test]
async fn slow_reader_does_not_buffer_without_bound() {
    // Idle is far longer than this loop, so a close is not an idle
    // timeout. A blocked write resumes the same request; starting a
    // new one would splice two frames and the book would return 400.
    // The 16 KiB /pad body is large enough that a client which does
    // not read must eventually see WouldBlock.
    let cfg = Config {
        port: 0,
        http2: true,
        idle_ms: 60_000,
        ..Config::default()
    };
    let served = Arc::new(AtomicU64::new(0));
    let served_h = Arc::clone(&served);
    let (addr, _h) = spawn_server_cfg(
        move |req| {
            served_h.fetch_add(1, Ordering::SeqCst);
            answer(req)
        },
        cfg,
    )
    .await;
    let mut req = b"GET /pad HTTP/1.1\r\nHost: t\r\nX-Pad: ".to_vec();
    req.extend(std::iter::repeat_n(b'a', 4096));
    req.extend_from_slice(b"\r\n\r\n");
    let before = vm_rss_kb();
    let mut sock = StdTcp::connect(addr).expect("connect");
    sock.set_nonblocking(true).expect("nonblocking");
    sock.set_nodelay(true).expect("nodelay");
    let mut written = 0usize;
    let mut stalls = 0u32;
    let mut offset = 0usize;
    let start = std::time::Instant::now();
    let write_limit = Duration::from_secs(5);
    const MIN_WRITTEN: usize = 16;
    while written < 20_000 && stalls < 40 && start.elapsed() < write_limit {
        let mut blocked = false;
        while offset < req.len() {
            match sock.write(&req[offset..]) {
                Ok(0) => {
                    panic!("server closed while the client was still writing (wrote {written})")
                }
                Ok(n) => offset += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    blocked = true;
                    break;
                }
                Err(e) => panic!("write: {e} (wrote {written})"),
            }
        }
        if blocked {
            stalls += 1;
            tokio::time::sleep(Duration::from_millis(10)).await;
        } else {
            written += 1;
            offset = 0;
            stalls = 0;
            if written.is_multiple_of(8) {
                tokio::task::yield_now().await;
            }
        }
    }
    assert!(
        written >= MIN_WRITTEN,
        "too few complete writes to prove a bound: wrote {written}, stalls {stalls}"
    );
    assert!(
        stalls > 0,
        "client never saw backpressure: wrote {written} with no WouldBlock"
    );
    let served_blocked = served.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let served_after = served.load(Ordering::SeqCst);
    assert_eq!(
        served_after, served_blocked,
        "server kept reading while flush was blocked: served {served_blocked} then {served_after}"
    );
    let after = vm_rss_kb();
    let growth = after.saturating_sub(before);
    assert!(
        growth < 48 * 1024,
        "buffered the pipeline: wrote {written}, VmRSS +{growth} KiB"
    );

    sock.set_nonblocking(false).expect("blocking");
    sock.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read timeout");
    let mut raw = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        match sock.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) => panic!("read: {e}"),
        }
    }
    let resps = parse_responses(&raw, &vec![false; written]);
    assert_eq!(
        resps.len(),
        written,
        "expected {written} responses, got {}: {}",
        resps.len(),
        String::from_utf8_lossy(&raw[..raw.len().min(200)])
    );
    for (i, r) in resps.iter().enumerate() {
        assert_eq!(r.status, 200, "response {i} was {}, not 200", r.status);
        assert_ne!(r.status, 400, "response {i} was 400 (spliced frame)");
        assert_eq!(r.body.len(), 16 * 1024, "response {i} body length");
        assert!(r.body.iter().all(|b| *b == b'x'), "response {i} body");
    }
}
