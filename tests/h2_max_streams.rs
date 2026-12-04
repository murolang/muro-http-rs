//! `Config::max_streams` / `--h2-max-streams`: the HTTP/2
//! `SETTINGS_MAX_CONCURRENT_STREAMS` the server advertises is the one it
//! enforces, end to end. A stream opened past the limit is refused with
//! `RST_STREAM` `REFUSED_STREAM` (RFC 9113 5.1.2), the connection stays
//! up, and a later stream is served.
#![forbid(unsafe_code)]

mod common;

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{h2_frame, hello, preface, simple_get_block, spawn_server_cfg};
use muro_http::{Config, DEFAULT_STREAMS, Listener, MAX_STREAMS};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SETTINGS: u8 = 4;
const HEADERS: u8 = 1;
const DATA: u8 = 0;
const RST_STREAM: u8 = 3;
const GOAWAY: u8 = 7;
const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 3;
const REFUSED_STREAM: u32 = 7;
const END_STREAM: u8 = 0x01;
const END_HEADERS: u8 = 0x04;

struct Frame {
    ty: u8,
    flags: u8,
    sid: u32,
    payload: Vec<u8>,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[type {} flags {:#x} stream {} len {}]",
            self.ty,
            self.flags,
            self.sid,
            self.payload.len()
        )
    }
}

fn parse(buf: &[u8]) -> Vec<Frame> {
    let mut i = 0;
    let mut out = Vec::new();
    while i + 9 <= buf.len() {
        let len = ((buf[i] as usize) << 16) | ((buf[i + 1] as usize) << 8) | buf[i + 2] as usize;
        if i + 9 + len > buf.len() {
            break;
        }
        out.push(Frame {
            ty: buf[i + 3],
            flags: buf[i + 4],
            sid: u32::from_be_bytes([buf[i + 5], buf[i + 6], buf[i + 7], buf[i + 8]]) & 0x7fff_ffff,
            payload: buf[i + 9..i + 9 + len].to_vec(),
        });
        i += 9 + len;
    }
    out
}

/// A client connection that reads whatever the server sends.
struct Client {
    io: TcpStream,
    buf: Vec<u8>,
}

impl Client {
    async fn connect(addr: SocketAddr) -> Self {
        let mut io = TcpStream::connect(addr).await.expect("connect");
        io.write_all(&preface()).await.expect("preface");
        Self {
            io,
            buf: Vec::new(),
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.expect("write");
    }

    /// Read until `done` holds for the frames so far, or fail after 10 s.
    async fn until(&mut self, what: &str, done: impl Fn(&[Frame]) -> bool) -> Vec<Frame> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let frames = parse(&self.buf);
            if done(&frames) {
                return frames;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let mut tmp = [0u8; 16 * 1024];
            match tokio::time::timeout(left, self.io.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => self.buf.extend_from_slice(&tmp[..n]),
                _ => panic!("{what}: not seen in {frames:?}"),
            }
        }
    }
}

fn advertised(frames: &[Frame]) -> Option<u32> {
    let s = frames
        .iter()
        .find(|f| f.ty == SETTINGS && f.flags & 1 == 0 && f.sid == 0)?;
    s.payload.as_chunks::<6>().0.iter().find_map(|e| {
        (u16::from_be_bytes([e[0], e[1]]) == SETTINGS_MAX_CONCURRENT_STREAMS)
            .then(|| u32::from_be_bytes([e[2], e[3], e[4], e[5]]))
    })
}

fn rst_code(frames: &[Frame], sid: u32) -> Option<u32> {
    frames.iter().find_map(|f| {
        (f.ty == RST_STREAM && f.sid == sid)
            .then(|| u32::from_be_bytes(f.payload[..4].try_into().unwrap()))
    })
}

fn responded(frames: &[Frame], sid: u32) -> bool {
    frames.iter().any(|f| f.ty == HEADERS && f.sid == sid)
}

fn cfg(max_streams: i32) -> Config {
    Config {
        port: 0,
        idle_ms: 10_000,
        max_streams,
        workers: 1,
        ..Config::default()
    }
}

fn get(sid: u32, flags: u8) -> Vec<u8> {
    h2_frame(HEADERS, flags, sid, &simple_get_block())
}

async fn advertised_limit(max_streams: i32) -> u32 {
    let (addr, _h) = spawn_server_cfg(hello, cfg(max_streams)).await;
    let mut c = Client::connect(addr).await;
    let frames = c
        .until("server SETTINGS", |f| advertised(f).is_some())
        .await;
    advertised(&frames).unwrap()
}

#[tokio::test]
async fn advertises_the_configured_limit() {
    for (configured, want) in [
        (0, DEFAULT_STREAMS as u32),
        (1, 1),
        (4, 4),
        (100, 100),
        (256, 256),
    ] {
        assert_eq!(
            advertised_limit(configured).await,
            want,
            "max_streams {configured}"
        );
    }
    assert_eq!(DEFAULT_STREAMS, 100);
    assert_eq!(MAX_STREAMS, 256);
}

/// `limit` streams stay open (no END_STREAM), the next is refused, and
/// the others are untouched. Finishing one frees its slot.
async fn refuses_stream_past_limit(limit: i32) {
    let (addr, _h) = spawn_server_cfg(hello, cfg(limit)).await;
    let mut c = Client::connect(addr).await;
    c.until("server SETTINGS", |f| advertised(f).is_some())
        .await;
    let n = if limit == 0 { DEFAULT_STREAMS } else { limit } as u32;
    let over = 2 * n + 1;
    let mut burst = Vec::new();
    for i in 0..=n {
        burst.extend_from_slice(&get(2 * i + 1, END_HEADERS));
    }
    c.send(&burst).await;
    let frames = c.until("refusal", |f| rst_code(f, over).is_some()).await;
    assert_eq!(
        rst_code(&frames, over),
        Some(REFUSED_STREAM),
        "limit {limit}: stream {over}"
    );
    for i in 0..n {
        let sid = 2 * i + 1;
        assert_eq!(
            rst_code(&frames, sid),
            None,
            "limit {limit}: stream {sid} was reset"
        );
        assert!(
            !responded(&frames, sid),
            "limit {limit}: stream {sid} answered early"
        );
    }
    assert!(
        frames.iter().all(|f| f.ty != GOAWAY),
        "limit {limit}: the connection was closed: {frames:?}"
    );
    // Still full: another stream is refused too.
    c.send(&get(over + 2, END_HEADERS)).await;
    let frames = c
        .until("second refusal", |f| rst_code(f, over + 2).is_some())
        .await;
    assert_eq!(rst_code(&frames, over + 2), Some(REFUSED_STREAM));

    // Finish stream 1; its slot is free and its response arrives.
    c.send(&h2_frame(DATA, END_STREAM, 1, b"")).await;
    c.until("stream 1 response", |f| responded(f, 1)).await;
    c.send(&get(over + 4, END_STREAM | END_HEADERS)).await;
    let frames = c
        .until("stream after the refusals", |f| responded(f, over + 4))
        .await;
    assert_eq!(
        rst_code(&frames, over + 4),
        None,
        "limit {limit}: later stream reset"
    );
    assert!(
        frames.iter().all(|f| f.ty != GOAWAY),
        "limit {limit}: {frames:?}"
    );
}

#[tokio::test]
async fn refuses_stream_past_limit_1() {
    refuses_stream_past_limit(1).await;
}

#[tokio::test]
async fn refuses_stream_past_limit_4() {
    refuses_stream_past_limit(4).await;
}

#[tokio::test]
async fn refuses_stream_past_limit_32() {
    refuses_stream_past_limit(32).await;
}

#[tokio::test]
async fn refuses_stream_past_limit_default() {
    refuses_stream_past_limit(0).await;
}

#[tokio::test]
async fn refuses_stream_past_limit_256() {
    refuses_stream_past_limit(256).await;
}

/// Complete requests that arrive in one read are in flight together:
/// the first `limit` are served, the next is refused, and nothing else
/// is reset. Once they are answered the slots are free again.
async fn burst_of_complete_requests(limit: i32) {
    let (addr, _h) = spawn_server_cfg(hello, cfg(limit)).await;
    let mut c = Client::connect(addr).await;
    let n = limit as u32;
    let over = 2 * n + 1;
    let mut burst = Vec::new();
    for i in 0..=n {
        burst.extend_from_slice(&get(2 * i + 1, END_STREAM | END_HEADERS));
    }
    c.send(&burst).await;
    let frames = c
        .until("served and refused", |f| {
            rst_code(f, over).is_some() && (0..n).all(|i| responded(f, 2 * i + 1))
        })
        .await;
    assert_eq!(
        rst_code(&frames, over),
        Some(REFUSED_STREAM),
        "limit {limit}"
    );
    assert!(
        !responded(&frames, over),
        "limit {limit}: refused stream answered"
    );
    assert!(
        (0..n).all(|i| rst_code(&frames, 2 * i + 1).is_none()),
        "limit {limit}: a stream under the limit was reset"
    );
    assert!(
        frames.iter().all(|f| f.ty != GOAWAY),
        "limit {limit}: {frames:?}"
    );
    c.send(&get(over + 2, END_STREAM | END_HEADERS)).await;
    let frames = c
        .until("stream after the burst", |f| responded(f, over + 2))
        .await;
    assert_eq!(rst_code(&frames, over + 2), None, "limit {limit}");
}

#[tokio::test]
async fn burst_of_complete_requests_at_each_limit() {
    // Up to 100 the burst is under 2.5 KB, so it is one read. A larger
    // one can be split across reads, and the first part answered (and its
    // slots freed) before the rest arrives; `refuses_stream_past_limit_256`
    // covers the full limit with streams that stay open.
    for limit in [1, 4, 32, 100] {
        burst_of_complete_requests(limit).await;
    }
}

/// Answered streams never hold a slot: with a limit of 1, requests one
/// after another are all served.
#[tokio::test]
async fn answered_streams_free_their_slot() {
    let (addr, _h) = spawn_server_cfg(hello, cfg(1)).await;
    let mut c = Client::connect(addr).await;
    for i in 0..10u32 {
        let sid = 2 * i + 1;
        c.send(&get(sid, END_STREAM | END_HEADERS)).await;
        let frames = c.until("response", |f| responded(f, sid)).await;
        assert_eq!(rst_code(&frames, sid), None, "stream {sid}");
    }
}

#[tokio::test]
async fn out_of_range_limit_is_refused_at_startup() {
    for bad in [-1, MAX_STREAMS + 1, i32::MAX, i32::MIN] {
        let c = cfg(bad);
        let err = c.validate().expect_err("validate");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{bad}");
        let err = Listener::bind(&c).await.err().expect("bind");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{bad}");
        let err = muro_http::serve(c, hello).await.expect_err("serve");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{bad}");
    }
    for ok in [0, 1, 100, 256] {
        cfg(ok).validate().expect("in range");
    }
    // A listener bound with one configuration cannot start another.
    let listener = Listener::bind(&cfg(4)).await.expect("bind");
    let err = muro_http::serve_with(listener, cfg(300), hello)
        .await
        .expect_err("serve_with");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

// muro-httpd: the flag and the environment variable.

struct Httpd(Child);

impl Drop for Httpd {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn httpd_cmd(args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_muro-httpd"));
    cmd.args(["--bind", "127.0.0.1", "--port", "0", "--workers", "1"])
        .args(args)
        .env_remove("MURO_HTTP_H2_MAX_STREAMS")
        .stdin(Stdio::null());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd
}

fn start_httpd(args: &[&str], env: &[(&str, &str)]) -> (Httpd, SocketAddr) {
    let mut child = httpd_cmd(args, env)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn muro-httpd");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .expect("listening line");
    let guard = Httpd(child);
    let mut it = line.split_whitespace();
    assert_eq!(it.next(), Some("listening"), "line {line:?}");
    let host = it.next().expect("host");
    let port = it.next().expect("port");
    (guard, format!("{host}:{port}").parse().expect("addr"))
}

async fn httpd_enforces(args: &[&str], env: &[(&str, &str)], limit: u32) {
    let (_srv, addr) = start_httpd(args, env);
    let mut c = Client::connect(addr).await;
    let frames = c
        .until("server SETTINGS", |f| advertised(f).is_some())
        .await;
    assert_eq!(
        advertised(&frames),
        Some(limit),
        "args {args:?} env {env:?}"
    );
    let over = 2 * limit + 1;
    let mut burst = Vec::new();
    for i in 0..=limit {
        burst.extend_from_slice(&get(2 * i + 1, END_HEADERS));
    }
    c.send(&burst).await;
    let frames = c.until("refusal", |f| rst_code(f, over).is_some()).await;
    assert_eq!(rst_code(&frames, over), Some(REFUSED_STREAM));
    assert!((0..limit).all(|i| rst_code(&frames, 2 * i + 1).is_none()));
}

#[tokio::test]
async fn muro_httpd_flag_sets_the_limit() {
    httpd_enforces(&["--h2-max-streams", "4"], &[], 4).await;
    httpd_enforces(&["--h2-max-streams", "256"], &[], 256).await;
}

#[tokio::test]
async fn muro_httpd_default_limit_is_100() {
    httpd_enforces(&[], &[], 100).await;
}

#[tokio::test]
async fn muro_httpd_env_sets_the_limit_and_the_flag_wins() {
    httpd_enforces(&[], &[("MURO_HTTP_H2_MAX_STREAMS", "7")], 7).await;
    httpd_enforces(
        &["--h2-max-streams", "3"],
        &[("MURO_HTTP_H2_MAX_STREAMS", "7")],
        3,
    )
    .await;
}

#[test]
fn muro_httpd_rejects_bad_limits() {
    let bad_flags: [&[&str]; 8] = [
        &["--h2-max-streams", "0"],
        &["--h2-max-streams", "257"],
        &["--h2-max-streams", "-1"],
        &["--h2-max-streams", "many"],
        &["--h2-max-streams", ""],
        &["--h2-max-streams", "4.5"],
        &["--h2-max-streams", "99999999999"],
        &["--h2-max-streams"],
    ];
    for args in bad_flags {
        let out = httpd_cmd(args, &[]).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?} listened");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("h2-max-streams"), "{args:?}: {err}");
    }
    for bad in ["0", "257", "-1", "many", ""] {
        let out = httpd_cmd(&[], &[("MURO_HTTP_H2_MAX_STREAMS", bad)])
            .output()
            .expect("run");
        assert_eq!(out.status.code(), Some(2), "env {bad:?}");
        assert!(out.stdout.is_empty(), "env {bad:?} listened");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("MURO_HTTP_H2_MAX_STREAMS"),
            "env {bad:?}: {err}"
        );
    }
}
