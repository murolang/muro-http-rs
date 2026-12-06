//! A pipelined burst of GET / should hit the buffer pool after warmup
//! when the handler is wrapped in `recycling`.
mod common;

use std::time::Duration;

static POOL_STATS_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use muro_http::{Response, recycling};

fn hello(req: &mut muro_http::Request) -> Response {
    let _ = &req.path;
    Response::bytes(200, "text/plain; charset=utf-8", b"hello\n")
}

#[tokio::test]
async fn recycling_handler_reuses_the_pool_on_a_pipeline() {
    let _guard = POOL_STATS_LOCK.lock().await;
    unsafe { std::env::set_var("MURO_HTTP_POOL_STATS", "1") };
    let (addr, handle) = common::spawn_server(recycling(hello), false).await;
    let n = 2_000u32;
    let req = b"GET / HTTP/1.1\r\nHost: t\r\n\r\n";
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    sock.set_nodelay(true).ok();
    for _ in 0..n {
        sock.write_all(req).await.expect("write");
    }
    let mut buf = vec![0u8; 256];
    let mut got = 0u32;
    let start = std::time::Instant::now();
    while got < n && start.elapsed() < Duration::from_secs(5) {
        let k = sock.read(&mut buf).await.expect("read");
        if k == 0 {
            break;
        }
        got += buf[..k].windows(8).filter(|w| *w == b"HTTP/1.1").count() as u32;
    }
    assert!(got >= n / 2, "too few responses: {got}");
    let (hits, misses) = muro_http::handler::pool_stats();
    assert!(
        hits > misses && hits > 1_000,
        "pool did not warm: hits={hits} misses={misses} responses={got}"
    );
    handle.abort();
}

#[tokio::test]
async fn mixed_large_and_small_responses_keep_the_pool_hit_rate_stable() {
    let _guard = POOL_STATS_LOCK.lock().await;
    unsafe { std::env::set_var("MURO_HTTP_POOL_STATS", "1") };
    let cfg = muro_http::Config {
        port: 0,
        http2: false,
        workers: 1,
        idle_ms: 5_000,
        ..muro_http::Config::default()
    };
    let (addr, handle) = common::spawn_server_cfg(
        recycling(|req: &mut muro_http::Request| {
            if req.path == "/large" {
                Response::bytes(200, "application/octet-stream", &vec![b'x'; 128 * 1024])
            } else {
                Response::bytes(200, "text/plain; charset=utf-8", b"hello\n")
            }
        }),
        cfg,
    )
    .await;

    async fn burst(addr: std::net::SocketAddr, path: &str, n: u32) -> u32 {
        let req = format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n");
        let mut sock = TcpStream::connect(addr).await.expect("connect");
        sock.set_nodelay(true).ok();
        for _ in 0..n {
            sock.write_all(req.as_bytes()).await.expect("write");
        }
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0u32;
        let start = std::time::Instant::now();
        while got < n && start.elapsed() < Duration::from_secs(10) {
            let k = sock.read(&mut buf).await.expect("read");
            if k == 0 {
                break;
            }
            got += buf[..k].windows(8).filter(|w| *w == b"HTTP/1.1").count() as u32;
        }
        got
    }

    let warm = burst(addr, "/small", 400).await;
    assert!(warm >= 200, "warmup too short: {warm}");
    let (hits_warm, misses_warm) = muro_http::handler::pool_stats();

    let mut mixed = 0u32;
    for _ in 0..20 {
        mixed += burst(addr, "/large", 1).await;
        mixed += burst(addr, "/small", 10).await;
    }
    assert!(mixed >= 100, "mixed too short: {mixed}");

    let (hits_mid, misses_mid) = muro_http::handler::pool_stats();
    let after = burst(addr, "/small", 400).await;
    assert!(after >= 200, "after too short: {after}");
    let (hits_end, misses_end) = muro_http::handler::pool_stats();

    let after_hits = hits_end.saturating_sub(hits_mid);
    let after_misses = misses_end.saturating_sub(misses_mid);
    let warm_hits = hits_warm;
    let warm_misses = misses_warm;
    assert!(
        after_misses * 10 <= after_hits && after_hits > 200,
        "hit rate fell after large responses: after hits={after_hits} misses={after_misses}; warmup hits={warm_hits} misses={warm_misses}"
    );
    handle.abort();
}

/// A connection error after the handler has built a response must return
/// that body to the pool. The response is not written: GOAWAY is queued
/// in the same turn, and `pump` does not run.
#[tokio::test]
async fn goaway_returns_response_bodies_to_the_pool() {
    let _guard = POOL_STATS_LOCK.lock().await;
    unsafe { std::env::set_var("MURO_HTTP_POOL_STATS", "1") };
    let cfg = muro_http::Config {
        port: 0,
        http2: true,
        workers: 1,
        idle_ms: 2_000,
        ..muro_http::Config::default()
    };
    let (addr, handle) = common::spawn_server_cfg(
        recycling(|req: &mut muro_http::Request| {
            let _ = &req.path;
            Response::bytes(200, "text/plain", &[b'x'; 1024])
        }),
        cfg,
    )
    .await;

    for _ in 0..40 {
        let saw = h2_exchange(addr, &good_get(), false).await;
        assert!(
            saw.iter().any(|f| f.ty == 1 || f.ty == 0),
            "warmup produced no response: {saw:?}"
        );
    }
    let (hits_warm, misses_warm) = muro_http::handler::pool_stats();

    let mut goaways = 0u32;
    for _ in 0..80 {
        let frames = h2_exchange(addr, &get_then_bad_ping(), true).await;
        let go = frames.iter().any(|f| f.ty == 7);
        let responded = frames
            .iter()
            .any(|f| f.sid == 1 && (f.ty == 0 || f.ty == 1));
        assert!(go, "expected GOAWAY, frames={frames:?}");
        assert!(
            !responded,
            "GOAWAY connection still wrote the response: {frames:?}"
        );
        if go {
            goaways += 1;
        }
    }
    assert_eq!(goaways, 80);

    let (hits_end, misses_end) = muro_http::handler::pool_stats();
    let hits = hits_end.saturating_sub(hits_warm);
    let misses = misses_end.saturating_sub(misses_warm);
    assert!(
        misses * 8 < hits && hits > 200,
        "GOAWAY drained the body pool: hits={hits} misses={misses} warmup hits={hits_warm} misses={misses_warm}"
    );
    handle.abort();
}

#[derive(Debug)]
struct TinyFrame {
    ty: u8,
    sid: u32,
}

fn good_get() -> Vec<u8> {
    let mut v = common::preface();
    v.extend_from_slice(&common::h2_frame(1, 0x05, 1, &common::simple_get_block()));
    v
}

/// GET, then a PING with an empty payload (FRAME_SIZE_ERROR, connection error).
fn get_then_bad_ping() -> Vec<u8> {
    let mut v = good_get();
    v.extend_from_slice(&common::h2_frame(6, 0, 0, &[]));
    v
}

async fn h2_exchange(
    addr: std::net::SocketAddr,
    bytes: &[u8],
    stop_on_goaway: bool,
) -> Vec<TinyFrame> {
    let mut sock = TcpStream::connect(addr).await.expect("connect");
    sock.set_nodelay(true).ok();
    sock.write_all(bytes).await.expect("write");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        match tokio::time::timeout(Duration::from_millis(400), sock.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                let frames = tiny_frames(&buf);
                if stop_on_goaway && frames.iter().any(|f| f.ty == 7) {
                    return frames;
                }
                if !stop_on_goaway
                    && frames
                        .iter()
                        .any(|f| f.sid == 1 && (f.ty == 0 || f.ty == 1))
                {
                    return frames;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    tiny_frames(&buf)
}

fn tiny_frames(buf: &[u8]) -> Vec<TinyFrame> {
    let mut i = 0;
    let mut out = Vec::new();
    while i + 9 <= buf.len() {
        let len = ((buf[i] as usize) << 16) | ((buf[i + 1] as usize) << 8) | buf[i + 2] as usize;
        if i + 9 + len > buf.len() {
            break;
        }
        let ty = buf[i + 3];
        let sid =
            u32::from_be_bytes([buf[i + 5], buf[i + 6], buf[i + 7], buf[i + 8]]) & 0x7fff_ffff;
        out.push(TinyFrame { ty, sid });
        i += 9 + len;
    }
    out
}
