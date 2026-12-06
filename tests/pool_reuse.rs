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
