//! A pipelined burst of GET / should hit the buffer pool after warmup
//! when the handler is wrapped in `recycling`.
mod common;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use muro_http::{Response, recycling};

fn hello(req: &mut muro_http::Request) -> Response {
    let _ = &req.path;
    Response::bytes(200, "text/plain; charset=utf-8", b"hello\n")
}

#[tokio::test]
async fn recycling_handler_reuses_the_pool_on_a_pipeline() {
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
