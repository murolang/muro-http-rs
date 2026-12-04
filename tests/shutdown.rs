//! Dropping `serve` joins accept workers and releases the listening port,
//! even when a keep-alive connection is still open.
#![forbid(unsafe_code)]

use std::time::Duration;

use muro_http::{Config, Listener, Request, Response, serve_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::test]
async fn drop_serve_joins_workers_and_releases_the_port() {
    let cfg = Config {
        bind: "127.0.0.1".into(),
        port: 0,
        workers: 2,
        idle_ms: 60_000,
        http2: false,
        ..Config::default()
    };
    let listener = Listener::bind(&cfg).await.expect("bind");
    let addr = listener.local_addr();
    let serve = serve_with(listener, cfg.clone(), |_req: Request| {
        Response::text(200, "ok\n")
    });

    let mut held = None;
    tokio::select! {
        r = serve => panic!("server exited early: {r:?}"),
        _ = async {
            let mut s = TcpStream::connect(addr).await.expect("connect");
            s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n")
                .await
                .expect("write");
            let mut buf = [0u8; 128];
            let n = s.read(&mut buf).await.expect("read");
            let head = String::from_utf8_lossy(&buf[..n]);
            assert!(head.starts_with("HTTP/1.1 200"), "{head:?}");
            // Leave the connection open so an idle keep-alive task is
            // outstanding when `serve` is dropped.
            held = Some(s);
        } => {}
    }
    drop(held);

    // Workers have been joined; nothing should still be listening, and
    // the port can be bound again immediately.
    let reconnect = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(addr)).await;
    assert!(
        matches!(reconnect, Ok(Err(_)) | Err(_)),
        "dropped server still accepted a connection"
    );

    let rebound = tokio::time::timeout(
        Duration::from_secs(2),
        Listener::bind(&Config {
            port: addr.port(),
            ..cfg
        }),
    )
    .await
    .expect("rebind timed out: workers were still holding the port")
    .expect("rebind");
    drop(rebound);
}
