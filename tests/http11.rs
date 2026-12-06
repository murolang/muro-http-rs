//! HTTP/1.1 host tests: GET, POST, chunked, keep-alive, pipelining,
//! bad requests, large headers/bodies.
#![forbid(unsafe_code)]

mod common;

use common::{echo, exchange, exchange_keep, hello, spawn_server};
use muro_http::Response;

#[tokio::test]
async fn get_hello() {
    let (addr, _h) = spawn_server(hello, false).await;
    let out = exchange(addr, b"GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let s = String::from_utf8_lossy(&out);
    assert!(s.starts_with("HTTP/1.1 200 OK"), "{s:?}");
    assert!(s.contains("hello\n"), "{s:?}");
    assert!(
        s.to_ascii_lowercase().contains("content-length: 6"),
        "{s:?}"
    );
}

#[tokio::test]
async fn post_content_length() {
    let (addr, _h) = spawn_server(echo, false).await;
    let out = exchange(
        addr,
        b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\n\r\nhello",
    )
    .await;
    let s = String::from_utf8_lossy(&out);
    assert!(s.starts_with("HTTP/1.1 200 OK"), "{s:?}");
    assert!(s.ends_with("hello") || s.contains("\r\n\r\nhello"), "{s:?}");
}

#[tokio::test]
async fn chunked_body() {
    let (addr, _h) = spawn_server(echo, false).await;
    let req = b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let out = exchange(addr, req).await;
    let s = String::from_utf8_lossy(&out);
    assert!(s.starts_with("HTTP/1.1 200 OK"), "{s:?}");
    assert!(s.contains("hello"), "{s:?}");
}

#[tokio::test]
async fn keep_alive_two_requests() {
    let (addr, _h) = spawn_server(hello, false).await;
    let req = b"GET /a HTTP/1.1\r\nHost: t\r\n\r\nGET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    let out = exchange_keep(addr, req, 200).await;
    let s = String::from_utf8_lossy(&out);
    let n = s.matches("HTTP/1.1 200 OK").count();
    assert!(n >= 2, "expected two responses, got {n}: {s:?}");
}

#[tokio::test]
async fn pipelined_requests_are_answered_in_order() {
    let (addr, _h) = spawn_server(
        |req: muro_http::Request| Response::text(200, format!("path={}\n", req.path)),
        false,
    )
    .await;
    let req = concat!(
        "GET /a HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /b HTTP/1.1\r\nHost: t\r\n\r\n",
        "GET /c HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    );
    let out = exchange(addr, req.as_bytes()).await;
    let s = String::from_utf8_lossy(&out);
    let a = s
        .find("path=/a\n")
        .unwrap_or_else(|| panic!("missing /a: {s:?}"));
    let b = s
        .find("path=/b\n")
        .unwrap_or_else(|| panic!("missing /b: {s:?}"));
    let c = s
        .find("path=/c\n")
        .unwrap_or_else(|| panic!("missing /c: {s:?}"));
    assert!(a < b && b < c, "responses out of order: {s:?}");
    assert_eq!(
        s.matches("HTTP/1.1 200 OK").count(),
        3,
        "expected three responses: {s:?}"
    );
}

#[tokio::test]
async fn http10_closes() {
    let (addr, _h) = spawn_server(hello, false).await;
    let out = exchange(addr, b"GET / HTTP/1.0\r\n\r\n").await;
    let s = String::from_utf8_lossy(&out);
    assert!(
        s.starts_with("HTTP/1.1 200") || s.starts_with("HTTP/1.0 200"),
        "{s:?}"
    );
    assert!(
        s.to_ascii_lowercase().contains("connection: close"),
        "{s:?}"
    );
}

#[tokio::test]
async fn connection_close() {
    let (addr, _h) = spawn_server(hello, false).await;
    let out = exchange(
        addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let s = String::from_utf8_lossy(&out);
    assert!(s.starts_with("HTTP/1.1 200 OK"), "{s:?}");
    assert!(
        s.to_ascii_lowercase().contains("connection: close"),
        "{s:?}"
    );
}

#[tokio::test]
async fn bad_request_rejected() {
    let (addr, _h) = spawn_server(hello, false).await;
    let out = exchange(addr, b"GET / HTTP/1.1\r\n\r\n").await; // missing Host
    let s = String::from_utf8_lossy(&out);
    assert!(s.contains("400") || s.contains("malformed"), "{s:?}");
}

#[tokio::test]
async fn expect_continue() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let (addr, _h) = spawn_server(echo, false).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n",
    )
    .await
    .unwrap();
    let mut out = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut out))
        .await
        .expect("timeout")
        .expect("read");
    let interim = String::from_utf8_lossy(&out[..n]);
    assert!(interim.contains("100 Continue"), "{interim:?}");
    s.write_all(b"ping").await.unwrap();
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut rest)).await;
    let s = String::from_utf8_lossy(&rest);
    assert!(s.contains("200 OK"), "{s:?}");
    assert!(s.contains("ping"), "{s:?}");
}

#[tokio::test]
async fn head_has_no_body() {
    let (addr, _h) = spawn_server(hello, false).await;
    let out = exchange(
        addr,
        b"HEAD / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let s = String::from_utf8_lossy(&out);
    assert!(s.starts_with("HTTP/1.1 200 OK"), "{s:?}");
    assert!(!s.contains("hello\n"), "{s:?}");
    assert!(
        s.to_ascii_lowercase().contains("content-length: 6"),
        "{s:?}"
    );
}

#[tokio::test]
async fn large_header_is_rejected_or_answered() {
    let (addr, _h) = spawn_server(hello, false).await;
    let mut req = b"GET / HTTP/1.1\r\nHost: t\r\n".to_vec();
    for i in 0..2000 {
        req.extend_from_slice(format!("X-H{i}: aaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n").as_bytes());
    }
    req.extend_from_slice(b"\r\n");
    let out = exchange(addr, &req).await;
    let s = String::from_utf8_lossy(&out);
    // Either a protocol status (431/400) or a 200 if the cap is high enough.
    assert!(
        s.contains("HTTP/1.1 431")
            || s.contains("HTTP/1.1 400")
            || s.contains("HTTP/1.1 200")
            || s.is_empty()
            || s.contains("malformed"),
        "{s:?}"
    );
}

#[tokio::test]
async fn too_large_body() {
    let (addr, _h) = spawn_server(
        |mut req: muro_http::Request| Response::new(200, std::mem::take(&mut req.body)),
        false,
    )
    .await;
    // Default max body is 8 MiB; 9_000_000 is over it.
    let req = "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 9000000\r\n\r\n";
    let out = exchange(addr, req.as_bytes()).await;
    let s = String::from_utf8_lossy(&out);
    assert!(
        s.contains("413") || s.contains("too") || s.contains("Content Too Large"),
        "{s:?}"
    );
}
