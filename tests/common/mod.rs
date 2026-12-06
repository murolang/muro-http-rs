//! Shared test helpers.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::time::Duration;

use muro_http::{Config, Handler, Listener, Response, TlsConfig, serve_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

pub async fn spawn_server<H: Handler>(handler: H, http2: bool) -> (SocketAddr, JoinHandle<()>) {
    let cfg = Config {
        port: 0,
        http2,
        idle_ms: 2_000,
        ..Config::default()
    };
    let listener = Listener::bind(&cfg).await.expect("bind");
    let addr = listener.local_addr();
    let handle = tokio::spawn(async move {
        let _ = serve_with(listener, cfg, handler).await;
    });
    tokio::task::yield_now().await;
    (addr, handle)
}

pub async fn spawn_server_cfg<H: Handler>(handler: H, cfg: Config) -> (SocketAddr, JoinHandle<()>) {
    let listener = Listener::bind(&cfg).await.expect("bind");
    let addr = listener.local_addr();
    let handle = tokio::spawn(async move {
        let _ = serve_with(listener, cfg, handler).await;
    });
    tokio::task::yield_now().await;
    (addr, handle)
}

pub async fn spawn_tls<H: Handler>(
    handler: H,
) -> (SocketAddr, rcgen::CertifiedKey, JoinHandle<()>) {
    let ck = rcgen::generate_simple_self_signed(["localhost".into()]).expect("cert");
    let cert_der = ck.cert.der().clone();
    let key_der = ck.key_pair.serialize_der();
    let tls = muro_http::ServerTls::from_der(
        vec![cert_der],
        rustls_pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
    )
    .expect("tls");
    let cfg = Config {
        port: 0,
        http2: true,
        idle_ms: 2_000,
        tls: Some(TlsConfig { inner: tls }),
        ..Config::default()
    };
    let listener = Listener::bind(&cfg).await.expect("bind");
    let addr = listener.local_addr();
    let handle = tokio::spawn(async move {
        let _ = serve_with(listener, cfg, handler).await;
    });
    tokio::task::yield_now().await;
    (addr, ck, handle)
}

pub fn hello(_: muro_http::Request) -> Response {
    Response::text(200, "hello\n")
}

pub fn echo(mut req: muro_http::Request) -> Response {
    Response::new(200, std::mem::take(&mut req.body))
        .with_header("content-type", "application/octet-stream")
}

pub async fn exchange(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(req).await.expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    out
}

pub async fn exchange_keep(addr: SocketAddr, req: &[u8], n: usize) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(req).await.expect("write");
    let mut out = vec![0u8; n.max(4096)];
    let mut got = 0;
    while got < n {
        let r = tokio::time::timeout(Duration::from_secs(2), s.read(&mut out[got..])).await;
        match r {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(k)) => got += k,
            Ok(Err(_)) => break,
        }
    }
    out.truncate(got);
    out
}

pub fn preface() -> Vec<u8> {
    let mut v = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    v.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    v
}

pub fn h2_frame(ty: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut v = Vec::with_capacity(9 + payload.len());
    v.push(((len >> 16) & 0xff) as u8);
    v.push(((len >> 8) & 0xff) as u8);
    v.push((len & 0xff) as u8);
    v.push(ty);
    v.push(flags);
    v.extend_from_slice(&sid.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

pub fn simple_get_block() -> Vec<u8> {
    let mut b = vec![0x82, 0x86, 0x84];
    b.push(0x01);
    b.push(0x09);
    b.extend_from_slice(b"localhost");
    b
}
