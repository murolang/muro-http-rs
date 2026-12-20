//! TLS ALPN: `h2` and `http/1.1`.
#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{h2_frame, hello, preface, simple_get_block, spawn_tls};
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

fn connector(cert: &rcgen::Certificate, alpn: &[&[u8]]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).expect("add root");
    #[allow(deprecated)]
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn tls_http11() {
    let (addr, ck, _h) = spawn_tls(hello).await;
    let connector = connector(&ck.cert, &[b"http/1.1"]);
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, stream).await.expect("handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), tls.read_to_end(&mut out)).await;
    let s = String::from_utf8_lossy(&out);
    assert!(s.starts_with("HTTP/1.1 200 OK"), "{s:?}");
    assert!(s.contains("hello\n"), "{s:?}");
}

#[tokio::test]
async fn tls_alpn_h2() {
    let (addr, ck, _h) = spawn_tls(hello).await;
    let connector = connector(&ck.cert, &[b"h2"]);
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, stream).await.expect("handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let mut req = preface();
    req.extend_from_slice(&h2_frame(1, 0x05, 1, &simple_get_block()));
    tls.write_all(&req).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut tmp = [0u8; 8192];
        loop {
            let n = tls.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
            // SETTINGS + HEADERS is enough
            if out.len() > 40 {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    assert!(out.len() >= 9, "no HTTP/2 frames: {} bytes", out.len());
    // First frame after handshake should be SETTINGS (type 4).
    assert_eq!(
        out[3],
        4,
        "first frame type {}, buf={:?}",
        out[3],
        &out[..out.len().min(32)]
    );
}
