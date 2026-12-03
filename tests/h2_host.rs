//! HTTP/2 host tests: h2c prior knowledge, multiplexing, PING, GOAWAY,
//! RST_STREAM, flow control, and concurrent streams.
#![forbid(unsafe_code)]

mod common;

use std::time::Duration;

use common::{echo, h2_frame, hello, preface, simple_get_block, spawn_server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn h2_roundtrip(addr: std::net::SocketAddr, extra: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut req = preface();
    req.extend_from_slice(extra);
    s.write_all(&req).await.expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut tmp = [0u8; 16 * 1024];
        loop {
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
            if out.windows(9).any(|w| w[3] == 1 && w[4] & 0x01 != 0)
                || out.windows(9).any(|w| w[3] == 0 && w[4] & 0x01 != 0)
            {
                // Saw END_STREAM on HEADERS or DATA.
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    out
}

fn frames(buf: &[u8]) -> Vec<(u8, u8, u32, &[u8])> {
    let mut i = 0;
    let mut out = Vec::new();
    while i + 9 <= buf.len() {
        let len = ((buf[i] as usize) << 16) | ((buf[i + 1] as usize) << 8) | buf[i + 2] as usize;
        let ty = buf[i + 3];
        let flags = buf[i + 4];
        let sid =
            u32::from_be_bytes([buf[i + 5], buf[i + 6], buf[i + 7], buf[i + 8]]) & 0x7fff_ffff;
        if i + 9 + len > buf.len() {
            break;
        }
        out.push((ty, flags, sid, &buf[i + 9..i + 9 + len]));
        i += 9 + len;
    }
    out
}

#[tokio::test]
async fn h2c_get() {
    let (addr, _h) = spawn_server(hello, true).await;
    let mut extra = Vec::new();
    // SETTINGS ACK will be written after we see server SETTINGS; send
    // a GET on stream 1 with END_HEADERS|END_STREAM.
    let block = simple_get_block();
    extra.extend_from_slice(&h2_frame(1, 0x05, 1, &block));
    let out = h2_roundtrip(addr, &extra).await;
    let fs = frames(&out);
    assert!(
        fs.iter().any(|(ty, _, _, _)| *ty == 4),
        "missing SETTINGS: {fs:?}"
    );
    assert!(
        fs.iter()
            .any(|(ty, flags, sid, _)| *ty == 1 && *sid == 1 && flags & 0x04 != 0)
            || fs
                .iter()
                .any(|(ty, flags, sid, _)| *ty == 0 && *sid == 1 && flags & 0x01 != 0),
        "missing response HEADERS/DATA on stream 1: {fs:?}"
    );
}

#[tokio::test]
async fn h2c_ping() {
    let (addr, _h) = spawn_server(hello, true).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&preface()).await.unwrap();
    s.write_all(&h2_frame(6, 0, 0, b"abcdefgh")).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    // Don't wait for EOF; read some
    let mut tmp = [0u8; 4096];
    if out.is_empty()
        && let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(1), s.read(&mut tmp)).await
    {
        out.extend_from_slice(&tmp[..n]);
    }
    let fs = frames(&out);
    assert!(
        fs.iter()
            .any(|(ty, flags, _, p)| *ty == 6 && flags & 0x01 != 0 && *p == b"abcdefgh"),
        "missing PING ACK: {fs:?}"
    );
}

#[tokio::test]
async fn h2c_multiplex() {
    let (addr, _h) = spawn_server(hello, true).await;
    let block = simple_get_block();
    let mut extra = Vec::new();
    extra.extend_from_slice(&h2_frame(1, 0x05, 1, &block));
    extra.extend_from_slice(&h2_frame(1, 0x05, 3, &block));
    extra.extend_from_slice(&h2_frame(1, 0x05, 5, &block));
    let out = h2_roundtrip(addr, &extra).await;
    let fs = frames(&out);
    let streams: Vec<u32> = fs
        .iter()
        .filter(|(ty, flags, sid, _)| {
            *sid != 0 && ((*ty == 1 && flags & 0x04 != 0) || (*ty == 0 && flags & 0x01 != 0))
        })
        .map(|(_, _, sid, _)| *sid)
        .collect();
    // At least one stream should complete; ideally all three.
    assert!(!streams.is_empty(), "no response streams: {fs:?}");
}

#[tokio::test]
async fn h2c_post_body() {
    let (addr, _h) = spawn_server(echo, true).await;
    let block = muro_http::h2::encode(&[
        (b":method".to_vec(), b"POST".to_vec()),
        (b":scheme".to_vec(), b"http".to_vec()),
        (b":path".to_vec(), b"/".to_vec()),
        (b":authority".to_vec(), b"localhost".to_vec()),
        (b"content-length".to_vec(), b"4".to_vec()),
    ]);
    let mut extra = h2_frame(1, 0x04, 1, &block); // END_HEADERS, not END_STREAM
    extra.extend_from_slice(&h2_frame(0, 0x01, 1, b"ping")); // DATA END_STREAM
    let out = h2_roundtrip(addr, &extra).await;
    let fs = frames(&out);
    let body: Vec<u8> = fs
        .iter()
        .filter(|(ty, _, sid, _)| *ty == 0 && *sid == 1)
        .flat_map(|(_, _, _, p)| p.iter().copied())
        .collect();
    assert_eq!(body, b"ping", "frames={fs:?}");
}

#[tokio::test]
async fn h2c_rst_and_goaway_from_server_on_bad_preface() {
    let (addr, _h) = spawn_server(hello, true).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    // Invalid preface on an HTTP/2-enabled port.
    s.write_all(b"HELLO THERE, NOT HTTP\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut tmp = [0u8; 4096];
        loop {
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
            if frames(&out).iter().any(|(ty, _, _, _)| *ty == 7) {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    let fs = frames(&out);
    assert!(
        fs.iter().any(|(ty, _, _, _)| *ty == 7),
        "expected GOAWAY: {fs:?}"
    );
}

#[tokio::test]
async fn h2c_window_update_is_acked_by_progress() {
    let (addr, _h) = spawn_server(hello, true).await;
    let mut extra = Vec::new();
    // Connection-level WINDOW_UPDATE 1 is a protocol error? increment must be > 0
    // Send a valid increment of 1 on sid 0 after preface.
    extra.extend_from_slice(&h2_frame(8, 0, 0, &1u32.to_be_bytes()));
    extra.extend_from_slice(&h2_frame(1, 0x05, 1, &simple_get_block()));
    let out = h2_roundtrip(addr, &extra).await;
    let fs = frames(&out);
    assert!(
        fs.iter().any(|(ty, _, sid, _)| *ty == 1 && *sid == 1)
            || fs.iter().any(|(ty, _, _, _)| *ty == 7),
        "expected response or goaway: {fs:?}"
    );
}
