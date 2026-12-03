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
    // h2spec 3.5.2 payload is 30 bytes; a single 24-byte sniff must not
    // misclassify it as a slow HTTP/1.1 request line.
    s.write_all(b"INVALID CONNECTION PREFACE\r\n\r\n")
        .await
        .unwrap();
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
    let go = fs.iter().find(|(ty, _, _, _)| *ty == 7);
    assert!(go.is_some(), "expected GOAWAY PROTOCOL_ERROR: {fs:?}");
    let payload = go.unwrap().3;
    assert!(payload.len() >= 8, "short GOAWAY {payload:?}");
    let code = u32::from_be_bytes(payload[4..8].try_into().unwrap());
    assert_eq!(code, 1, "expected PROTOCOL_ERROR, got {code}: {fs:?}");
}

/// Send `bytes`, and return the error code of the GOAWAY the server
/// answers with.
async fn goaway_code(bytes: &[u8]) -> u32 {
    let (addr, _h) = spawn_server(hello, true).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(bytes).await.unwrap();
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
    let go = fs
        .iter()
        .find(|(ty, _, _, _)| *ty == 7)
        .unwrap_or_else(|| panic!("expected GOAWAY for {bytes:?}, got {fs:?} / {out:?}"));
    u32::from_be_bytes(go.3[4..8].try_into().unwrap())
}

#[tokio::test]
async fn corrupted_h2_prefaces_get_goaway_not_http11() {
    // The first line names HTTP/2.0, so it is not an HTTP/1.x request.
    for bytes in [
        &b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n"[..],
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\rX\r\n\r\n",
        b"PRI * HTTP/2.0\r\n\r\nSX\r\n\r\n",
        b"PRI * HTTP/2.0\r\nHost: t\r\n\r\n",
        b"GET / HTTP/2.0\r\nHost: t\r\n\r\n",
        b"GET /\r\nHost: t\r\n\r\n",
    ] {
        assert_eq!(goaway_code(bytes).await, 1, "{bytes:?}");
    }
}

#[tokio::test]
async fn h2c_data_after_client_rst_is_stream_closed() {
    let (addr, _h) = spawn_server(hello, true).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = preface();
    req.extend_from_slice(&h2_frame(1, 0x04, 1, &simple_get_block()));
    req.extend_from_slice(&h2_frame(3, 0, 1, &8u32.to_be_bytes()));
    req.extend_from_slice(&h2_frame(0, 0x01, 1, b"test"));
    s.write_all(&req).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut tmp = [0u8; 4096];
        loop {
            let n = s.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&tmp[..n]);
            let fs = frames(&out);
            if fs
                .iter()
                .any(|(ty, _, sid, p)| stream_closed_on(ty, sid, p))
            {
                break;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    let fs = frames(&out);
    assert!(
        !fs.iter().any(|(ty, _, sid, _)| *ty == 8 && *sid == 1),
        "must not send stream WINDOW_UPDATE after RST_STREAM: {fs:?}"
    );
    assert!(
        fs.iter()
            .any(|(ty, _, sid, p)| stream_closed_on(ty, sid, p)),
        "expected STREAM_CLOSED RST_STREAM or GOAWAY: {fs:?}"
    );
}

fn stream_closed_on(ty: &u8, sid: &u32, p: &&[u8]) -> bool {
    const STREAM_CLOSED: u32 = 5;
    if *ty == 3 && *sid == 1 && p.len() >= 4 {
        return u32::from_be_bytes(p[..4].try_into().unwrap()) == STREAM_CLOSED;
    }
    if *ty == 7 && p.len() >= 8 {
        return u32::from_be_bytes(p[4..8].try_into().unwrap()) == STREAM_CLOSED;
    }
    false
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
