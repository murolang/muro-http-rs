//! RFC 6455 WebSocket: opening handshake, framing, fragmentation,
//! control frames, close handshake, UTF-8 validation, limits, and wss.
#![forbid(unsafe_code)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use muro_http::ws::frame::{self, OpCode, Role};
use muro_http::ws::{Echo, Message, Upgraded, WebSocket, WsConfig, WsHandler};
use muro_http::{Config, Listener, Request, Response, TlsConfig, serve_ws_with};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

fn test_cfg() -> Config {
    Config {
        port: 0,
        idle_ms: 2_000,
        ..Config::default()
    }
}

async fn spawn_ws<W: WsHandler>(ws: W) -> SocketAddr {
    let cfg = test_cfg();
    let listener = Listener::bind(&cfg).await.expect("bind");
    let addr = listener.local_addr();
    tokio::spawn(async move {
        let _ = serve_ws_with(listener, cfg, common::hello, ws).await;
    });
    tokio::task::yield_now().await;
    addr
}

fn upgrade_request(extra: &str) -> String {
    format!(
        "GET /chat HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
    )
}

/// Read a response head; return it and any bytes after it.
async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..i + 4]).into_owned();
            return (head, buf[i + 4..].to_vec());
        }
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp))
            .await
            .expect("head timeout")
            .expect("read");
        if n == 0 {
            return (String::from_utf8_lossy(&buf).into_owned(), Vec::new());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn connect(addr: SocketAddr, extra: &str) -> (TcpStream, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(upgrade_request(extra).as_bytes())
        .await
        .expect("write");
    let (head, rest) = read_head(&mut s).await;
    (s, head, rest)
}

async fn client(addr: SocketAddr) -> WebSocket<TcpStream> {
    let (s, head, rest) = connect(addr, "").await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
    WebSocket::from_raw(s, Role::Client, WsConfig::default(), rest)
}

fn masked(fin: bool, op: OpCode, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    frame::encode(&mut v, fin, op, payload, Some(MASK));
    v
}

/// Frames the server sent, until EOF (or timeout).
async fn server_frames(s: &mut TcpStream, seed: Vec<u8>) -> (Vec<(bool, OpCode, Vec<u8>)>, bool) {
    let mut buf = seed;
    let eof = tokio::time::timeout(Duration::from_secs(3), async {
        let mut tmp = [0u8; 65536];
        loop {
            match s.read(&mut tmp).await {
                Ok(0) | Err(_) => return true,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    })
    .await
    .unwrap_or(false);
    let mut out = Vec::new();
    let mut at = 0;
    while let Ok(Some(h)) = frame::parse_header(&buf[at..], Role::Client, u64::MAX >> 1) {
        let start = at + h.header_len;
        let end = start + h.payload_len as usize;
        if end > buf.len() {
            break;
        }
        out.push((h.fin, h.opcode, buf[start..end].to_vec()));
        at = end;
    }
    (out, eof)
}

/// Send `bytes` after the handshake and expect a Close with `code`,
/// then the server closing the TCP connection.
async fn expect_close(bytes: &[u8], code: u16) {
    let addr = spawn_ws(Echo).await;
    let (mut s, head, rest) = connect(addr, "").await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
    s.write_all(bytes).await.expect("write");
    let (frames, eof) = server_frames(&mut s, rest).await;
    let close = frames
        .iter()
        .find(|f| f.1 == OpCode::Close)
        .unwrap_or_else(|| panic!("no close frame in {frames:?}"));
    assert!(close.2.len() >= 2, "close without code: {close:?}");
    assert_eq!(
        u16::from_be_bytes([close.2[0], close.2[1]]),
        code,
        "{frames:?}"
    );
    assert!(eof, "server did not close the TCP connection");
}

// ---------------------------------------------------------------- handshake

#[tokio::test]
async fn handshake_rfc6455_example() {
    let addr = spawn_ws(Echo).await;
    let (_s, head, _) = connect(addr, "").await;
    let lower = head.to_ascii_lowercase();
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{head:?}"
    );
    assert!(
        head.contains(&format!("Sec-WebSocket-Accept: {ACCEPT}\r\n")),
        "{head:?}"
    );
    assert!(lower.contains("upgrade: websocket\r\n"), "{head:?}");
    assert!(lower.contains("connection: upgrade\r\n"), "{head:?}");
    assert!(
        !lower.contains("content-length"),
        "1xx must not carry Content-Length: {head:?}"
    );
    assert!(!lower.contains("sec-websocket-protocol"), "{head:?}");
}

#[tokio::test]
async fn handshake_token_lists_and_case() {
    let addr = spawn_ws(Echo).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET / HTTP/1.1\r\nHost: t\r\nupgrade: WebSocket\r\nconnection: keep-alive, Upgrade\r\nsec-websocket-key: {KEY}\r\nsec-websocket-version: 13\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let (head, _) = read_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
}

async fn refused(req: &str) -> String {
    let addr = spawn_ws(Echo).await;
    common::exchange(addr, req.as_bytes())
        .await
        .into_iter()
        .map(char::from)
        .collect()
}

#[tokio::test]
async fn handshake_rejects_bad_version_with_426() {
    let r = refused(&format!(
        "GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 8\r\n\r\n"
    ))
    .await;
    assert!(r.starts_with("HTTP/1.1 426 "), "{r:?}");
    assert!(
        r.to_ascii_lowercase()
            .contains("sec-websocket-version: 13\r\n"),
        "{r:?}"
    );
}

#[tokio::test]
async fn handshake_rejects_missing_or_bad_key() {
    for key in [
        "",
        "Sec-WebSocket-Key: abc\r\n",
        "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
    ] {
        let r = refused(&format!(
            "GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{key}Sec-WebSocket-Version: 13\r\n\r\n"
        ))
        .await;
        assert!(r.starts_with("HTTP/1.1 400 "), "{key:?}: {r:?}");
    }
    // Two keys.
    let r = refused(&upgrade_request(&format!("Sec-WebSocket-Key: {KEY}\r\n"))).await;
    assert!(r.starts_with("HTTP/1.1 400 "), "{r:?}");
}

#[tokio::test]
async fn handshake_rejects_non_get_http10_and_missing_connection() {
    let r = refused(&format!(
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ))
    .await;
    assert!(r.starts_with("HTTP/1.1 400 "), "{r:?}");
    let r = refused(&format!(
        "GET / HTTP/1.0\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ))
    .await;
    assert!(r.starts_with("HTTP/1.1 400 "), "{r:?}");
    let r = refused(&format!(
        "GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    ))
    .await;
    assert!(r.starts_with("HTTP/1.1 400 "), "{r:?}");
}

#[tokio::test]
async fn plain_requests_still_reach_the_http_handler() {
    let addr = spawn_ws(Echo).await;
    let out = common::exchange(
        addr,
        b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    let s = String::from_utf8_lossy(&out);
    assert!(
        s.starts_with("HTTP/1.1 200 OK") && s.ends_with("hello\n"),
        "{s:?}"
    );
}

#[tokio::test]
async fn servers_without_websocket_ignore_upgrade() {
    let (addr, _h) = common::spawn_server(common::hello, false).await;
    let out = common::exchange(addr, upgrade_request("Connection: close\r\n").as_bytes()).await;
    let s = String::from_utf8_lossy(&out);
    assert!(s.starts_with("HTTP/1.1 200 OK"), "{s:?}");
}

#[derive(Clone)]
struct Picky;

impl WsHandler for Picky {
    fn accept(&self, req: &Request) -> Result<Option<String>, Response> {
        if req.path == "/forbidden" {
            return Err(Response::text(403, "no\n"));
        }
        let offered = muro_http::ws::handshake::offered_protocols(req);
        Ok(offered.into_iter().find(|p| p == "chat.v2"))
    }

    async fn serve(&self, req: Request, mut ws: WebSocket<Upgraded>) {
        let _ = ws.send(&Message::Text(format!("hi {}", req.path))).await;
        let _ = ws.close(1001, "going away").await;
    }
}

#[tokio::test]
async fn subprotocol_selection_and_refusal() {
    let addr = spawn_ws(Picky).await;
    let (_s, head, _) = connect(addr, "Sec-WebSocket-Protocol: chat.v1, chat.v2\r\n").await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
    assert!(
        head.contains("Sec-WebSocket-Protocol: chat.v2\r\n"),
        "{head:?}"
    );

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        upgrade_request("")
            .replace("/chat", "/forbidden")
            .as_bytes(),
    )
    .await
    .unwrap();
    let (head, _) = read_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 403 "), "{head:?}");
}

#[tokio::test]
async fn server_initiated_close() {
    let addr = spawn_ws(Picky).await;
    let mut ws = client(addr).await;
    assert_eq!(
        ws.recv().await.unwrap(),
        Some(Message::Text("hi /chat".into()))
    );
    assert_eq!(ws.recv().await.unwrap(), None);
    let close = ws.peer_close().expect("peer close");
    assert_eq!(close.code, Some(1001));
    assert_eq!(close.reason, "going away");
}

// ---------------------------------------------------------------- data

#[tokio::test]
async fn echo_text_and_binary_of_every_length_class() {
    let addr = spawn_ws(Echo).await;
    let mut ws = client(addr).await;
    for n in [0usize, 1, 125, 126, 127, 65535, 65536, 1 << 20] {
        let text = "x".repeat(n);
        ws.send(&Message::Text(text.clone())).await.unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            Some(Message::Text(text)),
            "text {n}"
        );
        let bin: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        ws.send(&Message::Binary(bin.clone())).await.unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            Some(Message::Binary(bin)),
            "binary {n}"
        );
    }
    ws.close(1000, "done").await.unwrap();
    assert_eq!(ws.peer_close().and_then(|c| c.code), Some(1000));
}

#[tokio::test]
async fn fragmented_message_with_interleaved_ping() {
    let addr = spawn_ws(Echo).await;
    let mut ws = client(addr).await;
    ws.send_frame(false, OpCode::Text, "Hel".as_bytes())
        .await
        .unwrap();
    ws.send_frame(true, OpCode::Ping, b"mid").await.unwrap();
    ws.send_frame(false, OpCode::Continuation, "lo, ".as_bytes())
        .await
        .unwrap();
    // A multi-byte character split across two fragments.
    let snow = "☃".as_bytes();
    ws.send_frame(false, OpCode::Continuation, &snow[..1])
        .await
        .unwrap();
    ws.send_frame(true, OpCode::Continuation, &snow[1..])
        .await
        .unwrap();
    assert_eq!(
        ws.recv().await.unwrap(),
        Some(Message::Text("Hello, ☃".into()))
    );
}

#[tokio::test]
async fn ping_gets_pong_with_same_payload_and_pong_is_ignored() {
    let addr = spawn_ws(Echo).await;
    let (mut s, _, rest) = connect(addr, "").await;
    let mut out = masked(true, OpCode::Pong, b"unsolicited");
    out.extend(masked(true, OpCode::Ping, b"abc"));
    out.extend(masked(true, OpCode::Ping, &[7u8; 125]));
    out.extend(masked(true, OpCode::Ping, b""));
    out.extend(masked(true, OpCode::Close, &1000u16.to_be_bytes()));
    s.write_all(&out).await.unwrap();
    let (frames, eof) = server_frames(&mut s, rest).await;
    let kinds: Vec<_> = frames.iter().map(|f| (f.1, f.2.clone())).collect();
    assert_eq!(
        kinds,
        vec![
            (OpCode::Pong, b"abc".to_vec()),
            (OpCode::Pong, vec![7u8; 125]),
            (OpCode::Pong, Vec::new()),
            (OpCode::Close, 1000u16.to_be_bytes().to_vec()),
        ]
    );
    assert!(eof);
}

#[tokio::test]
async fn frames_sent_with_the_handshake_are_not_lost() {
    let addr = spawn_ws(Echo).await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut out = upgrade_request("").into_bytes();
    out.extend(masked(true, OpCode::Text, b"early"));
    out.extend(masked(true, OpCode::Close, &1000u16.to_be_bytes()));
    s.write_all(&out).await.unwrap();
    let (head, rest) = read_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
    let (frames, _) = server_frames(&mut s, rest).await;
    assert_eq!(frames[0], (true, OpCode::Text, b"early".to_vec()));
    assert_eq!(frames[1].1, OpCode::Close);
}

#[tokio::test]
async fn close_handshake_echoes_code_or_empty() {
    let addr = spawn_ws(Echo).await;
    let (mut s, _, rest) = connect(addr, "").await;
    let mut body = 4000u16.to_be_bytes().to_vec();
    body.extend_from_slice("bye ✓".as_bytes());
    s.write_all(&masked(true, OpCode::Close, &body))
        .await
        .unwrap();
    // Data after Close is ignored.
    let _ = s.write_all(&masked(true, OpCode::Text, b"late")).await;
    let (frames, eof) = server_frames(&mut s, rest).await;
    assert_eq!(
        frames,
        vec![(true, OpCode::Close, 4000u16.to_be_bytes().to_vec())]
    );
    assert!(eof);

    let (mut s, _, rest) = connect(addr, "").await;
    s.write_all(&masked(true, OpCode::Close, b""))
        .await
        .unwrap();
    let (frames, eof) = server_frames(&mut s, rest).await;
    assert_eq!(frames, vec![(true, OpCode::Close, Vec::new())]);
    assert!(eof);
}

// ---------------------------------------------------------------- violations

#[tokio::test]
async fn unmasked_client_frame_is_1002() {
    let mut v = Vec::new();
    frame::encode(&mut v, true, OpCode::Text, b"hi", None);
    expect_close(&v, 1002).await;
}

#[tokio::test]
async fn reserved_bits_and_opcodes_are_1002() {
    let mut v = masked(true, OpCode::Text, b"hi");
    v[0] |= 0x40; // RSV1 without permessage-deflate
    expect_close(&v, 1002).await;
    for op in [0x3u8, 0x7, 0xB, 0xF] {
        let mut v = masked(true, OpCode::Binary, b"");
        v[0] = 0x80 | op;
        expect_close(&v, 1002).await;
    }
}

#[tokio::test]
async fn bad_control_frames_are_1002() {
    expect_close(&masked(false, OpCode::Ping, b"x"), 1002).await;
    // 126-byte ping, encoded with a 16-bit length.
    let mut v = vec![0x89, 0x80 | 126, 0, 126];
    v.extend_from_slice(&MASK);
    v.extend_from_slice(&[0u8; 126]);
    expect_close(&v, 1002).await;
    expect_close(&masked(true, OpCode::Close, &[3]), 1002).await;
    for code in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000] {
        expect_close(&masked(true, OpCode::Close, &code.to_be_bytes()), 1002).await;
    }
}

#[tokio::test]
async fn bad_fragment_sequences_are_1002() {
    expect_close(&masked(true, OpCode::Continuation, b"x"), 1002).await;
    let mut v = masked(false, OpCode::Text, b"a");
    v.extend(masked(true, OpCode::Text, b"b"));
    expect_close(&v, 1002).await;
    let mut v = masked(false, OpCode::Binary, b"a");
    v.extend(masked(true, OpCode::Binary, b"b"));
    expect_close(&v, 1002).await;
}

#[tokio::test]
async fn invalid_utf8_is_1007() {
    expect_close(&masked(true, OpCode::Text, &[0xce, 0xba, 0xff]), 1007).await;
    // Overlong encoding and a surrogate.
    expect_close(&masked(true, OpCode::Text, &[0xc0, 0xaf]), 1007).await;
    expect_close(&masked(true, OpCode::Text, &[0xed, 0xa0, 0x80]), 1007).await;
    // Truncated at the end of the final fragment.
    let mut v = masked(false, OpCode::Text, b"ok");
    v.extend(masked(true, OpCode::Continuation, &[0xe2, 0x98]));
    expect_close(&v, 1007).await;
    // Close reason that is not UTF-8.
    expect_close(&masked(true, OpCode::Close, &[0x03, 0xe8, 0xff]), 1007).await;
}

#[tokio::test]
async fn invalid_utf8_fails_fast_before_the_message_ends() {
    let addr = spawn_ws(Echo).await;
    let (mut s, _, rest) = connect(addr, "").await;
    // First fragment is already invalid; the message never finishes.
    s.write_all(&masked(false, OpCode::Text, &[b'a', 0xff]))
        .await
        .unwrap();
    let (frames, eof) = server_frames(&mut s, rest).await;
    assert_eq!(
        frames.last().map(|f| f.1),
        Some(OpCode::Close),
        "{frames:?}"
    );
    assert_eq!(&frames.last().unwrap().2[..2], &1007u16.to_be_bytes());
    assert!(eof);

    // Partly delivered frame: header + first bytes, invalid inside.
    let (mut s, _, rest) = connect(addr, "").await;
    let whole = masked(
        true,
        OpCode::Text,
        &[b'a', b'b', 0xf8, b'c', b'd', b'e', b'f', b'g'],
    );
    s.write_all(&whole[..whole.len() - 4]).await.unwrap();
    let (frames, _) = server_frames(&mut s, rest).await;
    assert_eq!(
        frames.last().map(|f| f.1),
        Some(OpCode::Close),
        "{frames:?}"
    );
}

#[derive(Clone)]
struct Small;

impl WsHandler for Small {
    fn config(&self) -> WsConfig {
        WsConfig {
            max_frame: 1024,
            max_message: 2048,
            ..WsConfig::default()
        }
    }

    async fn serve(&self, req: Request, ws: WebSocket<Upgraded>) {
        Echo.serve(req, ws).await;
    }
}

#[tokio::test]
async fn oversized_frames_and_messages_are_1009() {
    for bytes in [masked(true, OpCode::Binary, &[0u8; 1025]), {
        let mut v = masked(false, OpCode::Binary, &[0u8; 1024]);
        v.extend(masked(false, OpCode::Continuation, &[0u8; 1024]));
        v.extend(masked(true, OpCode::Continuation, &[0u8; 1]));
        v
    }] {
        let addr = spawn_ws(Small).await;
        let (mut s, _, rest) = connect(addr, "").await;
        s.write_all(&bytes).await.unwrap();
        let (frames, eof) = server_frames(&mut s, rest).await;
        let close = frames.iter().find(|f| f.1 == OpCode::Close).expect("close");
        assert_eq!(&close.2[..2], &1009u16.to_be_bytes());
        assert!(eof);
    }
}

// ---------------------------------------------------------------- TLS

fn connector(cert: &rcgen::Certificate) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).expect("add root");
    #[allow(deprecated)]
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn wss_roundtrip<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) {
    s.write_all(upgrade_request("").as_bytes()).await.unwrap();
    let (head, rest) = read_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
    let mut ws = WebSocket::from_raw(s, Role::Client, WsConfig::default(), rest);
    ws.send(&Message::Text("over tls".into())).await.unwrap();
    assert_eq!(
        ws.recv().await.unwrap(),
        Some(Message::Text("over tls".into()))
    );
    ws.close(1000, "").await.unwrap();
}

#[tokio::test]
async fn wss_over_tls_alpn_http11() {
    let ck = rcgen::generate_simple_self_signed(["localhost".into()]).expect("cert");
    let tls = muro_http::ServerTls::from_der(
        vec![ck.cert.der().clone()],
        rustls_pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into()),
    )
    .expect("tls");
    let cfg = Config {
        tls: Some(TlsConfig { inner: tls }),
        ..test_cfg()
    };
    let listener = Listener::bind(&cfg).await.unwrap();
    let addr = listener.local_addr();
    tokio::spawn(async move {
        let _ = serve_ws_with(listener, cfg, common::hello, Echo).await;
    });
    let stream = TcpStream::connect(addr).await.unwrap();
    let tls = connector(&ck.cert)
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .expect("handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    wss_roundtrip(tls).await;
}

#[tokio::test]
async fn many_concurrent_connections() {
    let addr = spawn_ws(Echo).await;
    let mut tasks = Vec::new();
    for i in 0..32 {
        tasks.push(tokio::spawn(async move {
            let mut ws = client(addr).await;
            for j in 0..20 {
                let m = Message::Text(format!("{i}:{j}"));
                ws.send(&m).await.unwrap();
                assert_eq!(ws.recv().await.unwrap(), Some(m));
            }
            ws.close(1000, "").await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
}

// ---------------------------------------------------------------- idle timeout

#[derive(Clone)]
struct Idle(tokio::sync::mpsc::UnboundedSender<std::io::ErrorKind>);

impl WsHandler for Idle {
    fn config(&self) -> WsConfig {
        WsConfig {
            idle_timeout: Some(Duration::from_millis(300)),
            ..WsConfig::default()
        }
    }

    async fn serve(&self, _req: Request, mut ws: WebSocket<Upgraded>) {
        if let Err(e) = ws.recv().await {
            let _ = self.0.send(e.kind());
        }
    }
}

#[tokio::test]
async fn idle_upgraded_connection_times_out_cleanly() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let addr = spawn_ws(Idle(tx)).await;
    let (mut s, _, rest) = connect(addr, "").await;
    let started = std::time::Instant::now();
    // Send nothing: the server closes with 1001 and drops the connection.
    let (frames, eof) = server_frames(&mut s, rest).await;
    assert!(started.elapsed() < Duration::from_secs(2));
    let close = frames.iter().find(|f| f.1 == OpCode::Close).expect("close");
    assert_eq!(&close.2[..2], &1001u16.to_be_bytes());
    assert!(eof);
    assert_eq!(rx.recv().await, Some(std::io::ErrorKind::TimedOut));
}

#[tokio::test]
async fn traffic_resets_the_idle_timer() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let addr = spawn_ws(Idle(tx)).await;
    let (mut s, _, _) = connect(addr, "").await;
    // Pings every 150 ms keep a 300 ms idle timeout from firing.
    for _ in 0..6 {
        s.write_all(&masked(true, OpCode::Ping, b"k"))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(rx.try_recv().is_err(), "timed out despite traffic");
    let (frames, eof) = server_frames(&mut s, Vec::new()).await;
    assert!(frames.iter().any(|f| f.1 == OpCode::Close));
    assert!(eof);
}

// ---------------------------------------------------------------- server-initiated close

#[derive(Clone)]
struct Closer(tokio::sync::mpsc::UnboundedSender<Result<(), std::io::ErrorKind>>);

impl WsHandler for Closer {
    async fn serve(&self, _req: Request, mut ws: WebSocket<Upgraded>) {
        let r = ws.close(1000, "bye").await.map_err(|e| e.kind());
        let _ = self.0.send(r);
    }
}

/// Read frames until the server's Close arrives.
async fn read_until_close(s: &mut TcpStream, mut buf: Vec<u8>) -> Vec<(bool, OpCode, Vec<u8>)> {
    let mut tmp = [0u8; 4096];
    loop {
        let mut out = Vec::new();
        let mut at = 0;
        while let Ok(Some(h)) = frame::parse_header(&buf[at..], Role::Client, 1 << 20) {
            let start = at + h.header_len;
            let end = start + h.payload_len as usize;
            if end > buf.len() {
                break;
            }
            out.push((h.fin, h.opcode, buf[start..end].to_vec()));
            at = end;
        }
        if out.iter().any(|f| f.1 == OpCode::Close) {
            return out;
        }
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp))
            .await
            .expect("timeout waiting for Close")
            .expect("read");
        assert!(n > 0, "EOF before Close");
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[tokio::test]
async fn ping_after_local_close_is_still_answered() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let addr = spawn_ws(Closer(tx)).await;
    let (mut s, _, rest) = connect(addr, "").await;
    let first = read_until_close(&mut s, rest).await;
    assert_eq!(first.last().unwrap().1, OpCode::Close);
    // The peer has not answered the Close yet: Ping first, then Close.
    s.write_all(&masked(true, OpCode::Ping, b"still there"))
        .await
        .unwrap();
    s.write_all(&masked(true, OpCode::Close, &1000u16.to_be_bytes()))
        .await
        .unwrap();
    let (frames, eof) = server_frames(&mut s, Vec::new()).await;
    assert_eq!(frames, vec![(true, OpCode::Pong, b"still there".to_vec())]);
    assert!(eof);
    assert_eq!(rx.recv().await, Some(Ok(())));
}

#[tokio::test]
async fn ping_after_peer_close_is_not_answered() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let addr = spawn_ws(Closer(tx)).await;
    let (mut s, _, rest) = connect(addr, "").await;
    read_until_close(&mut s, rest).await;
    // Close then Ping in one write: the Ping follows a received Close.
    let mut out = masked(true, OpCode::Close, &1000u16.to_be_bytes());
    out.extend(masked(true, OpCode::Ping, b"late"));
    s.write_all(&out).await.unwrap();
    let (frames, eof) = server_frames(&mut s, Vec::new()).await;
    assert!(frames.is_empty(), "{frames:?}");
    assert!(eof);
    assert_eq!(rx.recv().await, Some(Ok(())));
}

/// Server-initiated close; the client answers with `payload`. Returns
/// what `close()` returned and whether the server dropped the TCP stream.
async fn close_answered_with(payload: Vec<u8>) -> (Result<(), std::io::ErrorKind>, bool) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let addr = spawn_ws(Closer(tx)).await;
    let (mut s, _, rest) = connect(addr, "").await;
    read_until_close(&mut s, rest).await;
    s.write_all(&masked(true, OpCode::Close, &payload))
        .await
        .unwrap();
    let (_, eof) = server_frames(&mut s, Vec::new()).await;
    (rx.recv().await.expect("close result"), eof)
}

#[tokio::test]
async fn invalid_peer_close_during_local_close_is_rejected() {
    let mut bad_reason = 1000u16.to_be_bytes().to_vec();
    bad_reason.extend_from_slice(&[0xce, 0xff]);
    let mut cases: Vec<Vec<u8>> = vec![vec![0x03], bad_reason];
    for code in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000] {
        cases.push(code.to_be_bytes().to_vec());
    }
    for payload in cases {
        let (r, eof) = tokio::spawn(close_answered_with(payload.clone()))
            .await
            .unwrap();
        assert!(eof, "{payload:?}");
        assert_eq!(r, Err(std::io::ErrorKind::InvalidData), "{payload:?}");
    }
    // A valid code with a UTF-8 reason is accepted.
    let mut ok = 1001u16.to_be_bytes().to_vec();
    ok.extend_from_slice("fine ✓".as_bytes());
    let (r, eof) = tokio::spawn(close_answered_with(ok)).await.unwrap();
    assert_eq!(r, Ok(()));
    assert!(eof);
}

#[tokio::test]
async fn close_rejects_disallowed_status_codes() {
    for code in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65535] {
        let (a, _b) = tokio::io::duplex(1024);
        let mut ws = WebSocket::from_raw(a, Role::Server, WsConfig::default(), Vec::new());
        let err = ws
            .close(code, "no")
            .await
            .expect_err("disallowed close code must not be sent");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{code}");
        assert!(!ws.is_closed(), "must not start the handshake for {code}");
    }
    // A legal code is sent.
    let (a, mut b) = tokio::io::duplex(1024);
    let mut ws = WebSocket::from_raw(a, Role::Server, WsConfig::default(), Vec::new());
    // Peer answers with a valid Close so close() can finish promptly.
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64];
        let _ = b.read(&mut buf).await;
        let mut reply = Vec::new();
        frame::encode(
            &mut reply,
            true,
            OpCode::Close,
            &1000u16.to_be_bytes(),
            Some(MASK),
        );
        let _ = b.write_all(&reply).await;
    });
    ws.close(1000, "ok").await.expect("1000 is allowed");
}

#[derive(Clone)]
struct CloseThenWait(tokio::sync::mpsc::UnboundedSender<Result<(), std::io::ErrorKind>>);

impl WsHandler for CloseThenWait {
    async fn serve(&self, _req: Request, mut ws: WebSocket<Upgraded>) {
        let r = ws.close(1000, "bye").await.map_err(|e| e.kind());
        let _ = self.0.send(r);
    }
}

#[tokio::test]
async fn protocol_violation_during_local_close_is_propagated() {
    // After the server sends Close, an unmasked (or reserved-bit) frame
    // is a protocol error and must surface from close(), not be swallowed.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let addr = spawn_ws(CloseThenWait(tx)).await;
    let (mut s, _, rest) = connect(addr, "").await;
    read_until_close(&mut s, rest).await;
    let mut bad = Vec::new();
    frame::encode(&mut bad, true, OpCode::Text, b"late", None); // unmasked
    s.write_all(&bad).await.unwrap();
    let (_, eof) = server_frames(&mut s, Vec::new()).await;
    assert!(eof);
    assert_eq!(rx.recv().await, Some(Err(std::io::ErrorKind::InvalidData)));
}
