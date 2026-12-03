//! Tokio accept loop: TLS ALPN, h2c prior knowledge, and HTTP/1.1.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::book::Cfg as BookCfg;
use crate::h2::connection::{Connection as H2Conn, DEFAULT_STREAMS};
use crate::handler::Handler;
use crate::http1::{self, NoWebSocket, Prelude};
use crate::tls::ServerTls;
use crate::ws::WsHandler;

/// Server configuration. Defaults match muro-http (`port` 8080, 5 s idle,
/// 8 MiB max body, 100 concurrent HTTP/2 streams).
#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub port: u16,
    pub idle_ms: u64,
    pub max_body: u64,
    pub max_streams: i32,
    pub http2: bool,
    pub tls: Option<TlsConfig>,
}

/// TLS is configured separately so a `Config` stays serialisable.
#[derive(Clone)]
pub struct TlsConfig {
    pub inner: ServerTls,
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsConfig(..)")
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: 8080,
            idle_ms: 5_000,
            max_body: 8_388_608,
            max_streams: DEFAULT_STREAMS,
            http2: true,
            tls: None,
        }
    }
}

/// A bound listener and the address it is listening on (including when
/// `port` was 0).
pub struct Listener {
    listener: TcpListener,
    pub local_addr: SocketAddr,
}

impl Listener {
    pub async fn bind(cfg: &Config) -> io::Result<Self> {
        let listener = TcpListener::bind((cfg.bind.as_str(), cfg.port)).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

/// Bind and serve until the process is cancelled. Prints
/// `listening <host> <port>` on stdout, matching muro-http.
pub async fn serve<H: Handler>(cfg: Config, handler: H) -> io::Result<()> {
    let listener = Listener::bind(&cfg).await?;
    println!(
        "listening {} {}",
        listener.local_addr.ip(),
        listener.local_addr.port()
    );
    serve_with(listener, cfg, handler).await
}

/// Serve on an already-bound listener (useful in tests).
pub async fn serve_with<H: Handler>(listener: Listener, cfg: Config, handler: H) -> io::Result<()> {
    serve_inner(listener, cfg, handler, None::<NoWebSocket>).await
}

/// Like [`serve`], and RFC 6455 WebSocket upgrades over HTTP/1.1 (plain
/// or TLS with ALPN `http/1.1`) go to `ws`.
pub async fn serve_ws<H: Handler, W: WsHandler>(cfg: Config, handler: H, ws: W) -> io::Result<()> {
    let listener = Listener::bind(&cfg).await?;
    println!(
        "listening {} {}",
        listener.local_addr.ip(),
        listener.local_addr.port()
    );
    serve_ws_with(listener, cfg, handler, ws).await
}

/// [`serve_ws`] on an already-bound listener.
pub async fn serve_ws_with<H: Handler, W: WsHandler>(
    listener: Listener,
    cfg: Config,
    handler: H,
    ws: W,
) -> io::Result<()> {
    serve_inner(listener, cfg, handler, Some(ws)).await
}

async fn serve_inner<H: Handler, W: WsHandler>(
    listener: Listener,
    cfg: Config,
    handler: H,
    ws: Option<W>,
) -> io::Result<()> {
    let cfg = Arc::new(cfg);
    let acceptor = cfg.tls.as_ref().map(|t| TlsAcceptor::from(t.inner.inner()));
    loop {
        let (stream, peer) = listener.listener.accept().await?;
        let cfg = Arc::clone(&cfg);
        let handler = handler.clone();
        let acceptor = acceptor.clone();
        let ws = ws.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, peer, cfg, handler, ws, acceptor).await {
                let _ = e;
            }
        });
    }
}

async fn handle_conn<H: Handler, W: WsHandler>(
    stream: TcpStream,
    peer: SocketAddr,
    cfg: Arc<Config>,
    handler: H,
    ws: Option<W>,
    acceptor: Option<TlsAcceptor>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    if let Some(acceptor) = acceptor {
        let tls = acceptor.accept(stream).await?;
        let alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
        let scheme = "https";
        if cfg.http2 && alpn.as_deref() == Some(b"h2") {
            return run_h2(tls, handler, &cfg, scheme).await;
        }
        return http1::run(tls, handler, ws, book_cfg(&cfg), scheme, Some(peer), &[]).await;
    }
    // Plaintext: sniff the HTTP/2 preface when HTTP/2 is enabled.
    if !cfg.http2 {
        return http1::run(stream, handler, ws, book_cfg(&cfg), "http", Some(peer), &[]).await;
    }
    let (mut stream, seed) = read_preface(stream, cfg.idle_ms).await?;
    match http1::classify_preface(&seed, true) {
        Prelude::H2c | Prelude::InvalidPreface => {
            run_h2_seeded(&mut stream, &seed, handler, &cfg, "http").await
        }
        Prelude::Http1 => {
            http1::run(
                stream,
                handler,
                ws,
                book_cfg(&cfg),
                "http",
                Some(peer),
                &seed,
            )
            .await
        }
    }
}

async fn read_preface(mut stream: TcpStream, idle_ms: u64) -> io::Result<(TcpStream, Vec<u8>)> {
    // The HTTP/2 client preface is 24 bytes and itself contains newlines,
    // so a single 24-byte read is not enough to decide: h2spec 3.5.2 sends
    // "INVALID CONNECTION PREFACE\r\n\r\n" (30 bytes), and the first 24
    // have no newline, while an ordinary HTTP/1.1 request line is often
    // longer than 24 bytes. Keep reading until we have the full preface,
    // a complete first line, `SNIFF_LIMIT` bytes, EOF, or the idle
    // timeout. Every byte read is passed on as the seed.
    let mut buf = Vec::with_capacity(1024);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(idle_ms.max(1));
    loop {
        let class = http1::classify_preface(&buf, true);
        let need_more = buf.is_empty()
            || (class == Prelude::H2c && buf.len() < http1::PREFACE.len())
            || (class == Prelude::Http1 && buf.len() < http1::SNIFF_LIMIT && !buf.contains(&b'\n'));
        if !need_more {
            break;
        }
        let mut tmp = [0u8; 4096];
        // Never read past `SNIFF_LIMIT` + 1 bytes in total.
        let cap = (http1::SNIFF_LIMIT + 1)
            .saturating_sub(buf.len())
            .min(tmp.len());
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp[..cap]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok((stream, buf))
}

async fn run_h2<S, H>(mut io: S, handler: H, cfg: &Config, scheme: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Handler,
{
    run_h2_seeded(&mut io, &[], handler, cfg, scheme).await
}

async fn run_h2_seeded<S, H>(
    io: &mut S,
    seed: &[u8],
    handler: H,
    cfg: &Config,
    scheme: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Handler,
{
    let Some(mut conn) = H2Conn::new(handler, cfg.max_body, cfg.max_streams, scheme) else {
        return Err(io::Error::other("invalid HTTP/2 configuration"));
    };
    if !seed.is_empty() {
        let _ = conn.input(seed);
        let out = conn.take_out();
        if conn.is_closing() {
            return finish_h2(io, &out, true).await;
        }
        flush_h2(io, &out).await?;
    }
    let idle = Duration::from_millis(cfg.idle_ms.max(1));
    let mut tmp = [0u8; 16 * 1024];
    loop {
        let read = tokio::time::timeout(idle, io.read(&mut tmp)).await;
        match read {
            Ok(Ok(0)) => {
                conn.peer_closed();
                let out = conn.take_out();
                return finish_h2(io, &out, true).await;
            }
            Ok(Ok(n)) => {
                let closing = conn.input(&tmp[..n]).is_err();
                let out = conn.take_out();
                if closing {
                    return finish_h2(io, &out, true).await;
                }
                flush_h2(io, &out).await?;
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                conn.idle();
                let out = conn.take_out();
                return finish_h2(io, &out, true).await;
            }
        }
    }
}

async fn flush_h2<S: AsyncWrite + Unpin>(io: &mut S, out: &[u8]) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    if !out.is_empty() {
        io.write_all(out).await?;
        io.flush().await?;
    }
    Ok(())
}

/// Write any pending frames (typically GOAWAY), flush, and shut the write
/// side down. Drain leftover input so `close` sends FIN rather than RST
/// when unread preface bytes remain in the socket (h2spec 3.5.2).
async fn finish_h2<S>(io: &mut S, out: &[u8], close: bool) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    flush_h2(io, out).await?;
    if close {
        let _ = io.shutdown().await;
        let mut junk = [0u8; 512];
        let _ = tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                match io.read(&mut junk).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }
    Ok(())
}

fn book_cfg(cfg: &Config) -> BookCfg {
    BookCfg {
        max_body: cfg.max_body,
        idle_ms: cfg.idle_ms,
    }
}
