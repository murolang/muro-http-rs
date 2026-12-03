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
use crate::http1::{self, Prelude};
use crate::tls::ServerTls;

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
    let cfg = Arc::new(cfg);
    let acceptor = cfg.tls.as_ref().map(|t| TlsAcceptor::from(t.inner.inner()));
    loop {
        let (stream, peer) = listener.listener.accept().await?;
        let cfg = Arc::clone(&cfg);
        let handler = handler.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, peer, cfg, handler, acceptor).await {
                let _ = e;
            }
        });
    }
}

async fn handle_conn<H: Handler>(
    stream: TcpStream,
    peer: SocketAddr,
    cfg: Arc<Config>,
    handler: H,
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
        return http1::run(tls, handler, book_cfg(&cfg), scheme, Some(peer), &[]).await;
    }
    // Plaintext: sniff the HTTP/2 preface when HTTP/2 is enabled.
    if !cfg.http2 {
        return http1::run(stream, handler, book_cfg(&cfg), "http", Some(peer), &[]).await;
    }
    let (mut stream, seed) = read_preface(stream, cfg.idle_ms).await?;
    match http1::classify_preface(&seed, true) {
        Prelude::H2c | Prelude::InvalidPreface => {
            run_h2_seeded(&mut stream, &seed, handler, &cfg, "http").await
        }
        Prelude::Http1 => {
            http1::run(stream, handler, book_cfg(&cfg), "http", Some(peer), &seed).await
        }
    }
}

async fn read_preface(mut stream: TcpStream, idle_ms: u64) -> io::Result<(TcpStream, Vec<u8>)> {
    let mut buf = vec![0u8; 24];
    let idle = Duration::from_millis(idle_ms.max(1));
    let n = tokio::time::timeout(idle, stream.read(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle"))??;
    buf.truncate(n);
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
    use tokio::io::AsyncWriteExt;
    let Some(mut conn) = H2Conn::new(handler, cfg.max_body, cfg.max_streams, scheme) else {
        return Err(io::Error::other("invalid HTTP/2 configuration"));
    };
    if !seed.is_empty() {
        let _ = conn.input(seed);
        let out = conn.take_out();
        if !out.is_empty() {
            io.write_all(&out).await?;
        }
        if conn.is_closing() {
            return Ok(());
        }
    }
    let idle = Duration::from_millis(cfg.idle_ms.max(1));
    let mut tmp = [0u8; 16 * 1024];
    loop {
        let read = tokio::time::timeout(idle, io.read(&mut tmp)).await;
        match read {
            Ok(Ok(0)) => {
                conn.peer_closed();
                let out = conn.take_out();
                if !out.is_empty() {
                    let _ = io.write_all(&out).await;
                }
                return Ok(());
            }
            Ok(Ok(n)) => {
                let closing = conn.input(&tmp[..n]).is_err();
                let out = conn.take_out();
                if !out.is_empty() {
                    io.write_all(&out).await?;
                }
                if closing {
                    return Ok(());
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                conn.idle();
                let out = conn.take_out();
                if !out.is_empty() {
                    let _ = io.write_all(&out).await;
                }
                return Ok(());
            }
        }
    }
}

fn book_cfg(cfg: &Config) -> BookCfg {
    BookCfg {
        max_body: cfg.max_body,
        idle_ms: cfg.idle_ms,
    }
}
