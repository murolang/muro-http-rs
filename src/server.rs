//! Accept loops: TLS ALPN, h2c prior knowledge, and HTTP/1.1.
//!
//! The server runs thread-per-core: `Config::workers` OS threads, each
//! with its own single-threaded Tokio runtime and `LocalSet`, accepting
//! on its own `SO_REUSEPORT` socket bound to the same address. The
//! kernel spreads new connections across the sockets, and a connection
//! stays on the thread that accepted it, so there is no cross-thread
//! task stealing or wakeup on the request path.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;

use crate::book::Cfg as BookCfg;
use crate::h2::connection::{Connection as H2Conn, DEFAULT_STREAMS, MAX_STREAMS};
use crate::handler::Handler;
use crate::http1::{self, NoWebSocket, Prelude};
use crate::tls::ServerTls;
use crate::ws::WsHandler;

/// Server configuration. Defaults match muro-http (`port` 8080, 5 s idle,
/// 8 MiB max body, 100 concurrent HTTP/2 streams). `workers` 0 means
/// `TOKIO_WORKER_THREADS` if set, else the available parallelism.
///
/// `max_streams` is the HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` the
/// server advertises and enforces on every connection: 1 through 256,
/// with 0 meaning the default of 100. A stream opened past the limit is
/// refused with `RST_STREAM` `REFUSED_STREAM` (RFC 9113 5.1.2). Any other
/// value makes [`Listener::bind`], [`serve`], and the other `serve_*`
/// functions return an `InvalidInput` error instead of listening.
#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub port: u16,
    pub idle_ms: u64,
    pub max_body: u64,
    pub max_streams: i32,
    pub http2: bool,
    pub tls: Option<TlsConfig>,
    pub workers: usize,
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
            workers: 0,
        }
    }
}

impl Config {
    /// Reject a configuration the server cannot run: an HTTP/2
    /// `max_streams` outside 0 through 256.
    pub fn validate(&self) -> io::Result<()> {
        if !(0..=MAX_STREAMS).contains(&self.max_streams) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "max_streams {} is out of range (0 through {MAX_STREAMS}; 0 means {DEFAULT_STREAMS})",
                    self.max_streams
                ),
            ));
        }
        Ok(())
    }

    /// The number of accept workers this configuration runs.
    pub fn worker_count(&self) -> usize {
        if self.workers > 0 {
            return self.workers;
        }
        std::env::var("TOKIO_WORKER_THREADS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|&n: &usize| n > 0)
            .or_else(|| std::thread::available_parallelism().ok().map(|n| n.get()))
            .unwrap_or(1)
    }
}

/// A bound listener and the address it is listening on (including when
/// `port` was 0).
pub struct Listener {
    listener: std::net::TcpListener,
    reuse_port: bool,
    pub local_addr: SocketAddr,
}

impl Listener {
    pub async fn bind(cfg: &Config) -> io::Result<Self> {
        cfg.validate()?;
        let reuse_port = cfg.worker_count() > 1;
        let mut last_err = None;
        for addr in tokio::net::lookup_host((cfg.bind.as_str(), cfg.port)).await? {
            match bind_socket(addr, reuse_port) {
                Ok(listener) => {
                    let local_addr = listener.local_addr()?;
                    return Ok(Self {
                        listener,
                        reuse_port,
                        local_addr,
                    });
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "could not resolve to any address",
            )
        }))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// One listening socket per worker. With `SO_REUSEPORT` each worker
    /// binds its own socket to the same address; otherwise (or if that
    /// bind fails) workers share duplicates of this one.
    fn split(self, workers: usize) -> io::Result<Vec<std::net::TcpListener>> {
        let mut sockets = Vec::with_capacity(workers);
        for _ in 1..workers {
            let socket = if self.reuse_port {
                bind_socket(self.local_addr, true).or_else(|_| self.listener.try_clone())
            } else {
                self.listener.try_clone()
            };
            sockets.push(socket?);
        }
        sockets.insert(0, self.listener);
        Ok(sockets)
    }
}

/// A non-blocking listening socket, like `tokio::net::TcpListener::bind`
/// (`SO_REUSEADDR`, backlog 1024), optionally with `SO_REUSEPORT`.
fn bind_socket(addr: SocketAddr, reuse_port: bool) -> io::Result<std::net::TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    {
        socket.set_reuse_address(true)?;
        if reuse_port {
            socket.set_reuse_port(true)?;
        }
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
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
    cfg.validate()?;
    let worker_count = cfg.worker_count();
    let sockets = listener.split(worker_count)?;
    let cfg = Arc::new(cfg);
    let acceptor = cfg.tls.as_ref().map(|t| TlsAcceptor::from(t.inner.inner()));
    let (stop, stopped) = watch::channel(());
    let (exit_tx, mut exit_rx) = mpsc::unbounded_channel();
    // Built before the spawn loop so a failed spawn still drops `stop`
    // and joins any threads that already started.
    let mut workers = Workers {
        stop: Some(stop),
        handles: Vec::with_capacity(sockets.len()),
    };
    for (i, socket) in sockets.into_iter().enumerate() {
        let worker = Worker {
            socket,
            cfg: Arc::clone(&cfg),
            handler: handler.clone(),
            ws: ws.clone(),
            acceptor: acceptor.clone(),
            stopped: stopped.clone(),
        };
        let exit_tx = exit_tx.clone();
        let handle = std::thread::Builder::new()
            .name(format!("muro-http-{i}"))
            .spawn(move || {
                // A panic in `run` would otherwise unwind past `send`,
                // leaving `serve` waiting on a worker that is gone.
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| worker.run()))
                        .unwrap_or_else(|_| Err(io::Error::other("worker thread panicked")));
                let _ = exit_tx.send(result);
            })?;
        workers.handles.push(handle);
    }
    drop(exit_tx);
    // The first worker to exit (accept error or panic) ends the server.
    let result = exit_rx
        .recv()
        .await
        .unwrap_or_else(|| Err(io::Error::other("server worker panicked")));
    workers.shutdown();
    result
}

/// Signals every accept worker to stop and joins their threads.
///
/// Dropping this (including when the `serve` future is cancelled)
/// closes the watch channel and waits until every worker thread has
/// exited, so listening sockets are released before `serve` returns.
struct Workers {
    stop: Option<watch::Sender<()>>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

impl Workers {
    fn shutdown(&mut self) {
        drop(self.stop.take());
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// One accept worker: a thread with a single-threaded runtime.
struct Worker<H, W> {
    socket: std::net::TcpListener,
    cfg: Arc<Config>,
    handler: H,
    ws: Option<W>,
    acceptor: Option<TlsAcceptor>,
    stopped: watch::Receiver<()>,
}

impl<H: Handler, W: WsHandler> Worker<H, W> {
    fn run(self) -> io::Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let local = tokio::task::LocalSet::new();
        // `run_until` returns when the accept loop does. `LocalSet::block_on`
        // would then wait for every `spawn_local` connection, including idle
        // keep-alives, and shutdown would hang until those idle timers fire.
        rt.block_on(local.run_until(self.accept_loop()))
    }

    async fn accept_loop(mut self) -> io::Result<()> {
        let listener = TcpListener::from_std(self.socket)?;
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, peer) = accepted?;
                    let conn = handle_conn(
                        stream,
                        peer,
                        Arc::clone(&self.cfg),
                        self.handler.clone(),
                        self.ws.clone(),
                        self.acceptor.clone(),
                    );
                    tokio::task::spawn_local(async move {
                        let _ = conn.await;
                    });
                }
                _ = self.stopped.changed() => return Ok(()),
            }
        }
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
        if conn.is_closing() {
            let res = finish_h2(io, conn.pending(), true).await;
            conn.clear_out();
            return res;
        }
        flush_h2(io, conn.pending()).await?;
        conn.clear_out();
    }
    let idle = Duration::from_millis(cfg.idle_ms.max(1));
    let mut tmp = [0u8; 32 * 1024];
    loop {
        let read = tokio::time::timeout(idle, io.read(&mut tmp)).await;
        match read {
            Ok(Ok(0)) => {
                conn.peer_closed();
                let res = finish_h2(io, conn.pending(), true).await;
                conn.clear_out();
                return res;
            }
            Ok(Ok(n)) => {
                let closing = conn.input(&tmp[..n]).is_err();
                if closing {
                    let res = finish_h2(io, conn.pending(), true).await;
                    conn.clear_out();
                    return res;
                }
                flush_h2(io, conn.pending()).await?;
                conn.clear_out();
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                conn.idle();
                let res = finish_h2(io, conn.pending(), true).await;
                conn.clear_out();
                return res;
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
