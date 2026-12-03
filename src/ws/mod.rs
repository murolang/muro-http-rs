//! RFC 6455 WebSocket: the HTTP/1.1 upgrade handshake and a framed
//! message connection.
//!
//! `muro-http` has no WebSocket book yet, so this module is host-side
//! Rust: [`frame`] is a sans-IO codec, [`handshake`] checks the
//! opening request, and [`WebSocket`] drives reads and writes. The
//! HTTP/1.1 request that carries the upgrade is still framed and
//! validated by the `step.muro` book first.
//!
//! Serve WebSockets with [`crate::serve_ws`] and a [`WsHandler`]:
//!
//! ```no_run
//! use muro_http::ws::Echo;
//! use muro_http::{Config, Response, serve_ws};
//!
//! # async fn run() -> std::io::Result<()> {
//! serve_ws(Config::default(), |_req| Response::text(200, "hi\n"), Echo).await
//! # }
//! ```

pub mod frame;
pub mod handshake;
pub mod sha1;

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use frame::{OpCode, Role, Violation, close_code};
pub use handshake::{accept_key, is_upgrade};

use crate::handler::{Request, Response};

/// An application message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
}

impl Message {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(s) => s.as_bytes(),
            Self::Binary(b) => b,
        }
    }
}

/// A received or sent Close frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseFrame {
    /// `None` when the Close frame had no body (status 1005).
    pub code: Option<u16>,
    pub reason: String,
}

/// Limits for one connection.
#[derive(Clone, Copy, Debug)]
pub struct WsConfig {
    /// Largest single frame payload accepted (close 1009 above it).
    pub max_frame: u64,
    /// Largest reassembled message accepted (close 1009 above it).
    pub max_message: usize,
    /// How long to wait for the peer's Close after sending ours.
    pub close_timeout: Duration,
    /// Close the connection (status 1001) when no bytes arrive for this
    /// long. HTTP `idle_ms` stops applying after an upgrade; any received
    /// frame, Ping and Pong included, resets the timer. `None` disables.
    pub idle_timeout: Option<Duration>,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            max_frame: 64 << 20,
            max_message: 64 << 20,
            close_timeout: Duration::from_secs(2),
            idle_timeout: Some(Duration::from_secs(60)),
        }
    }
}

/// Any byte stream a WebSocket can run over.
pub trait WsIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> WsIo for T {}

/// The stream a server-side [`WebSocket`] owns after an upgrade
/// (plain TCP or TLS).
pub type Upgraded = Box<dyn WsIo>;

/// Serves upgraded WebSocket connections.
pub trait WsHandler: Clone + Send + Sync + 'static {
    /// Decide on a valid upgrade request before `101` is sent. Return
    /// the subprotocol to select (it must be one the client offered in
    /// `Sec-WebSocket-Protocol`), or an HTTP response to refuse.
    fn accept(&self, req: &Request) -> Result<Option<String>, Response> {
        let _ = req;
        Ok(None)
    }

    /// Per-connection limits.
    fn config(&self) -> WsConfig {
        WsConfig::default()
    }

    /// Run one connection. The future owns the socket.
    fn serve(&self, req: Request, ws: WebSocket<Upgraded>) -> impl Future<Output = ()> + Send;
}

/// Echo every text and binary message back unchanged.
#[derive(Clone, Copy, Debug, Default)]
pub struct Echo;

impl WsHandler for Echo {
    async fn serve(&self, _req: Request, mut ws: WebSocket<Upgraded>) {
        while let Ok(Some(msg)) = ws.recv().await {
            if ws.send(&msg).await.is_err() {
                break;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Open,
    /// We sent Close and wait for the peer's.
    CloseSent,
    Closed,
}

/// One WebSocket connection. Reading answers Ping with Pong, ignores
/// Pong, reassembles fragments, validates UTF-8, and completes the
/// closing handshake.
pub struct WebSocket<S> {
    io: S,
    role: Role,
    cfg: WsConfig,
    rbuf: Vec<u8>,
    /// Heap read buffer (kept off the future's stack).
    scratch: Vec<u8>,
    rpos: usize,
    wbuf: Vec<u8>,
    state: State,
    /// Opcode and bytes of a message being reassembled.
    partial: Option<(OpCode, Vec<u8>)>,
    utf8_ok: usize,
    /// Payload bytes of a partly received text frame already validated.
    early_ok: usize,
    peer_close: Option<CloseFrame>,
    masker: Masker,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WebSocket<S> {
    /// Wrap a stream that has already completed the opening handshake.
    /// `seed` is any bytes read past the handshake.
    pub fn from_raw(io: S, role: Role, cfg: WsConfig, seed: Vec<u8>) -> Self {
        Self {
            io,
            role,
            cfg,
            rbuf: seed,
            scratch: Vec::new(),
            rpos: 0,
            wbuf: Vec::new(),
            state: State::Open,
            partial: None,
            utf8_ok: 0,
            early_ok: 0,
            peer_close: None,
            masker: Masker::new(),
        }
    }

    /// The peer's Close frame, once one has been received.
    pub fn peer_close(&self) -> Option<&CloseFrame> {
        self.peer_close.as_ref()
    }

    pub fn is_closed(&self) -> bool {
        self.state != State::Open
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// Next text or binary message. `Ok(None)` after a clean close; an
    /// `InvalidData` error after a protocol violation (the Close with
    /// the matching status has already been sent).
    pub async fn recv(&mut self) -> io::Result<Option<Message>> {
        loop {
            if self.state == State::Closed {
                return Ok(None);
            }
            match self.next_frame().await? {
                None => {
                    // EOF without a closing handshake (status 1006).
                    self.state = State::Closed;
                    return Ok(None);
                }
                Some((fin, op, payload)) => {
                    if let Some(msg) = self.on_frame(fin, op, payload).await? {
                        return Ok(Some(msg));
                    }
                }
            }
        }
    }

    async fn on_frame(
        &mut self,
        fin: bool,
        op: OpCode,
        payload: Vec<u8>,
    ) -> io::Result<Option<Message>> {
        match op {
            OpCode::Ping => {
                // Answer until a Close has been received (RFC 6455 5.5.2),
                // including after our own Close was sent.
                if self.state != State::Closed && self.peer_close.is_none() {
                    self.write_frame(true, OpCode::Pong, &payload).await?;
                }
                Ok(None)
            }
            OpCode::Pong => Ok(None),
            OpCode::Close => {
                self.on_close(&payload).await?;
                Ok(None)
            }
            OpCode::Text | OpCode::Binary => {
                if self.partial.is_some() {
                    return Err(self
                        .fail(Violation::protocol("new message inside a fragmented one"))
                        .await);
                }
                if self.state != State::Open {
                    return Ok(None);
                }
                self.utf8_ok = 0;
                self.partial = Some((op, payload));
                self.check_partial(fin).await
            }
            OpCode::Continuation => {
                let Some((_, buf)) = self.partial.as_mut() else {
                    return Err(self
                        .fail(Violation::protocol("continuation without a message"))
                        .await);
                };
                if buf.len().saturating_add(payload.len()) > self.cfg.max_message {
                    return Err(self
                        .fail(Violation {
                            code: close_code::TOO_BIG,
                            what: "message too large",
                        })
                        .await);
                }
                buf.extend_from_slice(&payload);
                self.check_partial(fin).await
            }
        }
    }

    async fn check_partial(&mut self, fin: bool) -> io::Result<Option<Message>> {
        let Some((op, buf)) = self.partial.as_ref() else {
            return Ok(None);
        };
        if buf.len() > self.cfg.max_message {
            return Err(self
                .fail(Violation {
                    code: close_code::TOO_BIG,
                    what: "message too large",
                })
                .await);
        }
        if *op == OpCode::Text {
            // Validate incrementally so invalid UTF-8 fails fast, before
            // the message is complete (RFC 6455 8.1).
            match std::str::from_utf8(&buf[self.utf8_ok..]) {
                Ok(_) => self.utf8_ok = buf.len(),
                Err(e) => {
                    if e.error_len().is_some() || fin {
                        return Err(self
                            .fail(Violation {
                                code: close_code::INVALID_PAYLOAD,
                                what: "invalid UTF-8",
                            })
                            .await);
                    }
                    self.utf8_ok += e.valid_up_to();
                }
            }
        }
        if !fin {
            return Ok(None);
        }
        let Some((op, buf)) = self.partial.take() else {
            return Ok(None);
        };
        self.utf8_ok = 0;
        Ok(Some(match op {
            OpCode::Text => match String::from_utf8(buf) {
                Ok(s) => Message::Text(s),
                Err(_) => {
                    return Err(self
                        .fail(Violation {
                            code: close_code::INVALID_PAYLOAD,
                            what: "invalid UTF-8",
                        })
                        .await);
                }
            },
            _ => Message::Binary(buf),
        }))
    }

    /// Validate a received Close payload (RFC 6455 5.5.1, 7.4).
    fn parse_close(payload: &[u8]) -> Result<CloseFrame, Violation> {
        match payload.len() {
            0 => Ok(CloseFrame {
                code: None,
                reason: String::new(),
            }),
            1 => Err(Violation::protocol("one-byte close payload")),
            _ => {
                let code = u16::from_be_bytes([payload[0], payload[1]]);
                if !frame::valid_close_code(code) {
                    return Err(Violation::protocol("invalid close code"));
                }
                let Ok(reason) = std::str::from_utf8(&payload[2..]) else {
                    return Err(Violation {
                        code: close_code::INVALID_PAYLOAD,
                        what: "close reason is not UTF-8",
                    });
                };
                Ok(CloseFrame {
                    code: Some(code),
                    reason: reason.to_owned(),
                })
            }
        }
    }

    async fn on_close(&mut self, payload: &[u8]) -> io::Result<()> {
        let frame = match Self::parse_close(payload) {
            Ok(f) => f,
            Err(v) => return Err(self.fail(v).await),
        };
        let echo = frame.code;
        self.peer_close = Some(frame);
        if self.state == State::Open {
            // Echo the status code back (RFC 6455 5.5.1).
            let body = echo.map(|c| c.to_be_bytes().to_vec()).unwrap_or_default();
            let _ = self.write_frame(true, OpCode::Close, &body).await;
        }
        self.state = State::Closed;
        self.shutdown().await;
        Ok(())
    }

    /// Send a Close for a violation, shut down, and build the error.
    async fn fail(&mut self, v: Violation) -> io::Error {
        if self.state == State::Open {
            let mut body = v.code.to_be_bytes().to_vec();
            body.extend_from_slice(v.what.as_bytes());
            let _ = self.write_frame(true, OpCode::Close, &body).await;
        }
        self.state = State::Closed;
        self.partial = None;
        self.shutdown().await;
        io::Error::new(io::ErrorKind::InvalidData, v.what)
    }

    async fn shutdown(&mut self) {
        let _ = self.io.flush().await;
        // The server closes the TCP connection first (RFC 6455 7.1.1).
        let _ = self.io.shutdown().await;
        // Drain briefly so close sends FIN rather than RST.
        let mut junk = [0u8; 4096];
        let _ = tokio::time::timeout(Duration::from_millis(100), async {
            loop {
                match self.io.read(&mut junk).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }

    /// Read one complete frame, unmasked. `None` on EOF.
    async fn next_frame(&mut self) -> io::Result<Option<(bool, OpCode, Vec<u8>)>> {
        loop {
            match frame::parse_header(&self.rbuf[self.rpos..], self.role, self.cfg.max_frame) {
                Err(v) => return Err(self.fail(v).await),
                Ok(Some(h)) => {
                    let start = self.rpos + h.header_len;
                    let need = h.payload_len as usize;
                    if self.rbuf.len() - start >= need {
                        let mut payload = self.rbuf[start..start + need].to_vec();
                        if let Some(m) = h.mask {
                            frame::apply_mask(&mut payload, m, 0);
                        }
                        self.rpos = start + need;
                        self.early_ok = 0;
                        if self.rpos == self.rbuf.len() {
                            self.rbuf.clear();
                            self.rpos = 0;
                        }
                        return Ok(Some((h.fin, h.opcode, payload)));
                    }
                    if h.opcode == OpCode::Text || h.opcode == OpCode::Continuation {
                        // Partially received text payload: fail fast if
                        // what we have is already invalid UTF-8.
                        if let Some(v) = self.early_utf8(&h, start) {
                            return Err(self.fail(v).await);
                        }
                    }
                    self.rbuf.reserve(need - (self.rbuf.len() - start));
                }
                Ok(None) => {}
            }
            if self.rpos > 0 {
                self.rbuf.drain(..self.rpos);
                self.rpos = 0;
            }
            if self.scratch.is_empty() {
                self.scratch = vec![0u8; 64 * 1024];
            }
            let read = match self.cfg.idle_timeout {
                Some(idle) => {
                    match tokio::time::timeout(idle, self.io.read(&mut self.scratch)).await {
                        Ok(r) => r,
                        Err(_) => {
                            if self.state == State::Open {
                                let mut body = close_code::GOING_AWAY.to_be_bytes().to_vec();
                                body.extend_from_slice(b"idle timeout");
                                let _ = self.write_frame(true, OpCode::Close, &body).await;
                            }
                            self.state = State::Closed;
                            self.partial = None;
                            self.shutdown().await;
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "websocket idle"));
                        }
                    }
                }
                None => self.io.read(&mut self.scratch).await,
            };
            let n = read?;
            if n == 0 {
                return Ok(None);
            }
            self.rbuf.extend_from_slice(&self.scratch[..n]);
        }
    }

    /// For a text (or text continuation) frame whose payload has only
    /// partly arrived, report invalid UTF-8 already present. Each payload
    /// byte is unmasked and validated once (`early_ok` tracks progress).
    fn early_utf8(&mut self, h: &frame::FrameHeader, start: usize) -> Option<Violation> {
        let is_text = match h.opcode {
            OpCode::Text => self.partial.is_none(),
            OpCode::Continuation => matches!(self.partial, Some((OpCode::Text, _))),
            _ => false,
        };
        if !is_text {
            return None;
        }
        let got = self.rbuf.len() - start;
        if got <= self.early_ok {
            return None;
        }
        let mut data = Vec::new();
        let mut base = 0;
        if let (0, Some((_, prev)), OpCode::Continuation) = (self.early_ok, &self.partial, h.opcode)
        {
            data.extend_from_slice(&prev[self.utf8_ok..]);
            base = data.len();
        }
        let fresh = data.len();
        data.extend_from_slice(&self.rbuf[start + self.early_ok..]);
        if let Some(m) = h.mask {
            frame::apply_mask(&mut data[fresh..], m, self.early_ok);
        }
        match std::str::from_utf8(&data) {
            Ok(_) => self.early_ok = got,
            Err(e) if e.error_len().is_some() => {
                return Some(Violation {
                    code: close_code::INVALID_PAYLOAD,
                    what: "invalid UTF-8",
                });
            }
            Err(e) => self.early_ok += e.valid_up_to().saturating_sub(base),
        }
        None
    }

    async fn write_frame(&mut self, fin: bool, op: OpCode, payload: &[u8]) -> io::Result<()> {
        self.wbuf.clear();
        let mask = match self.role {
            Role::Client => Some(self.masker.next()),
            Role::Server => None,
        };
        frame::encode(&mut self.wbuf, fin, op, payload, mask);
        self.io.write_all(&self.wbuf).await?;
        self.io.flush().await
    }

    /// Send one message as a single frame.
    pub async fn send(&mut self, msg: &Message) -> io::Result<()> {
        if self.state != State::Open {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "websocket closing",
            ));
        }
        let op = match msg {
            Message::Text(_) => OpCode::Text,
            Message::Binary(_) => OpCode::Binary,
        };
        self.write_frame(true, op, msg.as_bytes()).await
    }

    /// Send one raw frame (for fragmenting large messages or tests).
    /// The caller is responsible for valid sequencing.
    pub async fn send_frame(&mut self, fin: bool, op: OpCode, payload: &[u8]) -> io::Result<()> {
        if self.state != State::Open {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "websocket closing",
            ));
        }
        self.write_frame(fin, op, payload).await
    }

    pub async fn ping(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > 125 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ping payload over 125 bytes",
            ));
        }
        self.send_frame(true, OpCode::Ping, payload).await
    }

    /// Start the closing handshake, wait (up to `close_timeout`) for the
    /// peer's Close, and shut the stream down. Messages that arrive in
    /// between are discarded.
    pub async fn close(&mut self, code: u16, reason: &str) -> io::Result<()> {
        if self.state != State::Open {
            return Ok(());
        }
        if !frame::valid_close_code(code) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid close code",
            ));
        }
        let mut body = code.to_be_bytes().to_vec();
        let mut r = reason.as_bytes();
        if r.len() > 123 {
            let mut cut = 123;
            while !reason.is_char_boundary(cut) {
                cut -= 1;
            }
            r = &r[..cut];
        }
        body.extend_from_slice(r);
        self.write_frame(true, OpCode::Close, &body).await?;
        self.state = State::CloseSent;
        let wait = self.cfg.close_timeout;
        let waited = tokio::time::timeout(wait, async {
            while self.state == State::CloseSent {
                match self.next_frame().await {
                    Ok(Some((_, OpCode::Close, p))) => {
                        // Same rules as `recv`.
                        return match Self::parse_close(&p) {
                            Ok(f) => {
                                self.peer_close = Some(f);
                                Ok(())
                            }
                            Err(v) => Err(self.fail(v).await),
                        };
                    }
                    Ok(Some((_, OpCode::Ping, p))) => {
                        // Still owed a Pong: no Close has been received.
                        self.write_frame(true, OpCode::Pong, &p).await?;
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })
        .await;
        self.state = State::Closed;
        self.shutdown().await;
        match waited {
            Ok(r) => r,
            Err(_) => Ok(()),
        }
    }
}

/// Client mask keys (RFC 6455 5.3): a per-connection xorshift stream
/// seeded from the process's random `RandomState`.
struct Masker(u64);

impl Masker {
    fn new() -> Self {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(0x6d75_726f);
        Self(h.finish() | 1)
    }

    fn next(&mut self) -> [u8; 4] {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        ((x >> 16) as u32).to_le_bytes()
    }
}
