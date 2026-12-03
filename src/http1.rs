//! HTTP/1.1 connection: facts in, the `step.muro` book decides, the
//! host reads, writes, and calls the handler.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::book::{
    self, Cfg, FACT_ACCEPTED, FACT_BYTES, FACT_FAILED, FACT_NOW, FACT_WROTE, StepOut,
};
use crate::date::imf_fixdate;
use crate::handler::{Handler, Header, Request, Response, drop_hop_header};
use crate::muro_rt::muro__slice_of;
use crate::protocol::render;
use crate::ws::{self, WebSocket, WsHandler};

pub(crate) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prelude {
    Http1,
    /// The buffer is a prefix of, or equal to, the HTTP/2 preface.
    H2c,
    /// Not a valid HTTP/1.1 first line on a port that also speaks HTTP/2;
    /// RFC 9113 3.4 treats this as an invalid connection preface.
    InvalidPreface,
}

/// Classify the first bytes of a plaintext connection.
pub fn classify_preface(buf: &[u8], http2: bool) -> Prelude {
    if !http2 {
        return Prelude::Http1;
    }
    // A prefix of the preface, or the whole preface followed by frames.
    if PREFACE.starts_with(buf) || buf.starts_with(PREFACE) {
        return Prelude::H2c;
    }
    if http1_line(buf) {
        Prelude::Http1
    } else {
        Prelude::InvalidPreface
    }
}

/// How many bytes the plaintext sniffer reads, at most, looking for the
/// end of the first line. A request line longer than this is handed to
/// the HTTP/1.1 book, which answers `414`.
pub(crate) const SNIFF_LIMIT: usize = 64 * 1024;

fn http1_line(buf: &[u8]) -> bool {
    match buf.iter().position(|&b| b == b'\n') {
        Some(i) => {
            let mut line = &buf[..i];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            // A request line that names an HTTP/1.x version goes to the
            // book, which answers a malformed one with 400. Everything
            // else is an invalid HTTP/2 preface and gets GOAWAY
            // (RFC 9113 3.4): a corrupted `PRI * HTTP/2.0` preface, a
            // request line naming HTTP/2 or later, or no version at all.
            if line.starts_with(b"PRI ") {
                return false;
            }
            line.split(|&b| b == b' ')
                .find(|t| t.len() >= 5 && t[..5].eq_ignore_ascii_case(b"HTTP/"))
                .is_some_and(|t| matches!(t.get(5), Some(b'0' | b'1')))
        }
        // No complete first line yet: it may still be a (long or slow)
        // HTTP/1.1 request line, so the caller keeps reading up to
        // `SNIFF_LIMIT`.
        None => true,
    }
}

enum Drive {
    Continue,
    Close,
    Again(Box<StepOut>),
    /// `101` has been written; hand the stream to the WebSocket handler.
    Upgrade(Box<(Request, Vec<u8>)>),
}

/// A WebSocket handler type for hosts that do not serve WebSockets.
/// Upgrade requests then reach the HTTP handler like any other request.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoWebSocket;

impl WsHandler for NoWebSocket {
    async fn serve(&self, _req: Request, _ws: WebSocket<ws::Upgraded>) {}
}

/// Drive one HTTP/1.1 connection, keeping the book's `St` across reads.
/// With `ws`, a valid RFC 6455 upgrade request switches the connection
/// to a [`WebSocket`] served by that handler.
pub async fn run<S, H, W>(
    io: S,
    handler: H,
    ws: Option<W>,
    cfg: Cfg,
    scheme: &str,
    peer: Option<SocketAddr>,
    seed: &[u8],
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
    W: WsHandler,
{
    Session {
        io,
        handler,
        ws,
        cfg,
        scheme: scheme.to_string(),
        peer,
        st: book::read_st(),
        buf: seed.to_vec(),
    }
    .run()
    .await
}

struct Session<S, H, W> {
    io: S,
    handler: H,
    ws: Option<W>,
    cfg: Cfg,
    scheme: String,
    peer: Option<SocketAddr>,
    st: crate::protocol::step::St,
    buf: Vec<u8>,
}

impl<S, H, W> Session<S, H, W>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
    W: WsHandler,
{
    async fn run(mut self) -> io::Result<()> {
        let accepted = book::step(
            self.st,
            FACT_ACCEPTED,
            &self.buf,
            self.cfg,
            0,
            0,
            book::now_ms(),
            0,
        );
        self.st = accepted.take();
        if !self.buf.is_empty() {
            let out = book::step(
                self.st,
                FACT_BYTES,
                &self.buf,
                self.cfg,
                0,
                0,
                book::now_ms(),
                0,
            );
            match self.act(out).await? {
                Drive::Close => return Ok(()),
                Drive::Upgrade(up) => return self.upgrade(*up).await,
                _ => {}
            }
        }
        loop {
            let idle = Duration::from_millis(self.cfg.idle_ms.max(1));
            let mut tmp = [0u8; 16 * 1024];
            let read = tokio::time::timeout(idle, Pin::new(&mut self.io).read(&mut tmp)).await;
            match read {
                Ok(Ok(0)) => {
                    let out = book::step(
                        self.st,
                        book::FACT_PEER,
                        &self.buf,
                        self.cfg,
                        0,
                        0,
                        book::now_ms(),
                        0,
                    );
                    let _ = self.act(out).await;
                    return Ok(());
                }
                Ok(Ok(n)) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    let out = book::step(
                        self.st,
                        FACT_BYTES,
                        &self.buf,
                        self.cfg,
                        0,
                        0,
                        book::now_ms(),
                        0,
                    );
                    match self.act(out).await? {
                        Drive::Close => return Ok(()),
                        Drive::Upgrade(up) => return self.upgrade(*up).await,
                        _ => {}
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    let _ = book::step(
                        self.st,
                        FACT_NOW,
                        &self.buf,
                        self.cfg,
                        0,
                        0,
                        book::now_ms(),
                        0,
                    );
                    return Ok(());
                }
            }
        }
    }

    async fn upgrade(self, (req, seed): (Request, Vec<u8>)) -> io::Result<()> {
        let Some(wsh) = self.ws else {
            return Ok(());
        };
        let io: ws::Upgraded = Box::new(self.io);
        let sock = WebSocket::from_raw(io, ws::Role::Server, wsh.config(), seed);
        wsh.serve(req, sock).await;
        Ok(())
    }

    /// Answer an upgrade request: `101` and `Drive::Upgrade`, or the
    /// refusal response and `Drive::Close`.
    async fn try_upgrade(&mut self, request: Request, tail: Vec<u8>) -> io::Result<Drive> {
        let Some(wsh) = self.ws.as_ref() else {
            return Ok(Drive::Close);
        };
        let accepted = ws::handshake::validate(&request).and_then(|key| {
            let proto = wsh.accept(&request)?;
            if let Some(p) = proto.as_deref() {
                let offered = ws::handshake::offered_protocols(&request);
                if !offered.iter().any(|o| o == p) {
                    let mut r = Response::text(500, "subprotocol was not offered\n");
                    r.close = true;
                    return Err(r);
                }
            }
            Ok((key, proto))
        });
        match accepted {
            Ok((key, proto)) => {
                let head =
                    ws::handshake::switching_protocols(&key, proto.as_deref(), &imf_fixdate());
                self.io.write_all(&head).await?;
                self.io.flush().await?;
                Ok(Drive::Upgrade(Box::new((request, tail))))
            }
            Err(resp) => self.write_error(render_response(&resp, true, false)).await,
        }
    }

    async fn act(&mut self, mut out: StepOut) -> io::Result<Drive> {
        loop {
            if out.cover == 1 {
                return Ok(Drive::Close);
            }
            if out.phase == 2 || out.phase == 5 {
                if out.status_now == 1 && out.code > 0 {
                    return self.write_error(protocol_status(out.code)).await;
                }
                self.graceful_close().await;
                return Ok(Drive::Close);
            }
            if out.read_more == 1 {
                self.st = out.take();
                return Ok(Drive::Continue);
            }
            if out.span == 6 {
                let date = imf_fixdate();
                let bytes = render::httpContinue(muro__slice_of(date.as_bytes()))
                    .as_bytes()
                    .to_vec();
                out = self.write_then(out, &bytes).await?;
                continue;
            }
            if out.phase == 1 && out.span == 2 {
                let bytes = protocol_status(out.code);
                out = self.write_then(out, &bytes).await?;
                continue;
            }
            if out.phase == 3 && out.span == 2 {
                match self.serve(out).await? {
                    Drive::Again(next) => {
                        out = *next;
                        continue;
                    }
                    other => return Ok(other),
                }
            }
            return Ok(Drive::Close);
        }
    }

    async fn write_then(&mut self, out: StepOut, data: &[u8]) -> io::Result<StepOut> {
        match self.io.write_all(data).await {
            Ok(()) => Ok(book::step(
                out.take(),
                FACT_WROTE,
                &self.buf,
                self.cfg,
                data.len() as u64,
                data.len() as u64,
                book::now_ms(),
                0,
            )),
            Err(_) => Ok(book::step(
                out.take(),
                FACT_FAILED,
                &self.buf,
                self.cfg,
                0,
                0,
                book::now_ms(),
                0,
            )),
        }
    }

    async fn serve(&mut self, req: StepOut) -> io::Result<Drive> {
        let views = book::views(&self.buf);
        let method = String::from_utf8_lossy(&views.method).into_owned();
        let target = String::from_utf8_lossy(&views.target).into_owned();
        let path = String::from_utf8_lossy(&views.path).into_owned();
        let query = String::from_utf8_lossy(&views.query).into_owned();
        let version = String::from_utf8_lossy(&views.version).into_owned();
        let hend = req.hend as usize;
        if hend > self.buf.len() {
            return Ok(Drive::Close);
        }
        // The book hands the request over once the head is complete; the
        // body may still be on the wire (the C host's handler pulls it).
        // Read the rest of a framed body before calling the handler.
        match self.fill_body(req).await? {
            Fill::Done => {}
            Fill::Eof => {
                self.graceful_close().await;
                return Ok(Drive::Close);
            }
            Fill::TooLarge => return self.write_error(protocol_status(413)).await,
            Fill::Malformed => return self.write_error(protocol_status(400)).await,
        }
        let (body, tail) = match body_of(req, &self.buf, self.cfg) {
            Err(_) => return self.write_error(protocol_status(400)).await,
            Ok(v) => v,
        };
        if body.len() as u64 > self.cfg.max_body {
            // A chunked body has no declared length for the book to
            // check up front; bound the decoded size here.
            return self.write_error(protocol_status(413)).await;
        }
        let headers = parse_headers(&self.buf[..hend]);
        let head = method.eq_ignore_ascii_case("HEAD");
        let http11 = version == "HTTP/1.1";
        let request = Request {
            method,
            target,
            path,
            query,
            version,
            scheme: self.scheme.clone(),
            headers,
            body,
            peer: self.peer,
            stream_id: 0,
        };
        if self.ws.is_some() && ws::is_upgrade(&request) {
            return self.try_upgrade(request, tail).await;
        }
        let response = self.handler.handle(request);
        let close =
            response.close || !http11 || (400..600).contains(&response.status) || req.keep == 1;
        let out = book::hand(req, close, false, true, false, 0, http11, head, true);
        let bytes = render_response(&response, close, head);
        match self.io.write_all(&bytes).await {
            Ok(()) => {
                let next = book::step(
                    out.take(),
                    FACT_WROTE,
                    &self.buf,
                    self.cfg,
                    bytes.len() as u64,
                    bytes.len() as u64,
                    book::now_ms(),
                    0,
                );
                self.buf = tail;
                if next.phase == 2 || next.phase == 5 {
                    let _ = self.io.flush().await;
                    self.graceful_close().await;
                    return Ok(Drive::Close);
                }
                if !self.buf.is_empty() {
                    let pipelined = book::step(
                        next.take(),
                        FACT_BYTES,
                        &self.buf,
                        self.cfg,
                        0,
                        0,
                        book::now_ms(),
                        0,
                    );
                    return Ok(Drive::Again(Box::new(pipelined)));
                }
                self.st = next.take();
                Ok(Drive::Continue)
            }
            Err(_) => {
                let next = book::step(
                    out.take(),
                    FACT_FAILED,
                    &self.buf,
                    self.cfg,
                    0,
                    0,
                    book::now_ms(),
                    0,
                );
                Ok(Drive::Again(Box::new(next)))
            }
        }
    }
}

enum Fill {
    Done,
    Eof,
    TooLarge,
    Malformed,
}

impl<S, H, W> Session<S, H, W>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
    W: WsHandler,
{
    /// Write a protocol error response, then shut the write side and
    /// drain leftover input so the TCP close is a FIN, not a RST that
    /// can wipe the status line the peer has not yet read.
    async fn write_error(&mut self, bytes: Vec<u8>) -> io::Result<Drive> {
        let _ = self.io.write_all(&bytes).await;
        let _ = self.io.flush().await;
        self.graceful_close().await;
        Ok(Drive::Close)
    }

    async fn graceful_close(&mut self) {
        let _ = self.io.shutdown().await;
        let mut junk = [0u8; 512];
        let _ = tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                match Pin::new(&mut self.io).read(&mut junk).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }

    /// Read until the request body framed by `req` is fully buffered.
    /// `Content-Length` is already bounded by `max_body` (the book
    /// answers 413 above it); a chunked body is bounded by its encoded
    /// size, `max_body` plus framing slack.
    async fn fill_body(&mut self, req: StepOut) -> io::Result<Fill> {
        let hend = req.hend as usize;
        let limit = hend
            .saturating_add(self.cfg.max_body as usize)
            .saturating_add((self.cfg.max_body as usize) / 2)
            .saturating_add(64 * 1024);
        // Incremental book scanner: feed only newly read bytes so a
        // 1 MiB body stays linear, while malformed framing after the
        // handoff is still a 400 as soon as it arrives.
        let mut ck = book::chunk_start();
        if req.te == 1 && self.buf.len() > hend {
            ck = book::chunk_feed(ck, &self.buf[hend..]);
        }
        loop {
            let done = if req.te == 1 {
                if book::chunk_is_bad(&ck) {
                    return Ok(Fill::Malformed);
                }
                book::chunk_is_done(&ck)
            } else if req.saw_cl == 1 {
                self.buf.len() >= hend.saturating_add(req.cl as usize)
            } else {
                true
            };
            if done {
                return Ok(Fill::Done);
            }
            if self.buf.len() > limit {
                return Ok(Fill::TooLarge);
            }
            let idle = Duration::from_millis(self.cfg.idle_ms.max(1));
            let want = if req.saw_cl == 1 && req.te != 1 {
                (hend + req.cl as usize - self.buf.len()).min(256 * 1024)
            } else {
                64 * 1024
            };
            let start = self.buf.len();
            self.buf.resize(start + want, 0);
            let read =
                tokio::time::timeout(idle, Pin::new(&mut self.io).read(&mut self.buf[start..]))
                    .await;
            match read {
                Ok(Ok(n)) if n > 0 => {
                    self.buf.truncate(start + n);
                    if req.te == 1 {
                        ck = book::chunk_feed(ck, &self.buf[start..]);
                    }
                }
                Ok(Err(e)) => {
                    self.buf.truncate(start);
                    return Err(e);
                }
                _ => {
                    // EOF or idle timeout mid-body.
                    self.buf.truncate(start);
                    return Ok(Fill::Eof);
                }
            }
        }
    }
}

fn body_of(req: StepOut, buf: &[u8], _cfg: Cfg) -> Result<(Vec<u8>, Vec<u8>), ()> {
    let hend = req.hend as usize;
    if req.te == 1 {
        if !book::chunk_done(req, buf) {
            return Err(());
        }
        let end = book::framed_end(req, buf).min(buf.len());
        if end < hend {
            return Err(());
        }
        let decoded = decode_chunked(&buf[hend..end])?;
        return Ok((decoded, buf[end..].to_vec()));
    }
    let end = book::framed_end(req, buf).min(buf.len());
    if req.saw_cl == 1 {
        let cl = req.cl as usize;
        if hend.saturating_add(cl) > buf.len() {
            return Err(());
        }
        return Ok((buf[hend..hend + cl].to_vec(), buf[end..].to_vec()));
    }
    Ok((Vec::new(), buf[end..].to_vec()))
}

fn decode_chunked(mut s: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        let nl = s.iter().position(|&b| b == b'\n').ok_or(())?;
        let mut line = &s[..nl];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        let size_str = line.split(|&b| b == b';').next().unwrap_or(line);
        let size = parse_hex(size_str)?;
        s = &s[nl + 1..];
        if size == 0 {
            // skip trailers until a blank line
            loop {
                let nl = s.iter().position(|&b| b == b'\n').ok_or(())?;
                let mut line = &s[..nl];
                if line.ends_with(b"\r") {
                    line = &line[..line.len() - 1];
                }
                s = &s[nl + 1..];
                if line.is_empty() {
                    return Ok(out);
                }
            }
        }
        if s.len() < size + 2 {
            return Err(());
        }
        out.extend_from_slice(&s[..size]);
        s = &s[size..];
        if s.starts_with(b"\r\n") {
            s = &s[2..];
        } else if s.starts_with(b"\n") {
            s = &s[1..];
        } else {
            return Err(());
        }
    }
}

fn parse_hex(s: &[u8]) -> Result<usize, ()> {
    if s.is_empty() {
        return Err(());
    }
    let mut n: usize = 0;
    for &b in s {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            b' ' | b'\t' => continue,
            _ => return Err(()),
        };
        n = n
            .checked_mul(16)
            .ok_or(())?
            .checked_add(d as usize)
            .ok_or(())?;
    }
    Ok(n)
}

pub(crate) fn parse_headers(head: &[u8]) -> Vec<Header> {
    let start = match head.iter().position(|&b| b == b'\n') {
        Some(i) => i + 1,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut rest = &head[start..];
    loop {
        if rest.is_empty() || rest == b"\r\n" || rest == b"\n" {
            break;
        }
        let nl = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => i,
            None => break,
        };
        let mut line = &rest[..nl];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        rest = &rest[nl + 1..];
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = String::from_utf8_lossy(&line[..colon]).into_owned();
        let mut value = &line[colon + 1..];
        while value.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            value = &value[1..];
        }
        out.push(Header::new(
            name,
            String::from_utf8_lossy(value).into_owned(),
        ));
    }
    out
}

fn protocol_status(code: u64) -> Vec<u8> {
    let date = imf_fixdate();
    let d = muro__slice_of(date.as_bytes());
    let bytes = match code {
        400 => render::httpMalformed(d),
        413 => render::httpTooLarge(d),
        417 => render::httpExpect(d),
        501 => render::httpNotImplemented(d),
        500 => render::httpInternal(d),
        _ => {
            return status_close(code as u16);
        }
    };
    bytes.as_bytes().to_vec()
}

fn status_close(code: u16) -> Vec<u8> {
    let date = imf_fixdate();
    let reason = crate::handler::default_reason(code);
    format!(
        "HTTP/1.1 {code} {reason}\r\nDate: {date}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn render_response(resp: &Response, close: bool, head: bool) -> Vec<u8> {
    let date = imf_fixdate();
    let status = u64::from(resp.status);
    let reason = resp.reason_phrase();
    let mut extra = String::new();
    for h in &resp.headers {
        if drop_hop_header(&h.name) {
            continue;
        }
        extra.push_str(&h.name);
        extra.push_str(": ");
        extra.push_str(&h.value);
        extra.push_str("\r\n");
    }
    let keep = u64::from(close);
    let omit = u64::from(head || resp.status == 204 || resp.status == 304);
    let body: &[u8] = if omit == 1 { &[] } else { &resp.body };
    // httpRender still writes Content-Length of `body`; for HEAD with a
    // declared length, pass the real body and set omit so the bytes stay
    // off the wire.
    let declared = if head { resp.body.as_slice() } else { body };
    render::httpRender(
        status,
        muro__slice_of(reason.as_bytes()),
        muro__slice_of(date.as_bytes()),
        muro__slice_of(extra.as_bytes()),
        muro__slice_of(declared),
        keep,
        omit,
    )
    .as_bytes()
    .to_vec()
}
