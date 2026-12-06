//! HTTP/1.1 connection: facts in, the `step.muro` book decides, the
//! host reads, writes, and calls the handler.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::book::{
    self, Cfg, FACT_ACCEPTED, FACT_BYTES, FACT_FAILED, FACT_NOW, FACT_PEER, FACT_WROTE, StepOut,
};
use crate::date::{imf_fixdate, with_imf_fixdate};
use crate::handler::{
    Handler, Header, RecycleRequest, Request, Response, drop_hop_header, pooled_copy,
    pooled_from_bytes, recycle_body, recycle_request, recycle_response, take_body, take_body_for,
    take_headers,
};
use crate::muro_rt::muro__slice_of;
use crate::protocol::render;
use crate::protocol::step::St;
use crate::ws::{self, WebSocket, WsHandler};

pub(crate) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Bytes pulled into the connection buffer on one read.
const READ_CHUNK: usize = 16 * 1024;
/// Coalescing flush threshold: a burst is written once `out` reaches
/// this size. The held buffer can be about `OUT_BOUND` plus one more
/// response, and that response may carry a body up to `max_body`.
const OUT_BOUND: usize = 16 * 1024;
/// Largest complete frame kept for a same-connection replay.
const FRAME_CACHE: usize = 2048;
/// Cap on book steps inside one read, so a failed consume cannot spin.
const FUEL: u32 = 100_000;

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
    // RFC 9112 section 2.2: a recipient should ignore one leading empty
    // line. That CRLF is not an HTTP/2 connection preface, so the sniffer
    // has to look at the next line before it chooses HTTP/2.
    let buf = if buf.starts_with(b"\r\n") {
        &buf[2..]
    } else if buf.starts_with(b"\n") {
        &buf[1..]
    } else {
        buf
    };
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
    /// A book result still to apply.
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
    let mut buf = Vec::with_capacity(READ_CHUNK);
    buf.extend_from_slice(seed);
    let out = Vec::with_capacity(OUT_BOUND);
    Session {
        io,
        handler,
        ws,
        cfg,
        scheme: scheme.to_string(),
        peer,
        st: book::read_st(),
        buf,
        pos: 0,
        out,
        now: 0,
        hot: Hot::default(),
    }
    .run()
    .await
}

/// One remembered book result for an identical complete frame.
///
/// The book still decides the first time those bytes are seen. Later
/// requests on this connection replay that result only from a fresh
/// read state, and only when the pending bytes start with the same frame.
#[derive(Default)]
struct Hot {
    ready: bool,
    fields: bool,
    max_body: u64,
    bytes: Vec<u8>,
    out: Option<StepOut>,
    method: String,
    target: String,
    path: String,
    query: String,
    version: String,
    headers: Vec<Header>,
}

struct Session<S, H, W> {
    io: S,
    handler: H,
    ws: Option<W>,
    cfg: Cfg,
    scheme: String,
    peer: Option<SocketAddr>,
    st: St,
    /// Connection buffer. Bytes before `pos` are already answered.
    buf: Vec<u8>,
    pos: usize,
    /// Responses rendered for this burst, flushed together.
    out: Vec<u8>,
    /// `book::now_ms` of the read that produced the current bytes.
    now: u64,
    hot: Hot,
}

impl<S, H, W> Session<S, H, W>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
    W: WsHandler,
{
    fn pending(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            return;
        }
        // Drop the answered prefix once it is at least half the buffer,
        // so a keep-alive connection does not retain every past request.
        if self.pos >= self.buf.len() / 2 {
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(self.buf.len() - self.pos);
            self.pos = 0;
        }
    }

    fn step_pending(&self, st: St, fact: u64, n: u64, owed: u64) -> StepOut {
        let pos = self.pos;
        book::step(st, fact, &self.buf[pos..], self.cfg, n, owed, self.now, 0)
    }

    fn step_prefix(&self, st: St, end: usize, n: u64, owed: u64) -> StepOut {
        let start = self.pos;
        // Only the framed request is offered. `finishWrite` then idles
        // instead of parsing the pipelined tail a second time; the host
        // steps that tail itself, still through the book.
        book::step(
            st,
            FACT_WROTE,
            &self.buf[start..start + end],
            self.cfg,
            n,
            owed,
            self.now,
            0,
        )
    }

    /// Replay a previous book result when this fresh state is looking at
    /// the same complete frame. Anything else goes back to the book.
    fn cache_hit(&self) -> Option<StepOut> {
        if !self.hot.ready || self.hot.max_body != self.cfg.max_body || self.hot.bytes.is_empty() {
            return None;
        }
        let out = self.hot.out?;
        let pending = &self.buf[self.pos..];
        if pending.len() >= self.hot.bytes.len() && pending.starts_with(&self.hot.bytes) {
            Some(out)
        } else {
            None
        }
    }

    fn poll_request(&self, st: St) -> StepOut {
        if book::state_fresh(&st)
            && let Some(hit) = self.cache_hit()
        {
            return hit;
        }
        self.step_pending(st, FACT_BYTES, 0, 0)
    }

    async fn run(mut self) -> io::Result<()> {
        self.now = book::now_ms();
        let accepted = self.step_pending(self.st, FACT_ACCEPTED, 0, 0);
        self.st = accepted.take();
        if !self.pending().is_empty() {
            let out = self.poll_request(self.st);
            match self.act(out).await? {
                Drive::Close => {
                    let _ = self.flush_out().await;
                    return Ok(());
                }
                Drive::Upgrade(up) => {
                    let _ = self.flush_out().await;
                    return self.upgrade(*up).await;
                }
                Drive::Continue | Drive::Again(_) => {}
            }
        }
        loop {
            if self.flush_out().await.is_err() {
                self.graceful_close().await;
                return Ok(());
            }
            let idle = Duration::from_millis(self.cfg.idle_ms.max(1));
            prepare_read(&mut self.buf, READ_CHUNK);
            let read = tokio::time::timeout(idle, read_into(&mut self.io, &mut self.buf)).await;
            match read {
                Ok(Ok(0)) => {
                    let out = self.step_pending(self.st, FACT_PEER, 0, 0);
                    let _ = self.act(out).await;
                    let _ = self.flush_out().await;
                    return Ok(());
                }
                Ok(Ok(_)) => {
                    self.now = book::now_ms();
                    let out = self.poll_request(self.st);
                    match self.act(out).await? {
                        Drive::Close => {
                            let _ = self.flush_out().await;
                            return Ok(());
                        }
                        Drive::Upgrade(up) => {
                            let _ = self.flush_out().await;
                            return self.upgrade(*up).await;
                        }
                        Drive::Continue | Drive::Again(_) => {}
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    let _ = self.step_pending(self.st, FACT_NOW, 0, 0);
                    let _ = self.flush_out().await;
                    return Ok(());
                }
            }
        }
    }

    async fn upgrade(self, (req, seed): (Request, Vec<u8>)) -> io::Result<()> {
        let req = RecycleRequest::new(req);
        let Some(wsh) = self.ws else {
            return Ok(());
        };
        let io: ws::Upgraded = Box::new(self.io);
        let sock = WebSocket::from_raw(io, ws::Role::Server, wsh.config(), seed);
        wsh.serve(req.take(), sock).await;
        Ok(())
    }

    async fn act(&mut self, mut out: StepOut) -> io::Result<Drive> {
        let mut fuel = FUEL;
        loop {
            if fuel == 0 {
                let _ = self.flush_out().await;
                self.graceful_close().await;
                return Ok(Drive::Close);
            }
            fuel -= 1;
            if out.cover == 1 {
                return Ok(Drive::Close);
            }
            if out.phase == 2 || out.phase == 5 {
                if out.status_now == 1 && out.code > 0 {
                    let bytes = protocol_status(out.code);
                    self.out.extend_from_slice(&bytes);
                }
                let _ = self.flush_out().await;
                self.graceful_close().await;
                return Ok(Drive::Close);
            }
            if out.read_more == 1 {
                self.st = out.take();
                return Ok(Drive::Continue);
            }
            if out.span == 6 {
                let bytes = continue_status();
                let n = bytes.len() as u64;
                self.out.extend_from_slice(&bytes);
                if self.flush_out().await.is_err() {
                    out = self.step_pending(out.take(), FACT_FAILED, 0, 0);
                } else {
                    // `contFact` re-reads the whole buffer; do not pass a prefix.
                    out = self.step_pending(out.take(), FACT_WROTE, n, n);
                }
                continue;
            }
            if out.phase == 1 && out.span == 2 {
                let bytes = protocol_status(out.code);
                let n = bytes.len() as u64;
                self.out.extend_from_slice(&bytes);
                if self.flush_out().await.is_err() {
                    out = self.step_pending(out.take(), FACT_FAILED, 0, 0);
                } else {
                    // `keep == 1` on a protocol status, so the book closes
                    // and does not frame requests that were pipelined behind it.
                    out = self.step_pending(out.take(), FACT_WROTE, n, n);
                }
                continue;
            }
            if out.phase == 3 && out.span == 2 {
                match self.serve(out).await? {
                    Drive::Again(next) => {
                        let next = *next;
                        let st = next.take();
                        out = if !self.pending().is_empty() && book::state_fresh(&st) {
                            self.poll_request(st)
                        } else {
                            next
                        };
                        continue;
                    }
                    other => return Ok(other),
                }
            }
            return Ok(Drive::Close);
        }
    }

    async fn serve(&mut self, req: StepOut) -> io::Result<Drive> {
        match self.fill_body(req).await? {
            Fill::Done => {}
            Fill::Eof => {
                let _ = self.flush_out().await;
                self.graceful_close().await;
                return Ok(Drive::Close);
            }
            Fill::TooLarge => return self.fail_status(413).await,
            Fill::Malformed => return self.fail_status(400).await,
        }
        let end = self.frame_end(&req);
        if end == 0 || self.pos + end > self.buf.len() {
            let _ = self.flush_out().await;
            self.graceful_close().await;
            return Ok(Drive::Close);
        }
        let body = match self.copy_body(&req, end) {
            Ok(body) => body,
            Err(()) => return self.fail_status(400).await,
        };
        self.remember_complete(&req, end);
        let (method, target, path, query, version, headers) = self.fields_for(&req, end);
        if body.len() as u64 > self.cfg.max_body {
            recycle_request(Request {
                method,
                target,
                path,
                query,
                version,
                scheme: String::new(),
                headers,
                body,
                peer: None,
                stream_id: 0,
            });
            return self.fail_status(413).await;
        }
        let head = method.eq_ignore_ascii_case("HEAD");
        let http11 = version == "HTTP/1.1";
        let request = Request {
            method,
            target,
            path,
            query,
            version,
            scheme: pooled_copy(&self.scheme),
            headers,
            body,
            peer: self.peer,
            stream_id: 0,
        };
        if self.ws.is_some() && ws::is_upgrade(&request) {
            let tail = self.pending()[end..].to_vec();
            return self.try_upgrade(request, tail).await;
        }
        let mut request = request;
        let response = self.handler.handle_mut(&mut request);
        let close =
            response.close || !http11 || (400..600).contains(&response.status) || req.keep == 1;
        let wrote = book::hand(req, close, false, true, false, 0, http11, head, true);
        let before = self.out.len();
        with_imf_fixdate(|date| {
            append_response(&mut self.out, &response, close, head, date);
        });
        recycle_response(response);
        recycle_request(request);
        let n = (self.out.len() - before) as u64;
        if self.out.len() >= OUT_BOUND && self.flush_out().await.is_err() {
            self.graceful_close().await;
            return Ok(Drive::Close);
        }
        let next = self.step_prefix(wrote.take(), end, n, n);
        self.consume(end);
        if next.phase == 2 || next.phase == 5 {
            let _ = self.flush_out().await;
            self.graceful_close().await;
            return Ok(Drive::Close);
        }
        // StepOut is Copy, so this typestate stays in `next` as well.
        // frame_end consults `self.st` on the replay path, so it must
        // not lag behind on Drive::Again.
        self.st = next.take();
        if !self.pending().is_empty() {
            return Ok(Drive::Again(Box::new(next)));
        }
        Ok(Drive::Continue)
    }

    fn frame_end(&self, req: &StepOut) -> usize {
        // `self.st` is the typestate after the previous request. Use it
        // (kept in sync on Drive::Again) rather than `req`, which is
        // already a framed handoff and is not a fresh read state.
        if book::state_fresh(&self.st)
            && let Some(hit) = self.cache_hit()
            && hit.hend == req.hend
            && hit.te == req.te
            && hit.saw_cl == req.saw_cl
            && hit.cl == req.cl
            && hit.keep == req.keep
        {
            return self.hot.bytes.len();
        }
        let pending = &self.buf[self.pos..];
        book::framed_end(*req, pending).min(pending.len())
    }

    fn copy_body(&self, req: &StepOut, end: usize) -> Result<Vec<u8>, ()> {
        let pending = self.pending();
        let hend = req.hend as usize;
        if hend > end || end > pending.len() {
            return Err(());
        }
        if req.te == 1 {
            let frame = &pending[..end];
            if !book::chunk_done(*req, frame) {
                return Err(());
            }
            return decode_chunked(&frame[hend..]);
        }
        if req.saw_cl == 1 {
            let cl = req.cl as usize;
            if hend.saturating_add(cl) > end {
                return Err(());
            }
            let mut body = take_body_for(cl);
            body.extend_from_slice(&pending[hend..hend + cl]);
            return Ok(body);
        }
        Ok(take_body_for(0))
    }

    /// Remember a complete handler frame. A miss leaves the previous
    /// entry in place, so one large POST does not drop a small GET.
    fn remember_complete(&mut self, req: &StepOut, end: usize) {
        if !(req.phase == 3 && req.span == 2 && end > 0 && end <= FRAME_CACHE) {
            return;
        }
        let pos = self.pos;
        if pos + end > self.buf.len() {
            return;
        }
        // An `Expect` header can owe `100 Continue` before the handler.
        // Replaying the handler handoff would skip that book step.
        if header_named(
            &self.buf[pos..pos + (req.hend as usize).min(end)],
            b"expect",
        ) {
            return;
        }
        let same = self.hot.ready
            && self.hot.bytes.len() == end
            && self.buf[pos..pos + end] == self.hot.bytes[..];
        if same {
            self.hot.out = Some(*req);
            self.hot.max_body = self.cfg.max_body;
            return;
        }
        self.hot.bytes.clear();
        self.hot.bytes.extend_from_slice(&self.buf[pos..pos + end]);
        self.hot.out = Some(*req);
        self.hot.max_body = self.cfg.max_body;
        self.hot.ready = true;
        self.hot.fields = false;
    }

    fn fields_for(
        &mut self,
        req: &StepOut,
        end: usize,
    ) -> (String, String, String, String, String, Vec<Header>) {
        let fields_hit = self.hot.ready
            && self.hot.fields
            && !self.hot.bytes.is_empty()
            && self.buf[self.pos..].starts_with(&self.hot.bytes);
        if fields_hit {
            let method = pooled_copy(&self.hot.method);
            let target = pooled_copy(&self.hot.target);
            let path = pooled_copy(&self.hot.path);
            let query = pooled_copy(&self.hot.query);
            let version = pooled_copy(&self.hot.version);
            let headers = self.cached_headers();
            return (method, target, path, query, version, headers);
        }
        let hend = (req.hend as usize).min(end);
        let (method, target, path, query, version, headers) = {
            let pending = self.pending();
            let frame = &pending[..end.min(pending.len())];
            let views = book::views(frame);
            let headers = parse_headers(frame.get(..hend).unwrap_or(&[]));
            (
                pooled_from_bytes(&views.method),
                pooled_from_bytes(&views.target),
                pooled_from_bytes(&views.path),
                pooled_from_bytes(&views.query),
                pooled_from_bytes(&views.version),
                headers,
            )
        };
        self.store_fields(&method, &target, &path, &query, &version, &headers);
        (method, target, path, query, version, headers)
    }

    fn cached_headers(&self) -> Vec<Header> {
        let mut headers = take_headers();
        headers.clear();
        for header in &self.hot.headers {
            headers.push(Header {
                name: pooled_copy(&header.name),
                value: pooled_copy(&header.value),
            });
        }
        headers
    }

    fn store_fields(
        &mut self,
        method: &str,
        target: &str,
        path: &str,
        query: &str,
        version: &str,
        headers: &[Header],
    ) {
        if !(self.hot.ready && self.buf[self.pos..].starts_with(&self.hot.bytes)) {
            return;
        }
        self.hot.method = pooled_copy(method);
        self.hot.target = pooled_copy(target);
        self.hot.path = pooled_copy(path);
        self.hot.query = pooled_copy(query);
        self.hot.version = pooled_copy(version);
        self.hot.headers.clear();
        for header in headers {
            self.hot.headers.push(Header {
                name: pooled_copy(&header.name),
                value: pooled_copy(&header.value),
            });
        }
        self.hot.fields = true;
    }

    async fn try_upgrade(&mut self, request: Request, tail: Vec<u8>) -> io::Result<Drive> {
        // RecycleRequest recycles on every exit except take(), so a
        // failed flush or a `?` write cannot drop the request unpooled.
        let request = RecycleRequest::new(request);
        let Some(wsh) = self.ws.as_ref() else {
            return Ok(Drive::Close);
        };
        let accepted = ws::handshake::validate(request.get()).and_then(|key| {
            let proto = wsh.accept(request.get())?;
            if let Some(p) = proto.as_deref() {
                let offered = ws::handshake::offered_protocols(request.get());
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
                if self.flush_out().await.is_err() {
                    return Ok(Drive::Close);
                }
                let head =
                    ws::handshake::switching_protocols(&key, proto.as_deref(), &imf_fixdate());
                self.io.write_all(&head).await?;
                self.io.flush().await?;
                Ok(Drive::Upgrade(Box::new((request.take(), tail))))
            }
            Err(resp) => {
                with_imf_fixdate(|date| {
                    append_response(&mut self.out, &resp, true, false, date);
                });
                recycle_response(resp);
                let _ = self.flush_out().await;
                self.graceful_close().await;
                Ok(Drive::Close)
            }
        }
    }

    async fn fail_status(&mut self, code: u64) -> io::Result<Drive> {
        let bytes = protocol_status(code);
        self.out.extend_from_slice(&bytes);
        let _ = self.flush_out().await;
        self.graceful_close().await;
        Ok(Drive::Close)
    }

    async fn flush_out(&mut self) -> io::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let result = self.io.write_all(&self.out).await;
        // A partial write must not be sent again.
        self.out.clear();
        result?;
        self.io.flush().await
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
    async fn fill_body(&mut self, req: StepOut) -> io::Result<Fill> {
        let hend = req.hend as usize;
        let limit = hend
            .saturating_add(self.cfg.max_body as usize)
            .saturating_add((self.cfg.max_body as usize) / 2)
            .saturating_add(64 * 1024);
        let mut ck = book::chunk_start();
        if req.te == 1 && self.pending().len() > hend {
            ck = book::chunk_feed(ck, &self.pending()[hend..]);
        }
        loop {
            let have = self.pending().len();
            let done = if req.te == 1 {
                if book::chunk_is_bad(&ck) {
                    return Ok(Fill::Malformed);
                }
                book::chunk_is_done(&ck)
            } else if req.saw_cl == 1 {
                have >= hend.saturating_add(req.cl as usize)
            } else {
                true
            };
            if done {
                return Ok(Fill::Done);
            }
            if have > limit {
                return Ok(Fill::TooLarge);
            }
            // Queued bytes (including `100 Continue`) must leave before
            // this read, or a client waiting on the interim never sends
            // the body.
            if self.flush_out().await.is_err() {
                return Ok(Fill::Eof);
            }
            let idle = Duration::from_millis(self.cfg.idle_ms.max(1));
            let want = if req.saw_cl == 1 && req.te != 1 {
                (hend + req.cl as usize - have).clamp(1, 256 * 1024)
            } else {
                64 * 1024
            };
            prepare_read(&mut self.buf, want);
            let read = tokio::time::timeout(idle, read_into(&mut self.io, &mut self.buf)).await;
            match read {
                Ok(Ok(n)) if n > 0 => {
                    self.now = book::now_ms();
                    if req.te == 1 {
                        let pending = self.pending();
                        let start = pending.len() - n;
                        ck = book::chunk_feed(ck, &pending[start..]);
                    }
                }
                Ok(Err(e)) => return Err(e),
                _ => return Ok(Fill::Eof),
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

/// Leave spare capacity for about one read. `Vec`'s `BufMut` reports
/// every spare byte, so a buffer left huge by a large body is shrunk.
/// A modest overallocation is kept: shrinking it on every read would
/// allocate again.
fn prepare_read(buf: &mut Vec<u8>, want: usize) {
    let want = want.max(1);
    if buf.capacity().saturating_sub(buf.len()) < want {
        buf.reserve(want);
    }
    let spare = buf.capacity().saturating_sub(buf.len());
    if spare > want.saturating_mul(4) {
        buf.shrink_to(buf.len() + want);
    }
}

async fn read_into<R: AsyncRead + Unpin>(io: &mut R, buf: &mut Vec<u8>) -> io::Result<usize> {
    Pin::new(io).read_buf(buf).await
}

fn decode_chunked(s: &[u8]) -> Result<Vec<u8>, ()> {
    match decode_chunked_inner(s) {
        Ok(out) => Ok(out),
        Err(out) => {
            recycle_body(out);
            Err(())
        }
    }
}

fn decode_chunked_inner(mut s: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    // Stay as strict as the book: only CRLF line endings, and no
    // whitespace inside the chunk-size hex. Optional BWS is allowed
    // after the size, before a chunk-ext semicolon (RFC 9112 7.1.1).
    let mut out = take_body();
    out.clear();
    loop {
        let line = match crlf_line(&mut s) {
            Ok(line) => line,
            Err(()) => return Err(out),
        };
        let size = match parse_chunk_size(line) {
            Ok(size) => size,
            Err(()) => return Err(out),
        };
        if size == 0 {
            loop {
                let line = match crlf_line(&mut s) {
                    Ok(line) => line,
                    Err(()) => return Err(out),
                };
                if line.is_empty() {
                    return Ok(out);
                }
            }
        }
        if s.len() < size + 2 {
            return Err(out);
        }
        out.extend_from_slice(&s[..size]);
        s = &s[size..];
        if s.starts_with(b"\r\n") {
            s = &s[2..];
        } else {
            return Err(out);
        }
    }
}

fn crlf_line<'a>(s: &mut &'a [u8]) -> Result<&'a [u8], ()> {
    let nl = s.iter().position(|&b| b == b'\n').ok_or(())?;
    if nl == 0 || s[nl - 1] != b'\r' {
        return Err(());
    }
    let line = &s[..nl - 1];
    *s = &s[nl + 1..];
    Ok(line)
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, ()> {
    let mut i = 0;
    while i < line.len() && line[i].is_ascii_hexdigit() {
        i += 1;
    }
    let size = parse_hex(&line[..i])?;
    while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
        i += 1;
    }
    if i < line.len() && line[i] != b';' {
        return Err(());
    }
    Ok(size)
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

/// True when a header block carries `name` (compared ASCII-case-insensitively).
fn header_named(head: &[u8], name: &[u8]) -> bool {
    let Some(start) = head.iter().position(|&b| b == b'\n') else {
        return false;
    };
    let mut rest = &head[start + 1..];
    while !rest.is_empty() && rest != b"\r\n" && rest != b"\n" {
        let nl = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let mut line = &rest[..nl.min(rest.len())];
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        rest = rest.get(nl + 1..).unwrap_or(&[]);
        if line.is_empty() {
            break;
        }
        let field = line.split(|&b| b == b':').next().unwrap_or(line);
        if field.eq_ignore_ascii_case(name) {
            return true;
        }
    }
    false
}

pub(crate) fn parse_headers(head: &[u8]) -> Vec<Header> {
    let mut out = take_headers();
    out.clear();
    let start = match head.iter().position(|&b| b == b'\n') {
        Some(i) => i + 1,
        None => return out,
    };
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
        let mut value = &line[colon + 1..];
        while value.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            value = &value[1..];
        }
        out.push(Header {
            name: pooled_from_bytes(&line[..colon]),
            value: pooled_from_bytes(value),
        });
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

fn continue_status() -> Vec<u8> {
    let date = imf_fixdate();
    render::httpContinue(muro__slice_of(date.as_bytes()))
        .as_bytes()
        .to_vec()
}

fn status_close(code: u16) -> Vec<u8> {
    let date = imf_fixdate();
    let reason = crate::handler::default_reason(code);
    format!(
        "HTTP/1.1 {code} {reason}\r\nDate: {date}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn push_u64(out: &mut Vec<u8>, mut n: u64) {
    if n == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out.extend_from_slice(&buf[i..]);
}

/// Bytes of one response, matching `render::httpRender` for the same inputs.
fn append_response(out: &mut Vec<u8>, resp: &Response, close: bool, head: bool, date: &str) {
    let omit = head || resp.status == 204 || resp.status == 304;
    let declared = if head || !omit { resp.body.len() } else { 0 };
    out.reserve(96 + date.len() + resp.headers.len() * 24 + resp.body.len());
    out.extend_from_slice(b"HTTP/1.1 ");
    push_u64(out, u64::from(resp.status));
    out.push(b' ');
    out.extend_from_slice(resp.reason_phrase().as_bytes());
    out.extend_from_slice(b"\r\nDate: ");
    out.extend_from_slice(date.as_bytes());
    if close {
        out.extend_from_slice(b"\r\nConnection: close\r\nContent-Length: ");
    } else {
        out.extend_from_slice(b"\r\nConnection: keep-alive\r\nContent-Length: ");
    }
    push_u64(out, declared as u64);
    out.extend_from_slice(b"\r\n");
    for header in &resp.headers {
        if drop_hop_header(&header.name) {
            continue;
        }
        out.extend_from_slice(header.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(header.value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if !omit {
        out.extend_from_slice(&resp.body);
    }
}

#[cfg(test)]
mod tests {
    use super::{Prelude, classify_preface};

    #[test]
    fn one_leading_empty_line_stays_http1() {
        let req = b"\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n";
        assert_eq!(classify_preface(req, true), Prelude::Http1);
        assert_eq!(
            classify_preface(b"\nGET / HTTP/1.0\r\n\r\n", true),
            Prelude::Http1
        );
        // No request line yet: keep reading, do not call it an HTTP/2 preface.
        assert_eq!(classify_preface(b"\r\n", true), Prelude::Http1);
        assert_eq!(
            classify_preface(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", true),
            Prelude::H2c
        );
    }

    use super::append_response;
    use crate::handler::{Header, Response};
    use crate::muro_rt::muro__slice_of;
    use crate::protocol::render;

    fn book_render(resp: &Response, close: bool, head: bool, date: &str) -> Vec<u8> {
        let omit = head || resp.status == 204 || resp.status == 304;
        let wire: &[u8] = if omit { &[] } else { &resp.body };
        let declared: &[u8] = if head { resp.body.as_slice() } else { wire };
        let mut extra = String::new();
        for header in &resp.headers {
            if crate::handler::drop_hop_header(&header.name) {
                continue;
            }
            extra.push_str(&header.name);
            extra.push_str(": ");
            extra.push_str(&header.value);
            extra.push_str("\r\n");
        }
        render::httpRender(
            u64::from(resp.status),
            muro__slice_of(resp.reason_phrase().as_bytes()),
            muro__slice_of(date.as_bytes()),
            muro__slice_of(extra.as_bytes()),
            muro__slice_of(declared),
            u64::from(close),
            u64::from(omit),
        )
        .as_bytes()
        .to_vec()
    }

    #[test]
    fn append_matches_render_book() {
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let samples = [
            (Response::text(200, "hello\n"), false, false),
            (Response::new(204, Vec::new()), false, false),
            (Response::new(304, b"hidden".to_vec()), false, false),
            (Response::text(200, "hello\n"), false, true),
            (
                Response::new(200, b"z".to_vec())
                    .with_header("connection", "close")
                    .with_header("x-a", "b"),
                true,
                false,
            ),
            (
                Response {
                    status: 201,
                    reason: "Made".into(),
                    headers: vec![Header::new("x-b", "c")],
                    body: b"ok".to_vec(),
                    close: false,
                },
                false,
                false,
            ),
        ];
        for (resp, close, head) in samples {
            let mut got = Vec::new();
            append_response(&mut got, &resp, close, head, date);
            let expect = book_render(&resp, close, head, date);
            assert_eq!(
                got, expect,
                "close={close} head={head} status={}",
                resp.status
            );
        }
    }
}
