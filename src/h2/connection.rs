//! One HTTP/2 connection as a value: bytes in, frames out.
//!
//! Protocol decisions come from the emitted `h2`, `hpack`, and `h2sem`
//! books. This module keeps buffers, the stream table, and the write
//! queue, following `c/host_h2.c` of muro-http.

use crate::h2::err_word;
use crate::h2::headers::{self, MAX_HEADER_LIST_SIZE, Table};
use crate::h2::memo::{self, ReqMemo, RespMemos};
use crate::handler::{
    Handler, Header, Request, pooled_copy, pooled_from_bytes, recycle_body, recycle_headers,
    recycle_request, recycle_response, recycle_string, take_headers,
};
use crate::muro_rt::{muro__slice, muro__slice_of, muro__slice_sub};
use crate::protocol::h2::{
    self, Class, ErrCode, Event, Fault, FrameType, Preface, Role, StreamState,
};
use crate::protocol::h2sem::{self, Mode};

const OUT_PAUSE: usize = 1 << 20;
const TABLE_SIZE: u64 = 4096;
const CONN_WU: u64 = 1_048_576;
const IN_MAX: usize = 256 * 1024;
const HDR_MAX: usize = 65_536;
/// Field lists kept after a stream drops its own, so the next request
/// reuses the name and value buffers. Bounded like the header pool.
const FIELD_SHELLS: usize = 32;
const BLOCK_POOL_MAX: usize = 256;
const HDR_POOL_MAX: usize = 32;
pub const DEFAULT_STREAMS: i32 = 100;
pub const MAX_STREAMS: i32 = 256;
const DEFAULT_MAX_BODY: u64 = 8_388_608;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recv {
    Ok,
    Stream,
    Conn,
}

struct Stream {
    id: u64,
    st: StreamState,
    send_win: i64,
    recv_win: i64,
    used: bool,
    headers_done: bool,
    from_memo: bool,
    hdr_es: bool,
    end_recv: bool,
    responded: bool,
    discard: bool,
    rst_sent: bool,
    /// Peer sent RST_STREAM; further DATA/HEADERS are STREAM_CLOSED
    /// (RFC 9113 5.1) and must not produce a stream WINDOW_UPDATE.
    rst_recv: bool,
    block_drop: bool,
    len_fault: bool,
    has_len: u64,
    length: u64,
    got: u64,
    hdr: Vec<u8>,
    fields: Vec<(Vec<u8>, Vec<u8>)>,
    req_body: Vec<u8>,
    resp_ready: bool,
    resp_hdr_sent: bool,
    resp_no_body: bool,
    resp_block: Vec<u8>,
    resp_block_off: usize,
    resp_body: Vec<u8>,
    resp_body_off: usize,
    /// The fast path sent the end of the response during the current
    /// input, closing the stream before later frames of that input
    /// were parsed. Until the input ends, received frames see the
    /// stream as half-closed (remote), as when responses waited for
    /// `pump`.
    closed_early: bool,
}

impl Stream {
    fn new(id: u64, send_win: i64) -> Self {
        Self {
            id,
            st: h2::ssIdle(),
            send_win,
            recv_win: h2sem::defaultWindow(),
            used: true,
            headers_done: false,
            from_memo: false,
            hdr_es: false,
            end_recv: false,
            responded: false,
            discard: false,
            rst_sent: false,
            rst_recv: false,
            block_drop: false,
            len_fault: false,
            has_len: 0,
            length: 0,
            got: 0,
            hdr: Vec::new(),
            fields: Vec::new(),
            req_body: Vec::new(),
            resp_ready: false,
            resp_hdr_sent: false,
            resp_no_body: false,
            resp_block: Vec::new(),
            resp_block_off: 0,
            resp_body: Vec::new(),
            resp_body_off: 0,
            closed_early: false,
        }
    }

    /// Drop every buffer the stream still holds. The slot stays in the
    /// table until it is reused, so a finished or abandoned stream must
    /// not keep its request fields, header block, or response block
    /// alive in the meantime. Bodies go back to the pool.
    fn clear_buffers(&mut self) {
        self.fields = Vec::new();
        self.hdr = Vec::new();
        self.resp_block = Vec::new();
        self.resp_block_off = 0;
        recycle_body(std::mem::take(&mut self.req_body));
        recycle_body(std::mem::take(&mut self.resp_body));
        self.resp_body_off = 0;
    }

    fn is_active(&self) -> bool {
        matches!(
            self.st,
            StreamState::ssOpen
                | StreamState::ssHalfClosedLocal
                | StreamState::ssHalfClosedRemote
                | StreamState::ssReservedLocal
                | StreamState::ssReservedRemote
        )
    }
}

/// The connection queued a GOAWAY (or is already closing). Write any
/// pending bytes, then close the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closing;

impl std::fmt::Display for Closing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HTTP/2 connection is closing")
    }
}

impl std::error::Error for Closing {}

/// One HTTP/2 connection. Feed plaintext (already decrypted) with
/// [`Connection::input`]; take bytes to write with [`Connection::take_out`].
pub struct Connection<H> {
    handler: H,
    max_body: u64,
    preface_ok: bool,
    saw_settings: bool,
    goaway: bool,
    peer_goaway: bool,
    conn_wu_sent: bool,
    expect: u64,
    last_sid: u64,
    peer_max_frame: u64,
    our_max_frame: u64,
    peer_init_window: u64,
    send_conn: i64,
    recv_conn: i64,
    dec: Table,
    /// Last request block that did not change `dec`. The same octets at
    /// the same table generation are the same fields and the same verdict.
    req_memo: ReqMemo,
    resp_memos: RespMemos,
    field_shells: Vec<Vec<(Vec<u8>, Vec<u8>)>>,
    block_pool: Vec<Vec<u8>>,
    hdr_pool: Vec<Vec<u8>>,
    streams: Vec<Stream>,
    /// Stream id of each slot, or 0 when the slot is free. Lookups read
    /// this instead of the stream records, which hold the header buffers.
    live_id: Vec<u64>,
    free_slots: Vec<usize>,
    active_streams: usize,
    batch_completed: usize,
    live_slots: usize,
    pending_responses: usize,
    /// Stream ids reset (by the peer or by us) while frames of the
    /// current input were parsed. A fast-path response framed for one of
    /// them during this input is removed before the input returns, as
    /// when every response waited for `pump`.
    reset_in_input: Vec<u64>,
    /// Stream ids whose slot was freed after the fast path closed them
    /// during the current input.
    freed_in_input: Vec<(u64, i64)>,
    /// Stream ids for which RST_STREAM was written during the current
    /// input.
    rst_emitted_in_input: Vec<u64>,
    /// Slots marked `closed_early` during the current input.
    closed_early_slots: Vec<usize>,
    req_scratch: Request,
    batch_date: Option<[u8; 29]>,
    max_streams: i32,
    inp: Vec<u8>,
    out: Vec<u8>,
    skip: usize,
    scheme: String,
    last_fault: u64,
}

impl<H: Handler> Connection<H> {
    pub fn new(handler: H, max_body: u64, max_streams: i32, scheme: &str) -> Option<Self> {
        let max_streams = if max_streams == 0 {
            DEFAULT_STREAMS
        } else {
            max_streams
        };
        if !(1..=MAX_STREAMS).contains(&max_streams) {
            return None;
        }
        let max_body = if max_body == 0 {
            DEFAULT_MAX_BODY
        } else {
            max_body
        };
        let mut c = Self {
            handler,
            max_body,
            preface_ok: false,
            saw_settings: false,
            goaway: false,
            peer_goaway: false,
            conn_wu_sent: false,
            expect: 0,
            last_sid: 0,
            peer_max_frame: h2::defaultMaxFrame(),
            our_max_frame: h2::defaultMaxFrame(),
            peer_init_window: h2sem::defaultWindow() as u64,
            send_conn: h2sem::defaultWindow(),
            recv_conn: h2sem::defaultWindow(),
            dec: Table::new(TABLE_SIZE),
            req_memo: ReqMemo::new(),
            resp_memos: RespMemos::new(),
            field_shells: Vec::new(),
            block_pool: Vec::new(),
            hdr_pool: Vec::new(),
            streams: Vec::new(),
            live_id: Vec::new(),
            free_slots: Vec::new(),
            active_streams: 0,
            batch_completed: 0,
            live_slots: 0,
            pending_responses: 0,
            reset_in_input: Vec::new(),
            freed_in_input: Vec::new(),
            rst_emitted_in_input: Vec::new(),
            closed_early_slots: Vec::new(),
            req_scratch: Request {
                method: String::new(),
                target: String::new(),
                path: String::new(),
                query: String::new(),
                version: String::new(),
                scheme: String::new(),
                headers: Vec::new(),
                body: Vec::new(),
                peer: None,
                stream_id: 0,
            },
            batch_date: None,
            max_streams,
            inp: Vec::new(),
            out: Vec::new(),
            skip: 0,
            scheme: scheme.to_string(),
            last_fault: 0,
        };
        c.queue_preface_settings();
        Some(c)
    }

    pub fn is_closing(&self) -> bool {
        self.goaway
    }

    pub fn take_out(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    pub fn pending(&self) -> &[u8] {
        &self.out
    }

    pub(crate) fn clear_out(&mut self) {
        self.out.clear();
        if self.out.capacity() > 256 * 1024 {
            self.out.shrink_to(64 * 1024);
        }
    }

    fn batch_date(&mut self) -> [u8; 29] {
        if let Some(d) = self.batch_date {
            return d;
        }
        let d = memo::current_date();
        self.batch_date = Some(d);
        d
    }

    pub fn peer_closed(&mut self) {
        if !self.goaway {
            self.goaway_code(0);
        }
        // The peer is gone, so no further DATA will be written. Return
        // any response bodies still held by closed or abandoned streams.
        self.release_done();
    }

    pub fn idle(&mut self) {
        self.peer_closed();
    }

    /// Append plaintext bytes. `Err` means a connection error is queued;
    /// write what is pending, then close.
    pub fn input(&mut self, p: &[u8]) -> Result<(), Closing> {
        self.feed(p).map_err(|()| Closing)
    }

    fn feed(&mut self, p: &[u8]) -> Result<(), ()> {
        if self.goaway {
            return Err(());
        }
        if self.inp.len().saturating_add(p.len()) > IN_MAX {
            self.goaway_code(err_word(ErrCode::enhanceYourCalm));
            self.release_done();
            return Err(());
        }
        self.inp.extend_from_slice(p);
        self.drive()
    }

    fn drive(&mut self) -> Result<(), ()> {
        // Responses can be framed straight into `out` while frames are
        // parsed. A later frame in the same input can still turn the
        // connection into GOAWAY, and then those responses must not be
        // written, as when every response waited for `pump`.
        let out_before = self.out.len();
        self.reset_in_input.clear();
        self.begin_input_records();
        let rc = self.process_in();
        if rc.is_err() && !self.goaway {
            self.goaway_code(err_word(ErrCode::internalError));
        }
        if !self.goaway {
            self.pump();
            if !self.reset_in_input.is_empty() {
                self.drop_reset_responses_since(out_before);
            }
        } else {
            // `pump` is what normally returns closed-stream bodies to the
            // pool. A connection error skips it so GOAWAY framing stays
            // as queued; recycle those buffers anyway.
            self.release_done();
            self.drop_responses_since(out_before);
        }
        if self.goaway { Err(()) } else { rc }
    }

    /// Remove HEADERS, CONTINUATION and DATA frames appended to `out`
    /// at or after `from`, keeping connection frames and GOAWAY in order.
    fn drop_responses_since(&mut self, from: usize) {
        let from = from.min(self.out.len());
        let mut read = from;
        let mut write = from;
        while read + 9 <= self.out.len() {
            let b = &self.out[read..read + 9];
            let len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize;
            let ty = b[3];
            let end = (read + 9 + len).min(self.out.len());
            let ty = u64::from(ty);
            let response = ty == typ(FrameType::ftData)
                || ty == typ(FrameType::ftHeaders)
                || ty == typ(FrameType::ftContinuation);
            if !response {
                self.out.copy_within(read..end, write);
                write += end - read;
            }
            read = end;
        }
        self.out.truncate(write);
    }

    /// Remove HEADERS, CONTINUATION and DATA frames appended to `out`
    /// at or after `from` on streams reset during this input, keeping
    /// every other frame in order.
    fn drop_reset_responses_since(&mut self, from: usize) {
        let from = from.min(self.out.len());
        let mut read = from;
        let mut write = from;
        while read + 9 <= self.out.len() {
            let b = &self.out[read..read + 9];
            let len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize;
            let ty = u64::from(b[3]);
            let sid = u64::from(u32::from_be_bytes([b[5], b[6], b[7], b[8]]) & 0x7fff_ffff);
            let end = (read + 9 + len).min(self.out.len());
            let response = ty == typ(FrameType::ftData)
                || ty == typ(FrameType::ftHeaders)
                || ty == typ(FrameType::ftContinuation);
            if !(response && self.reset_in_input.contains(&sid)) {
                self.out.copy_within(read..end, write);
                write += end - read;
            }
            read = end;
        }
        self.out.truncate(write);
    }

    /// Parse every complete frame buffered in `inp`.
    ///
    /// The books read one shared snapshot of the buffer per pass: each
    /// frame is a `muro__slice_sub` view at the read cursor, so a pass
    /// over many small frames (`-m 100` multiplexing) copies the buffer
    /// once instead of once per frame. The consumed prefix is dropped
    /// once, at the end of the pass.
    fn process_in(&mut self) -> Result<(), ()> {
        self.batch_date = None;
        self.batch_completed = 0;
        let snap = muro__slice_of(&self.inp);
        let mut at = 0;
        let rc = self.process_frames(&snap, &mut at);
        self.inp.drain(..at.min(self.inp.len()));
        self.batch_date = None;
        self.batch_completed = 0;
        rc
    }

    fn process_frames(&mut self, snap: &muro__slice, at: &mut usize) -> Result<(), ()> {
        let total = snap.len();
        let mut guard = 0u32;
        while !self.goaway && self.out.len() < OUT_PAUSE && guard < 100_000 {
            guard += 1;
            let rest = total - *at;
            if self.skip > 0 {
                let n = self.skip.min(rest);
                *at += n;
                self.skip -= n;
                if self.skip > 0 || *at == total {
                    return Ok(());
                }
                continue;
            }
            let view = muro__slice_sub(snap.clone(), *at as u64, rest as u64);
            if !self.preface_ok {
                let pre = h2::checkPreface(view);
                if pre == Preface::prefacePartial {
                    return Ok(());
                }
                if pre == Preface::prefaceBad {
                    self.goaway_code(err_word(ErrCode::protocolError));
                    return Err(());
                }
                *at += (h2::prefaceLen() as usize).min(rest);
                self.preface_ok = true;
                if !self.conn_wu_sent {
                    self.conn_wu_sent = true;
                    if self.send_wu_conn(CONN_WU).is_err() {
                        return Err(());
                    }
                }
                continue;
            }
            if rest < 9 {
                return Ok(());
            }
            let v = h2::checkFrame(
                view.clone(),
                self.our_max_frame,
                Role::roleServer,
                self.expect,
            );
            let cls = h2::classOf(v);
            if cls == Class::clsMore {
                return Ok(());
            }
            let len = h2::hdrLen(view.clone());
            let ty = h2::hdrType(view.clone());
            let flags = h2::hdrFlags(view.clone());
            let sid = h2::hdrSid(view.clone());
            let frame_len = 9 + len as usize;
            if rest < frame_len {
                if cls == Class::clsConn {
                    self.goaway_code(err_word(h2::codeOf(v)));
                    return Err(());
                }
                if cls == Class::clsStream
                    && ty != typ(FrameType::ftHeaders)
                    && ty != typ(FrameType::ftContinuation)
                {
                    let recv = self.state_recv(ty, flags, sid);
                    if recv == Recv::Conn {
                        return Err(());
                    }
                    let code = err_word(h2::codeOf(v));
                    if let Some(i) = self.find_stream(sid) {
                        self.stream_rst(i, code);
                    } else if sid != 0 {
                        self.emit_rst(sid, code);
                    }
                    self.skip = frame_len - rest;
                    *at = total;
                    return Ok(());
                }
                return Ok(());
            }
            let ecode = h2::codeOf(v);
            let payload = &view.as_bytes()[9..frame_len];
            if self
                .handle_frame(ty, flags, sid, cls, ecode, payload)
                .is_err()
            {
                return Err(());
            }
            if !self.goaway {
                self.expect = h2::nextExpect(ty, flags, sid, self.expect);
            }
            *at += frame_len;
        }
        if self.goaway { Err(()) } else { Ok(()) }
    }

    fn handle_frame(
        &mut self,
        ty: u64,
        flags: u64,
        sid: u64,
        cls: Class,
        ecode: ErrCode,
        payload: &[u8],
    ) -> Result<(), ()> {
        if !self.saw_settings && (ty != typ(FrameType::ftSettings) || flags & h2::flagAck() != 0) {
            self.goaway_code(err_word(ErrCode::protocolError));
            return Err(());
        }
        if ty == typ(FrameType::ftHeaders) && sid != 0 && sid & 1 == 0 {
            self.goaway_code(err_word(ErrCode::protocolError));
            return Err(());
        }
        if cls == Class::clsConn {
            self.goaway_code(err_word(ecode));
            return Err(());
        }
        if cls == Class::clsIgnore {
            return Ok(());
        }
        if cls == Class::clsStream {
            let headers = ty == typ(FrameType::ftHeaders);
            let recv = self.state_recv(ty, flags, sid);
            if recv == Recv::Conn {
                return Err(());
            }
            if headers && self.find_stream(sid).is_none() && sid > self.last_sid {
                self.alloc_stream(sid);
                if sid > self.last_sid {
                    self.last_sid = sid;
                }
                let _ = self.state_recv(ty, flags, sid);
            }
            let code = err_word(ecode);
            if let Some(i) = self.find_stream(sid) {
                self.stream_rst(i, code);
            } else if sid != 0 {
                self.emit_rst(sid, code);
            }
            if headers {
                // The slot may have been freed after the fast path
                // closed the stream in this input. The block still has
                // to be decoded so the HPACK table stays in step.
                let slot = match self.find_stream(sid) {
                    Some(i) => Some(i),
                    None if sid != 0 => self.revive_dropped_block(sid),
                    None => None,
                };
                if let Some(i) = slot {
                    self.streams[i].block_drop = true;
                    return self.take_hdr_frag(i, flags, payload, true);
                }
            }
            return Ok(());
        }
        if ty == typ(FrameType::ftSettings) {
            return self.on_settings(payload, flags);
        }
        if ty == typ(FrameType::ftPing) {
            if flags & h2::flagAck() != 0 {
                return Ok(());
            }
            self.put_frame(8, typ(FrameType::ftPing), h2::flagAck(), 0, payload);
            return Ok(());
        }
        if ty == typ(FrameType::ftGoaway) {
            self.peer_goaway = true;
            return Ok(());
        }
        if ty == typ(FrameType::ftWindowUpdate) {
            let incr = if payload.len() >= 4 {
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as u64
            } else {
                0
            };
            if sid == 0 {
                return match wu_result(0, self.send_conn, incr) {
                    Wu::Ok(w) => {
                        self.send_conn = w;
                        Ok(())
                    }
                    Wu::Stream(code) | Wu::Conn(code) => {
                        self.goaway_code(code);
                        Err(())
                    }
                };
            }
            match self.state_recv(ty, flags, sid) {
                Recv::Conn => return Err(()),
                Recv::Stream => {
                    let code = self.last_fault;
                    if let Some(i) = self.find_stream(sid) {
                        self.stream_rst(i, code);
                    } else {
                        self.emit_rst(sid, code);
                    }
                    return Ok(());
                }
                Recv::Ok => {}
            }
            let Some(i) = self.find_stream(sid) else {
                // The slot was freed after the fast path closed the
                // stream in this input. Check the window as main did
                // while it still kept the record.
                if let Some(k) = self.freed_in_input.iter().position(|&(id, _)| id == sid)
                    && self.closed_early_unreset(sid)
                {
                    match wu_result(sid, self.freed_in_input[k].1, incr) {
                        Wu::Ok(w) => self.freed_in_input[k].1 = w,
                        Wu::Conn(code) => {
                            self.goaway_code(code);
                            return Err(());
                        }
                        Wu::Stream(code) => self.emit_rst(sid, code),
                    }
                }
                return Ok(());
            };
            match wu_result(sid, self.streams[i].send_win, incr) {
                Wu::Ok(w) => {
                    self.streams[i].send_win = w;
                    Ok(())
                }
                Wu::Conn(code) => {
                    self.goaway_code(code);
                    Err(())
                }
                Wu::Stream(code) => {
                    self.stream_rst(i, code);
                    Ok(())
                }
            }
        } else if ty == typ(FrameType::ftHeaders) {
            self.on_headers_ok(flags, sid, payload)
        } else if ty == typ(FrameType::ftContinuation) {
            self.on_cont(flags, sid, payload)
        } else if ty == typ(FrameType::ftData) {
            let recv = self.state_recv(ty, flags, sid);
            if recv == Recv::Conn {
                return Err(());
            }
            if recv == Recv::Stream {
                let code = self.last_fault;
                let rc = self.on_data(sid, flags, payload);
                if self.goaway {
                    return Err(());
                }
                if let Some(i) = self.find_stream(sid) {
                    self.stream_rst(i, code);
                } else {
                    self.emit_rst(sid, code);
                }
                return rc;
            }
            self.on_data(sid, flags, payload)
        } else if ty == typ(FrameType::ftRstStream) {
            if self.state_recv(ty, flags, sid) == Recv::Conn {
                return Err(());
            }
            if let Some(i) = self.find_stream(sid) {
                self.streams[i].rst_recv = true;
                self.set_resp_ready(i, false);
            }
            // The fast path can free the slot as soon as the response is
            // framed, so the id is noted even when the slot is gone.
            self.note_reset(sid);
            Ok(())
        } else if ty == typ(FrameType::ftPriority) {
            match self.state_recv(ty, flags, sid) {
                Recv::Conn => Err(()),
                Recv::Stream => {
                    let code = self.last_fault;
                    if let Some(i) = self.find_stream(sid) {
                        self.stream_rst(i, code);
                    } else {
                        self.emit_rst(sid, code);
                    }
                    Ok(())
                }
                Recv::Ok => Ok(()),
            }
        } else {
            Ok(())
        }
    }

    fn on_settings(&mut self, p: &[u8], flags: u64) -> Result<(), ()> {
        let err = h2::settingsCode(Role::roleServer, muro__slice_of(p));
        if err != 0 {
            self.goaway_code(err);
            return Err(());
        }
        if flags & h2::flagAck() != 0 {
            return Ok(());
        }
        let mut i = 0;
        while i + 6 <= p.len() {
            let id = u16::from_be_bytes([p[i], p[i + 1]]) as u64;
            let val = u32::from_be_bytes([p[i + 2], p[i + 3], p[i + 4], p[i + 5]]) as u64;
            if id == 1 {
                let cap = val.min(TABLE_SIZE);
                // Decoder table size is ours to advertise; the encoder
                // table tracks the peer's SETTINGS_HEADER_TABLE_SIZE.
                let _ = cap;
            } else if id == h2::setInitialWindow() {
                for s in &mut self.streams {
                    if !s.used {
                        continue;
                    }
                    let w = h2sem::initialUpdate(self.peer_init_window, val, s.send_win);
                    if h2sem::winClass(w) == h2sem::clsConnW() {
                        self.goaway_code(h2sem::winCode(w));
                        return Err(());
                    }
                    if h2sem::winClass(w) == h2sem::clsOkW() {
                        s.send_win = h2sem::winValue(w);
                    }
                }
                self.peer_init_window = val;
            } else if id == h2::setMaxFrame() && h2::maxFrameOk(val) {
                self.peer_max_frame = val;
            }
            i += 6;
        }
        self.saw_settings = true;
        self.put_frame(0, typ(FrameType::ftSettings), h2::flagAck(), 0, &[]);
        Ok(())
    }

    fn on_headers_ok(&mut self, flags: u64, sid: u64, p: &[u8]) -> Result<(), ()> {
        let mut created = false;
        let mut too_many = false;
        let i = if let Some(i) = self.find_stream(sid) {
            i
        } else {
            let ev = if flags & h2::flagEndStream() != 0 {
                h2::evRecvHeadersEnd()
            } else {
                h2::evRecvHeaders()
            };
            match self.refuse_new_missing(sid, ev) {
                Recv::Ok => {}
                Recv::Conn => return Err(()),
                Recv::Stream => {
                    // The slot was freed after the fast path closed the
                    // stream in this input. Decode the block anyway so
                    // the HPACK table stays in step, as main did while
                    // it still kept the record.
                    let Some(i) = self.revive_dropped_block(sid) else {
                        return Ok(());
                    };
                    self.streams[i].block_drop = true;
                    return self.take_hdr_frag(i, flags, p, true);
                }
            }
            #[cfg(debug_assertions)]
            debug_assert_eq!(self.active_streams, self.count_active());
            too_many = self.active_streams + self.batch_completed >= self.max_streams as usize
                || self.peer_goaway;
            let Some(i) = self.alloc_stream(sid) else {
                self.goaway_code(err_word(ErrCode::enhanceYourCalm));
                return Err(());
            };
            created = true;
            if sid > self.last_sid {
                self.last_sid = sid;
            }
            i
        };
        let recv = self.state_recv_at(i, typ(FrameType::ftHeaders), flags);
        if recv == Recv::Conn {
            return Err(());
        }
        if recv == Recv::Stream {
            let code = self.last_fault;
            self.stream_rst(i, code);
            self.streams[i].block_drop = true;
            return self.take_hdr_frag(i, flags, p, true);
        }
        if (created && too_many) || self.streams[i].rst_sent {
            self.stream_rst(i, err_word(ErrCode::refusedStream));
            self.streams[i].block_drop = true;
            return self.take_hdr_frag(i, flags, p, true);
        }
        self.take_hdr_frag(i, flags, p, true)
    }

    fn on_cont(&mut self, flags: u64, sid: u64, p: &[u8]) -> Result<(), ()> {
        let Some(i) = self.find_stream(sid) else {
            self.goaway_code(err_word(ErrCode::protocolError));
            return Err(());
        };
        self.take_hdr_frag(i, flags, p, false)
    }

    fn take_hdr_frag(
        &mut self,
        i: usize,
        flags: u64,
        p: &[u8],
        headers_frame: bool,
    ) -> Result<(), ()> {
        let (frag, es) = if headers_frame {
            match frag_range(flags, p) {
                None => {
                    self.goaway_code(err_word(ErrCode::protocolError));
                    return Err(());
                }
                Some(f) => (f, flags & h2::flagEndStream() != 0),
            }
        } else {
            (p, false)
        };
        if es {
            self.streams[i].hdr_es = true;
        }
        if self.streams[i].hdr.len().saturating_add(frag.len()) > HDR_MAX {
            self.goaway_code(err_word(ErrCode::enhanceYourCalm));
            return Err(());
        }
        if self.streams[i].hdr.is_empty() && flags & h2::flagEndHeaders() != 0 {
            return self.finish_block_slice(i, frag);
        }
        if self.streams[i].hdr.capacity() == 0
            && let Some(buf) = self.hdr_pool.pop()
        {
            self.streams[i].hdr = buf;
        }
        self.streams[i].hdr.extend_from_slice(frag);
        if flags & h2::flagEndHeaders() != 0 {
            self.finish_block(i)
        } else {
            Ok(())
        }
    }

    fn finish_block(&mut self, i: usize) -> Result<(), ()> {
        let mut blk = std::mem::take(&mut self.streams[i].hdr);
        let rc = self.finish_block_slice(i, &blk);
        blk.clear();
        self.keep_hdr(blk);
        rc
    }

    fn finish_block_slice(&mut self, i: usize, blk: &[u8]) -> Result<(), ()> {
        let drop = self.streams[i].block_drop || self.streams[i].rst_sent;
        let trailer = self.streams[i].headers_done && !drop;
        if trailer && !self.streams[i].hdr_es {
            let rc = self.decode_block(i, blk, true, true);
            if rc.is_err() || self.goaway || self.streams[i].rst_sent {
                rc
            } else {
                self.stream_rst(i, err_word(ErrCode::protocolError));
                Ok(())
            }
        } else {
            let keep = !drop;
            let rc = self.decode_block(i, blk, trailer, keep);
            self.streams[i].block_drop = false;
            if rc.is_err() || self.goaway || self.streams[i].rst_sent || drop {
                rc
            } else {
                self.finish_request(i)
            }
        }
    }

    fn finish_request(&mut self, i: usize) -> Result<(), ()> {
        if self.streams[i].hdr_es {
            self.streams[i].end_recv = true;
            let fin = h2sem::finishStream(
                self.streams[i].has_len,
                self.streams[i].length,
                self.streams[i].got,
            );
            if h2sem::faultCode(fin) != 0 {
                self.stream_rst(i, h2sem::faultCode(fin));
                return Ok(());
            }
            self.maybe_respond(i);
            if self.goaway {
                return Err(());
            }
        }
        Ok(())
    }

    fn decode_block(&mut self, i: usize, blk: &[u8], trailer: bool, keep: bool) -> Result<(), ()> {
        // Trailers use a different semantic mode, so they never share the
        // request memo. A discarded block still has to move the table
        // unless this exact block is already known to leave it alone.
        if !trailer && self.req_memo.matches(self.dec.generation(), blk) {
            if !keep {
                return Ok(());
            }
            return self.apply_saved_request(i);
        }
        let mode = if trailer {
            Mode::mTrailer
        } else {
            Mode::mRequest
        };
        let epoch = self.dec.generation();
        match headers::decode_limited(&mut self.dec, blk, mode, keep, MAX_HEADER_LIST_SIZE) {
            Err(code) => {
                self.goaway_code(code);
                Err(())
            }
            Ok(d) => {
                if !keep {
                    return Ok(());
                }
                let stable = !trailer && self.dec.generation() == epoch;
                if stable {
                    self.req_memo.store(epoch, blk, &d, &self.scheme);
                }
                if h2sem::hsFault(d.hs) != 0 {
                    self.stream_rst(i, h2sem::hsCode(d.hs));
                    return Ok(());
                }
                if d.over {
                    // The block was decoded in full, so the table is in
                    // step. The advertised header-list budget is advisory
                    // (RFC 9113 6.5.2), so the server's answer to a request
                    // over it is 431 (RFC 9110 15.5.32), as 413 is for a
                    // body over the limit. Trailers have no response of
                    // their own, so those are a stream error.
                    if trailer {
                        self.stream_rst(i, err_word(ErrCode::enhanceYourCalm));
                        return Ok(());
                    }
                    self.streams[i].headers_done = true;
                    self.streams[i].discard = true;
                    self.queue_response(i, 431, true, Vec::new(), 0, Vec::new());
                    return if self.goaway { Err(()) } else { Ok(()) };
                }
                if trailer {
                    return Ok(());
                }
                self.streams[i].fields = d.fields;
                self.streams[i].has_len = h2sem::hsHasLength(d.hs);
                self.streams[i].length = h2sem::hsLength(d.hs);
                self.streams[i].headers_done = true;
                Ok(())
            }
        }
    }

    fn apply_saved_request(&mut self, i: usize) -> Result<(), ()> {
        let rst = self.req_memo.rst();
        if rst != 0 {
            self.stream_rst(i, rst);
            return Ok(());
        }
        if self.req_memo.over() {
            self.streams[i].headers_done = true;
            self.streams[i].discard = true;
            self.queue_response(i, 431, true, Vec::new(), 0, Vec::new());
            return if self.goaway { Err(()) } else { Ok(()) };
        }
        let has_len = self.req_memo.has_len();
        let length = self.req_memo.length();
        if self.streams[i].hdr_es {
            self.streams[i].from_memo = true;
        } else {
            self.streams[i].from_memo = false;
            self.copy_memo_fields(i);
        }
        self.streams[i].has_len = has_len;
        self.streams[i].length = length;
        self.streams[i].headers_done = true;
        Ok(())
    }

    fn copy_memo_fields(&mut self, i: usize) {
        if self.streams[i].fields.is_empty()
            && let Some(shell) = self.field_shells.pop()
        {
            self.streams[i].fields = shell;
        }
        let Connection {
            req_memo, streams, ..
        } = self;
        memo::copy_field_list(&mut streams[i].fields, req_memo.fields());
    }

    fn on_data(&mut self, sid: u64, flags: u64, p: &[u8]) -> Result<(), ()> {
        let flen = p.len() as u64;
        let (data, pad_ok) = data_payload(flags, p);
        if !pad_ok {
            self.goaway_code(err_word(ErrCode::protocolError));
            return Err(());
        }
        let sw = self
            .find_stream(sid)
            .map(|i| self.streams[i].recv_win)
            .unwrap_or_else(h2sem::defaultWindow);
        let a = h2sem::dataRecv(self.recv_conn, sw, flen);
        let cls = h2sem::acctClass(a);
        if cls == h2sem::clsConnW() {
            self.goaway_code(h2sem::acctCode(a));
            return Err(());
        }
        if cls == h2sem::clsStreamW() {
            self.recv_conn = h2sem::acctConn(a);
            if flen != 0 && self.send_wu_conn(flen).is_err() {
                return Err(());
            }
            let code = h2sem::acctCode(a);
            if let Some(i) = self.find_stream(sid) {
                self.stream_rst(i, code);
            } else {
                self.emit_rst(sid, code);
            }
            return Ok(());
        }
        self.recv_conn = h2sem::acctConn(a);
        if let Some(i) = self.find_stream(sid) {
            self.streams[i].recv_win = h2sem::acctStream(a);
        }
        // DATA after a received RST_STREAM is a stream error of type
        // STREAM_CLOSED (RFC 9113 5.1 / h2spec 5.1.8). Count the frame
        // against the connection window, but do not emit a stream
        // WINDOW_UPDATE, and answer with RST_STREAM.
        let closed_after_rst = self.find_stream(sid).is_some_and(|i| {
            self.streams[i].rst_recv || self.streams[i].st == StreamState::ssClosed
        });
        if flen != 0 && self.send_wu_conn(flen).is_err() {
            return Err(());
        }
        if closed_after_rst {
            let code = err_word(ErrCode::streamClosed);
            if let Some(i) = self.find_stream(sid) {
                self.stream_rst(i, code);
            } else {
                self.emit_rst(sid, code);
            }
            return Ok(());
        }
        if let Some(i) = self.find_stream(sid)
            && flen != 0
            && self.send_wu_stream(i, flen).is_err()
        {
            return Err(());
        }
        let Some(i) = self.find_stream(sid) else {
            return Ok(());
        };
        if self.streams[i].rst_sent {
            return Ok(());
        }
        if !self.streams[i].len_fault && !self.streams[i].discard {
            let b = h2sem::dataStep(
                self.streams[i].has_len,
                self.streams[i].length,
                self.streams[i].got,
                data.len() as u64,
            );
            let bf = h2sem::bodyFault(b);
            self.streams[i].got = h2sem::bodyGot(b);
            if bf != 0 {
                self.streams[i].len_fault = true;
                self.stream_rst(i, h2sem::faultCode(bf));
                return Ok(());
            }
        }
        if self.append_body(i, data).is_err() {
            return Err(());
        }
        if flags & h2::flagEndStream() != 0 {
            self.streams[i].end_recv = true;
        }
        if self.streams[i].end_recv
            && self.streams[i].headers_done
            && !self.streams[i].rst_sent
            && !self.streams[i].discard
            && !self.streams[i].responded
        {
            let fin = h2sem::finishStream(
                self.streams[i].has_len,
                self.streams[i].length,
                self.streams[i].got,
            );
            if h2sem::faultCode(fin) != 0 {
                self.stream_rst(i, h2sem::faultCode(fin));
                return Ok(());
            }
            self.maybe_respond(i);
            if self.goaway {
                return Err(());
            }
        }
        Ok(())
    }

    fn append_body(&mut self, i: usize, p: &[u8]) -> Result<(), ()> {
        if p.is_empty()
            || self.streams[i].discard
            || self.streams[i].rst_sent
            || self.streams[i].responded
        {
            return Ok(());
        }
        let n = p.len() as u64;
        if n > self.max_body || self.streams[i].req_body.len() as u64 > self.max_body - n {
            self.streams[i].discard = true;
            self.queue_response(i, 413, true, Vec::new(), 0, Vec::new());
            return if self.goaway { Err(()) } else { Ok(()) };
        }
        self.streams[i].req_body.extend_from_slice(p);
        Ok(())
    }

    fn maybe_respond(&mut self, i: usize) {
        if !self.streams[i].headers_done
            || !self.streams[i].end_recv
            || self.streams[i].responded
            || self.streams[i].rst_sent
            || self.goaway
        {
            return;
        }
        if self.streams[i].from_memo {
            self.streams[i].from_memo = false;
            let sid = self.streams[i].id;
            let body = std::mem::take(&mut self.streams[i].req_body);
            self.req_memo.fill_request(&mut self.req_scratch, sid, body);
            let head = self.req_scratch.is_head();
            let mut resp = self.handler.handle_mut(&mut self.req_scratch);
            let req_body = std::mem::take(&mut self.req_scratch.body);
            recycle_body(req_body);
            if self.req_scratch.headers.capacity() > 64 {
                self.req_scratch.headers.clear();
                self.req_scratch.headers.shrink_to(16);
            }
            let status = if (100..=999).contains(&resp.status) {
                resp.status
            } else {
                500
            };
            let no_body = head || status == 204 || status == 304;
            let content_len = resp.body.len();
            let body = if no_body {
                Vec::new()
            } else {
                std::mem::take(&mut resp.body)
            };
            let headers = std::mem::take(&mut resp.headers);
            self.queue_response(i, status, no_body, body, content_len, headers);
            recycle_response(resp);
            return;
        }
        // Same per-worker string and header pools as HTTP/1.1. Every
        // pooled buffer is moved into the request or returned here.
        // The request is recycled below.
        let mut method = String::new();
        let mut target = String::new();
        let mut authority = String::new();
        let mut scheme = String::new();
        let mut headers = take_headers();
        headers.clear();
        for (n, v) in &self.streams[i].fields {
            if n == b":method" {
                set_pooled(&mut method, v);
            } else if n == b":path" {
                set_pooled(&mut target, v);
            } else if n == b":authority" {
                set_pooled(&mut authority, v);
            } else if n == b":scheme" {
                set_pooled(&mut scheme, v);
            } else if n.first() != Some(&b':') {
                headers.push(Header::new(pooled_from_bytes(n), pooled_from_bytes(v)));
            }
        }
        if scheme.is_empty() {
            scheme = pooled_copy(&self.scheme);
        }
        if !authority.is_empty() && headers.iter().all(|h| !h.name.eq_ignore_ascii_case("host")) {
            headers.push(Header::new(pooled_copy("host"), authority));
        } else {
            recycle_string(authority);
        }
        let (path_s, query) = split_path_query(&target);
        let req = Request {
            method,
            target,
            path: path_s,
            query,
            version: pooled_copy("HTTP/2.0"),
            scheme,
            headers,
            body: std::mem::take(&mut self.streams[i].req_body),
            peer: None,
            stream_id: self.streams[i].id,
        };
        let head = req.is_head();
        let mut req = req;
        let mut resp = self.handler.handle_mut(&mut req);
        let status = if (100..=999).contains(&resp.status) {
            resp.status
        } else {
            500
        };
        let no_body = head || status == 204 || status == 304;
        let content_len = resp.body.len();
        // Leave body in `resp` when it is not sent, so recycle_response
        // still sees the real buffer. Take it only when it will be
        // framed as DATA and recycled after the last frame (or RST).
        let body = if no_body {
            Vec::new()
        } else {
            std::mem::take(&mut resp.body)
        };
        let headers = std::mem::take(&mut resp.headers);
        self.queue_response(i, status, no_body, body, content_len, headers);
        recycle_response(resp);
        recycle_request(req);
        // The request is built and answered. Its fields and any header
        // block bytes are not needed again, and the slot can sit in the
        // table until it is reused. The buffers go to this connection's
        // pools, not back onto the slot.
        self.recycle_fields(i);
        self.recycle_hdr(i);
    }

    fn queue_response(
        &mut self,
        i: usize,
        status: u16,
        no_body: bool,
        mut body: Vec<u8>,
        content_len: usize,
        headers: Vec<Header>,
    ) {
        if self.streams[i].responded || self.streams[i].rst_sent || self.goaway {
            recycle_headers(headers);
            recycle_body(body);
            return;
        }
        let date = self.batch_date();
        let prep = self
            .resp_memos
            .prepare_dated(status, &headers, content_len, &date);
        let no_body = no_body || prep.fault;
        // Header strings were copied into HPACK fields; return them now.
        recycle_headers(headers);
        if no_body {
            recycle_body(body);
            body = Vec::new();
        }
        // Fast path: emit single-frame HEADERS (and small DATA) directly
        // into self.out, skipping the per-stream resp_block copy and
        // pump scan.
        if self.out.len() < OUT_PAUSE && (prep.block_len as u64) <= self.peer_max_frame {
            let ev = if no_body {
                h2::evSendHeadersEnd()
            } else {
                h2::evSendHeaders()
            };
            if self.apply_event(i, ev) == Recv::Ok {
                let sid = self.streams[i].id;
                let mut flags = h2::flagEndHeaders();
                if no_body {
                    flags |= h2::flagEndStream();
                }
                put_frame_header(
                    &mut self.out,
                    prep.block_len as u64,
                    typ(FrameType::ftHeaders),
                    flags,
                    sid,
                );
                self.resp_memos.append_prepared(&mut self.out, prep);
                self.streams[i].resp_hdr_sent = true;
                self.streams[i].resp_no_body = no_body;
                self.streams[i].responded = true;
                if no_body {
                    if self.streams[i].st == StreamState::ssClosed {
                        self.batch_completed += 1;
                        self.mark_closed_early(i);
                    }
                    self.finish_slot_if_done(i);
                    return;
                }
                if !body.is_empty() {
                    let room = h2sem::sendable(
                        self.send_conn,
                        self.streams[i].send_win,
                        self.peer_max_frame,
                    );
                    if (body.len() as u64) <= room {
                        let a = h2sem::dataSend(
                            self.send_conn,
                            self.streams[i].send_win,
                            self.peer_max_frame,
                            body.len() as u64,
                        );
                        if h2sem::acctClass(a) == h2sem::clsOkW()
                            && self.apply_event(i, h2::evSendDataEnd()) == Recv::Ok
                        {
                            self.send_conn = h2sem::acctConn(a);
                            self.streams[i].send_win = h2sem::acctStream(a);
                            put_frame(
                                &mut self.out,
                                body.len() as u64,
                                typ(FrameType::ftData),
                                h2::flagEndStream(),
                                sid,
                                &body,
                            );
                            recycle_body(body);
                            if self.streams[i].st == StreamState::ssClosed {
                                self.batch_completed += 1;
                                self.mark_closed_early(i);
                            }
                            self.finish_slot_if_done(i);
                            return;
                        }
                    }
                    self.streams[i].resp_body = body;
                    self.streams[i].resp_body_off = 0;
                    self.set_resp_ready(i, true);
                }
                return;
            }
            recycle_body(body);
            self.streams[i].responded = true;
            return;
        }
        let mut block = std::mem::take(&mut self.streams[i].resp_block);
        if block.capacity() == 0
            && let Some(buf) = self.block_pool.pop()
        {
            block = buf;
        }
        block.clear();
        self.resp_memos.append_prepared(&mut block, prep);
        self.streams[i].resp_block = block;
        self.streams[i].resp_block_off = 0;
        self.streams[i].resp_hdr_sent = false;
        self.streams[i].resp_no_body = no_body;
        self.streams[i].resp_body = body;
        self.streams[i].resp_body_off = 0;
        self.set_resp_ready(i, true);
        self.streams[i].responded = true;
    }

    fn send_one(&mut self, i: usize) -> bool {
        if !self.streams[i].used
            || !self.streams[i].resp_ready
            || self.streams[i].rst_sent
            || self.goaway
        {
            return false;
        }
        if !self.streams[i].resp_hdr_sent
            || self.streams[i].resp_block_off < self.streams[i].resp_block.len()
        {
            let es = self.streams[i].resp_no_body;
            let ev = if es {
                h2::evSendHeadersEnd()
            } else {
                h2::evSendHeaders()
            };
            if self.apply_event(i, ev) != Recv::Ok {
                self.set_resp_ready(i, false);
                return false;
            }
            loop {
                let off = self.streams[i].resp_block_off;
                let len = self.streams[i].resp_block.len();
                if off >= len {
                    break;
                }
                let mut n = len - off;
                if n as u64 > self.peer_max_frame {
                    n = self.peer_max_frame as usize;
                }
                let first = !self.streams[i].resp_hdr_sent;
                let mut flags = 0u64;
                if off + n == len {
                    flags |= h2::flagEndHeaders();
                }
                if first && es {
                    flags |= h2::flagEndStream();
                }
                let ty = if first {
                    typ(FrameType::ftHeaders)
                } else {
                    typ(FrameType::ftContinuation)
                };
                let stream = &self.streams[i];
                let payload = &stream.resp_block[off..off + n];
                put_frame(&mut self.out, n as u64, ty, flags, stream.id, payload);
                self.streams[i].resp_block_off += n;
                self.streams[i].resp_hdr_sent = true;
            }
            if es {
                self.set_resp_ready(i, false);
                return true;
            }
            if self.out.len() >= OUT_PAUSE {
                return true;
            }
        }
        if self.streams[i].resp_body_off < self.streams[i].resp_body.len() {
            let left = self.streams[i].resp_body.len() - self.streams[i].resp_body_off;
            let mut room = h2sem::sendable(
                self.send_conn,
                self.streams[i].send_win,
                self.peer_max_frame,
            );
            if room == 0 || left == 0 {
                return false;
            }
            if (left as u64) < room {
                room = left as u64;
            }
            let a = h2sem::dataSend(
                self.send_conn,
                self.streams[i].send_win,
                self.peer_max_frame,
                room,
            );
            if h2sem::acctClass(a) != h2sem::clsOkW() {
                return false;
            }
            let last =
                self.streams[i].resp_body_off + room as usize == self.streams[i].resp_body.len();
            let ev = if last {
                h2::evSendDataEnd()
            } else {
                h2::evSendData()
            };
            if self.apply_event(i, ev) != Recv::Ok {
                return false;
            }
            self.send_conn = h2sem::acctConn(a);
            self.streams[i].send_win = h2sem::acctStream(a);
            let flags = if last { h2::flagEndStream() } else { 0 };
            let off = self.streams[i].resp_body_off;
            let stream = &self.streams[i];
            let payload = &stream.resp_body[off..off + room as usize];
            put_frame(
                &mut self.out,
                room,
                typ(FrameType::ftData),
                flags,
                stream.id,
                payload,
            );
            self.streams[i].resp_body_off += room as usize;
            if last {
                self.set_resp_ready(i, false);
                self.recycle_stream_body(i);
            }
            return true;
        }
        self.set_resp_ready(i, false);
        false
    }

    fn pump(&mut self) {
        if self.pending_responses > 0 {
            let mut guard = 0u32;
            let mut progress = true;
            while progress
                && self.pending_responses > 0
                && !self.goaway
                && self.out.len() < OUT_PAUSE
                && guard < 100_000
            {
                guard += 1;
                progress = false;
                let n = self.streams.len();
                for i in 0..n {
                    if self.out.len() >= OUT_PAUSE || self.goaway || self.pending_responses == 0 {
                        break;
                    }
                    if self.send_one(i) {
                        progress = true;
                    }
                }
            }
        }
        self.release_done();
    }

    /// Return response bodies for streams that are finished, and, once
    /// GOAWAY is set, for every stream whose body will not be written.
    ///
    /// `send_one` refuses to emit further frames after GOAWAY, so a body
    /// left on the stream would be dropped with the connection and the
    /// buffer pool would lose that slot. Recycling here does not queue
    /// frames and does not change which streams are refused.
    fn release_done(&mut self) {
        // Mid header-block, a healthy connection still owns the stream.
        // After GOAWAY nothing more will be parsed, so recycle anyway.
        if (self.expect != 0 && !self.goaway) || self.live_slots == 0 {
            return;
        }
        let n = self.streams.len();
        for i in 0..n {
            if !self.streams[i].used {
                continue;
            }
            let finished = self.streams[i].st == StreamState::ssClosed
                && !self.streams[i].resp_ready
                && !self.streams[i].block_drop
                && self.streams[i].hdr.is_empty();
            if !(finished || self.goaway) {
                continue;
            }
            if self.goaway {
                self.set_resp_ready(i, false);
            }
            if finished {
                self.free_slot(i);
            } else {
                self.recycle_fields(i);
                self.recycle_hdr(i);
                self.recycle_block(i);
                self.streams[i].clear_buffers();
            }
        }
    }

    fn set_stream_state(&mut self, i: usize, next: StreamState) {
        let was = self.streams[i].used && self.streams[i].is_active();
        self.streams[i].st = next;
        let now = self.streams[i].used && self.streams[i].is_active();
        if was != now {
            if now {
                self.active_streams += 1;
            } else {
                self.active_streams -= 1;
            }
        }
    }

    fn set_resp_ready(&mut self, i: usize, ready: bool) {
        let was = self.streams[i].resp_ready;
        if was != ready {
            self.streams[i].resp_ready = ready;
            if ready {
                self.pending_responses += 1;
            } else {
                self.pending_responses -= 1;
            }
        }
    }

    fn free_slot(&mut self, i: usize) {
        debug_assert!(self.streams[i].used);
        debug_assert!(!self.streams[i].is_active());
        self.set_resp_ready(i, false);
        self.recycle_fields(i);
        self.recycle_hdr(i);
        self.recycle_block(i);
        self.streams[i].clear_buffers();
        self.streams[i].used = false;
        self.live_id[i] = 0;
        self.live_slots -= 1;
        self.free_slots.push(i);
    }

    fn finish_slot_if_done(&mut self, i: usize) {
        if self.expect == 0
            && self.streams[i].used
            && self.streams[i].st == StreamState::ssClosed
            && !self.streams[i].resp_ready
            && !self.streams[i].block_drop
            && self.streams[i].hdr.is_empty()
        {
            if self.streams[i].closed_early {
                let sid = self.streams[i].id;
                let win = self.streams[i].send_win;
                if !self.freed_in_input.iter().any(|&(id, _)| id == sid) {
                    self.freed_in_input.push((sid, win));
                }
            }
            self.free_slot(i);
        }
    }

    fn recycle_fields(&mut self, i: usize) {
        let fields = std::mem::take(&mut self.streams[i].fields);
        self.keep_fields(fields);
    }

    fn keep_fields(&mut self, mut fields: Vec<(Vec<u8>, Vec<u8>)>) {
        if fields.capacity() == 0 {
            return;
        }
        if fields.len() > 128 {
            fields.truncate(128);
        }
        for (name, value) in &mut fields {
            name.clear();
            value.clear();
            if name.capacity() > 256 {
                name.shrink_to(64);
            }
            if value.capacity() > 1024 {
                value.shrink_to(64);
            }
        }
        if fields.capacity() > 128 {
            fields.shrink_to(128);
        }
        if self.field_shells.len() < FIELD_SHELLS {
            self.field_shells.push(fields);
        }
    }

    fn recycle_hdr(&mut self, i: usize) {
        let mut hdr = std::mem::take(&mut self.streams[i].hdr);
        hdr.clear();
        self.keep_hdr(hdr);
    }

    fn keep_hdr(&mut self, buf: Vec<u8>) {
        if buf.capacity() == 0 || buf.capacity() > 8192 || self.hdr_pool.len() >= HDR_POOL_MAX {
            return;
        }
        self.hdr_pool.push(buf);
    }

    fn recycle_block(&mut self, i: usize) {
        let mut block = std::mem::take(&mut self.streams[i].resp_block);
        if block.capacity() == 0
            || block.capacity() > 4096
            || self.block_pool.len() >= BLOCK_POOL_MAX
        {
            return;
        }
        block.clear();
        self.block_pool.push(block);
    }

    fn recycle_stream_body(&mut self, i: usize) {
        recycle_body(std::mem::take(&mut self.streams[i].resp_body));
        self.streams[i].resp_body_off = 0;
    }

    fn refuse_new_missing(&mut self, sid: u64, ev: Event) -> Recv {
        let st = if sid > self.last_sid {
            h2::ssIdle()
        } else if self.closed_early_unreset(sid) {
            h2::ssHalfClosedRemote()
        } else {
            h2::ssClosed()
        };
        let f = h2::fault(st, ev);
        if f == Fault::fNone {
            return Recv::Ok;
        }
        let code = err_word(h2::faultCode(f));
        self.last_fault = code;
        if h2::faultClass(f) == Class::clsConn {
            self.goaway_code(code);
            Recv::Conn
        } else {
            self.emit_rst(sid, code);
            Recv::Stream
        }
    }

    fn state_recv_at(&mut self, i: usize, ty: u64, flags: u64) -> Recv {
        let sid = self.streams[i].id;
        let Some(ev) = recv_event(ty, flags, sid) else {
            return Recv::Ok;
        };
        let mut st = self.streams[i].st;
        if st == StreamState::ssClosed && self.closed_early_unreset(sid) {
            st = h2::ssHalfClosedRemote();
        }
        let f = h2::fault(st, ev);
        if f == Fault::fNone {
            self.set_stream_state(i, h2::next(st, ev));
            return Recv::Ok;
        }
        let code = err_word(h2::faultCode(f));
        self.last_fault = code;
        if h2::faultClass(f) == Class::clsConn {
            self.goaway_code(code);
            Recv::Conn
        } else {
            Recv::Stream
        }
    }

    fn state_recv(&mut self, ty: u64, flags: u64, sid: u64) -> Recv {
        let Some(ev) = recv_event(ty, flags, sid) else {
            return Recv::Ok;
        };
        let found = self.find_stream(sid);
        let mut st = if let Some(i) = found {
            self.streams[i].st
        } else if sid > self.last_sid {
            h2::ssIdle()
        } else {
            h2::ssClosed()
        };
        if st == StreamState::ssClosed && self.closed_early_unreset(sid) {
            st = h2::ssHalfClosedRemote();
        }
        let f = h2::fault(st, ev);
        if f == Fault::fNone {
            if let Some(i) = found {
                self.set_stream_state(i, h2::next(st, ev));
            }
            return Recv::Ok;
        }
        let code = err_word(h2::faultCode(f));
        self.last_fault = code;
        if h2::faultClass(f) == Class::clsConn {
            self.goaway_code(code);
            Recv::Conn
        } else {
            Recv::Stream
        }
    }

    fn apply_event(&mut self, i: usize, ev: Event) -> Recv {
        let st = self.streams[i].st;
        let f = h2::fault(st, ev);
        if f == Fault::fNone {
            self.set_stream_state(i, h2::next(st, ev));
            return Recv::Ok;
        }
        let code = err_word(h2::faultCode(f));
        self.last_fault = code;
        if h2::faultClass(f) == Class::clsConn {
            Recv::Conn
        } else if h2::faultClass(f) == Class::clsStream {
            Recv::Stream
        } else {
            Recv::Ok
        }
    }

    fn find_stream(&self, id: u64) -> Option<usize> {
        // Id 0 is the connection, and it is also the free-slot mark.
        // Any id above last_sid has never been allocated.
        if id == 0 || id > self.last_sid {
            debug_assert_eq!(None, self.streams.iter().position(|s| s.used && s.id == id));
            return None;
        }
        let found = self.live_id.iter().position(|&slot| slot == id);
        debug_assert_eq!(
            found,
            self.streams.iter().position(|s| s.used && s.id == id)
        );
        found
    }

    #[cfg(debug_assertions)]
    fn count_active(&self) -> usize {
        self.streams
            .iter()
            .filter(|s| s.used && s.is_active())
            .count()
    }

    fn alloc_stream(&mut self, id: u64) -> Option<usize> {
        debug_assert_ne!(id, 0);
        let win = self.peer_init_window as i64;
        if let Some(i) = self.free_slots.pop() {
            self.recycle_stream_body(i);
            self.streams[i] = Stream::new(id, win);
            self.live_id[i] = id;
            self.live_slots += 1;
            return Some(i);
        }
        self.streams.push(Stream::new(id, win));
        self.live_id.push(id);
        self.live_slots += 1;
        Some(self.streams.len() - 1)
    }

    /// Give a stream whose slot was freed after the fast path closed it
    /// a closed record again, so a header block that is a stream error
    /// on it is collected and decoded (and dropped) like any other.
    fn revive_dropped_block(&mut self, sid: u64) -> Option<usize> {
        let i = self.alloc_stream(sid)?;
        self.set_stream_state(i, h2::ssClosed());
        self.streams[i].rst_sent = true;
        self.streams[i].headers_done = true;
        if let Some(&(_, win)) = self.freed_in_input.iter().find(|&&(id, _)| id == sid) {
            self.streams[i].send_win = win;
        }
        Some(i)
    }

    fn stream_rst(&mut self, i: usize, code: u64) {
        if !self.streams[i].used || self.streams[i].rst_sent || self.goaway {
            return;
        }
        let st = self.streams[i].st;
        let f = h2::fault(st, h2::evSendRst());
        if f == Fault::fNone {
            self.set_stream_state(i, h2::next(st, h2::evSendRst()));
        } else if f == Fault::fSend && st == StreamState::ssIdle {
            self.set_stream_state(i, h2::ssClosed());
        }
        self.streams[i].rst_sent = true;
        self.set_resp_ready(i, false);
        self.recycle_stream_body(i);
        let sid = self.streams[i].id;
        self.emit_rst(sid, code);
    }

    fn mark_closed_early(&mut self, i: usize) {
        if !self.streams[i].closed_early {
            self.streams[i].closed_early = true;
            self.closed_early_slots.push(i);
        }
    }

    fn begin_input_records(&mut self) {
        for i in self.closed_early_slots.drain(..) {
            self.streams[i].closed_early = false;
        }
        self.freed_in_input.clear();
        self.rst_emitted_in_input.clear();
    }

    /// True when `sid` was closed by the fast path during this input
    /// and has not been reset since, so it is still half-closed
    /// (remote) from the point of view of frames parsed after it.
    fn closed_early_unreset(&self, sid: u64) -> bool {
        if self.reset_in_input.contains(&sid) {
            return false;
        }
        if let Some(i) = self.find_stream(sid) {
            let s = &self.streams[i];
            s.closed_early && !s.rst_sent && !s.rst_recv
        } else {
            self.freed_in_input.iter().any(|&(id, _)| id == sid)
        }
    }

    fn note_reset(&mut self, sid: u64) {
        if !self.reset_in_input.contains(&sid) {
            self.reset_in_input.push(sid);
        }
    }

    fn emit_rst(&mut self, sid: u64, code: u64) {
        self.note_reset(sid);
        // A stream reset earlier in this input is closed, and main,
        // which kept its record until the end of the input, did not
        // write a second RST_STREAM for it.
        if self.rst_emitted_in_input.contains(&sid) {
            return;
        }
        self.rst_emitted_in_input.push(sid);
        let p = (code as u32).to_be_bytes();
        self.put_frame(4, typ(FrameType::ftRstStream), 0, sid, &p);
    }

    fn goaway_code(&mut self, code: u64) {
        if self.goaway {
            return;
        }
        self.goaway = true;
        let mut p = [0u8; 8];
        p[..4].copy_from_slice(&((self.last_sid as u32) & 0x7fff_ffff).to_be_bytes());
        p[4..].copy_from_slice(&(code as u32).to_be_bytes());
        self.put_frame(8, typ(FrameType::ftGoaway), 0, 0, &p);
    }

    fn send_wu_conn(&mut self, incr: u64) -> Result<(), ()> {
        if incr == 0 {
            return Ok(());
        }
        match wu_result(0, self.recv_conn, incr) {
            Wu::Ok(w) => self.recv_conn = w,
            Wu::Conn(code) => {
                self.goaway_code(code);
                return Err(());
            }
            Wu::Stream(_) => return Ok(()),
        }
        let p = ((incr as u32) & 0x7fff_ffff).to_be_bytes();
        self.put_frame(4, typ(FrameType::ftWindowUpdate), 0, 0, &p);
        Ok(())
    }

    fn send_wu_stream(&mut self, i: usize, incr: u64) -> Result<(), ()> {
        if incr == 0 {
            return Ok(());
        }
        let sid = self.streams[i].id;
        match wu_result(sid, self.streams[i].recv_win, incr) {
            Wu::Ok(w) => self.streams[i].recv_win = w,
            Wu::Conn(code) => {
                self.goaway_code(code);
                return Err(());
            }
            Wu::Stream(_) => return Ok(()),
        }
        let p = ((incr as u32) & 0x7fff_ffff).to_be_bytes();
        self.put_frame(4, typ(FrameType::ftWindowUpdate), 0, sid, &p);
        Ok(())
    }

    fn queue_preface_settings(&mut self) {
        let mut p = Vec::with_capacity(36);
        // HEADER_TABLE_SIZE, ENABLE_PUSH, MAX_CONCURRENT_STREAMS,
        // INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE, MAX_HEADER_LIST_SIZE.
        let ids = [1u16, 2, 3, 4, 5, 6];
        let vals = [
            TABLE_SIZE as u32,
            0,
            self.max_streams as u32,
            65535,
            16384,
            MAX_HEADER_LIST_SIZE as u32,
        ];
        for (id, val) in ids.into_iter().zip(vals) {
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&val.to_be_bytes());
        }
        self.put_frame(36, typ(FrameType::ftSettings), 0, 0, &p);
    }

    fn put_frame(&mut self, len: u64, ty: u64, flags: u64, sid: u64, payload: &[u8]) {
        put_frame(&mut self.out, len, ty, flags, sid, payload);
    }
}

/// Append one frame (book-encoded 9-octet header, then payload) to `out`.
/// A free function so callers can borrow the payload from a stream while
/// writing into the connection's output buffer.
fn put_frame_header(out: &mut Vec<u8>, len: u64, ty: u64, flags: u64, sid: u64) {
    let mut hdr = [0u8; 9];
    for (i, octet) in (0..9u64).zip(hdr.iter_mut()) {
        *octet = h2::encOctet(len, ty, flags, sid, i);
    }
    out.extend_from_slice(&hdr);
}

fn put_frame(out: &mut Vec<u8>, len: u64, ty: u64, flags: u64, sid: u64, payload: &[u8]) {
    put_frame_header(out, len, ty, flags, sid);
    if len > 0 {
        out.extend_from_slice(&payload[..len as usize]);
    }
}

enum Wu {
    Ok(i64),
    Stream(u64),
    Conn(u64),
}

fn wu_result(sid: u64, w: i64, incr: u64) -> Wu {
    let r = h2sem::windowUpdate(sid, w, incr);
    let cls = h2sem::winClass(r);
    if cls == h2sem::clsOkW() {
        Wu::Ok(h2sem::winValue(r))
    } else if cls == h2sem::clsConnW() {
        Wu::Conn(h2sem::winCode(r))
    } else {
        Wu::Stream(h2sem::winCode(r))
    }
}

fn typ(t: FrameType) -> u64 {
    match t {
        FrameType::ftData => 0,
        FrameType::ftHeaders => 1,
        FrameType::ftPriority => 2,
        FrameType::ftRstStream => 3,
        FrameType::ftSettings => 4,
        FrameType::ftPushPromise => 5,
        FrameType::ftPing => 6,
        FrameType::ftGoaway => 7,
        FrameType::ftWindowUpdate => 8,
        FrameType::ftContinuation => 9,
        FrameType::ftUnknown => 255,
    }
}

fn recv_event(ty: u64, flags: u64, sid: u64) -> Option<Event> {
    if ty == typ(FrameType::ftData) {
        Some(if flags & h2::flagEndStream() != 0 {
            h2::evRecvDataEnd()
        } else {
            h2::evRecvData()
        })
    } else if ty == typ(FrameType::ftHeaders) {
        Some(if flags & h2::flagEndStream() != 0 {
            h2::evRecvHeadersEnd()
        } else {
            h2::evRecvHeaders()
        })
    } else if ty == typ(FrameType::ftPriority) {
        Some(h2::evRecvPriority())
    } else if ty == typ(FrameType::ftRstStream) {
        Some(h2::evRecvRst())
    } else if ty == typ(FrameType::ftWindowUpdate) && sid != 0 {
        Some(h2::evRecvWindow())
    } else {
        None
    }
}

fn frag_range(flags: u64, p: &[u8]) -> Option<&[u8]> {
    let mut o = 0usize;
    let mut pad = 0usize;
    if flags & h2::flagPadded() != 0 {
        if p.is_empty() {
            return None;
        }
        pad = p[0] as usize;
        o = 1;
    }
    if flags & h2::flagPriority() != 0 {
        o += h2::prioNeed(h2::flagPriority()) as usize;
    }
    if o + pad > p.len() {
        return None;
    }
    Some(&p[o..p.len() - pad])
}

fn data_payload(flags: u64, p: &[u8]) -> (&[u8], bool) {
    let mut skip = 0usize;
    let mut pad = 0usize;
    if flags & h2::flagPadded() != 0 {
        if p.is_empty() {
            return (&[], false);
        }
        pad = p[0] as usize;
        skip = 1;
    }
    if skip + pad > p.len() {
        return (&[], false);
    }
    (&p[skip..p.len() - pad], true)
}

fn set_pooled(slot: &mut String, bytes: &[u8]) {
    recycle_string(std::mem::take(slot));
    *slot = pooled_from_bytes(bytes);
}

fn split_path_query(target: &str) -> (String, String) {
    match target.split_once('?') {
        Some((p, q)) => (pooled_copy(p), pooled_copy(q)),
        None => (pooled_copy(target), pooled_copy("")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::Response;

    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    fn frame(ty: u64, flags: u64, sid: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_frame(&mut out, payload.len() as u64, ty, flags, sid, payload);
        out
    }

    fn startup() -> Vec<u8> {
        let mut v = PREFACE.to_vec();
        v.extend(frame(4, 0, 0, &[]));
        v
    }

    /// `GET http://localhost/` with one extra field.
    fn get_block() -> Vec<u8> {
        let mut b = vec![0x82, 0x86, 0x84, 0x01, 0x09];
        b.extend_from_slice(b"localhost");
        b.extend_from_slice(&[0x00, 0x07]);
        b.extend_from_slice(b"x-extra");
        b.push(0x05);
        b.extend_from_slice(b"value");
        b
    }

    fn connection() -> Connection<impl Handler> {
        let handler = |_: Request| Response::text(200, "hi");
        Connection::new(handler, 0, 0, "http").expect("connection")
    }

    fn held(s: &Stream) -> usize {
        s.fields.capacity()
            + s.hdr.capacity()
            + s.req_body.capacity()
            + s.resp_block.capacity()
            + s.resp_body.capacity()
    }

    /// An answered request leaves its slot in the table until the slot
    /// is reused. The slot must not keep the request fields or the
    /// header block alive.
    #[test]
    fn a_finished_stream_holds_no_request_buffers() {
        let mut c = connection();
        let mut input = startup();
        input.extend(frame(1, 0x05, 1, &get_block()));
        c.input(&input).expect("input");
        let out = c.take_out();
        assert!(
            out.windows(9).any(|w| w[3] == 1 && w[5..9] == [0, 0, 0, 1]),
            "no response HEADERS on stream 1"
        );
        let s = &c.streams[0];
        assert!(!s.used, "the finished stream was not released");
        assert_eq!(held(s), 0, "a released stream still holds buffers");
    }

    /// A stream that has been answered but is still sending (here, the
    /// request body is open) already dropped its fields at respond time.
    #[test]
    fn an_answered_stream_drops_its_fields_at_once() {
        let mut c = connection();
        let mut input = startup();
        // HEADERS with END_HEADERS only: the request body is still open
        // and the handler has not run yet.
        input.extend(frame(1, 0x04, 1, &get_block()));
        c.input(&input).expect("input");
        assert!(!c.streams[0].fields.is_empty());
        c.input(&frame(0, 0x01, 1, b"")).expect("end of body");
        assert!(c.streams[0].responded);
        assert_eq!(c.streams[0].fields.capacity(), 0);
        assert_eq!(c.streams[0].hdr.capacity(), 0);
    }

    /// After GOAWAY nothing more is written or parsed, so every stream
    /// gives up its buffers at once, not only its response body.
    #[test]
    fn goaway_clears_every_stream_buffer() {
        let mut c = connection();
        let mut input = startup();
        // Stream 1 is open (END_HEADERS, no END_STREAM) and holds its
        // fields. A PING with an empty payload is FRAME_SIZE_ERROR, a
        // connection error.
        input.extend(frame(1, 0x04, 1, &get_block()));
        c.input(&input).expect("input");
        assert!(held(&c.streams[0]) > 0, "setup: the stream holds fields");
        let r = c.input(&frame(6, 0, 0, &[]));
        assert!(r.is_err(), "expected a connection error");
        assert!(c.is_closing());
        for s in &c.streams {
            assert_eq!(held(s), 0, "stream {} kept buffers after GOAWAY", s.id);
        }
    }

    /// Closing the connection from the transport side does the same.
    #[test]
    fn peer_close_clears_every_stream_buffer() {
        let mut c = connection();
        let mut input = startup();
        input.extend(frame(1, 0x04, 1, &get_block()));
        c.input(&input).expect("input");
        assert!(held(&c.streams[0]) > 0);
        c.peer_closed();
        for s in &c.streams {
            assert_eq!(held(s), 0, "stream {} kept buffers after close", s.id);
        }
    }

    #[test]
    fn preface_settings_advertise_the_header_list_budget() {
        let mut c = connection();
        let out = c.take_out();
        assert_eq!(out[3], 4, "first frame is SETTINGS");
        let len = ((out[0] as usize) << 16) | ((out[1] as usize) << 8) | out[2] as usize;
        let mut found = None;
        for e in out[9..9 + len].chunks(6) {
            let id = u16::from_be_bytes([e[0], e[1]]);
            let val = u32::from_be_bytes([e[2], e[3], e[4], e[5]]);
            if id == 6 {
                found = Some(val);
            }
        }
        assert_eq!(found, Some(MAX_HEADER_LIST_SIZE as u32));
    }

    fn frames(buf: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 9 <= buf.len() {
            let len =
                ((buf[i] as usize) << 16) | ((buf[i + 1] as usize) << 8) | buf[i + 2] as usize;
            if i + 9 + len > buf.len() {
                break;
            }
            let ty = buf[i + 3];
            let flags = buf[i + 4];
            let sid = u32::from_be_bytes(buf[i + 5..i + 9].try_into().unwrap()) & 0x7fff_ffff;
            out.push((ty, flags, sid, buf[i + 9..i + 9 + len].to_vec()));
            i += 9 + len;
        }
        out
    }

    fn header_blocks(buf: &[u8]) -> Vec<(u32, Vec<u8>)> {
        frames(buf)
            .into_iter()
            .filter(|(ty, _, _, _)| *ty == 1)
            .map(|(_, _, sid, payload)| (sid, payload))
            .collect()
    }

    fn decode_resp(block: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut table = Table::new(4096);
        let (fields, hs) =
            headers::decode(&mut table, block, Mode::mResponse, true).expect("response block");
        assert_eq!(h2sem::hsFault(hs), 0);
        fields
    }

    fn field<'a>(fields: &'a [(Vec<u8>, Vec<u8>)], name: &[u8]) -> &'a [u8] {
        fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
            .unwrap_or(b"")
    }

    /// Two identical static requests share one encoded response, and a
    /// later dynamic-table insert changes what the same index means.
    #[test]
    fn repeated_blocks_follow_the_decoder_table() {
        use std::sync::{Arc, Mutex};
        let seen = Arc::new(Mutex::new(Vec::<Vec<(String, String)>>::new()));
        let record = seen.clone();
        let handler = move |req: Request| {
            record.lock().unwrap().push(
                req.headers
                    .iter()
                    .map(|h| (h.name.clone(), h.value.clone()))
                    .collect(),
            );
            Response::bytes(200, "text/plain; charset=utf-8", b"hello\n")
        };
        let mut c = Connection::new(handler, 0, 0, "http").expect("connection");
        let mut input = startup();
        let static_get = get_block();
        input.extend(frame(1, 0x05, 1, &static_get));
        input.extend(frame(1, 0x05, 3, &static_get));
        c.input(&input).expect("static pair");
        let blocks = header_blocks(&c.take_out());
        assert_eq!(blocks.len(), 2);
        assert_eq!(
            blocks[0].1, blocks[1].1,
            "identical requests diverged on the wire"
        );
        let fields = decode_resp(&blocks[0].1);
        assert_eq!(field(&fields, b":status"), b"200");
        assert_eq!(field(&fields, b"content-length"), b"6");
        assert_eq!(
            field(&fields, b"content-type"),
            b"text/plain; charset=utf-8"
        );
        assert_eq!(field(&fields, b"date").len(), 29);

        let mut insert = vec![0x82, 0x86, 0x84, 0x40, 0x03];
        insert.extend_from_slice(b"x-a");
        insert.extend_from_slice(&[0x01, b'1']);
        let indexed = vec![0x82, 0x86, 0x84, 0xbe];
        let mut next = frame(1, 0x05, 5, &insert);
        next.extend(frame(1, 0x05, 7, &indexed));
        next.extend(frame(1, 0x05, 9, &indexed));
        c.input(&next).expect("insert then index");
        {
            let got = seen.lock().unwrap();
            let header = |i: usize, name: &str| {
                got[i]
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.clone())
            };
            assert_eq!(header(2, "x-a").as_deref(), Some("1"));
            assert_eq!(header(3, "x-a").as_deref(), Some("1"));
            assert_eq!(header(4, "x-a").as_deref(), Some("1"));
        }

        let mut shift = vec![0x82, 0x86, 0x84, 0x40, 0x03];
        shift.extend_from_slice(b"x-b");
        shift.extend_from_slice(&[0x01, b'2']);
        let mut again = frame(1, 0x05, 11, &shift);
        again.extend(frame(1, 0x05, 13, &indexed));
        c.input(&again).expect("shifted index");
        let got = seen.lock().unwrap();
        assert_eq!(
            got[5]
                .iter()
                .find(|(n, _)| n == "x-b")
                .map(|(_, v)| v.as_str()),
            Some("2")
        );
        assert_eq!(
            got[6]
                .iter()
                .find(|(n, _)| n == "x-b")
                .map(|(_, v)| v.as_str()),
            Some("2"),
            "a stale request memo reused the previous dynamic entry"
        );
        assert!(got[6].iter().all(|(n, _)| n != "x-a"));
    }

    /// Trailers are checked in trailer mode even when their octets match
    /// the saved request block.
    #[test]
    fn a_trailer_does_not_reuse_the_request_memo() {
        let mut c = connection();
        let mut input = startup();
        let block = get_block();
        input.extend(frame(1, 0x04, 1, &block));
        input.extend(frame(1, 0x05, 1, &block));
        c.input(&input).expect("trailers");
        let rst = frames(&c.take_out())
            .into_iter()
            .any(|(ty, _, sid, _)| ty == 3 && sid == 1);
        assert!(rst, "pseudo-header trailers were not reset");
    }

    /// A header block over the list budget is 431 the first time and the
    /// next time, and the connection still accepts a later request.
    #[test]
    fn an_oversized_block_stays_431_when_repeated() {
        let mut block = vec![0x82, 0x86, 0x84, 0x01, 0x09];
        block.extend_from_slice(b"localhost");
        // Short literals: the uncompressed list (name + value + 32) crosses
        // the budget while the block still fits in one frame, and nothing
        // is indexed so the decoder table does not move.
        for i in 0..920u32 {
            block.push(0x00);
            let name = [
                b'a' + (i / (26 * 26)) as u8,
                b'a' + ((i / 26) % 26) as u8,
                b'a' + (i % 26) as u8,
            ];
            push_raw(&mut block, &name);
            push_raw(&mut block, b"z");
        }
        let mut c = connection();
        let mut input = startup();
        input.extend(frame(1, 0x05, 1, &block));
        input.extend(frame(1, 0x05, 3, &block));
        input.extend(frame(1, 0x05, 5, &get_block()));
        c.input(&input).expect("oversized then ok");
        let blocks = header_blocks(&c.take_out());
        assert_eq!(blocks.len(), 3);
        assert_eq!(field(&decode_resp(&blocks[0].1), b":status"), b"431");
        assert_eq!(field(&decode_resp(&blocks[1].1), b":status"), b"431");
        assert_eq!(blocks[0].1, blocks[1].1);
        assert_eq!(field(&decode_resp(&blocks[2].1), b":status"), b"200");
    }

    #[test]
    fn repeated_end_stream_requests_reuse_one_slot() {
        let mut c = connection();
        let mut wire = startup();
        let blk = get_block();
        for n in 0..8u64 {
            let sid = 1 + n * 2;
            wire.extend(frame(1, 0x05, sid, &blk));
        }
        assert!(c.input(&wire).is_ok());
        assert_eq!(c.active_streams, 0);
        assert_eq!(c.live_slots, 0);
        assert_eq!(c.pending_responses, 0);
        assert!(
            c.streams.len() <= 2,
            "expected completed streams to reuse slots, got {} slots",
            c.streams.len()
        );
        let out = c.take_out();
        let blocks = header_blocks(&out);
        assert_eq!(blocks.len(), 8);
        for (i, (sid, block)) in blocks.iter().enumerate() {
            assert_eq!(*sid, (1 + i * 2) as u32);
            let fields = decode_resp(block);
            assert_eq!(field(&fields, b":status"), b"200");
        }
    }

    #[test]
    fn clear_out_reuses_buffer_capacity() {
        let mut c = connection();
        let mut wire = startup();
        wire.extend(frame(1, 0x05, 1, &get_block()));
        assert!(c.input(&wire).is_ok());
        assert!(!c.pending().is_empty());
        let cap = c.out.capacity();
        assert!(cap > 0);
        c.clear_out();
        assert!(c.pending().is_empty());
        assert_eq!(c.out.capacity(), cap);
    }

    fn push_raw(out: &mut Vec<u8>, bytes: &[u8]) {
        let n = bytes.len() as u64;
        let len = crate::protocol::hpack::intLen(n, 7);
        for i in 0..len {
            out.push(crate::protocol::hpack::intOctet(n, 7, 0, i) as u8);
        }
        out.extend_from_slice(bytes);
    }
    fn response_frames_on(buf: &[u8], sid: u32) -> usize {
        frames(buf)
            .iter()
            .filter(|(ty, _, s, _)| (*ty == 0 || *ty == 1 || *ty == 9) && *s == sid)
            .count()
    }

    fn rst_frames_on(buf: &[u8], sid: u32) -> usize {
        frames(buf)
            .iter()
            .filter(|(ty, _, s, _)| *ty == 3 && *s == sid)
            .count()
    }

    /// A response framed while parsing is withdrawn when a later frame of
    /// the same input resets that stream, as when responses waited for
    /// pump. Responses of other streams in the same input stay.
    #[test]
    fn reset_later_in_the_same_input_withdraws_the_framed_response() {
        let blk = get_block();
        let rst = 8u32.to_be_bytes();
        // Peer RST_STREAM after the request.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(3, 0, 1, &rst));
        w.extend(frame(1, 0x05, 3, &blk));
        assert!(c.input(&w).is_ok());
        let out = c.take_out();
        assert_eq!(response_frames_on(&out, 1), 0);
        assert_eq!(response_frames_on(&out, 3), 2);
        // Request ended by DATA, then peer RST_STREAM.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x04, 1, &blk));
        w.extend(frame(0, 0x01, 1, b"abc"));
        w.extend(frame(3, 0, 1, &rst));
        assert!(c.input(&w).is_ok());
        assert_eq!(response_frames_on(c.pending(), 1), 0);
        // DATA after the request ended is a stream error.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(0, 0x01, 1, b"zz"));
        assert!(c.input(&w).is_ok());
        let out = c.pending();
        assert_eq!(response_frames_on(out, 1), 0);
        assert_eq!(rst_frames_on(out, 1), 1);
        // Large response: only its HEADERS was framed before the reset.
        let big = |_: Request| Response::text(200, "x".repeat(70000));
        let mut c = Connection::new(big, 0, 0, "http").expect("connection");
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(3, 0, 1, &rst));
        assert!(c.input(&w).is_ok());
        assert_eq!(response_frames_on(c.pending(), 1), 0);
        assert_eq!(c.pending_responses, 0);
    }

    /// A reset in a later input does not retract a response that an
    /// earlier input already framed.
    #[test]
    fn reset_in_a_later_input_keeps_the_earlier_response() {
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &get_block()));
        assert!(c.input(&w).is_ok());
        assert_eq!(response_frames_on(&c.take_out(), 1), 2);
        assert!(c.input(&frame(3, 0, 1, &8u32.to_be_bytes())).is_ok());
        assert!(c.pending().is_empty());
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &get_block()));
        assert!(c.input(&w).is_ok());
        assert!(c.input(&frame(3, 0, 1, &8u32.to_be_bytes())).is_ok());
        assert_eq!(response_frames_on(c.pending(), 1), 2);
    }

    /// Peer RST_STREAM clears resp_ready through set_resp_ready, so
    /// pending_responses does not keep counting a deferred response.
    #[test]
    fn peer_reset_keeps_pending_responses_consistent() {
        let big = |_: Request| Response::text(200, "x".repeat(70000));
        let mut c = Connection::new(big, 0, 0, "http").expect("connection");
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &get_block()));
        assert!(c.input(&w).is_ok());
        assert_eq!(c.pending_responses, 1);
        let _ = c.take_out();
        assert!(c.input(&frame(3, 0, 1, &8u32.to_be_bytes())).is_ok());
        assert_eq!(c.pending_responses, 0);
    }

    fn rst_count_on(buf: &[u8], sid: u32) -> usize {
        frames(buf)
            .iter()
            .filter(|(ty, _, s, _)| *ty == 3 && *s == sid)
            .count()
    }

    fn response_count_on(buf: &[u8], sid: u32) -> usize {
        frames(buf)
            .iter()
            .filter(|(ty, _, s, _)| (*ty == 0 || *ty == 1) && *s == sid)
            .count()
    }

    fn goaway_count(buf: &[u8]) -> usize {
        frames(buf).iter().filter(|(ty, _, _, _)| *ty == 7).count()
    }

    /// A second HEADERS frame on a stream whose response was framed
    /// earlier in the same input is a stream error, as when responses
    /// waited for pump. The connection stays open.
    #[test]
    fn second_headers_in_the_same_input_is_a_stream_error() {
        let blk = get_block();
        for second in [0x05u64, 0x04u64] {
            let mut c = connection();
            let mut w = startup();
            w.extend(frame(1, 0x05, 1, &blk));
            w.extend(frame(1, second, 1, &blk));
            w.extend(frame(1, 0x05, 3, &blk));
            assert!(c.input(&w).is_ok());
            assert!(!c.is_closing());
            let out = c.pending();
            assert_eq!(goaway_count(out), 0);
            assert_eq!(rst_count_on(out, 1), 1);
            assert_eq!(response_count_on(out, 1), 0);
            assert_eq!(response_count_on(out, 3), 2);
        }
        // Request ended by DATA, then a second HEADERS frame.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x04, 1, &blk));
        w.extend(frame(0, 0x01, 1, b"abc"));
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(1, 0x05, 3, &blk));
        assert!(c.input(&w).is_ok());
        let out = c.pending();
        assert_eq!(goaway_count(out), 0);
        assert_eq!(rst_count_on(out, 1), 1);
        assert_eq!(response_count_on(out, 3), 2);
        // A second HEADERS frame split over CONTINUATION.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(1, 0x01, 1, &blk[..2]));
        w.extend(frame(9, 0x04, 1, &blk[2..]));
        w.extend(frame(1, 0x05, 3, &blk));
        assert!(c.input(&w).is_ok());
        let out = c.pending();
        assert_eq!(goaway_count(out), 0);
        assert_eq!(rst_count_on(out, 1), 1);
        assert_eq!(response_count_on(out, 3), 2);
        // A third HEADERS frame finds the stream closed by the reset.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(1, 0x05, 1, &blk));
        assert!(c.input(&w).is_err());
        let out = c.pending();
        assert_eq!(goaway_count(out), 1);
        assert_eq!(rst_count_on(out, 1), 1);
    }

    /// Repeated illegal DATA on a stream reset earlier in the same input
    /// gets one RST_STREAM, as when the stream record stayed until pump.
    #[test]
    fn repeated_illegal_data_in_the_same_input_resets_once() {
        let blk = get_block();
        let rst = 8u32.to_be_bytes();
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        for _ in 0..3 {
            w.extend(frame(0, 0x00, 1, b"zz"));
        }
        w.extend(frame(1, 0x05, 3, &blk));
        assert!(c.input(&w).is_ok());
        let out = c.pending();
        assert_eq!(rst_count_on(out, 1), 1);
        assert_eq!(response_count_on(out, 1), 0);
        assert_eq!(response_count_on(out, 3), 2);
        // Empty DATA frames.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(0, 0x00, 1, b""));
        w.extend(frame(0, 0x00, 1, b""));
        assert!(c.input(&w).is_ok());
        assert_eq!(rst_count_on(c.pending(), 1), 1);
        // Peer RST_STREAM, then DATA twice.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(3, 0, 1, &rst));
        w.extend(frame(0, 0x00, 1, b"zz"));
        w.extend(frame(0, 0x00, 1, b"zz"));
        assert!(c.input(&w).is_ok());
        assert_eq!(rst_count_on(c.pending(), 1), 1);
        // WINDOW_UPDATE with a zero increment, twice.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(8, 0, 1, &0u32.to_be_bytes()));
        w.extend(frame(8, 0, 1, &0u32.to_be_bytes()));
        assert!(c.input(&w).is_ok());
        assert_eq!(rst_count_on(c.pending(), 1), 1);
    }

    /// A WINDOW_UPDATE that overflows the send window of a stream closed
    /// earlier in the same input is still a stream error.
    #[test]
    fn window_overflow_in_the_same_input_is_a_stream_error() {
        let blk = get_block();
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &blk));
        w.extend(frame(8, 0, 1, &0x7fffffffu32.to_be_bytes()));
        w.extend(frame(1, 0x05, 3, &blk));
        assert!(c.input(&w).is_ok());
        let out = c.pending();
        assert_eq!(rst_count_on(out, 1), 1);
        assert_eq!(response_count_on(out, 1), 0);
        assert_eq!(response_count_on(out, 3), 2);
    }

    /// Request block that inserts `x-a: 1` into the dynamic table
    /// (literal with incremental indexing, new name).
    fn insert_block() -> Vec<u8> {
        let mut b = vec![0x82, 0x86, 0x84, 0x40, 0x03];
        b.extend_from_slice(b"x-a");
        b.extend_from_slice(&[0x01, b'1']);
        b
    }

    /// Request block that refers to dynamic index 62, the newest entry.
    fn indexed_block() -> Vec<u8> {
        vec![0x82, 0x86, 0x84, 0xbe]
    }

    fn goaway_codes(buf: &[u8]) -> Vec<u32> {
        frames(buf)
            .iter()
            .filter(|(ty, _, _, _)| *ty == 7)
            .map(|(_, _, _, p)| u32::from_be_bytes(p[4..8].try_into().unwrap()))
            .collect()
    }

    /// A second HEADERS frame on a stream closed by the fast path earlier
    /// in the same input is a stream error, but its header block is still
    /// decoded, so a later request can use the dynamic entry it inserted.
    #[test]
    fn second_headers_on_fast_path_closed_stream_updates_the_hpack_table() {
        for second in [0x05u64, 0x04u64] {
            let mut c = connection();
            let mut w = startup();
            w.extend(frame(1, 0x05, 1, &get_block()));
            w.extend(frame(1, second, 1, &insert_block()));
            w.extend(frame(1, 0x05, 3, &indexed_block()));
            assert!(c.input(&w).is_ok(), "flags {second:#x}");
            let out = c.pending();
            assert_eq!(goaway_codes(out), Vec::<u32>::new(), "flags {second:#x}");
            assert_eq!(rst_count_on(out, 1), 1);
            assert_eq!(response_count_on(out, 1), 0);
            assert_eq!(response_count_on(out, 3), 2);
        }
        // The same second block sent with the PRIORITY flag and a
        // self-dependency, which is a stream error at the frame level.
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &get_block()));
        let mut p = vec![0, 0, 0, 1, 0];
        p.extend(insert_block());
        w.extend(frame(1, 0x25, 1, &p));
        w.extend(frame(1, 0x05, 3, &indexed_block()));
        assert!(c.input(&w).is_ok());
        let out = c.pending();
        assert_eq!(goaway_codes(out), Vec::<u32>::new());
        assert_eq!(rst_count_on(out, 1), 1);
        assert_eq!(response_count_on(out, 3), 2);
    }

    /// The same holds when the second header block is split across a
    /// CONTINUATION frame, including when the CONTINUATION arrives in a
    /// later input.
    #[test]
    fn second_headers_split_over_continuation_updates_the_hpack_table() {
        let insert = insert_block();
        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &get_block()));
        w.extend(frame(1, 0x01, 1, &insert[..3]));
        w.extend(frame(9, 0x04, 1, &insert[3..]));
        w.extend(frame(1, 0x05, 3, &indexed_block()));
        assert!(c.input(&w).is_ok());
        let out = c.pending();
        assert_eq!(goaway_codes(out), Vec::<u32>::new());
        assert_eq!(rst_count_on(out, 1), 1);
        assert_eq!(response_count_on(out, 3), 2);

        let mut c = connection();
        let mut w = startup();
        w.extend(frame(1, 0x05, 1, &get_block()));
        w.extend(frame(1, 0x01, 1, &insert));
        assert!(c.input(&w).is_ok());
        let _ = c.take_out();
        let mut more = frame(9, 0x04, 1, &[]);
        more.extend(frame(1, 0x05, 3, &indexed_block()));
        assert!(c.input(&more).is_ok());
        let out = c.pending();
        assert_eq!(goaway_codes(out), Vec::<u32>::new());
        assert_eq!(response_count_on(out, 3), 2);
    }

    /// Invalid HPACK in the second HEADERS frame on a stream closed by
    /// the fast path, or in its CONTINUATION, is a connection error of
    /// type COMPRESSION_ERROR, and stream 3 is not served.
    #[test]
    fn invalid_hpack_on_fast_path_closed_stream_is_a_compression_error() {
        let bad = vec![0x82, 0x86, 0x84, 0x80];
        let mut selfdep = vec![0, 0, 0, 1, 0];
        selfdep.extend_from_slice(&bad);
        let cases = [
            frame(1, 0x05, 1, &bad),
            [frame(1, 0x01, 1, &bad[..2]), frame(9, 0x04, 1, &bad[2..])].concat(),
            frame(1, 0x25, 1, &selfdep),
        ];
        for second in cases {
            let mut c = connection();
            let mut w = startup();
            w.extend(frame(1, 0x05, 1, &get_block()));
            w.extend(second);
            w.extend(frame(1, 0x05, 3, &get_block()));
            assert!(c.input(&w).is_err());
            assert!(c.is_closing());
            let out = c.pending();
            assert_eq!(goaway_codes(out), vec![9]);
            assert_eq!(response_count_on(out, 3), 0);
        }
    }
}
