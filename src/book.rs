//! A thin, total reading of the emitted `step.muro` book.
//!
//! The book decides every HTTP/1.1 protocol fact of one connection:
//! when a request is complete, where it ends, whether it keeps the
//! connection, which protocol status is owed, and when a `100 Continue`
//! interim is owed. This module only names the fields of the book's
//! `Out` and feeds it facts.

use crate::muro_rt::{muro__slice, muro__slice_of};
use crate::protocol::step::{self, Out, St};

/// Fact numbers match `c/step.h` in muro-http.
pub const FACT_ACCEPTED: u64 = 1;
pub const FACT_BYTES: u64 = 2;
pub const FACT_PEER: u64 = 3;
pub const FACT_WROTE: u64 = 4;
pub const FACT_FAILED: u64 = 5;
pub const FACT_NOW: u64 = 6;

pub const PHASE_READ: u64 = 0;
pub const PHASE_DECIDE: u64 = 1;
pub const PHASE_WRITE: u64 = 2;
pub const PHASE_IDLE: u64 = 3;
pub const PHASE_CLOSED: u64 = 4;

/// The book's `Out` product, decoded field-by-field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StepOut {
    pub raw: Out,
    pub phase: u64,
    pub code: u64,
    pub close: u64,
    pub status_now: u64,
    pub read_more: u64,
    pub write_more: u64,
    pub span: u64,
    pub cover: u64,
    pub left: u64,
    pub wake: u64,
    pub keep: u64,
    pub hend: u64,
    pub te: u64,
    pub saw_cl: u64,
    pub cl: u64,
}

impl StepOut {
    pub fn from_raw(raw: Out) -> Self {
        let Out::out(
            phase,
            code,
            close,
            status_now,
            read_more,
            write_more,
            span,
            cover,
            left,
            wake,
            keep,
            hend,
            te,
            saw_cl,
            cl,
        ) = raw;
        Self {
            raw,
            phase,
            code,
            close,
            status_now,
            read_more,
            write_more,
            span,
            cover,
            left,
            wake,
            keep,
            hend,
            te,
            saw_cl,
            cl,
        }
    }

    pub fn take(self) -> St {
        step::take(self.raw)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Cfg {
    pub max_body: u64,
    pub idle_ms: u64,
}

impl Default for Cfg {
    fn default() -> Self {
        Self {
            max_body: 8_388_608,
            idle_ms: 5_000,
        }
    }
}

pub fn read_st() -> St {
    step::readSt()
}

#[allow(clippy::too_many_arguments)]
pub fn step(
    st: St,
    fact: u64,
    buf: &[u8],
    cfg: Cfg,
    n: u64,
    owed: u64,
    now: u64,
    dl: u64,
) -> StepOut {
    let out = step::stepFact(
        st,
        fact,
        slice(buf),
        cfg.max_body,
        n,
        owed,
        now,
        dl,
        cfg.idle_ms,
    );
    StepOut::from_raw(out)
}

#[allow(clippy::too_many_arguments)]
pub fn hand(
    req: StepOut,
    close: bool,
    bad: bool,
    owe: bool,
    refused: bool,
    pull: u64,
    http11: bool,
    head: bool,
    fit: bool,
) -> StepOut {
    StepOut::from_raw(step::hand(
        req.keep,
        u64::from(close),
        u64::from(bad),
        u64::from(owe),
        u64::from(refused),
        pull,
        u64::from(http11),
        u64::from(head),
        u64::from(fit),
        req.hend,
        req.te,
        req.saw_cl,
        req.cl,
    ))
}

pub fn over_status(req: StepOut, code: u64) -> StepOut {
    StepOut::from_raw(step::overStatus(code, req.hend, req.te, req.saw_cl, req.cl))
}

pub fn framed_end(req: StepOut, buf: &[u8]) -> usize {
    step::framedEndAt(req.hend, req.te, req.saw_cl, req.cl, slice(buf)) as usize
}

pub fn chunk_done(req: StepOut, buf: &[u8]) -> bool {
    matches!(
        step::ckDone(step::chunkScanAt(req.hend, slice(buf))),
        step::Bool::true_k
    )
}

/// The book's chunk scanner has rejected the framing (phase 9).
pub fn chunk_bad(req: StepOut, buf: &[u8]) -> bool {
    matches!(
        step::ckBad(step::chunkScanAt(req.hend, slice(buf))),
        step::Bool::true_k
    )
}

pub fn chunk_start() -> step::Ck {
    step::ckStart()
}

pub fn chunk_feed(st: step::Ck, bytes: &[u8]) -> step::Ck {
    bytes.iter().fold(st, |s, &b| step::ckByte(s, b))
}

pub fn chunk_is_done(st: &step::Ck) -> bool {
    matches!(st, step::Ck::ck(8, ..))
}

pub fn chunk_is_bad(st: &step::Ck) -> bool {
    matches!(st, step::Ck::ck(9, ..))
}

pub struct Views {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub path: Vec<u8>,
    pub query: Vec<u8>,
    pub version: Vec<u8>,
}

pub fn views(buf: &[u8]) -> Views {
    let s = slice(buf);
    Views {
        method: step::methodView(s.clone()).as_bytes().to_vec(),
        target: step::targetView(s.clone()).as_bytes().to_vec(),
        path: step::pathView(s.clone()).as_bytes().to_vec(),
        query: step::queryView(s.clone()).as_bytes().to_vec(),
        version: step::versionView(s).as_bytes().to_vec(),
    }
}

pub fn find_header(buf: &[u8], name: &[u8]) -> Vec<u8> {
    step::findHeader(slice(buf), slice(name))
        .as_bytes()
        .to_vec()
}

pub fn slice(bytes: &[u8]) -> muro__slice {
    muro__slice_of(bytes)
}

/// A read or idle state with no stored header cursor. The next
/// `FACT_BYTES` frames whatever bytes the host passes, from the start.
/// Phase 4 is the step book's idle (`idleAt`), not [`PHASE_IDLE`].
pub(crate) fn state_fresh(st: &step::St) -> bool {
    match *st {
        step::St::st(phase, _, _, _, hend, te, saw, cl) => {
            (phase == 0 || phase == 4) && hend == 0 && te == 0 && saw == 0 && cl == 0
        }
    }
}

pub fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
