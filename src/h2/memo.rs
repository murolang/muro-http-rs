//! Saved header blocks for one connection.
//!
//! A request block that left the decoder table unchanged decodes to the
//! same fields and the same semantic verdict the next time those octets
//! arrive on that table. A response block depends only on its fields:
//! the encoder never updates a dynamic table, so a repeated shape is the
//! same bytes, and `Date` is appended from the current second.

use crate::date::with_imf_fixdate;
use crate::h2::headers::{self, Decoded};
use crate::handler::{Header, Request, drop_hop_header};
use crate::muro_rt::muro__slice_of;
use crate::protocol::h2sem::{self, Mode};

const RESP_SLOTS: usize = 16;

/// Pre-parsed request fields for a saved request block, ready to copy
/// into a reusable `Request` without re-validating UTF-8 or touching
/// thread-local string pools.
#[derive(Debug, Default)]
struct PreparedRequest {
    method: String,
    target: String,
    path: String,
    query: String,
    scheme: String,
    headers: Vec<(String, String)>,
}

impl PreparedRequest {
    fn build(&mut self, fields: &[(Vec<u8>, Vec<u8>)], default_scheme: &str) {
        self.method.clear();
        self.target.clear();
        self.scheme.clear();
        self.headers.clear();
        let mut authority = String::new();
        for (n, v) in fields {
            if n == b":method" {
                set_from_bytes(&mut self.method, v);
            } else if n == b":path" {
                set_from_bytes(&mut self.target, v);
            } else if n == b":authority" {
                set_from_bytes(&mut authority, v);
            } else if n == b":scheme" {
                set_from_bytes(&mut self.scheme, v);
            } else if n.first() != Some(&b':') {
                let mut name = String::new();
                let mut value = String::new();
                set_from_bytes(&mut name, n);
                set_from_bytes(&mut value, v);
                self.headers.push((name, value));
            }
        }
        if self.scheme.is_empty() {
            self.scheme.push_str(default_scheme);
        }
        if !authority.is_empty()
            && self
                .headers
                .iter()
                .all(|(name, _)| !name.eq_ignore_ascii_case("host"))
        {
            self.headers.push(("host".to_string(), authority));
        }
        self.path.clear();
        self.query.clear();
        match self.target.split_once('?') {
            Some((p, q)) => {
                self.path.push_str(p);
                self.query.push_str(q);
            }
            None => {
                self.path.push_str(&self.target);
            }
        }
    }

    fn fill(&self, dst: &mut Request, stream_id: u64, body: Vec<u8>) {
        copy_str(&mut dst.method, &self.method);
        copy_str(&mut dst.target, &self.target);
        copy_str(&mut dst.path, &self.path);
        copy_str(&mut dst.query, &self.query);
        copy_str(&mut dst.version, "HTTP/2.0");
        copy_str(&mut dst.scheme, &self.scheme);
        if dst.headers.len() > self.headers.len() {
            dst.headers.truncate(self.headers.len());
        }
        for (slot, (name, value)) in dst.headers.iter_mut().zip(self.headers.iter()) {
            copy_str(&mut slot.name, name);
            copy_str(&mut slot.value, value);
        }
        for (name, value) in self.headers.iter().skip(dst.headers.len()) {
            dst.headers.push(Header::new(name.as_str(), value.as_str()));
        }
        dst.body = body;
        dst.peer = None;
        dst.stream_id = stream_id;
    }
}

fn copy_str(dst: &mut String, src: &str) {
    dst.clear();
    dst.push_str(src);
}

fn set_from_bytes(dst: &mut String, bytes: &[u8]) {
    dst.clear();
    match std::str::from_utf8(bytes) {
        Ok(text) => dst.push_str(text),
        Err(_) => dst.push_str(&String::from_utf8_lossy(bytes)),
    }
}

/// One saved request block, and what decoding it produced.
#[derive(Debug)]
pub(crate) struct ReqMemo {
    live: bool,
    epoch: u64,
    block: Vec<u8>,
    fields: Vec<(Vec<u8>, Vec<u8>)>,
    prepared: PreparedRequest,
    has_len: u64,
    length: u64,
    over: bool,
    /// `hsCode` when the block is a stream error, otherwise 0.
    rst: u64,
}

impl ReqMemo {
    pub(crate) fn new() -> Self {
        Self {
            live: false,
            epoch: 0,
            block: Vec::new(),
            fields: Vec::new(),
            prepared: PreparedRequest::default(),
            has_len: 0,
            length: 0,
            over: false,
            rst: 0,
        }
    }

    pub(crate) fn matches(&self, epoch: u64, block: &[u8]) -> bool {
        self.live && self.epoch == epoch && self.block == block
    }

    pub(crate) fn store(
        &mut self,
        epoch: u64,
        block: &[u8],
        decoded: &Decoded,
        default_scheme: &str,
    ) {
        self.live = false;
        self.block.clear();
        self.block.extend_from_slice(block);
        self.epoch = epoch;
        self.over = decoded.over;
        self.rst = if h2sem::hsFault(decoded.hs) != 0 {
            h2sem::hsCode(decoded.hs)
        } else {
            0
        };
        self.has_len = h2sem::hsHasLength(decoded.hs);
        self.length = h2sem::hsLength(decoded.hs);
        if self.rst != 0 || decoded.over {
            self.fields.clear();
        } else {
            copy_field_list(&mut self.fields, &decoded.fields);
            self.prepared.build(&decoded.fields, default_scheme);
        }
        self.live = true;
    }

    pub(crate) fn fields(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.fields
    }

    pub(crate) fn fill_request(&self, dst: &mut Request, stream_id: u64, body: Vec<u8>) {
        self.prepared.fill(dst, stream_id, body);
    }

    pub(crate) fn has_len(&self) -> u64 {
        self.has_len
    }

    pub(crate) fn length(&self) -> u64 {
        self.length
    }

    pub(crate) fn over(&self) -> bool {
        self.over
    }

    pub(crate) fn rst(&self) -> u64 {
        self.rst
    }
}

/// Copy `src` into `dst`, reusing the name and value buffers `dst` already holds.
pub(crate) fn copy_field_list(dst: &mut Vec<(Vec<u8>, Vec<u8>)>, src: &[(Vec<u8>, Vec<u8>)]) {
    if dst.len() > src.len() {
        dst.truncate(src.len());
    }
    for (slot, field) in dst.iter_mut().zip(src.iter()) {
        slot.0.clear();
        slot.0.extend_from_slice(&field.0);
        slot.1.clear();
        slot.1.extend_from_slice(&field.1);
    }
    for field in src.iter().skip(dst.len()) {
        dst.push((field.0.clone(), field.1.clone()));
    }
}

#[derive(Debug, Default)]
struct RespSlot {
    live: bool,
    fault: bool,
    append_date: bool,
    send_len: bool,
    status: u16,
    content_len: usize,
    extras: Vec<(Vec<u8>, Vec<u8>)>,
    /// Encoded fields except the `Date` this host appends. A faulting
    /// shape stores the whole `:status 500` block here instead.
    block: Vec<u8>,
}

/// Prepared response slot ready to emit directly or copy into a stream buffer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PreparedResp {
    idx: usize,
    pub(crate) fault: bool,
    pub(crate) block_len: usize,
}

/// Encoded response blocks, one per field shape. `Date` is shared.
#[derive(Debug)]
pub(crate) struct RespMemos {
    slots: [RespSlot; RESP_SLOTS],
    clock: usize,
    last_hit: usize,
    date_txt: Vec<u8>,
    date_rep: Vec<u8>,
}

impl RespMemos {
    pub(crate) fn new() -> Self {
        Self {
            slots: Default::default(),
            clock: 0,
            last_hit: 0,
            date_txt: Vec::new(),
            date_rep: Vec::new(),
        }
    }

    /// Write the header block `queue_response` would encode for these
    /// fields. The bool is the semantic fault: the block is then
    /// `:status 500` and the caller sends no body.
    #[cfg(test)]
    pub(crate) fn write_dated(
        &mut self,
        out: &mut Vec<u8>,
        status: u16,
        headers: &[Header],
        content_len: usize,
        date: &[u8],
    ) -> bool {
        let prep = self.prepare_dated(status, headers, content_len, date);
        out.clear();
        self.append_prepared(out, prep);
        prep.fault
    }

    /// Look up or encode the response block for these fields using `date`.
    pub(crate) fn prepare_dated(
        &mut self,
        status: u16,
        headers: &[Header],
        content_len: usize,
        date: &[u8],
    ) -> PreparedResp {
        if let Some(idx) = self.find(status, headers, content_len) {
            self.last_hit = idx;
            let append = self.slots[idx].append_date;
            if append && self.date_txt.as_slice() != date {
                self.remember_date(date);
            }
            let slot = &self.slots[idx];
            let block_len = slot.block.len()
                + if !slot.fault && append {
                    self.date_rep.len()
                } else {
                    0
                };
            return PreparedResp {
                idx,
                fault: slot.fault,
                block_len,
            };
        }
        self.miss(status, headers, content_len, date)
    }

    /// Append the prepared response block bytes into `out`.
    pub(crate) fn append_prepared(&self, out: &mut Vec<u8>, prep: PreparedResp) {
        let slot = &self.slots[prep.idx];
        out.extend_from_slice(&slot.block);
        if !slot.fault && slot.append_date {
            out.extend_from_slice(&self.date_rep);
        }
    }

    fn find(&self, status: u16, headers: &[Header], content_len: usize) -> Option<usize> {
        if slot_matches(&self.slots[self.last_hit], status, headers, content_len) {
            return Some(self.last_hit);
        }
        self.slots
            .iter()
            .enumerate()
            .find(|&(idx, slot)| {
                idx != self.last_hit && slot_matches(slot, status, headers, content_len)
            })
            .map(|(idx, _)| idx)
    }

    fn miss(
        &mut self,
        status: u16,
        headers: &[Header],
        content_len: usize,
        date: &[u8],
    ) -> PreparedResp {
        let built = build_fields(status, headers, content_len, date);
        let fault = response_fault(&built.fields);
        let idx = self.place(status, headers, content_len);
        {
            let slot = &mut self.slots[idx];
            slot.live = false;
            slot.status = status;
            slot.send_len = built.send_len;
            slot.content_len = content_len;
            copy_field_list(&mut slot.extras, &built.extras);
            slot.block.clear();
            if fault {
                headers::write_field(&mut slot.block, b":status", b"500");
                slot.fault = true;
                slot.append_date = false;
            } else {
                let prefix_end = built.fields.len() - usize::from(built.append_date);
                for (name, value) in &built.fields[..prefix_end] {
                    headers::write_field(&mut slot.block, name, value);
                }
                slot.fault = false;
                slot.append_date = built.append_date;
            }
            slot.live = true;
        }
        if !fault && built.append_date {
            let value = &built.fields[built.fields.len() - 1].1;
            debug_assert_eq!(built.fields[built.fields.len() - 1].0, b"date");
            self.remember_date(value);
        }
        self.last_hit = idx;
        let slot = &self.slots[idx];
        let block_len = slot.block.len()
            + if !slot.fault && slot.append_date {
                self.date_rep.len()
            } else {
                0
            };
        #[cfg(debug_assertions)]
        {
            let mut check = Vec::with_capacity(block_len);
            check.extend_from_slice(&slot.block);
            if !slot.fault && slot.append_date {
                check.extend_from_slice(&self.date_rep);
            }
            debug_assert_eq!(
                check,
                if fault {
                    headers::encode(&[(b":status".to_vec(), b"500".to_vec())])
                } else {
                    headers::encode(&built.fields)
                }
            );
        }
        PreparedResp {
            idx,
            fault,
            block_len,
        }
    }

    fn place(&mut self, status: u16, headers: &[Header], content_len: usize) -> usize {
        if let Some(idx) = self.find(status, headers, content_len) {
            return idx;
        }
        if let Some(idx) = self.slots.iter().position(|slot| !slot.live) {
            return idx;
        }
        let idx = self.clock;
        self.clock = (self.clock + 1) % RESP_SLOTS;
        idx
    }

    fn remember_date(&mut self, date: &[u8]) {
        if self.date_txt.as_slice() == date && !self.date_rep.is_empty() {
            return;
        }
        self.date_rep.clear();
        headers::write_field(&mut self.date_rep, b"date", date);
        self.date_txt.clear();
        self.date_txt.extend_from_slice(date);
    }
}

struct Built {
    fields: Vec<(Vec<u8>, Vec<u8>)>,
    extras: Vec<(Vec<u8>, Vec<u8>)>,
    send_len: bool,
    append_date: bool,
}

fn build_fields(status: u16, headers: &[Header], content_len: usize, date: &[u8]) -> Built {
    let mut fields = Vec::new();
    let mut extras = Vec::new();
    fields.push((b":status".to_vec(), decimal(status as usize)));
    for header in headers {
        if drop_hop_header(&header.name) {
            continue;
        }
        let name = header.name.to_ascii_lowercase().into_bytes();
        if name == b":status" {
            continue;
        }
        let value = header.value.as_bytes().to_vec();
        extras.push((name.clone(), value.clone()));
        fields.push((name, value));
    }
    let send_len =
        status != 204 && status != 304 && !extras.iter().any(|(name, _)| name == b"content-length");
    if send_len {
        fields.push((b"content-length".to_vec(), decimal(content_len)));
    }
    let append_date = !extras.iter().any(|(name, _)| name == b"date");
    if append_date {
        fields.push((b"date".to_vec(), date.to_vec()));
    }
    Built {
        fields,
        extras,
        send_len,
        append_date,
    }
}

fn response_fault(fields: &[(Vec<u8>, Vec<u8>)]) -> bool {
    let mut hs = h2sem::hsInit();
    for (name, value) in fields {
        hs = h2sem::fieldStep(
            Mode::mResponse,
            hs,
            muro__slice_of(name),
            muro__slice_of(value),
        );
    }
    hs = h2sem::blockEnd(Mode::mResponse, hs);
    h2sem::hsFault(hs) != 0
}

fn slot_matches(slot: &RespSlot, status: u16, headers: &[Header], content_len: usize) -> bool {
    if !slot.live || slot.status != status || (slot.send_len && slot.content_len != content_len) {
        return false;
    }
    let mut seen = 0usize;
    let mut has_len = false;
    for header in headers {
        if drop_hop_header(&header.name) || header.name.eq_ignore_ascii_case(":status") {
            continue;
        }
        let Some((name, value)) = slot.extras.get(seen) else {
            return false;
        };
        if !eq_lower(&header.name, name) || header.value.as_bytes() != value.as_slice() {
            return false;
        }
        if name.as_slice() == b"content-length" {
            has_len = true;
        }
        seen += 1;
    }
    seen == slot.extras.len() && slot.send_len == (status != 204 && status != 304 && !has_len)
}

fn eq_lower(name: &str, lower: &[u8]) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == lower.len()
        && bytes
            .iter()
            .zip(lower)
            .all(|(byte, stored)| byte.to_ascii_lowercase() == *stored)
}

fn decimal(n: usize) -> Vec<u8> {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    let mut x = n;
    loop {
        i -= 1;
        buf[i] = b'0' + (x % 10) as u8;
        x /= 10;
        if x == 0 {
            break;
        }
    }
    buf[i..].to_vec()
}

pub(crate) fn current_date() -> [u8; 29] {
    let mut date = [0u8; 29];
    with_imf_fixdate(|text| {
        let bytes = text.as_bytes();
        debug_assert_eq!(bytes.len(), 29);
        if bytes.len() == 29 {
            date.copy_from_slice(bytes);
        }
    });
    date
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(status: u16, headers: &[Header], content_len: usize, date: &[u8]) -> Vec<u8> {
        let built = build_fields(status, headers, content_len, date);
        if response_fault(&built.fields) {
            return headers::encode(&[(b":status".to_vec(), b"500".to_vec())]);
        }
        headers::encode(&built.fields)
    }

    fn headers_of(pairs: &[(&str, &str)]) -> Vec<Header> {
        pairs
            .iter()
            .map(|(name, value)| Header::new(*name, *value))
            .collect()
    }

    #[test]
    fn repeated_shapes_match_a_fresh_encode() {
        let shapes = [
            (
                200u16,
                vec![("content-type", "text/plain; charset=utf-8")],
                6usize,
            ),
            (200, vec![("Content-Type", "text/plain")], 0),
            (404, vec![("content-type", "text/plain; charset=utf-8")], 10),
            (204, vec![], 0),
            (304, vec![("etag", "\"a\"")], 4),
            (431, vec![], 0),
            (200, vec![("x-a", "1"), ("x-b", "2")], 3),
            (200, vec![("x-bad", " v")], 1),
            (500, vec![("content-type", "text/plain")], 2),
        ];
        let dates = [
            b"Sun, 06 Nov 1994 08:49:37 GMT".as_slice(),
            b"Mon, 07 Nov 1994 08:49:38 GMT".as_slice(),
        ];
        let mut memos = RespMemos::new();
        for (status, pairs, len) in &shapes {
            let headers = headers_of(pairs);
            for date in dates {
                let mut out = Vec::new();
                let fault = memos.write_dated(&mut out, *status, &headers, *len, date);
                let expect = reference(*status, &headers, *len, date);
                assert_eq!(out, expect, "status {status} len {len}");
                let only_500 = headers::encode(&[(b":status".to_vec(), b"500".to_vec())]);
                assert_eq!(fault, expect == only_500);
                let mut again = Vec::new();
                let fault2 = memos.write_dated(&mut again, *status, &headers, *len, date);
                assert_eq!(again, expect);
                assert_eq!(fault2, fault);
            }
        }
    }

    #[test]
    fn a_new_second_keeps_the_other_fields() {
        let headers = headers_of(&[("content-type", "text/plain")]);
        let mut memos = RespMemos::new();
        let mut first = Vec::new();
        memos.write_dated(
            &mut first,
            200,
            &headers,
            6,
            b"Sun, 06 Nov 1994 08:49:37 GMT",
        );
        let mut second = Vec::new();
        memos.write_dated(
            &mut second,
            200,
            &headers,
            6,
            b"Mon, 07 Nov 1994 08:49:38 GMT",
        );
        assert_ne!(first, second);
        assert_eq!(
            second,
            reference(200, &headers, 6, b"Mon, 07 Nov 1994 08:49:38 GMT")
        );
        let mut other = Vec::new();
        memos.write_dated(
            &mut other,
            404,
            &headers,
            10,
            b"Mon, 07 Nov 1994 08:49:38 GMT",
        );
        assert_eq!(
            other,
            reference(404, &headers, 10, b"Mon, 07 Nov 1994 08:49:38 GMT")
        );
    }
}
