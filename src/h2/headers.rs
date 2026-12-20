//! Host side of HPACK (RFC 7541) for one HTTP/2 connection.
//!
//! The emitted `hpack.muro` book decides every fact about a header
//! block. This module holds the dynamic table's strings and walks
//! `parseField`. The response encoder is stateless: every field is a
//! static-table index or a literal that is not added to a dynamic
//! table (and never indexed for credentials).

use crate::muro_rt::{muro__slice, muro__slice_of};
use crate::protocol::h2sem::{self, Hs, Mode};
use crate::protocol::hpack::{self, Fld};

const MAX_STRING: usize = 32_768;

/// The uncompressed header-list budget this host advertises as
/// `SETTINGS_MAX_HEADER_LIST_SIZE` and enforces (RFC 9113 section
/// 6.5.2): the sum over every field of name octets, value octets, and
/// 32. A request section over it is answered 431 on its stream.
pub const MAX_HEADER_LIST_SIZE: u64 = 32_768;

/// Most fields one request section may carry. Every field costs at
/// least 32 octets of the budget, so this bounds the stored field
/// vector well below `MAX_HEADER_LIST_SIZE / 32`.
pub const MAX_FIELDS: usize = 1_024;

/// Per-field overhead in the header-list size (RFC 9113 section 6.5.2).
pub const FIELD_OVERHEAD: u64 = 32;

/// One dynamic-table entry: name, value, and the book's octet cost.
#[derive(Clone, Debug)]
struct DynEntry {
    name: Vec<u8>,
    value: Vec<u8>,
    size: u64,
}

type Field = (Vec<u8>, Vec<u8>);

/// The decoder's dynamic table.
#[derive(Clone, Debug)]
pub struct Table {
    ents: Vec<Option<DynEntry>>,
    top: u64,
    count: u64,
    used: u64,
    cap: u64,
    limit: u64,
    slots: u64,
    /// Bumps when an entry is inserted or evicted, or `cap` changes.
    /// Equal values mean the same entries, order, and cap.
    epoch: u64,
}

impl Table {
    pub fn new(limit: u64) -> Self {
        let slots = hpack::ringSlots(limit);
        Self {
            ents: vec![None; slots as usize],
            top: slots.saturating_sub(1),
            count: 0,
            used: 0,
            cap: limit,
            limit,
            slots,
            epoch: 0,
        }
    }

    /// Identity of the dynamic table. A header block decoded at this
    /// value, that leaves it unchanged, decodes the same way again.
    pub(crate) fn generation(&self) -> u64 {
        self.epoch
    }

    fn bump(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }

    fn evict(&mut self) {
        if self.count == 0 || self.slots == 0 {
            return;
        }
        let o = hpack::ringOldest(self.top, self.count, self.slots);
        if let Some(entry) = self.ents.get_mut(o as usize).and_then(Option::take) {
            self.used = hpack::evictOne(self.used, entry.size);
            self.count -= 1;
            self.bump();
        }
    }

    fn evict_while(&mut self, mut pred: impl FnMut(&Self) -> bool) {
        while self.count > 0 && pred(self) {
            self.evict();
        }
    }

    pub fn set_cap(&mut self, cap: u64) {
        if self.cap != cap {
            self.cap = cap;
            self.bump();
        }
        self.evict_while(|t| hpack::overCap(t.used, t.cap));
    }

    fn add(&mut self, name: &[u8], value: &[u8]) {
        let e = hpack::entryOctets(name.len() as u64, value.len() as u64);
        if self.slots == 0 || !hpack::entryFits(e, self.cap) {
            self.evict_while(|t| {
                hpack::mustEvict(t.used, e, t.cap) || t.slots == 0 || t.count >= t.slots
            });
            return;
        }
        self.evict_while(|t| hpack::mustEvict(t.used, e, t.cap));
        self.evict_while(|t| t.count >= t.slots);
        if self.count >= self.slots || !hpack::entryFits(e, self.cap) {
            return;
        }
        let top = hpack::ringNext(self.top, self.slots);
        if (top as usize) < self.ents.len() {
            self.ents[top as usize] = Some(DynEntry {
                name: name.to_vec(),
                value: value.to_vec(),
                size: e,
            });
            self.top = top;
            self.count += 1;
            self.used += e;
            self.bump();
        }
    }

    fn lookup(&self, idx: u64) -> Result<(Vec<u8>, Vec<u8>), u64> {
        if hpack::staticValid(idx) {
            return Ok((
                hpack::staticName(idx).as_bytes().to_vec(),
                hpack::staticValue(idx).as_bytes().to_vec(),
            ));
        }
        if idx < 62 || self.slots == 0 {
            return Err(9);
        }
        let pos = hpack::dynPos(idx);
        if pos >= self.count {
            return Err(9);
        }
        let slot = hpack::ringSlot(self.top, pos, self.slots);
        match self.ents.get(slot as usize).and_then(|e| e.as_ref()) {
            Some(e) => Ok((e.name.clone(), e.value.clone())),
            None => Err(9),
        }
    }
}

/// The result of decoding one complete header block.
#[derive(Debug)]
pub struct Decoded {
    /// The fields, in order. Empty once the block is `over` a limit:
    /// the block is still decoded in full so the dynamic table stays in
    /// step with the peer, but its fields are not stored.
    pub fields: Vec<Field>,
    pub hs: Hs,
    /// RFC 9113 header-list size of the whole block.
    pub list_size: u64,
    /// The block exceeds `max_list` octets or [`MAX_FIELDS`] fields.
    pub over: bool,
}

/// Decode one complete header block.
///
/// `keep` false still updates the dynamic table but returns no fields
/// and skips semantic checks. A decode failure is a connection error
/// code. A semantic failure is reported separately by the caller via
/// `hsFault`. A block over [`MAX_HEADER_LIST_SIZE`] or [`MAX_FIELDS`]
/// is a connection error 11 here; use [`decode_limited`] to answer it
/// on its stream instead.
pub fn decode(
    table: &mut Table,
    block: &[u8],
    mode: Mode,
    keep: bool,
) -> Result<(Vec<Field>, Hs), u64> {
    let d = decode_limited(table, block, mode, keep, MAX_HEADER_LIST_SIZE)?;
    if d.over {
        return Err(11);
    }
    Ok((d.fields, d.hs))
}

/// Like [`decode`], but a block over `max_list` octets of header-list
/// size, or over [`MAX_FIELDS`] fields, is not an error: the block is
/// decoded to its end (a block that does not decode is still a
/// compression error), and the result reports `over` with no fields
/// stored. The semantic state in `hs` still covers every field.
pub fn decode_limited(
    table: &mut Table,
    block: &[u8],
    mode: Mode,
    keep: bool,
    max_list: u64,
) -> Result<Decoded, u64> {
    let mut off = 0u64;
    let size = block.len() as u64;
    let mut seen = false;
    let mut acc = Vec::new();
    let mut count = 0usize;
    let mut list_size = 0u64;
    let mut over = false;
    let mut hs = h2sem::hsInit();
    let sl = muro__slice_of(block);
    while off < size {
        let fld = hpack::parseField(sl.clone(), off, table.count, table.limit, seen);
        let st = hpack::fldSt(fld);
        if st != 0 {
            return Err(hpack::h2Code(st));
        }
        let kept = apply_field(table, block, fld, keep)?;
        if let Some((name, value)) = kept {
            hs = h2sem::fieldStep(mode, hs, slice(&name), slice(&value));
            count += 1;
            list_size = list_size
                .saturating_add(name.len() as u64)
                .saturating_add(value.len() as u64)
                .saturating_add(FIELD_OVERHEAD);
            if list_size > max_list || count > MAX_FIELDS {
                over = true;
            }
            if !over {
                acc.push((name, value));
            }
        }
        let next = hpack::fldNext(fld);
        if next <= off || next > size {
            return Err(9);
        }
        seen = hpack::seenAfter(seen, fld);
        off = next;
    }
    if over {
        acc = Vec::new();
    }
    if keep {
        hs = h2sem::blockEnd(mode, hs);
    }
    Ok(Decoded {
        fields: acc,
        hs,
        list_size,
        over,
    })
}

fn apply_field(
    table: &mut Table,
    block: &[u8],
    fld: Fld,
    keep: bool,
) -> Result<Option<Field>, u64> {
    let rep = hpack::fldRep(fld);
    let idx = hpack::fldIdx(fld);
    if rep == 2 {
        table.set_cap(idx);
        return Ok(None);
    }
    let (mut name, mut value) = if rep == 0 || idx != 0 {
        table.lookup(idx)?
    } else {
        (Vec::new(), Vec::new())
    };
    if rep != 0 && idx == 0 {
        name = read_string(
            block,
            hpack::fldNameOff(fld),
            hpack::fldNameLen(fld),
            hpack::fldNameHuff(fld),
        )?;
    }
    if rep != 0 {
        value = read_string(
            block,
            hpack::fldValueOff(fld),
            hpack::fldValueLen(fld),
            hpack::fldValueHuff(fld),
        )?;
    }
    if rep == 1 {
        table.add(&name, &value);
    }
    if keep {
        Ok(Some((name, value)))
    } else {
        Ok(None)
    }
}

fn read_string(block: &[u8], off: u64, len: u64, huff: u64) -> Result<Vec<u8>, u64> {
    let off = off as usize;
    let len = len as usize;
    if off.checked_add(len).is_none_or(|e| e > block.len()) {
        return Err(9);
    }
    let raw = &block[off..off + len];
    if huff == 0 {
        return Ok(raw.to_vec());
    }
    if len > MAX_STRING {
        return Err(9);
    }
    let mut st = hpack::hdStart();
    let mut acc = Vec::new();
    for &b in raw {
        st = hpack::huffOctet(st, b);
        match hpack::hdCount(st) {
            0 => {}
            1 => acc.push(hpack::hdSym1(st) as u8),
            _ => {
                acc.push(hpack::hdSym1(st) as u8);
                acc.push(hpack::hdSym2(st) as u8);
            }
        }
    }
    if hpack::huffEnd(st) != 0 {
        return Err(9);
    }
    Ok(acc)
}

const SENSITIVE: &[&[u8]] = &[
    b"authorization",
    b"proxy-authorization",
    b"set-cookie",
    b"cookie",
];

/// Encode `fields` (lowercase names, `:status` first) as one header block.
pub fn encode(fields: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        encode_field(&mut out, name, value);
    }
    out
}

pub(crate) fn write_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    encode_field(out, name, value);
}

fn encode_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    let idx = hpack::staticFull(muro__slice_of(name), muro__slice_of(value));
    if idx != 0 {
        put_int(out, idx, 7, 128);
        return;
    }
    let sensitive = SENSITIVE.contains(&name);
    let (prefix, tag) = if sensitive { (4, 16) } else { (4, 0) };
    let ix = hpack::staticNameIx(muro__slice_of(name));
    if ix == 0 {
        put_int(out, 0, prefix, tag);
        put_raw(out, name);
        put_raw(out, value);
    } else {
        put_int(out, ix, prefix, tag);
        put_raw(out, value);
    }
}

fn put_raw(out: &mut Vec<u8>, s: &[u8]) {
    put_int(out, s.len() as u64, 7, 0);
    out.extend_from_slice(s);
}

fn put_int(out: &mut Vec<u8>, v: u64, n: u64, tag: u64) {
    let len = hpack::intLen(v, n);
    for i in 0..len {
        out.push(hpack::intOctet(v, n, tag, i) as u8);
    }
}

fn slice(b: &[u8]) -> muro__slice {
    muro__slice_of(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_moves_only_when_the_table_does() {
        let mut table = Table::new(4096);
        let epoch = table.generation();
        let static_block = [0x82u8];
        decode_limited(
            &mut table,
            &static_block,
            Mode::mRequest,
            true,
            MAX_HEADER_LIST_SIZE,
        )
        .expect("static index");
        assert_eq!(table.generation(), epoch);

        let insert = [0x40, 0x01, b'a', 0x01, b'b'];
        decode_limited(
            &mut table,
            &insert,
            Mode::mRequest,
            true,
            MAX_HEADER_LIST_SIZE,
        )
        .expect("insert");
        assert_ne!(table.generation(), epoch);

        let after_insert = table.generation();
        decode_limited(
            &mut table,
            &static_block,
            Mode::mRequest,
            true,
            MAX_HEADER_LIST_SIZE,
        )
        .expect("static again");
        assert_eq!(table.generation(), after_insert);

        let sized = [0x20u8];
        decode_limited(
            &mut table,
            &sized,
            Mode::mRequest,
            true,
            MAX_HEADER_LIST_SIZE,
        )
        .expect("size update");
        assert_ne!(table.generation(), after_insert);
    }
}
