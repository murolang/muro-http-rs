//! RFC 6455 section 5 framing. Every rule on the frame header comes
//! from the emitted `ws/frame.muro` book ([`crate::protocol::ws_frame`]):
//! RSV bits, opcode classes, the masking rule, control-frame limits,
//! minimal 16- and 64-bit lengths, and the payload limit. This module
//! only names the book's answer. Unmasking and encoding are host work
//! and touch no protocol decision.

use crate::muro_rt::muro__slice_of;
use crate::protocol::ws_frame::{self as book, Head, Op};

/// Frame opcodes (RFC 6455 5.2), as accepted by the book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpCode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl OpCode {
    /// The book's opcode for a 4-bit wire value. `None` for the
    /// reserved opcodes 3-7 and B-F.
    pub fn from_u8(b: u8) -> Option<Self> {
        Self::from_op(book::opOf(u64::from(b)))
    }

    fn from_op(op: Op) -> Option<Self> {
        Some(match op {
            Op::opCont => Self::Continuation,
            Op::opText => Self::Text,
            Op::opBinary => Self::Binary,
            Op::opClose => Self::Close,
            Op::opPing => Self::Ping,
            Op::opPong => Self::Pong,
            Op::opReserved => return None,
        })
    }

    /// The book's opcode.
    pub fn op(self) -> Op {
        match self {
            Self::Continuation => Op::opCont,
            Self::Text => Op::opText,
            Self::Binary => Op::opBinary,
            Self::Close => Op::opClose,
            Self::Ping => Op::opPing,
            Self::Pong => Op::opPong,
        }
    }

    pub fn as_u8(self) -> u8 {
        // opWord is 0..=10 for every non-reserved opcode.
        book::opWord(self.op()) as u8
    }

    pub fn is_control(self) -> bool {
        book::isControl(self.op())
    }
}

/// Which end of the connection we are. A server requires masked input
/// and sends unmasked frames; a client is the reverse (RFC 6455 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

impl Role {
    fn book(self) -> book::Role {
        match self {
            Self::Server => book::Role::roleServer,
            Self::Client => book::Role::roleClient,
        }
    }
}

/// A decoded frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub fin: bool,
    pub opcode: OpCode,
    pub mask: Option<[u8; 4]>,
    pub payload_len: u64,
    /// Bytes taken by the header itself (2 to 14).
    pub header_len: usize,
}

/// Close status codes this crate sends (RFC 6455 7.4.1).
pub mod close_code {
    pub const NORMAL: u16 = 1000;
    pub const GOING_AWAY: u16 = 1001;
    pub const PROTOCOL: u16 = 1002;
    pub const UNSUPPORTED: u16 = 1003;
    pub const INVALID_PAYLOAD: u16 = 1007;
    pub const POLICY: u16 = 1008;
    pub const TOO_BIG: u16 = 1009;
    pub const INTERNAL: u16 = 1011;
}

/// A protocol violation, with the close code it is answered with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Violation {
    pub code: u16,
    pub what: &'static str,
}

impl Violation {
    pub const fn protocol(what: &'static str) -> Self {
        Self {
            code: close_code::PROTOCOL,
            what,
        }
    }

    /// A violation with a code the book chose (1002, 1007, or 1009).
    pub fn with_code(code: u64, what: &'static str) -> Self {
        Self {
            code: u16::try_from(code).unwrap_or(close_code::PROTOCOL),
            what,
        }
    }
}

/// The most header bytes the book reads (2 + 8 + 4).
const MAX_HEADER: usize = 14;

/// Parse one frame header from the front of `buf` with the book's
/// `parseHead`.
///
/// `Ok(None)` means more bytes are needed. Errors are protocol
/// violations that must close the connection with the given code.
pub fn parse_header(
    buf: &[u8],
    role: Role,
    max_payload: u64,
) -> Result<Option<FrameHeader>, Violation> {
    let head = &buf[..buf.len().min(MAX_HEADER)];
    let Head::frame(kind, code, fin, op, len, hlen, masked) =
        book::parseHead(muro__slice_of(head), role.book(), max_payload);
    match kind {
        0 => {}
        1 => return Ok(None),
        _ => {
            let what = if code == u64::from(close_code::TOO_BIG) {
                "frame too large"
            } else {
                "frame header violates RFC 6455 5.2"
            };
            return Err(Violation::with_code(code, what));
        }
    }
    // The book accepted the header, so the opcode is not reserved and
    // hlen (2 to 14) octets are present.
    let opcode = OpCode::from_u8(op as u8).ok_or(Violation::protocol("reserved opcode"))?;
    let header_len = hlen as usize;
    let mask = (masked == 1).then(|| {
        let k = header_len - 4;
        [buf[k], buf[k + 1], buf[k + 2], buf[k + 3]]
    });
    Ok(Some(FrameHeader {
        fin: fin == 1,
        opcode,
        mask,
        payload_len: len,
        header_len,
    }))
}

/// XOR `data` with `mask`, where `data[0]` sits at payload offset
/// `offset` (RFC 6455 5.3).
pub fn apply_mask(data: &mut [u8], mask: [u8; 4], offset: usize) {
    let mut m = [0u8; 4];
    for (i, b) in m.iter_mut().enumerate() {
        *b = mask[(offset + i) & 3];
    }
    let word = u32::from_ne_bytes(m);
    let (chunks, rest) = data.as_chunks_mut::<4>();
    for c in chunks {
        *c = (u32::from_ne_bytes(*c) ^ word).to_ne_bytes();
    }
    for (i, b) in rest.iter_mut().enumerate() {
        *b ^= m[i & 3];
    }
}

/// Append one frame to `out`. A `mask` is applied to the copied
/// payload (clients must mask, servers must not).
pub fn encode(out: &mut Vec<u8>, fin: bool, opcode: OpCode, payload: &[u8], mask: Option<[u8; 4]>) {
    out.reserve(payload.len() + 14);
    out.push(if fin { 0x80 } else { 0 } | opcode.as_u8());
    let mbit = if mask.is_some() { 0x80 } else { 0 };
    let n = payload.len();
    if n < 126 {
        out.push(mbit | n as u8);
    } else if n <= 0xFFFF {
        out.push(mbit | 126);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(mbit | 127);
        out.extend_from_slice(&(n as u64).to_be_bytes());
    }
    match mask {
        Some(m) => {
            out.extend_from_slice(&m);
            let start = out.len();
            out.extend_from_slice(payload);
            apply_mask(&mut out[start..], m, 0);
        }
        None => out.extend_from_slice(payload),
    }
}

/// Is `code` a status code that may appear in a Close frame (RFC 6455
/// 7.4)? The book's `validCode`: 1000-1003, 1007-1011, 3000-4999.
pub fn valid_close_code(code: u16) -> bool {
    book::validCode(u64::from(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_examples() {
        // RFC 6455 5.7: single-frame unmasked "Hello".
        let unmasked = [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        let h = parse_header(&unmasked, Role::Client, 1 << 20)
            .unwrap()
            .unwrap();
        assert!(h.fin);
        assert_eq!(h.opcode, OpCode::Text);
        assert_eq!(h.payload_len, 5);
        assert_eq!(h.header_len, 2);
        let mut out = Vec::new();
        encode(&mut out, true, OpCode::Text, b"Hello", None);
        assert_eq!(out, unmasked);

        // Masked "Hello".
        let masked = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        let h = parse_header(&masked, Role::Server, 1 << 20)
            .unwrap()
            .unwrap();
        assert_eq!(h.mask, Some([0x37, 0xfa, 0x21, 0x3d]));
        let mut p = masked[h.header_len..].to_vec();
        apply_mask(&mut p, h.mask.unwrap(), 0);
        assert_eq!(p, b"Hello");
        let mut out = Vec::new();
        encode(
            &mut out,
            true,
            OpCode::Text,
            b"Hello",
            Some([0x37, 0xfa, 0x21, 0x3d]),
        );
        assert_eq!(out, masked);

        // 256-byte and 64 KiB binary lengths.
        let mut out = Vec::new();
        encode(&mut out, true, OpCode::Binary, &[0u8; 256], None);
        assert_eq!(&out[..4], &[0x82, 0x7E, 0x01, 0x00]);
        let mut out = Vec::new();
        encode(&mut out, true, OpCode::Binary, &vec![0u8; 65536], None);
        assert_eq!(&out[..10], &[0x82, 0x7F, 0, 0, 0, 0, 0, 1, 0, 0]);
    }

    #[test]
    fn partial_headers_need_more() {
        assert_eq!(parse_header(&[0x81], Role::Server, 100), Ok(None));
        assert_eq!(
            parse_header(&[0x82, 0xFE, 0x01], Role::Server, 1 << 20),
            Ok(None)
        );
        assert_eq!(
            parse_header(&[0x82, 0x85, 1, 2], Role::Server, 1 << 20),
            Ok(None)
        );
    }

    #[test]
    fn violations() {
        let p = |b: &[u8]| parse_header(b, Role::Server, 1 << 20).unwrap_err().code;
        assert_eq!(p(&[0x81, 0x05]), 1002); // unmasked from client
        assert_eq!(p(&[0xC1, 0x80, 0, 0, 0, 0]), 1002); // RSV1
        assert_eq!(p(&[0x83, 0x80, 0, 0, 0, 0]), 1002); // opcode 3
        assert_eq!(p(&[0x8B, 0x80, 0, 0, 0, 0]), 1002); // opcode B
        assert_eq!(p(&[0x09, 0x80, 0, 0, 0, 0]), 1002); // fragmented ping
        assert_eq!(p(&[0x89, 0xFE, 0, 126, 0, 0, 0, 0]), 1002); // ping > 125
        assert_eq!(p(&[0x82, 0xFE, 0, 5, 0, 0, 0, 0]), 1002); // non-minimal 16
        assert_eq!(p(&[0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 0]), 1002); // high bit
        let big = parse_header(
            &[0x82, 0xFF, 0, 0, 0, 0, 0, 0x20, 0, 0, 1, 2, 3, 4],
            Role::Server,
            1 << 20,
        );
        assert_eq!(big.unwrap_err().code, 1009);
    }

    #[test]
    fn mask_offsets() {
        let mask = [1, 2, 3, 4];
        let data: Vec<u8> = (0..37).collect();
        let mut whole = data.clone();
        apply_mask(&mut whole, mask, 0);
        let mut split = data.clone();
        let (a, b) = split.split_at_mut(7);
        apply_mask(a, mask, 0);
        apply_mask(b, mask, 7);
        assert_eq!(whole, split);
        apply_mask(&mut whole, mask, 0);
        assert_eq!(whole, data);
    }

    #[test]
    fn close_codes() {
        for c in [
            1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 3000, 3999, 4000, 4999,
        ] {
            assert!(valid_close_code(c), "{c}");
        }
        for c in [
            0, 999, 1004, 1005, 1006, 1012, 1013, 1014, 1015, 1016, 1100, 2000, 2999, 5000, 65535,
        ] {
            assert!(!valid_close_code(c), "{c}");
        }
    }
}
