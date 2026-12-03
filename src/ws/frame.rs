//! RFC 6455 section 5 framing: a sans-IO frame header parser and
//! encoder. Nothing here touches a socket.

/// Frame opcodes (RFC 6455 5.2).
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
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0x0 => Self::Continuation,
            0x1 => Self::Text,
            0x2 => Self::Binary,
            0x8 => Self::Close,
            0x9 => Self::Ping,
            0xA => Self::Pong,
            _ => return None,
        })
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    pub fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Which end of the connection we are. A server requires masked input
/// and sends unmasked frames; a client is the reverse (RFC 6455 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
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
}

/// Parse one frame header from the front of `buf`.
///
/// `Ok(None)` means more bytes are needed. Errors are protocol
/// violations that must close the connection with the given code.
pub fn parse_header(
    buf: &[u8],
    role: Role,
    max_payload: u64,
) -> Result<Option<FrameHeader>, Violation> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = b0 & 0x80 != 0;
    if b0 & 0x70 != 0 {
        // No extension is negotiated, so every RSV bit must be zero.
        return Err(Violation::protocol("reserved bits set"));
    }
    let opcode = OpCode::from_u8(b0 & 0x0F).ok_or(Violation::protocol("reserved opcode"))?;
    let masked = b1 & 0x80 != 0;
    match (role, masked) {
        (Role::Server, false) => return Err(Violation::protocol("client frame not masked")),
        (Role::Client, true) => return Err(Violation::protocol("server frame masked")),
        _ => {}
    }
    let len7 = b1 & 0x7F;
    let (payload_len, mut at) = match len7 {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            let n = u64::from(u16::from_be_bytes([buf[2], buf[3]]));
            if n < 126 {
                return Err(Violation::protocol("non-minimal 16-bit length"));
            }
            (n, 4)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[2..10]);
            let n = u64::from_be_bytes(b);
            if n >> 63 != 0 {
                return Err(Violation::protocol("64-bit length has the high bit set"));
            }
            if n <= 0xFFFF {
                return Err(Violation::protocol("non-minimal 64-bit length"));
            }
            (n, 10)
        }
        n => (u64::from(n), 2),
    };
    if opcode.is_control() {
        if !fin {
            return Err(Violation::protocol("fragmented control frame"));
        }
        if payload_len > 125 {
            return Err(Violation::protocol("control frame payload over 125 bytes"));
        }
    }
    if payload_len > max_payload {
        return Err(Violation {
            code: close_code::TOO_BIG,
            what: "frame too large",
        });
    }
    let mask = if masked {
        if buf.len() < at + 4 {
            return Ok(None);
        }
        let m = [buf[at], buf[at + 1], buf[at + 2], buf[at + 3]];
        at += 4;
        Some(m)
    } else {
        None
    };
    Ok(Some(FrameHeader {
        fin,
        opcode,
        mask,
        payload_len,
        header_len: at,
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

/// Is `code` acceptable in a received Close frame (RFC 6455 7.4)?
/// 1004-1006 and 1015 must never appear on the wire; 1016-2999 are
/// reserved; 3000-4999 are for libraries and applications.
pub fn valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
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
            0, 999, 1004, 1005, 1006, 1015, 1016, 1100, 2000, 2999, 5000, 65535,
        ] {
            assert!(!valid_close_code(c), "{c}");
        }
    }
}
