//! The uncompressed header-list budget (RFC 9113 section 6.5.2) is
//! advertised in SETTINGS and enforced: a request section over it is
//! answered 431 on its stream, the HPACK table stays in step, and the
//! connection carries on. The compressed block stays bounded too.
mod common;

use std::net::SocketAddr;
use std::time::Duration;

use muro_http::h2::headers::{MAX_FIELDS, MAX_HEADER_LIST_SIZE};
use muro_http::h2::{Table, decode};
use muro_http::protocol::h2sem::Mode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const GOAWAY: u8 = 7;
const CONTINUATION: u8 = 9;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

#[derive(Debug, Clone)]
struct Frame {
    ty: u8,
    flags: u8,
    sid: u32,
    payload: Vec<u8>,
}

struct Client {
    sock: TcpStream,
    buf: Vec<u8>,
}

impl Client {
    async fn connect(addr: SocketAddr) -> Self {
        let mut sock = TcpStream::connect(addr).await.expect("connect");
        sock.set_nodelay(true).ok();
        sock.write_all(&common::preface()).await.expect("preface");
        Self {
            sock,
            buf: Vec::new(),
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        self.sock.write_all(bytes).await.expect("write");
    }

    /// Next whole frame, or `None` on close or after two seconds.
    async fn next(&mut self) -> Option<Frame> {
        loop {
            if self.buf.len() >= 9 {
                let len = ((self.buf[0] as usize) << 16)
                    | ((self.buf[1] as usize) << 8)
                    | self.buf[2] as usize;
                if self.buf.len() >= 9 + len {
                    let f = Frame {
                        ty: self.buf[3],
                        flags: self.buf[4],
                        sid: u32::from_be_bytes(self.buf[5..9].try_into().unwrap()) & 0x7fff_ffff,
                        payload: self.buf[9..9 + len].to_vec(),
                    };
                    self.buf.drain(..9 + len);
                    return Some(f);
                }
            }
            let mut tmp = [0u8; 8192];
            match tokio::time::timeout(Duration::from_secs(2), self.sock.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => self.buf.extend_from_slice(&tmp[..n]),
                _ => return None,
            }
        }
    }

    /// Read until `pred` holds for a frame; the frames seen so far come back.
    async fn until(&mut self, pred: impl Fn(&Frame) -> bool) -> Vec<Frame> {
        let mut seen = Vec::new();
        while let Some(f) = self.next().await {
            let hit = pred(&f);
            seen.push(f);
            if hit {
                break;
            }
        }
        seen
    }
}

fn put_int(out: &mut Vec<u8>, mut v: usize, prefix: u32, tag: u8) {
    let max = (1usize << prefix) - 1;
    if v < max {
        out.push(tag | v as u8);
        return;
    }
    out.push(tag | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v % 128) as u8 | 0x80);
        v /= 128;
    }
    out.push(v as u8);
}

/// Literal field, new name, never indexed, no Huffman.
fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.push(0x00);
    put_int(out, name.len(), 7, 0);
    out.extend_from_slice(name);
    put_int(out, value.len(), 7, 0);
    out.extend_from_slice(value);
}

/// Literal field, new name, added to the decoder's dynamic table.
fn literal_indexed(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.push(0x40);
    put_int(out, name.len(), 7, 0);
    out.extend_from_slice(name);
    put_int(out, value.len(), 7, 0);
    out.extend_from_slice(value);
}

fn request_head() -> Vec<u8> {
    common::simple_get_block()
}

/// HEADERS (+ CONTINUATION) carrying `block`, split at `chunk` octets.
fn block_frames(sid: u32, block: &[u8], chunk: usize, end_stream: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let parts: Vec<&[u8]> = block.chunks(chunk).collect();
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let mut flags = if last { END_HEADERS } else { 0 };
        let ty = if i == 0 {
            if end_stream {
                flags |= END_STREAM;
            }
            HEADERS
        } else {
            CONTINUATION
        };
        out.extend(common::h2_frame(ty, flags, sid, part));
    }
    out
}

fn status_of(f: &Frame) -> Option<u16> {
    let mut table = Table::new(4096);
    let (fields, _) = decode(&mut table, &f.payload, Mode::mResponse, true).ok()?;
    fields
        .into_iter()
        .find(|(n, _)| n == b":status")
        .and_then(|(_, v)| String::from_utf8(v).ok()?.parse().ok())
}

fn statuses(frames: &[Frame], sid: u32) -> Vec<u16> {
    frames
        .iter()
        .filter(|f| f.ty == HEADERS && f.sid == sid)
        .filter_map(status_of)
        .collect()
}

async fn server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    common::spawn_server(common::hello, true).await
}

/// `n` fields of `len` octets each, as one block after the request head.
fn big_block(n: usize, len: usize) -> Vec<u8> {
    let mut b = request_head();
    for i in 0..n {
        literal(&mut b, format!("x-f{i}").as_bytes(), &vec![b'a'; len]);
    }
    b
}

#[tokio::test]
async fn settings_advertise_the_header_list_budget() {
    let (addr, h) = server().await;
    let mut c = Client::connect(addr).await;
    let frames = c.until(|f| f.ty == SETTINGS && f.flags & 1 == 0).await;
    let s = frames
        .iter()
        .find(|f| f.ty == SETTINGS && f.flags & 1 == 0)
        .expect("server SETTINGS");
    let advertised = s.payload.chunks(6).find_map(|e| {
        (u16::from_be_bytes([e[0], e[1]]) == 6)
            .then(|| u32::from_be_bytes([e[2], e[3], e[4], e[5]]))
    });
    assert_eq!(advertised, Some(MAX_HEADER_LIST_SIZE as u32));
    const { assert!(MAX_FIELDS >= 100 && MAX_FIELDS <= 4096) };
    h.abort();
}

#[tokio::test]
async fn a_section_just_under_the_budget_is_served() {
    let (addr, h) = server().await;
    let mut c = Client::connect(addr).await;
    // 28 fields of 1,000 octets: 28 * (1,000 + 4 + 32) is about 29 KiB.
    let block = big_block(28, 1_000);
    c.send(&block_frames(1, &block, 16_384, true)).await;
    let frames = c.until(|f| f.ty == HEADERS && f.sid == 1).await;
    assert_eq!(statuses(&frames, 1), vec![200], "{frames:?}");
    h.abort();
}

#[tokio::test]
async fn a_section_over_the_budget_is_431_and_the_connection_survives() {
    let (addr, h) = server().await;
    let mut c = Client::connect(addr).await;
    // 40 fields of 1,000 octets is about 41 KiB, past 32 KiB, and
    // spans three frames (HEADERS, then CONTINUATION).
    let mut block = request_head();
    // This field enters the dynamic table (index 62) before the budget
    // is crossed. Stream 3 must still be able to refer to it.
    literal_indexed(&mut block, b"x-sync", b"1");
    for i in 0..40 {
        literal(&mut block, format!("x-f{i}").as_bytes(), &vec![b'a'; 1_000]);
    }
    assert!(block.len() > 16_384);
    c.send(&block_frames(1, &block, 16_384, true)).await;
    let frames = c.until(|f| f.ty == HEADERS && f.sid == 1).await;
    assert_eq!(statuses(&frames, 1), vec![431], "{frames:?}");
    assert!(
        !frames.iter().any(|f| f.ty == GOAWAY || f.ty == RST_STREAM),
        "an over-budget request is a response, not an error: {frames:?}"
    );

    // The next request on the same connection reads x-sync from the
    // table the over-budget block filled.
    let mut next = request_head();
    next.push(0x80 | 62);
    c.send(&common::h2_frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        3,
        &next,
    ))
    .await;
    let frames = c.until(|f| f.ty == HEADERS && f.sid == 3).await;
    assert_eq!(statuses(&frames, 3), vec![200], "{frames:?}");
    h.abort();
}

#[tokio::test]
async fn too_many_fields_is_431() {
    let (addr, h) = server().await;
    let mut c = Client::connect(addr).await;
    // One octet per field (static index 15, accept-charset with an
    // empty value): the block is small, the list is not.
    let mut block = request_head();
    block.extend(std::iter::repeat_n(0x80 | 15, MAX_FIELDS + 1));
    assert!(block.len() < 16_384);
    c.send(&common::h2_frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &block,
    ))
    .await;
    let frames = c.until(|f| f.ty == HEADERS && f.sid == 1).await;
    assert_eq!(statuses(&frames, 1), vec![431], "{frames:?}");
    h.abort();
}

#[tokio::test]
async fn a_full_frame_of_one_octet_fields_does_not_close_the_connection() {
    let (addr, h) = server().await;
    let mut c = Client::connect(addr).await;
    // A max-size frame in which every octet is its own field. The block
    // decodes, so it is a header-list matter (431), not a compression
    // or enhance-your-calm connection error.
    let mut block = vec![0x82, 0x86, 0x84];
    block.extend(std::iter::repeat_n(0x80 | 15, 16_384 - block.len()));
    assert_eq!(block.len(), 16_384);
    c.send(&common::h2_frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &block,
    ))
    .await;
    let frames = c
        .until(|f| f.ty == HEADERS && f.sid == 1 || f.ty == GOAWAY)
        .await;
    assert_eq!(statuses(&frames, 1), vec![431], "{frames:?}");
    assert!(!frames.iter().any(|f| f.ty == GOAWAY), "{frames:?}");
    h.abort();
}

#[tokio::test]
async fn an_undecodable_full_frame_is_still_a_compression_error() {
    let (addr, h) = server().await;
    let mut c = Client::connect(addr).await;
    // Index 127 and up with no dynamic table entries is invalid.
    let mut block = vec![0x82, 0x86, 0x84];
    block.extend(std::iter::repeat_n(0x80 | 15, 16_384 - block.len() - 2));
    block.extend_from_slice(&[0xff, 0x7f]);
    assert_eq!(block.len(), 16_384);
    c.send(&common::h2_frame(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &block,
    ))
    .await;
    let frames = c.until(|f| f.ty == GOAWAY).await;
    let go = frames.iter().find(|f| f.ty == GOAWAY).expect("GOAWAY");
    let code = u32::from_be_bytes(go.payload[4..8].try_into().unwrap());
    assert_eq!(code, 9, "{frames:?}");
    h.abort();
}

#[tokio::test]
async fn the_continuation_total_is_bounded() {
    let (addr, h) = server().await;
    let mut c = Client::connect(addr).await;
    // 80 KiB of header block in 16 KiB frames: the stream's block
    // buffer stops at 64 KiB with ENHANCE_YOUR_CALM.
    let mut block = request_head();
    block.extend(std::iter::repeat_n(0x80 | 15, 80 * 1024));
    c.send(&block_frames(1, &block, 16_384, true)).await;
    let frames = c.until(|f| f.ty == GOAWAY).await;
    let go = frames.iter().find(|f| f.ty == GOAWAY).expect("GOAWAY");
    let code = u32::from_be_bytes(go.payload[4..8].try_into().unwrap());
    assert_eq!(code, 11, "{frames:?}");
    h.abort();
}

#[tokio::test]
async fn trailers_over_the_budget_reset_the_stream() {
    let (addr, h) = server().await;
    let mut c = Client::connect(addr).await;
    let mut head = vec![0x83, 0x86, 0x84, 0x01, 0x09];
    head.extend_from_slice(b"localhost");
    c.send(&common::h2_frame(HEADERS, END_HEADERS, 1, &head))
        .await;
    let mut trailers = Vec::new();
    for i in 0..40 {
        literal(
            &mut trailers,
            format!("x-t{i}").as_bytes(),
            &vec![b'a'; 1_000],
        );
    }
    c.send(&block_frames(1, &trailers, 16_384, true)).await;
    let frames = c
        .until(|f| f.ty == RST_STREAM || f.ty == GOAWAY || (f.ty == HEADERS && f.sid == 1))
        .await;
    let rst = frames
        .iter()
        .find(|f| f.ty == RST_STREAM)
        .expect("RST_STREAM");
    assert_eq!(
        u32::from_be_bytes(rst.payload[..4].try_into().unwrap()),
        11,
        "{frames:?}"
    );
    assert!(!frames.iter().any(|f| f.ty == GOAWAY), "{frames:?}");
    h.abort();
}
