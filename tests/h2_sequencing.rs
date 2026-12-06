//! Header-block sequencing (RFC 9113 sections 4.3 and 6.10). A
//! CONTINUATION that does not follow an open block is a connection
//! error of type PROTOCOL_ERROR, not a compression error: the block it
//! follows decoded fine. The conformance vectors that look like this
//! but split a literal across the frames are a different case.
mod common;

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const HEADERS: u8 = 1;
const CONTINUATION: u8 = 9;
const GOAWAY: u8 = 7;
const END_HEADERS: u8 = 0x4;

/// Every GOAWAY error code the server sent in answer to `frames`.
async fn goaway_codes(frames: Vec<u8>) -> Vec<u32> {
    let (addr, h) = common::spawn_server(common::hello, true).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut send = common::preface();
    send.extend(frames);
    s.write_all(&send).await.expect("write");
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    h.abort();
    let mut codes = Vec::new();
    let mut i = 0;
    while i + 9 <= buf.len() {
        let len = ((buf[i] as usize) << 16) | ((buf[i + 1] as usize) << 8) | buf[i + 2] as usize;
        if i + 9 + len > buf.len() {
            break;
        }
        if buf[i + 3] == GOAWAY && len >= 8 {
            codes.push(u32::from_be_bytes(buf[i + 13..i + 17].try_into().unwrap()));
        }
        i += 9 + len;
    }
    codes
}

#[tokio::test]
async fn continuation_after_a_finished_block_is_protocol_error() {
    let mut f = common::h2_frame(HEADERS, END_HEADERS, 1, &common::simple_get_block());
    f.extend(common::h2_frame(CONTINUATION, END_HEADERS, 1, &[0x82]));
    assert_eq!(goaway_codes(f).await, vec![1]);
}

#[tokio::test]
async fn a_second_continuation_after_the_block_ended_is_protocol_error() {
    let block = common::simple_get_block();
    let (a, b) = block.split_at(3);
    let mut f = common::h2_frame(HEADERS, 0, 1, a);
    f.extend(common::h2_frame(CONTINUATION, END_HEADERS, 1, b));
    f.extend(common::h2_frame(CONTINUATION, END_HEADERS, 1, &[0x82]));
    assert_eq!(goaway_codes(f).await, vec![1]);
}

#[tokio::test]
async fn continuation_with_no_headers_is_protocol_error() {
    let f = common::h2_frame(CONTINUATION, END_HEADERS, 1, &common::simple_get_block());
    assert_eq!(goaway_codes(f).await, vec![1]);
}

/// The contrast the waived vectors turn on: the block itself is cut
/// short, so the error is COMPRESSION_ERROR at the frame that ends it.
#[tokio::test]
async fn a_block_that_ends_inside_a_literal_is_a_compression_error() {
    // 0x41 0x0b: literal with indexed name, an 11-octet value follows.
    let f = common::h2_frame(HEADERS, END_HEADERS, 1, &[0x82, 0x87, 0x84, 0x41, 0x0b]);
    assert_eq!(goaway_codes(f).await, vec![9]);
}
