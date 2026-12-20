//! HTTP/2 host: framing, HPACK, stream states, and flow control
//! come from the emitted `h2`, `hpack`, and `h2sem` books.

pub mod connection;
pub mod headers;
mod memo;

pub use connection::Connection;
pub use headers::{
    Decoded, FIELD_OVERHEAD, MAX_FIELDS, MAX_HEADER_LIST_SIZE, Table, decode, decode_limited,
    encode,
};

/// Convert a book `ErrCode` to the RFC 9113 numeric code.
pub fn err_word(c: crate::protocol::h2::ErrCode) -> u64 {
    use crate::protocol::h2::ErrCode::*;
    match c {
        noError => 0,
        protocolError => 1,
        internalError => 2,
        flowControlError => 3,
        settingsTimeout => 4,
        streamClosed => 5,
        frameSizzeError => 6,
        refusedStream => 7,
        cancel => 8,
        compressionError => 9,
        connectError => 10,
        enhanceYourCalm => 11,
        inadequateSecurity => 12,
        http11Required => 13,
    }
}
