//! `muro-http`: HTTP/1.1 and HTTP/2 protocol books emitted from Muro,
//! plus a `tokio` + `tokio-rustls` server host.
//!
//! Protocol framing, HPACK, the HTTP/2 stream state machine, body
//! framing, and response rendering come from the verified Muro books
//! under [`protocol`]. The host owns sockets, TLS, timers, and handler
//! dispatch.
#![forbid(unsafe_code)]

#[allow(
    dead_code,
    unused_variables,
    unused_imports,
    unused_parens,
    non_snake_case,
    non_camel_case_types,
    clippy::all,
    clippy::pedantic,
    clippy::nursery
)]
pub mod muro_rt;

pub mod protocol;

pub mod book;
pub mod date;
pub mod h2;
pub mod handler;
pub mod http1;
pub mod server;
pub mod tls;
pub mod ws;

pub use h2::connection::{DEFAULT_STREAMS, MAX_STREAMS};
pub use handler::{Handler, Header, Request, Response, recycling};
pub use server::{Config, Listener, TlsConfig, serve, serve_with, serve_ws, serve_ws_with};
pub use tls::ServerTls;
