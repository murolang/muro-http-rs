//! Emitted Muro protocol books. Do not edit the `*.rs` files in this
//! module; regenerate them with `scripts/emit.sh`.
#![allow(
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

pub mod admit;
pub mod body;
pub mod conn;
pub mod decide;
pub mod family;
pub mod h2;
pub mod h2sem;
pub mod hpack;
pub mod render;
pub mod request;
pub mod route;
pub mod session;
pub mod step;
pub mod ws_frame;
pub mod ws_upgrade;
pub mod ws_utf8;
