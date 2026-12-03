# muro-http

A Muro HTTP/1.1 and HTTP/2 library and server host, emitted to safe
Rust (`#![forbid(unsafe_code)]`).

Protocol framing, HPACK, the HTTP/2 stream state machine, body
framing, and response rendering come from the verified Muro books in
[`murolang/muro-http`](https://github.com/murolang/muro-http). The Rust
host owns sockets, TLS, timers, and handler dispatch.

## Crate layout

```
src/muro_rt.rs          shared runtime (muro__slice, muro__Nat, …)
src/protocol/*.rs       emitted books (do not edit)
src/book.rs             thin reading of step.muro
src/http1.rs            HTTP/1.1 host, driven by step.muro
src/h2/                 HTTP/2 host, driven by h2 / hpack / h2sem
src/server.rs           tokio accept loop, h2c and TLS ALPN
src/tls.rs              tokio-rustls server config
src/bin/muro-httpd.rs   small hello server
scripts/emit.sh         regenerate protocol modules from a muro-http checkout
```

The thirteen protocol books are `request`, `session`, `family`,
`admit`, `conn`, `step`, `render`, `h2`, `hpack`, `h2sem`, `body`,
`route`, and `decide`. They are emitted with Muro `0.25.0` or later:

```
muro emit book.muro --backend rust --runtime-module crate::muro_rt --fuel 5000000
```

`--emit-runtime` is used once, for `src/muro_rt.rs`, so every book
shares the same `muro__slice` type. `scripts/emit.sh` does this for
all thirteen books. It looks for the compiler in `$MURO_SRC` and the
books in `$MURO_HTTP` (both default to checkouts under `$HOME/Research`).

## Run the hello server

```
cargo run --release --bin muro-httpd -- --port 8080
```

TLS, with PEM files:

```
cargo run --release --bin muro-httpd -- --port 8443 --tls-cert cert.pem --tls-key key.pem
```

ALPN offers `h2` then `http/1.1`. Over plain TCP the first bytes may
be the HTTP/2 connection preface (h2c prior knowledge, RFC 9113 3.3).
The h2c upgrade of RFC 7540 3.2 is not served.

## Use as a library

```rust
use muro_http::{serve, Config, Response};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    serve(Config::default(), |req| Response::text(200, "hello\n")).await
}
```

## License

MIT, the same license as `murolang/muro-http`.
