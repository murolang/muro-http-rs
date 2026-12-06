# muro-http

A Muro HTTP/1.1 and HTTP/2 library and server host, emitted to safe
Rust (`#![forbid(unsafe_code)]`).

Protocol framing, HPACK, the HTTP/2 stream state machine, body
framing, and response rendering come from the verified Muro books in
[`murolang/muro-http`](https://github.com/murolang/muro-http). The Rust
host owns sockets, TLS, timers, and handler dispatch.

## Crate layout

```
src/muro_rt.rs          shared runtime (muro__slice, muro__Nat as u64, …)
src/protocol/*.rs       emitted books (do not edit)
src/book.rs             thin reading of step.muro
src/http1.rs            HTTP/1.1 host, driven by step.muro
src/h2/                 HTTP/2 host, driven by h2 / hpack / h2sem
src/server.rs           thread-per-core accept workers, h2c and TLS ALPN
src/tls.rs              tokio-rustls server config
src/ws/                 RFC 6455 WebSocket host, driven by ws_frame / ws_utf8 / ws_upgrade
src/bin/muro-httpd.rs   small hello server
scripts/emit.sh         regenerate protocol modules from a muro-http checkout
scripts/h2spec.sh       h2spec --strict over h2c, TLS ALPN, and h2c with one stream
scripts/autobahn.sh     Autobahn|Testsuite WebSocket fuzzingclient
scripts/bench.sh        h2load benchmark: HTTP/1.1, h2c, TLS HTTP/2
```

The sixteen protocol books are `request`, `session`, `family`,
`admit`, `conn`, `step`, `render`, `h2`, `hpack`, `h2sem`, `body`,
`route`, `decide`, and the WebSocket books `ws/utf8`, `ws/frame`, and
`ws/upgrade`. They are emitted with Muro `0.26.7` or later:

```
muro emit book.muro --backend rust --runtime-module crate::muro_rt --fuel 5000000
```

`--emit-runtime` is used once, for `src/muro_rt.rs`, so every book
shares the same `muro__slice` type and the same `muro__Nat` (`u64`).
`scripts/emit.sh` does this for all sixteen books. It looks for the
compiler in `$MURO_SRC` and the books in `$MURO_HTTP` (both default to
checkouts under `$HOME/Research`).

Regenerating: pass plain integers for `Nat`. `muro__Nat` is a type
alias for `u64`, so `Debug` prints a plain number, not `muro__Nat(N)`.
`muro__zero` is `0`, `muro__suc` adds one and panics with `muro Nat
overflow` past 2^64-1, and `muro__from_u64` / `muro__to_u64` are the
identity. Drop Peano adapters (`zero`, `suc`, `NatNode`). Regenerate
`src/muro_rt.rs` and every book together. A book emitted by Muro
0.25.5 does not compile against this runtime.

## Run the hello server

```
cargo run --release --bin muro-httpd -- --port 8080
```

`--workers N` sets the number of accept threads (each with its own
single-threaded Tokio runtime and `SO_REUSEPORT` socket on Unix).
`N` of 0, the default, uses `TOKIO_WORKER_THREADS` if that is set to a
positive integer, otherwise the available parallelism. The same value
is `Config::workers` when the crate is used as a library.


TLS, with PEM files:

```
cargo run --release --bin muro-httpd -- --port 8443 --tls-cert cert.pem --tls-key key.pem
```

ALPN offers `h2` then `http/1.1`. Over plain TCP the first bytes may
be the HTTP/2 connection preface (h2c prior knowledge, RFC 9113 3.3).
The h2c upgrade of RFC 7540 3.2 is not served.

### HTTP/2 concurrent streams

`--h2-max-streams N` (or `MURO_HTTP_H2_MAX_STREAMS`, which the flag
overrides) sets the HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` the server
advertises and enforces, 1 through 256. The default is 100. A stream
opened while `N` are already open is refused with `RST_STREAM`
`REFUSED_STREAM` (RFC 9113 5.1.2); the connection stays up, the other
streams are untouched, and a stream that is answered frees its slot.
A value outside 1 through 256 (or a flag with no value) exits with
status 2 before listening. As a library, `Config::max_streams` is the
same limit (0 means 100), and `Listener::bind`, `serve`, and the other
`serve_*` functions return an `InvalidInput` error for a value outside
0 through 256.

## Use as a library

`serve` (and `serve_ws`) start one OS thread per worker, each running
a `current_thread` Tokio runtime and accepting on its own
`SO_REUSEPORT` socket bound to the same address. A connection stays on
the thread that accepted it. `Config::workers` is the worker count;
`0` (the default) means `TOKIO_WORKER_THREADS` if set, else the
available parallelism. Dropping the `serve` future stops every worker
and joins their threads, so the listening port is released before the
future is gone.

```rust
use muro_http::{serve, Config, Response};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut cfg = Config::default();
    cfg.port = 8080;
    cfg.workers = 0; // TOKIO_WORKER_THREADS, or available parallelism
    serve(cfg, |req| Response::text(200, "hello\n")).await
}
```

`Response::bytes` copies a slice into the response body. It avoids a
fresh body allocation only when this worker already has a pooled
buffer and the body is at most 64 KiB.

The host returns request and response buffers to that pool after the
handler returns. `Request` and `Response` have no `Drop` impl, so
moving a field remains valid. A plain `Fn(Request)` handler moves
fields out, so the host can only recycle empty request shells. Use
`recycling` to wrap a handler that borrows the request when you want
full request-buffer reuse.

On HTTP/1.1, ready responses in a burst are written together. The
host flushes once the coalesced output reaches 16 KiB (`OUT_BOUND` in
`src/http1.rs`). That value is a flush threshold, not a hard cap: the
held buffer can be about 16 KiB plus one more response, and that
response may carry a body up to `Config::max_body`.

## WebSocket

RFC 6455 upgrades over HTTP/1.1 (plain, or TLS with ALPN `http/1.1`)
are served by a `WsHandler`. The upgrade request is still framed and
validated by the `step.muro` book. The WebSocket protocol rules come
from the `ws/utf8.muro`, `ws/frame.muro`, and `ws/upgrade.muro` books
in `muro-http`, emitted to `src/protocol/ws_*.rs`: the upgrade request,
frame headers (RSV, opcodes, masking, control-frame limits, minimal
lengths), fragmentation, strict UTF-8 across fragments, and Close
payloads and status codes. `src/ws/` keeps the I/O, unmasking,
SHA-1/base64 for `Sec-WebSocket-Accept`, timeouts, and the closing
handshake.

```rust
use muro_http::ws::Echo;
use muro_http::{serve_ws, Config, Response};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    serve_ws(Config::default(), |_req| Response::text(200, "hi\n"), Echo).await
}
```

`examples/ws_echo.rs` is an echo server for conformance testing.
`scripts/autobahn.sh` runs the Autobahn fuzzingclient against it
(docker, or `WSTEST=/path/to/wstest`); cases 12.* and 13.*
(permessage-deflate) are excluded.

## Conformance

```
cargo test --all-targets      # HTTP/1.1 (RFC 9110/9112), HTTP/2, WebSocket
scripts/h2spec.sh             # h2spec 2.6.0 --strict, h2c, TLS, h2c with --h2-max-streams 1
scripts/autobahn.sh           # Autobahn|Testsuite
```

`cargo test --test conformance_vectors` runs the corpus in
`tests/data/conformance-vectors.jsonl` against one worker. Rows this
crate does not serve are skipped: no request bytes, text that is not
a wire request, HTTP/3, permessage-deflate, extensible priorities,
extended CONNECT, the h2c upgrade, TLS handshakes, server-to-client
WebSocket frames, schematic templates, frames that need prior stream
state, response samples, client-role checks, and rows that hold more
than one case.

## Benchmark

`scripts/bench.sh` builds the release `muro-httpd`, boots a fresh
server for every run (pinned with `taskset` when available), and drives
it with `h2load` over HTTP/1.1, h2c, and TLS HTTP/2. It prints the
median of `BENCH_RUNS` runs as a table (req/s, MB/s, latency); raw
h2load output is kept in `target/bench`.

```
H2LOAD=h2load scripts/bench.sh
BENCH_PROTOS="h1 h2c tls-h1 tls-h2" BENCH_C=128 BENCH_M=100 BENCH_D=20 scripts/bench.sh
```

## License

MIT, the same license as `murolang/muro-http`.
