# Changelog

Versions below 1.0 follow the pre-1.0 convention: a patch release is
additive, a minor release may break.

## 0.3.2

Callers change nothing.

- After GOAWAY, response bodies on closed streams return to the
  per-worker pool. GOAWAY framing and stream refusal are unchanged.
- The HTTP/1 preface sniffer skips one leading empty line before it
  chooses a protocol (RFC 9112 section 2.2). A connection preface is
  still HTTP/2.
- One HTTP/2 header block at the initial max frame size is not
  rejected for field count. Larger blocks still stop at the connection
  header cap. A block that does not decode is still a compression
  error.
- The crate manifest now sets `documentation`, `homepage`, and
  `repository`.
- `tests/conformance_vectors.rs` sends the corpus in
  `tests/data/conformance-vectors.jsonl` to one worker. Skipped rows:
  no request bytes, text that is not a wire request, HTTP/3,
  permessage-deflate, extensible priorities, extended CONNECT, the
  h2c upgrade, TLS handshakes, server-to-client WebSocket frames,
  schematic templates, frames that need prior stream state, response
  samples, client-role checks, and rows that hold more than one case.
  The suite does not require behavior the books do not implement:
  `:authority` is optional on an ordinary request, Host is not
  compared with `:authority`, and a client setting does not raise
  this server's 16384 octet receive limit or shrink its receive
  window.

## 0.3.1

Callers change nothing. This is additive on 0.3.0.

- Faster HTTP/1.1 keep-alive and pipelining. Responses in a burst are
  written together. The connection keeps one buffer and a cursor, and
  the book still frames each request. After the handler returns, the
  host returns request and response buffers to a per-worker pool, and
  the Date header is reused for the current second. `Request` and
  `Response` have no `Drop` impl, so field moves stay valid. Closures
  that take `Request` by value still compile; those move fields out,
  so the host can only recycle empty shells. Use `recycling` for full
  request-buffer reuse.
- `Response::bytes` builds a body from a slice. It avoids a fresh
  body allocation only when this worker already has a pooled buffer
  and the body is at most 64 KiB. A larger body does not take a pool
  slot, and recycling an oversized buffer puts a modest empty buffer
  back so the slot count is conserved.
- Tests cover a mixed pipelined burst, a mid-burst error close, a
  split two-request prefix, a response larger than the write bound,
  a slow reader, a short identical pipeline that exercises typestate
  on `Drive::Again`, and mixed large and small responses that keep
  the pool hit rate stable.

## 0.3.0

**Breaking:** `muro_rt::muro__Nat` is a type alias for `u64`, not an
`Arc` Peano node. `muro__NatNode` is gone. `Debug` prints a plain
number (`7`), not `muro__Nat(7)`. `muro__zero` is `0`. `muro__suc`
adds one and panics with `muro Nat overflow` past 2^64-1.
`muro__from_u64` returns the integer and `muro__to_u64` reads it.
Book functions that took a `muro__Nat` struct now take a `u64`. The
host API (`Config`, `Request`, `Response`, `serve`, `serve_ws`) is
unchanged.

Callers who regenerate must pass plain integers, drop Peano adapters
(`zero`, `suc`, `NatNode`), and regenerate `src/muro_rt.rs` together
with every book. A book emitted by Muro 0.25.5 does not compile against
this runtime.

- Regenerate `src/muro_rt.rs` and `src/protocol/*.rs` with Muro 0.26.7.
  Upstream, `http/request.muro` and `http/step.muro` changed: a Host
  value must be one host, chunk extensions must match the chunk-ext
  grammar (optional whitespace before the first semicolon is accepted),
  a request-line byte outside SP or VCHAR is malformed, and the first
  16384 bytes with no earlier decision are 431 when they hold an LF (the
  request line fit), otherwise 414 when they hold a SP, otherwise 400
  for a non-tchar, otherwise 501. A failed write of `100 Continue`
  after a peer close now closes the step. The
  other fourteen books are unchanged at source. `hpack::max`,
  `hpack::min`, and `hpack::minus` are one comparison or subtraction
  on `u64`, and `minus` saturates at zero.

## 0.2.0

**Breaking:** `muro_rt` is a public module, and `muro__slice_eq`,
`muro__slice_get`, `muro__str_eq`, and `muro__str_len` now take
`&[u8]` / `&str` instead of owned `muro__slice` / `muro__str`. Callers
that use `muro_rt` directly must pass borrowed views. Book entry points
and the host API are unchanged.

- Regenerate `src/muro_rt.rs` and `src/protocol/*.rs` with Muro 0.25.5,
  which includes the Rust slice work. A book function that only reads
  its slice arguments now has a borrowed `muro__ref_*` twin taking
  `&muro__slice`, and calls between such functions pass references, so
  the emitted folds no longer clone a view per byte: `.clone()` calls in
  the generated code drop from 2483 to 880 (149 borrowed twins). The
  runtime's `muro__slice_eq`, `muro__slice_get`, `muro__str_eq`, and
  `muro__str_len` take `&[u8]` / `&str`, and `muro__bytes_sub`,
  `muro__bytes_until`, and `muro__bytes_after` are new. The public
  book function signatures and the host code are unchanged.
  `scripts/emit.sh` now runs `rustfmt` on the output, so regenerating is
  deterministic and `cargo fmt --check` passes on it.
- `--h2-max-streams N` is checked end to end. It (and
  `MURO_HTTP_H2_MAX_STREAMS`, new, flag wins) take 1 through 256; the
  default is 100. A bad or missing value exits 2 instead of being
  ignored. `Config::validate` is new, and `Listener::bind`,
  `serve`, `serve_with`, `serve_ws`, and `serve_ws_with` return
  `InvalidInput` for a `max_streams` outside 0 through 256 instead of
  starting a server that failed every HTTP/2 connection.
  `muro_http::DEFAULT_STREAMS` and `MAX_STREAMS` are exported.
- New `tests/h2_max_streams.rs` (13 tests): the advertised
  `SETTINGS_MAX_CONCURRENT_STREAMS` for 0, 1, 4, 100, and 256; the
  stream past the limit refused with `RST_STREAM` `REFUSED_STREAM` for
  1, 4, 32, 100, 256, and the default, with the other streams untouched,
  no GOAWAY, and a later stream served; a burst of complete requests; the
  range check at startup; and `muro-httpd` with the flag, the
  environment variable, and bad values.
- `scripts/h2spec.sh` also runs `h2spec --strict` against
  `muro-httpd --h2-max-streams 1`.
