# Changelog

Versions below 1.0 follow the pre-1.0 convention: a patch release is
additive, a minor release may break.

## 0.3.3

Callers change nothing.

- Faster HTTP/2, mostly at many concurrent streams. A request header
  block that left the HPACK decoder table unchanged reuses the decoded
  fields and the semantic verdict, and a repeated response shape reuses
  its encoded block, with `Date` appended for the current second. The
  saved request is prepared once and copied into a reusable `Request`,
  and the `Date` is read at most once per input. Header buffers are
  pooled on the connection.
- The connection keeps its stream counts and the list of live and free
  slots up to date instead of scanning the stream table on every
  request, and it finds a stream by id in a compact id column instead
  of walking the stream records. A finished stream frees its slot at
  once, and `SETTINGS_MAX_CONCURRENT_STREAMS` is still enforced within
  one input.
- Single-frame response `HEADERS` and small `DATA` frames are written
  straight into the connection output, and the server writes from that
  buffer and clears it, so the output buffer keeps its capacity
  between reads instead of being taken and allocated again. The
  HTTP/2 read buffer is 32 KiB, up from 16 KiB. Single-frame request
  `HEADERS` are not copied into the header buffer first.
- Responses are still framed by the Muro `h2` and `h2sem` books, and
  the wire behavior of 0.3.2 is kept when frames are answered while
  the input is parsed. A response framed before a GOAWAY or a reset of
  its stream later in the same input is not written. A stream closed
  by a response written while the input is parsed counts as
  half-closed (remote) until the input ends, so a
  later `HEADERS` on it is a stream error, not a connection error.
  `RST_STREAM` is written at most once per stream per input. A
  `WINDOW_UPDATE` that overflows the send window of such a stream is
  a stream error. Every header block on such a stream is decoded,
  including one split across `CONTINUATION` frames, so the HPACK
  dynamic table stays in step, and invalid HPACK in such a block is a
  connection error of type `COMPRESSION_ERROR`. Regression tests cover
  these cases.

## 0.3.2

Callers change nothing.

- When a connection ends (a GOAWAY is queued, a connection error,
  input past the buffer cap, or the peer closing), the response body of
  every stream that will not be written goes back to the per-worker
  pool, and each stream drops its request fields, header block, and
  response block. A finished stream no longer holds those buffers until
  its slot is reused. GOAWAY framing and stream refusal are unchanged.
- HTTP/2 requests are built from the same per-worker string and header
  pools as HTTP/1.1. A header vector that grew past 128 slots is shrunk
  to that size and pooled, not dropped, so a large request does not
  drain the pool.
- The preface SETTINGS now advertise `SETTINGS_MAX_HEADER_LIST_SIZE`
  of 32,768 and the server enforces it: the size of a request section is
  the sum of name octets, value octets, and 32 for every field (RFC 9113
  section 6.5.2). A section over the budget, or over 1,024 fields, is
  answered 431 on its stream. The block is still decoded in full, so
  the HPACK table stays in step and the connection carries on. Trailers
  over the budget reset the stream with ENHANCE_YOUR_CALM. The
  field-count cap is 1,024, not 16,384, so one header block at the
  initial max frame size that decodes is a 431, not a connection error.
  A block that does not decode is still a compression error, and the
  header block across CONTINUATION frames is still bounded at 64 KiB.
  `h2::decode_limited` returns the list size and an `over` flag.
  `h2::decode` keeps its signature but now returns ENHANCE_YOUR_CALM
  (11) when a header list is over the 32 KiB budget or over 1,024
  fields.
- The HTTP/1 preface sniffer ignores one leading empty line (RFC 9112
  section 2.2, `src/http1.rs`). A connection preface is still HTTP/2.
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
  window. Acceptance needs a positive signal: a response status, or the
  ACK of a PING the harness sends after the vector. A timeout fails the
  vector. A vector that names one HTTP/2 error code is checked for
  exactly that code; six vectors carry a written reason in the corpus
  for a different, equally legal answer.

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
