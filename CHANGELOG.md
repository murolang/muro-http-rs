# Changelog

Versions below 1.0 follow the pre-1.0 convention: a patch release is
additive, a minor release may break.

## 0.2.1

Callers change nothing. This is additive.

- Faster HTTP/1.1 keep-alive and pipelining. Responses in a burst are
  written together. The connection keeps one buffer and a cursor, and
  the book still frames each request. Request and response buffers are
  pooled, and the Date header is reused for the current second.
- `Response::bytes` builds a body from a slice. It avoids a fresh
  body allocation only when this worker already has a pooled buffer
  and the body is at most 64 KiB.
- Tests cover a mixed pipelined burst, a mid-burst error close, a
  split two-request prefix, a response larger than the write bound,
  and a slow reader.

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
