#!/usr/bin/env bash
# Regenerate src/muro_rt.rs and src/protocol/*.rs from a muro-http checkout.
# Requires a compiled Muro compiler (0.26.7 or later) with --backend rust,
# --runtime-module, --emit-runtime, and --fuel. `Nat` is a checked `u64`.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MURO_SRC="${MURO_SRC:-${HOME}/Research/muro}"
MURO_HTTP="${MURO_HTTP:-${HOME}/Research/muro-http}"
FUEL="${FUEL:-5000000}"
RUNTIME_MODULE="${RUNTIME_MODULE:-crate::muro_rt}"

if [[ ! -d "${MURO_SRC}" ]]; then
  echo "muro compiler checkout not found: ${MURO_SRC} (set MURO_SRC)" >&2
  exit 1
fi
if [[ ! -d "${MURO_HTTP}/priv/muro" ]]; then
  echo "muro-http books not found under ${MURO_HTTP}/priv/muro (set MURO_HTTP)" >&2
  exit 1
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/muro-http-rs-emit.XXXXXX")"
cleanup() { rm -rf "${WORKDIR}"; }
trap cleanup EXIT

cp -R "${MURO_HTTP}/priv/muro/." "${WORKDIR}/"

# Emit writes <stem>.rs beside each book. Use a shared runtime module so
# muro__slice and muro__Nat are the same type across books.
books=(
  http/request
  http/session
  http/family
  http/admit
  http/conn
  http/step
  http/render
  http2/h2
  http2/hpack
  http2/h2sem
  challenge/body
  challenge/route
  challenge/decide
  ws/utf8
  ws/frame
  ws/upgrade
)

emit() {
  local book="$1"
  local extra=()
  shift
  if [[ $# -gt 0 ]]; then
    extra=("$@")
  fi
  echo "emit ${book}..."
  (
    cd "${MURO_SRC}"
    MIX_ENV="${MIX_ENV:-prod}" mix muro.emit \
      "${WORKDIR}/${book}.muro" \
      --backend rust \
      --runtime-module "${RUNTIME_MODULE}" \
      --fuel "${FUEL}" \
      "${extra[@]}"
  )
}

# Runtime is identical for every book; write it once with the first book.
emit "${books[0]}" --emit-runtime

for book in "${books[@]:1}"; do
  emit "${book}"
done

DEST="${ROOT}/src/protocol"
mkdir -p "${DEST}"
install -m 0644 "${WORKDIR}/http/request.rs"   "${DEST}/request.rs"
install -m 0644 "${WORKDIR}/http/session.rs"   "${DEST}/session.rs"
install -m 0644 "${WORKDIR}/http/family.rs"    "${DEST}/family.rs"
install -m 0644 "${WORKDIR}/http/admit.rs"     "${DEST}/admit.rs"
install -m 0644 "${WORKDIR}/http/conn.rs"      "${DEST}/conn.rs"
install -m 0644 "${WORKDIR}/http/step.rs"      "${DEST}/step.rs"
install -m 0644 "${WORKDIR}/http/render.rs"    "${DEST}/render.rs"
install -m 0644 "${WORKDIR}/http2/h2.rs"       "${DEST}/h2.rs"
install -m 0644 "${WORKDIR}/http2/hpack.rs"    "${DEST}/hpack.rs"
install -m 0644 "${WORKDIR}/http2/h2sem.rs"    "${DEST}/h2sem.rs"
install -m 0644 "${WORKDIR}/challenge/body.rs" "${DEST}/body.rs"
install -m 0644 "${WORKDIR}/challenge/route.rs" "${DEST}/route.rs"
install -m 0644 "${WORKDIR}/challenge/decide.rs" "${DEST}/decide.rs"
install -m 0644 "${WORKDIR}/ws/utf8.rs"       "${DEST}/ws_utf8.rs"
install -m 0644 "${WORKDIR}/ws/frame.rs"      "${DEST}/ws_frame.rs"
install -m 0644 "${WORKDIR}/ws/upgrade.rs"    "${DEST}/ws_upgrade.rs"
# muro_rt.rs is written beside the first book.
install -m 0644 "${WORKDIR}/http/muro_rt.rs" "${ROOT}/src/muro_rt.rs"

# The generated header names the temporary book path. Rewrite it to a
# stable, checkout-relative path so the tree is reproducible.
python3 - "${MURO_HTTP}" "${WORKDIR}" "${ROOT}" <<'PY'
import pathlib, sys
muro_http = pathlib.Path(sys.argv[1]).resolve()
work = pathlib.Path(sys.argv[2]).resolve()
root = pathlib.Path(sys.argv[3]).resolve()
replacements = []
for path in sorted((root / "src" / "protocol").glob("*.rs")) + [root / "src" / "muro_rt.rs"]:
    text = path.read_text()
    orig = text
    text = text.replace(f"from {work}/", "from priv/muro/")
    text = text.replace(f"from {work}", "from priv/muro")
    # Also cover any leftover absolute prefix.
    text = text.replace(str(work) + "/", "priv/muro/")
    if text != orig:
        path.write_text(text)
        replacements.append(path.name)
print("rewrote headers:", ", ".join(replacements) or "(none)")
PY

# Byte and string views are reference-counted with `Rc`, not `Arc`. The
# emitted folds clone a view for every byte they visit, and an `Arc`
# clone is an atomic read-modify-write. The host keeps each connection
# on the worker thread that accepted it (a `LocalSet`), so these values
# never cross threads. `Nat` is a `u64`. `Erased` and `Stream` stay `Arc`.
python3 - "${ROOT}/src/muro_rt.rs" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
start = text.index("// `Grown` is the buffer `muro__bytes_cat` writes.")
note = (
    "// muro-http-rs (scripts/emit.sh): byte and string views below use `Rc`,\n"
    "// not `Arc`; the host keeps them on one thread, and the emitted folds\n"
    "// clone a view per byte.\n"
)
tail = text[start:].replace("::std::sync::Arc", "::std::rc::Rc")
assert "::std::rc::Rc<[u8]>" in tail, "muro_rt layout changed; update emit.sh"
path.write_text(text[:start] + note + tail)
PY

# The compiler emits unformatted source. Format it the way the rest of
# the crate is formatted so `cargo fmt --check` passes and regeneration
# is a stable, reviewable diff. `--edition 2024` matches Cargo.toml; use
# the same rustfmt as `cargo fmt` (this repo has no rust-toolchain.toml).
for f in "${ROOT}/src/muro_rt.rs" "${DEST}"/*.rs; do
  rustfmt --edition 2024 "${f}"
done

echo "wrote src/muro_rt.rs and src/protocol/*.rs"
wc -l "${ROOT}/src/muro_rt.rs" "${ROOT}/src/protocol"/*.rs
