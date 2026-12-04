#!/usr/bin/env bash
# Run h2spec (https://github.com/summerwind/h2spec) against the
# muro-httpd example server, over h2c (prior knowledge) and TLS with
# ALPN h2, and over h2c with `--h2-max-streams 1` (the smallest
# SETTINGS_MAX_CONCURRENT_STREAMS, so h2spec's 5.1.2 exercises a
# refused stream). Each mode gets a fresh server on an ephemeral port
# and, for TLS, a throwaway self-signed certificate.
#
#   scripts/h2spec.sh                 # h2c, tls, and h2c-streams1, --strict
#   H2SPEC_MODES=tls scripts/h2spec.sh
#   H2SPEC_STRICT=0 scripts/h2spec.sh # default (non-strict) suite
#
# H2SPEC names the h2spec binary (default: h2spec on PATH; 2.6.0 is
# what CI pins). SERVER names the server binary (default: a release
# build of muro-httpd). H2SPEC_TIMEOUT is the per-case timeout (s).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
H2SPEC="${H2SPEC:-h2spec}"
H2SPEC_TIMEOUT="${H2SPEC_TIMEOUT:-2}"
MODES="${H2SPEC_MODES:-h2c tls h2c-streams1}"
STRICT="${H2SPEC_STRICT:-1}"

if ! command -v "$H2SPEC" >/dev/null 2>&1; then
  echo "h2spec: $H2SPEC not found; install h2spec 2.6.0 or set H2SPEC" >&2
  exit 1
fi
if [[ -z "${SERVER:-}" ]]; then
  (cd "$ROOT" && cargo build --release --quiet --bin muro-httpd)
  SERVER="$ROOT/target/release/muro-httpd"
fi

dir="$(mktemp -d)"
pid=""
stop_server() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=""
  fi
}
cleanup() {
  stop_server
  rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Start the server with the given extra args; sets $pid and $port.
start_server() {
  : >"$dir/srv.out"
  "$SERVER" --bind 127.0.0.1 --port 0 --idle-ms 5000 "$@" \
    >"$dir/srv.out" 2>"$dir/srv.err" &
  pid=$!
  port=""
  for _ in $(seq 1 200); do
    port="$(sed -n 's/^listening .* \([0-9][0-9]*\)$/\1/p' "$dir/srv.out")"
    [[ -n "$port" ]] && return 0
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.05
  done
  echo "h2spec: $SERVER did not print a listening port" >&2
  cat "$dir/srv.err" >&2
  exit 1
}

flags=()
[[ "$STRICT" == "1" ]] && flags+=(--strict)

status=0
for mode in $MODES; do
  case "$mode" in
    h2c)
      start_server
      args=()
      ;;
    h2c-streams1)
      start_server --h2-max-streams 1
      args=()
      ;;
    tls)
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
        -keyout "$dir/server.key" -out "$dir/server.pem" >"$dir/openssl.out" 2>&1
      start_server --tls-cert "$dir/server.pem" --tls-key "$dir/server.key"
      args=(--tls --insecure)
      ;;
    *)
      echo "h2spec: unknown mode $mode (want h2c, tls, or h2c-streams1)" >&2
      exit 2
      ;;
  esac
  label="$mode${flags[*]:+ ${flags[*]}}"
  if "$H2SPEC" "${args[@]}" "${flags[@]}" -h 127.0.0.1 -p "$port" \
       -o "$H2SPEC_TIMEOUT" -j "$dir/$mode.xml" >"$dir/out.txt" 2>&1 \
     && grep -q ' 0 failed' "$dir/out.txt"; then
    echo "h2spec $label: $(grep -E '[0-9]+ tests, ' "$dir/out.txt" | tail -n 1)"
  else
    cat "$dir/out.txt"
    echo "h2spec $label: FAILED" >&2
    status=1
  fi
  stop_server
done
exit "$status"
