#!/usr/bin/env bash
# Reproducible HTTP/1.1, h2c, and TLS HTTP/2 benchmark of the release
# muro-httpd hello server with h2load (nghttp2).
#
#   scripts/bench.sh
#   BENCH_PROTOS="h2c tls-h2" BENCH_D=20 BENCH_RUNS=5 scripts/bench.sh
#
# Every run boots a fresh server (pinned with taskset when available),
# discards a warmup, then measures h2load -c $BENCH_C -t $BENCH_T for
# $BENCH_D seconds. The median run (by req/s) of $BENCH_RUNS is
# reported as a Markdown table; raw h2load output is kept in $BENCH_OUT.
#
# Protocols:
#   h1      HTTP/1.1 over TCP, keep-alive, 1 request in flight per conn
#   h2c     HTTP/2 prior knowledge over TCP, -m $BENCH_M streams per conn
#           (keep BENCH_M <= 100, the server default max concurrent streams)
#   tls-h1  HTTP/1.1 over TLS (ALPN http/1.1)
#   tls-h2  HTTP/2 over TLS (ALPN h2), -m $BENCH_M streams per conn
#
# Needs h2load, openssl, and (optionally) taskset. H2LOAD names the
# h2load binary.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
H2LOAD="${H2LOAD:-h2load}"
PROTOS="${BENCH_PROTOS:-h1 h2c tls-h2}"
CLIENTS="${BENCH_C:-64}"
THREADS="${BENCH_T:-4}"
STREAMS="${BENCH_M:-10}"
DURATION="${BENCH_D:-10}"
WARM="${BENCH_WARM:-2}"
RUNS="${BENCH_RUNS:-3}"
PATH_="${BENCH_PATH:-/}"
NCPU="$(nproc 2>/dev/null || echo 2)"
HALF=$((NCPU / 2))
if (( HALF < 1 )); then HALF=1; fi
SERVER_CPUS="${BENCH_SERVER_CPUS:-0-$((HALF - 1))}"
LOAD_CPUS="${BENCH_LOAD_CPUS:-$HALF-$((NCPU - 1))}"
OUT="${BENCH_OUT:-$ROOT/target/bench}"

if ! command -v "$H2LOAD" >/dev/null 2>&1; then
  echo "bench: $H2LOAD not found; install nghttp2 (h2load) or set H2LOAD" >&2
  exit 1
fi

pin_server=()
pin_load=()
if command -v taskset >/dev/null 2>&1 && (( NCPU >= 2 )); then
  pin_server=(taskset -c "$SERVER_CPUS")
  pin_load=(taskset -c "$LOAD_CPUS")
fi

(cd "$ROOT" && cargo build --release --quiet --bin muro-httpd)
SERVER="$ROOT/target/release/muro-httpd"

mkdir -p "$OUT"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
  -keyout "$OUT/server.key" -out "$OUT/server.pem" >/dev/null 2>&1

pid=""
stop_server() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    pid=""
  fi
}
trap stop_server EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_server() {
  local tls=()
  [[ "$1" == tls-* ]] && tls=(--tls-cert "$OUT/server.pem" --tls-key "$OUT/server.key")
  "${pin_server[@]}" "$SERVER" --bind 127.0.0.1 --port 0 --idle-ms 30000 \
    "${tls[@]}" >"$OUT/server.out" 2>"$OUT/server.err" &
  pid=$!
  port=""
  for _ in $(seq 1 200); do
    port="$(sed -n 's/^listening .* \([0-9][0-9]*\)$/\1/p' "$OUT/server.out")"
    [[ -n "$port" ]] && return 0
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.05
  done
  echo "bench: server did not start" >&2
  cat "$OUT/server.err" >&2
  exit 1
}

h2load_args() {
  local proto="$1" secs="$2"
  local scheme=http m=1 extra=()
  case "$proto" in
    h1) extra=(--h1) ;;
    h2c) m="$STREAMS" ;;
    tls-h1) scheme=https; extra=(--alpn-list=http/1.1) ;;
    tls-h2) scheme=https; m="$STREAMS"; extra=(--alpn-list=h2) ;;
    *) echo "bench: unknown protocol $proto" >&2; exit 2 ;;
  esac
  echo "${extra[@]}" -c "$CLIENTS" -t "$THREADS" -m "$m" -D "$secs" "$scheme://127.0.0.1:$port$PATH_"
}

echo "# muro-http benchmark"
echo
echo "- date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "- cpu: $(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo 2>/dev/null | head -n 1) ($NCPU threads)"
echo "- kernel: $(uname -sr)"
echo "- rustc: $(rustc --version)"
echo "- h2load: $("$H2LOAD" --version | head -n 1)"
echo "- governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
echo "- server cpus: ${pin_server[*]:-unpinned}; load cpus: ${pin_load[*]:-unpinned}"
echo "- load: -c $CLIENTS -t $THREADS, h2 -m $STREAMS, ${DURATION}s x $RUNS runs (median), ${WARM}s warmup, GET $PATH_"
echo

results=()
for proto in $PROTOS; do
  runs=()
  for r in $(seq 1 "$RUNS"); do
    start_server "$proto"
    # shellcheck disable=SC2046
    "${pin_load[@]}" "$H2LOAD" $(h2load_args "$proto" "$WARM") >/dev/null 2>&1 || true
    log="$OUT/$proto.$r.txt"
    # shellcheck disable=SC2046
    "${pin_load[@]}" "$H2LOAD" $(h2load_args "$proto" "$DURATION") >"$log" 2>&1 || true
    stop_server
    rps="$(sed -n 's/^finished in .*, \([0-9.]*\) req\/s.*/\1/p' "$log")"
    runs+=("${rps:-0} $log")
    echo "  $proto run $r: ${rps:-?} req/s" >&2
  done
  median="$(printf '%s\n' "${runs[@]}" | sort -n | sed -n "$(( (RUNS + 1) / 2 ))p")"
  results+=("$proto ${median#* }")
done

echo "| protocol | req/s | MB/s | succeeded | failed | latency mean | latency sd | latency max |"
echo "|---|---:|---:|---:|---:|---:|---:|---:|"
for row in "${results[@]}"; do
  proto="${row%% *}"
  log="${row#* }"
  rps="$(sed -n 's/^finished in .*, \([0-9.]*\) req\/s.*/\1/p' "$log")"
  mbs="$(sed -n 's/^finished in .*, \([0-9.]*[KMG]*B\/s\).*/\1/p' "$log")"
  ok="$(sed -n 's/^requests: .* \([0-9]*\) succeeded.*/\1/p' "$log")"
  bad="$(sed -n 's/^requests: .* \([0-9]*\) failed.*/\1/p' "$log")"
  read -r _ _ _ _ lmin lmax lmean lsd _ < <(grep '^time for request:' "$log" | sed 's/:/ : /') || true
  printf '| %s | %s | %s | %s | %s | %s | %s | %s |\n' \
    "$proto" "${rps:-?}" "${mbs:-?}" "${ok:-?}" "${bad:-?}" "${lmean:-?}" "${lsd:-?}" "${lmax:-?}"
done
