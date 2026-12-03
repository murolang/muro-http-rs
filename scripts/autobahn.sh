#!/usr/bin/env bash
# Run the Autobahn|Testsuite WebSocket fuzzing client
# (https://github.com/crossbario/autobahn-testsuite) against the
# `ws_echo` example and summarise the results.
#
#   scripts/autobahn.sh                       # docker (crossbario/autobahn-testsuite)
#   WSTEST=/path/to/wstest scripts/autobahn.sh  # a local wstest instead of docker
#   AUTOBAHN_CASES='["1.*","2.*"]' scripts/autobahn.sh
#
# Cases 12.* and 13.* (permessage-deflate) are excluded: no extension
# is negotiated. The full report is left in $AUTOBAHN_OUT (default
# target/autobahn). Exits non-zero if any case's behaviour or close
# behaviour is FAILED or UNIMPLEMENTED.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${AUTOBAHN_OUT:-$ROOT/target/autobahn}"
IMAGE="${AUTOBAHN_IMAGE:-crossbario/autobahn-testsuite:25.10.1}"
CASES="${AUTOBAHN_CASES:-[\"*\"]}"
EXCLUDE="${AUTOBAHN_EXCLUDE:-[\"12.*\", \"13.*\"]}"
WSTEST="${WSTEST:-}"

if [[ -z "$WSTEST" ]] && ! docker info >/dev/null 2>&1; then
  echo "autobahn: docker is not usable by this user (try sudo-less docker, or set WSTEST to a local wstest)" >&2
  exit 1
fi

(cd "$ROOT" && cargo build --release --quiet --example ws_echo)
SERVER="$ROOT/target/release/examples/ws_echo"

rm -rf "$OUT"
mkdir -p "$OUT/reports"
pid=""
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"$SERVER" --bind 127.0.0.1 --port 0 >"$OUT/server.out" 2>"$OUT/server.err" &
pid=$!
port=""
for _ in $(seq 1 200); do
  port="$(sed -n 's/^listening .* \([0-9][0-9]*\)$/\1/p' "$OUT/server.out")"
  [[ -n "$port" ]] && break
  kill -0 "$pid" 2>/dev/null || break
  sleep 0.05
done
if [[ -z "$port" ]]; then
  echo "autobahn: ws_echo did not start" >&2
  cat "$OUT/server.err" >&2
  exit 1
fi

cat >"$OUT/fuzzingclient.json" <<JSON
{
  "outdir": "./reports",
  "servers": [{ "agent": "muro-http", "url": "ws://127.0.0.1:${port}" }],
  "cases": ${CASES},
  "exclude-cases": ${EXCLUDE},
  "exclude-agent-cases": {}
}
JSON

echo "autobahn: ws_echo on port $port; running fuzzingclient..."
if [[ -n "$WSTEST" ]]; then
  (cd "$OUT" && "$WSTEST" -m fuzzingclient -s fuzzingclient.json >"$OUT/wstest.log" 2>&1)
else
  docker run --rm --network host \
    -v "$OUT:/work" -w /work \
    "$IMAGE" wstest -m fuzzingclient -s fuzzingclient.json >"$OUT/wstest.log" 2>&1
fi

python3 - "$OUT/reports/index.json" <<'PY'
import collections, json, sys
idx = json.load(open(sys.argv[1]))
bad = 0
if not idx or not any(idx.values()):
    print("autobahn: no results (see wstest.log)", file=sys.stderr)
    sys.exit(1)
for agent, cases in idx.items():
    counts = collections.Counter(c["behavior"] for c in cases.values())
    close = collections.Counter(c["behaviorClose"] for c in cases.values())
    total = len(cases)
    print(f"autobahn {agent}: {total} cases")
    print("  behavior:      " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    print("  close:         " + ", ".join(f"{k} {v}" for k, v in sorted(close.items())))
    def key(c):
        return tuple(int(x) for x in c.split("."))
    for cid in sorted(cases, key=key):
        c = cases[cid]
        if c["behavior"] in ("FAILED", "UNIMPLEMENTED") or c["behaviorClose"] in ("FAILED", "UNIMPLEMENTED"):
            bad += 1
            print(f"  {cid}: behavior={c['behavior']} close={c['behaviorClose']}")
    nonstrict = [cid for cid in sorted(cases, key=key) if cases[cid]["behavior"] == "NON-STRICT"]
    if nonstrict:
        print("  non-strict:    " + " ".join(nonstrict))
    passed = sum(1 for c in cases.values()
                 if c["behavior"] in ("OK", "NON-STRICT", "INFORMATIONAL")
                 and c["behaviorClose"] in ("OK", "INFORMATIONAL"))
    print(f"  passed {passed}/{total}, failed {total - passed}")
sys.exit(1 if bad else 0)
PY
