#!/usr/bin/env bash
# Uji black-box semua mode earnappd di Termux memakai artefak CI dan
# earnappd-mock (127.0.0.1, tanpa layanan produksi). Menulis evidence JSON
# tersanitasi.
#
# penggunaan: bash scripts/termux-modes.sh --bin-dir <dir> --out <evidence.json>
set -u

usage() {
  echo "penggunaan: bash scripts/termux-modes.sh --bin-dir <dir> --out <evidence.json>" >&2
  exit 2
}

BIN_DIR=""
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --bin-dir) BIN_DIR="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done
[ -n "$BIN_DIR" ] && [ -n "$OUT" ] || usage
[ -x "$BIN_DIR/earnappd" ] && [ -x "$BIN_DIR/earnappd-mock" ] || {
  echo "--bin-dir harus memuat earnappd dan earnappd-mock yang executable" >&2
  exit 2
}
command -v cargo >/dev/null 2>&1 && { echo "cargo tidak boleh ada di Termux" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq diperlukan" >&2; exit 1; }

TMP="${TMPDIR:-/data/data/com.termux/files/usr/tmp}"
W="$(mktemp -d "$TMP/modes-termux.XXXXXX")"
UUID="sdk-node-0123456789abcdef0123456789abcdef"
FAIL=0
declare -a RESULTS=()

record() { # $1 nama, $2 ok(0/1), $3 detail
  RESULTS+=("$1|$2|$3")
  if [ "$2" -eq 0 ]; then printf 'OK   %s: %s\n' "$1" "$3"; else printf 'GAGAL %s: %s\n' "$1" "$3"; FAIL=1; fi
}

cleanup() { [ -n "${MOCK_PID:-}" ] && kill "$MOCK_PID" 2>/dev/null; return 0; }
trap cleanup EXIT

start_mock() { # $1 skenario, $2 direktori; menetapkan MOCK_PID, API, CONTROL, ECHO, CA
  local scenario="$1" dir="$2"
  mkdir -p "$dir"
  "$BIN_DIR/earnappd-mock" --scenario "$scenario" \
    --ca-out "$dir/ca.pem" --ready-out "$dir/ready.json" --events "$dir/events.jsonl" \
    >"$dir/mock.log" 2>&1 &
  MOCK_PID=$!
  for _ in $(seq 1 80); do [ -s "$dir/ready.json" ] && break; sleep 0.1; done
  [ -s "$dir/ready.json" ] || { echo "mock $scenario tidak siap" >&2; exit 1; }
  API=$(jq -r .api "$dir/ready.json")
  CONTROL=$(jq -r .control "$dir/ready.json")
  ECHO=$(jq -r .echo "$dir/ready.json")
  CA="$dir/ca.pem"
}

stop_mock() {
  if [ -n "${MOCK_PID:-}" ]; then
    kill "$MOCK_PID" 2>/dev/null
    wait "$MOCK_PID" 2>/dev/null
    MOCK_PID=""
  fi
}

wait_events() { # $1 file, $2 nama event, $3 jumlah minimum, $4 batas loop (x100ms)
  local file="$1" name="$2" count="$3" loops="${4:-100}"
  for _ in $(seq 1 "$loops"); do
    local got
    got=$(grep -c "\"event\":\"$name\"" "$file" 2>/dev/null || true)
    [ "${got:-0}" -ge "$count" ] && return 0
    sleep 0.1
  done
  return 1
}

event_field() { # $1 file, $2 event, $3 field (nilai true/false/angka)
  jq -r --arg ev "$2" --arg key "$3" \
    'select(.event==$ev) | .details[$key]' "$1" 2>/dev/null | tail -n 1
}

# 1. register: 2 node baru lewat mock TLS 127.0.0.1
start_mock happy_path "$W/register"
mkdir -p "$W/reg-dd"; chmod 700 "$W/reg-dd"
EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$W/reg-dd" register --count 2 \
  --test-mode --test-ca "$CA" --test-register-host "127.0.0.1:$API" \
  --test-sni localhost >"$W/register.log" 2>&1
CODE=$?
NODES=$(wc -l < "$W/reg-dd/nodes.txt" 2>/dev/null || echo 0)
URLS=$(wc -l < "$W/reg-dd/new_node_urls.txt" 2>/dev/null || echo 0)
MODE=$(stat -c %a "$W/reg-dd/nodes.txt" 2>/dev/null || echo "?")
if [ "$CODE" -eq 0 ] && grep -q 'registrasi berhasil: 2 node' "$W/register.log" \
  && [ "$NODES" = "2" ] && [ "$URLS" = "2" ] && [ "$MODE" = "600" ] \
  && grep -q '^https://earnapp.com/r/sdk-node-' "$W/reg-dd/new_node_urls.txt" \
  && wait_events "$W/register/events.jsonl" register_ok 2 30; then
  record register 0 "exit 0, 2 node, 2 URL, nodes.txt 600"
else
  record register 1 "exit $CODE nodes=$NODES urls=$URLS mode=$MODE"
fi
stop_mock

# 2. probe: 2 proxy mock lolos control/data-plane/geo/auth
start_mock proxy_auth_required "$W/probe"
mkdir -p "$W/probe-dd"; chmod 700 "$W/probe-dd"
PROBE_OUT=$(EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$W/probe-dd" probe \
  --test-mode --test-ca "$CA" --test-control "127.0.0.1:$CONTROL" \
  --test-echo "127.0.0.1:$ECHO" --test-sni localhost \
  --test-geo-url "https://localhost:$API/geo" \
  --test-proxy-source "https://localhost:$API/proxies.txt" \
  --single-country DE --json --timeout 4s 2>"$W/probe.err")
CODE=$?
GEO_REQUESTS=$(grep -c '"event":"geo_request"' "$W/probe/events.jsonl" 2>/dev/null || true)
if [ "$CODE" -eq 0 ] && [ "$(echo "$PROBE_OUT" | jq -r '.candidates')" = "2" ] \
  && [ "$(echo "$PROBE_OUT" | jq -r '.control_ok')" = "2" ] \
  && [ "$(echo "$PROBE_OUT" | jq -r '.data_plane_ok')" = "2" ] \
  && [ "$(echo "$PROBE_OUT" | jq -r '.geo_ok')" = "2" ] \
  && [ "$(echo "$PROBE_OUT" | jq -r '.eligible')" = "2" ] \
  && [ "$(echo "$PROBE_OUT" | jq -r '.by_country.DE')" = "2" ] \
  && [ "$(echo "$PROBE_OUT" | jq -r '.rejected | length')" = "0" ] \
  && [ "${GEO_REQUESTS:-0}" -ge 2 ]; then
  record probe 0 "exit 0, candidates=2 eligible=2 geo_ok=2 by_country.DE=2, geo_request terpanggil"
else
  record probe 1 "exit $CODE geo_requests=${GEO_REQUESTS:-0} out=$PROBE_OUT"
fi
stop_mock

# 3. direct run: skenario agent penuh (echo TCP, negatif, DNS, UDP, tun close)
start_mock direct_only "$W/direct"
mkdir -p "$W/direct-dd"; chmod 700 "$W/direct-dd"
printf '%s\n' "$UUID" > "$W/direct-dd/nodes.txt"; chmod 600 "$W/direct-dd/nodes.txt"
EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$W/direct-dd" run --mode direct \
  --test-mode --test-ca "$CA" --test-control "127.0.0.1:$CONTROL" \
  --test-register-host "127.0.0.1:$API" \
  --test-config-url "https://localhost:$API/sdk_config_webos.json" \
  --test-geo-url "https://localhost:$API/geo" \
  --test-echo "127.0.0.1:$ECHO" --test-sni localhost >"$W/direct.log" 2>&1 &
PID_D=$!
if wait_events "$W/direct/events.jsonl" agent_done 1 300 \
  && [ "$(event_field "$W/direct/events.jsonl" agent_done ok)" = "true" ] \
  && wait_events "$W/direct/events.jsonl" agent_udp 1 20 \
  && [ "$(event_field "$W/direct/events.jsonl" agent_udp ok)" = "true" ]; then
  kill -TERM "$PID_D"; wait "$PID_D"; CODE=$?
  if [ "$CODE" -eq 0 ] && ! grep -q '"event":"proxy_source_served"' "$W/direct/events.jsonl"; then
    record direct_run 0 "exit 0, agent_done=true, agent_udp=true, tanpa sumber proxy"
  else
    record direct_run 1 "exit $CODE setelah agent_done"
  fi
else
  record direct_run 1 "agent_done/agent_udp tidak lulus"
  kill -TERM "$PID_D" 2>/dev/null; wait "$PID_D" 2>/dev/null
fi
stop_mock

# 4. proxy run: skenario agent penuh + relay lewat proxy HTTP/SOCKS mock
start_mock happy_path "$W/proxy"
mkdir -p "$W/proxy-dd"; chmod 700 "$W/proxy-dd"
printf '%s\n' "$UUID" > "$W/proxy-dd/nodes.txt"; chmod 600 "$W/proxy-dd/nodes.txt"
EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$W/proxy-dd" run --mode proxy \
  --test-mode --test-ca "$CA" --test-control "127.0.0.1:$CONTROL" \
  --test-register-host "127.0.0.1:$API" \
  --test-config-url "https://localhost:$API/sdk_config_webos.json" \
  --test-geo-url "https://localhost:$API/geo" \
  --test-echo "127.0.0.1:$ECHO" --test-sni localhost \
  --test-proxy-source "https://localhost:$API/proxies.txt" >"$W/proxy.log" 2>&1 &
PID_P=$!
if wait_events "$W/proxy/events.jsonl" agent_done 1 300 \
  && [ "$(event_field "$W/proxy/events.jsonl" agent_done ok)" = "true" ] \
  && wait_events "$W/proxy/events.jsonl" agent_udp 1 20 \
  && [ "$(event_field "$W/proxy/events.jsonl" agent_udp ok)" = "true" ]; then
  kill -TERM "$PID_P"; wait "$PID_P"; CODE=$?
  if [ "$CODE" -eq 0 ] && grep -q '"event":"proxy_tunnel"' "$W/proxy/events.jsonl" \
    && [ ! -e "$W/proxy-dd/proxies.txt" ]; then
    record proxy_run 0 "exit 0, agent_done=true, agent_udp=true, proxy_tunnel ada"
  else
    record proxy_run 1 "exit $CODE atau bukti proxy kurang"
  fi
else
  record proxy_run 1 "agent_done/agent_udp tidak lulus"
  kill -TERM "$PID_P" 2>/dev/null; wait "$PID_P" 2>/dev/null
fi
stop_mock

# 5. doctor --mode direct lewat mock pasca direct run: nodes=1, eligible=null
start_mock happy_path "$W/doctor"
DOC_OUT=$(EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$W/direct-dd" doctor \
  --mode direct --test-mode --json \
  --test-control "127.0.0.1:$CONTROL" \
  --test-config-url "https://localhost:$API/sdk_config_webos.json" \
  --test-geo-url "https://localhost:$API/geo" \
  --test-sni localhost --test-ca "$CA" 2>&1)
CODE=$?
if [ "$CODE" -eq 0 ] \
  && [ "$(echo "$DOC_OUT" | jq -r '.nodes')" = "1" ] \
  && [ "$(echo "$DOC_OUT" | jq -r '.eligible')" = "null" ]; then
  record doctor_direct 0 "exit 0, nodes=1, eligible=null"
else
  record doctor_direct 1 "exit $CODE out=$DOC_OUT"
fi
stop_mock

rm -rf "$W"

mkdir -p "$(dirname "$OUT")"
python3 - "$OUT" "$FAIL" "$BIN_DIR/earnappd" "${RESULTS[@]}" <<'PY'
import hashlib, json, subprocess, sys
out, fail, binary = sys.argv[1], int(sys.argv[2]), sys.argv[3]
results = {}
for item in sys.argv[4:]:
    name, ok, detail = item.split("|", 2)
    results[name] = {"ok": ok == "0", "detail": detail}
with open(binary, "rb") as handle:
    data = handle.read()
evidence = {
    "schema": 1,
    "kind": "modes-termux",
    "status": "passed" if fail == 0 else "failed",
    "size_bytes": len(data),
    "sha256": hashlib.sha256(data).hexdigest(),
    "checks": results,
    "notes": ["memakai earnappd-mock di 127.0.0.1; tanpa layanan produksi"],
}
with open(out, "w") as handle:
    json.dump(evidence, handle, indent=2, ensure_ascii=False)
    handle.write("\n")
PY
echo "evidence: $OUT (status $([ "$FAIL" -eq 0 ] && echo passed || echo failed))"
exit "$FAIL"
