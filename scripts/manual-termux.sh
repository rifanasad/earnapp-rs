#!/usr/bin/env bash
# Uji manual final (L4 pelengkap) pada artefak CI: sinyal, lock instance, migrate, doctor.
# Memakai earnappd-mock (127.0.0.1); tanpa layanan produksi. Menulis evidence JSON tersanitasi.
#
# penggunaan: bash scripts/manual-termux.sh --bin-dir <dir> --out <evidence.json>
#
# Cakupan:
#   SIGTERM/SIGINT saat runner foreground sehat  -> exit 0
#   instance kedua saat lock dipegang (run nyata) -> exit 5 + pesan jelas
#   lock lepas setelah SIGTERM (data-dir sama)   -> runner baru bisa running
#   SIGTERM saat startup (setelah handler terpasang, log "registry node dimuat") -> exit 0
#   migrate: exit 0, izin dir 700/file 600, konflik exit 5, --force exit 0, sumber utuh
#   doctor --mode direct lewat mock -> exit 0 + JSON nodes=1; version memuat commit artefak
#
# Catatan jendela inisialisasi: sinyal yang datang sebelum tokio::signal ter registrasi
# (exec -> dynamic linking -> runtime -> parsing CLI; ~50-150 ms di Android) memakai aksi
# default (143/130). Pada titik itu proses tidak memegang lock/jaringan sehingga
# kematian tetap bersih; jendela ini tidak dapat ditutup tanpa unsafe/libc (dilarang).
set -u

usage() {
  echo "penggunaan: bash scripts/manual-termux.sh --bin-dir <dir> --out <evidence.json>" >&2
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
W="$(mktemp -d "$TMP/manual-termux.XXXXXX")"
UUID="sdk-node-0123456789abcdef0123456789abcdef"
FAIL=0
declare -a RESULTS=()

record() { # $1 nama, $2 ok(0/1), $3 detail
  RESULTS+=("$1|$2|$3")
  if [ "$2" -eq 0 ]; then printf 'OK   %s: %s\n' "$1" "$3"; else printf 'GAGAL %s: %s\n' "$1" "$3"; FAIL=1; fi
}

cleanup() { [ -n "${MOCK_PID:-}" ] && kill "$MOCK_PID" 2>/dev/null; return 0; }
trap cleanup EXIT

"$BIN_DIR/earnappd-mock" --scenario happy_path \
  --ca-out "$W/ca.pem" --ready-out "$W/ready.json" --events "$W/events.jsonl" \
  >"$W/mock.log" 2>&1 &
MOCK_PID=$!
for _ in $(seq 1 50); do [ -s "$W/ready.json" ] && break; sleep 0.1; done
[ -s "$W/ready.json" ] || { echo "mock tidak siap" >&2; exit 1; }
API=$(jq -r .api "$W/ready.json")
CONTROL=$(jq -r .control "$W/ready.json")
ECHO=$(jq -r .echo "$W/ready.json")

start_runner() { # $1 nama-dd, $2 log; menetapkan RUNNER_PID
  local dd="$W/$1"
  mkdir -p "$dd"; chmod 700 "$dd"
  printf '%s\n' "$UUID" > "$dd/nodes.txt"; chmod 600 "$dd/nodes.txt"
  EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$dd" run --mode direct \
    --test-mode \
    --test-control "127.0.0.1:$CONTROL" \
    --test-register-host "127.0.0.1:$API" \
    --test-config-url "https://localhost:$API/sdk_config_webos.json" \
    --test-geo-url "https://localhost:$API/geo" \
    --test-echo "127.0.0.1:$ECHO" \
    --test-sni localhost --test-ca "$W/ca.pem" >"$2" 2>&1 &
  RUNNER_PID=$!
}

wait_healthy() { # $1 events; tunggu register_ok (maks 10 s)
  for _ in $(seq 1 100); do
    grep -q '"register_ok"' "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

run_plain() { # data-dir tambahan argumen; stdout/stderr ke $3
  EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$1" run --mode direct \
    --test-mode \
    --test-control "127.0.0.1:$CONTROL" \
    --test-register-host "127.0.0.1:$API" \
    --test-config-url "https://localhost:$API/sdk_config_webos.json" \
    --test-geo-url "https://localhost:$API/geo" \
    --test-echo "127.0.0.1:$ECHO" \
    --test-sni localhost --test-ca "$W/ca.pem" >"$3" 2>&1
}

# 1. SIGTERM saat runner foreground sehat -> exit 0
: > "$W/events.jsonl"
start_runner dd1 "$W/run1.log"
if wait_healthy "$W/events.jsonl"; then
  kill -TERM "$RUNNER_PID"; wait "$RUNNER_PID"; CODE=$?
  [ "$CODE" -eq 0 ] && record sigterm_running 0 "exit 0" || record sigterm_running 1 "exit $CODE"
else
  record sigterm_running 1 "runner tidak sehat"; kill -TERM "$RUNNER_PID" 2>/dev/null; wait "$RUNNER_PID" 2>/dev/null
fi

# 2. Instance kedua (run nyata) saat lock dipegang -> exit 5 + pesan
: > "$W/events.jsonl"
start_runner dd2 "$W/run2.log"
if wait_healthy "$W/events.jsonl"; then
  run_plain "$W/dd2" x "$W/second.log"; CODE=$?
  if [ "$CODE" -eq 5 ] && grep -q 'instance lain memegang lock' "$W/second.log"; then
    record lock_second_exit_5 0 "exit 5 + pesan jelas"
  else
    record lock_second_exit_5 1 "exit $CODE"
  fi
  kill -TERM "$RUNNER_PID"; wait "$RUNNER_PID" 2>/dev/null
else
  record lock_second_exit_5 1 "runner A tidak sehat"; kill -TERM "$RUNNER_PID" 2>/dev/null; wait "$RUNNER_PID" 2>/dev/null
fi

# 3. Lock lepas setelah SIGTERM: runner baru pada data-dir SAMA bisa running + SIGINT -> 0.
# Catatan: earnappd harus di-launch langsung (bukan via fungsi ber-background) agar $!
# adalah PID runner itu sendiri; subshell pembungkus membuat SIGINT tidak sampai.
: > "$W/events.jsonl"
EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$W/dd2" run --mode direct \
  --test-mode \
  --test-control "127.0.0.1:$CONTROL" \
  --test-register-host "127.0.0.1:$API" \
  --test-config-url "https://localhost:$API/sdk_config_webos.json" \
  --test-geo-url "https://localhost:$API/geo" \
  --test-echo "127.0.0.1:$ECHO" \
  --test-sni localhost --test-ca "$W/ca.pem" >"$W/run3.log" 2>&1 &
PID_B=$!
# Runner ini me-restart data-dir yang sama: registrasi masih fresh sehingga
# event register_ok tidak muncul lagi; sehat dibuktikan oleh sesi kontrol
# terhubung dan proses yang tetap hidup.
for _ in $(seq 1 100); do
  grep -q 'sesi kontrol terhubung' "$W/run3.log" 2>/dev/null && break
  sleep 0.1
done
if grep -q 'sesi kontrol terhubung' "$W/run3.log" 2>/dev/null && kill -0 "$PID_B" 2>/dev/null; then
  record lock_released 0 "runner baru running pada data-dir sama"
  kill -INT "$PID_B"; wait "$PID_B"; CODE=$?
  [ "$CODE" -eq 0 ] && record sigint_running 0 "exit 0" || record sigint_running 1 "exit $CODE"
else
  record lock_released 1 "runner baru tidak bisa lock/tersambung"; kill -TERM "$PID_B" 2>/dev/null; wait "$PID_B" 2>/dev/null
fi

# 4. SIGTERM saat startup (setelah handler terpasang) -> exit 0
start_runner dd4 "$W/run4.log"
for _ in $(seq 1 200); do
  grep -q 'registry node dimuat' "$W/run4.log" 2>/dev/null && break
  sleep 0.05
done
if grep -q 'registry node dimuat' "$W/run4.log" 2>/dev/null; then
  kill -TERM "$RUNNER_PID" 2>/dev/null; wait "$RUNNER_PID"; CODE=$?
  [ "$CODE" -eq 0 ] && record sigterm_startup 0 "exit 0 (handler terpasang)" || record sigterm_startup 1 "exit $CODE"
else
  record sigterm_startup 1 "tidak mencapai startup"; kill -TERM "$RUNNER_PID" 2>/dev/null; wait "$RUNNER_PID" 2>/dev/null
fi

# 5. migrate: izin, konflik, --force, sumber utuh
mkdir -p "$W/src" "$W/dst"; chmod 700 "$W/src" "$W/dst"
printf '%s\n' "$UUID" > "$W/src/nodes.txt"; chmod 600 "$W/src/nodes.txt"
printf '{"registered":{}}\n' > "$W/src/nodes_meta.json"; chmod 600 "$W/src/nodes_meta.json"
SUM_BEFORE=$(sha256sum "$W/src/nodes.txt" "$W/src/nodes_meta.json" | sha256sum | cut -d' ' -f1)
"$BIN_DIR/earnappd" --data-dir "$W/dst" migrate --from "$W/src" >"$W/migrate.log" 2>&1
CODE=$?
[ "$CODE" -eq 0 ] && record migrate_basic 0 "exit 0" || record migrate_basic 1 "exit $CODE"
D=$(stat -c %a "$W/dst"); F=$(stat -c %a "$W/dst/nodes.txt")
{ [ "$D" = "700" ] && [ "$F" = "600" ]; } && record migrate_perms 0 "dir $D file $F" || record migrate_perms 1 "izin $D/$F"
"$BIN_DIR/earnappd" --data-dir "$W/dst" migrate --from "$W/src" >"$W/migrate2.log" 2>&1
CODE=$?
[ "$CODE" -eq 5 ] && record migrate_conflict 0 "exit 5" || record migrate_conflict 1 "exit $CODE"
"$BIN_DIR/earnappd" --data-dir "$W/dst" migrate --from "$W/src" --force >"$W/migrate3.log" 2>&1
CODE=$?
[ "$CODE" -eq 0 ] && record migrate_force 0 "exit 0" || record migrate_force 1 "exit $CODE"
SUM_AFTER=$(sha256sum "$W/src/nodes.txt" "$W/src/nodes_meta.json" | sha256sum | cut -d' ' -f1)
[ "$SUM_BEFORE" = "$SUM_AFTER" ] && record migrate_source_intact 0 "hash sumber sama" || record migrate_source_intact 1 "sumber berubah"

# 6. doctor --mode direct lewat mock + version
DOC_OUT=$(EARNAPPD_TEST_MODE=1 "$BIN_DIR/earnappd" --data-dir "$W/dd1" doctor --mode direct \
  --test-mode --json \
  --test-control "127.0.0.1:$CONTROL" \
  --test-register-host "127.0.0.1:$API" \
  --test-config-url "https://localhost:$API/sdk_config_webos.json" \
  --test-geo-url "https://localhost:$API/geo" \
  --test-sni localhost --test-ca "$W/ca.pem" 2>&1)
CODE=$?
if [ "$CODE" -eq 0 ] && printf '%s' "$DOC_OUT" | jq -e '.nodes == 1 and has("eligible")' >/dev/null 2>&1; then
  record doctor_direct 0 "exit 0 + nodes=1"
else
  record doctor_direct 1 "exit $CODE: $DOC_OUT"
fi
VERSION=$("$BIN_DIR/earnappd" version)
COMMIT=$(printf '%s' "$VERSION" | sed -n 's/.*(\([0-9a-f]*\)).*/\1/p')
[ -n "$COMMIT" ] && record version 0 "$VERSION" || record version 1 "$VERSION"

rm -rf "$W"

# Tulis evidence JSON tersanitasi (tanpa UUID penuh; prefix 4 heks terakhir cukup).
python3 - "$OUT" "$FAIL" "$COMMIT" "${RESULTS[@]}" <<'PY'
import json, sys
out, fail, commit = sys.argv[1], int(sys.argv[2]), sys.argv[3]
results = {}
for item in sys.argv[4:]:
    name, ok, detail = item.split("|", 2)
    results[name] = {"ok": ok == 0, "detail": detail}
evidence = {
    "schema": 1,
    "kind": "manual-termux",
    "status": "passed" if fail == 0 else "failed",
    "binary_commit": commit,
    "checks": results,
    "notes": [
        "memakai earnappd-mock happy_path di 127.0.0.1; tanpa layanan produksi",
        "jendela inisialisasi proses (sebelum tokio::signal ter registrasi, ~50-150 ms di Android) memakai aksi default 143/130; proses tidak memegang lock/state/jaringan pada titik itu",
    ],
}
with open(out, "w") as handle:
    json.dump(evidence, handle, indent=2, ensure_ascii=False)
    handle.write("\n")
PY
echo "evidence: $OUT (status $([ "$FAIL" -eq 0 ] && echo passed || echo failed))"
exit "$FAIL"