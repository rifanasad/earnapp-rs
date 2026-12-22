#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if command -v cargo >/dev/null 2>&1 || command -v rustc >/dev/null 2>&1; then
  echo "Rust toolchain terdeteksi; runner ini hanya untuk artefak CI" >&2
  exit 1
fi
if [ "$#" -ne 1 ]; then
  echo "pemakaian: bash scripts/termux-e2e.sh <run-id>" >&2
  exit 2
fi
RUN_ID="$1"
case "$RUN_ID" in
  *[!0-9]*) echo "run-id harus numerik" >&2; exit 2 ;;
esac
ROOT_TMP="${TMPDIR:-/data/data/com.termux/files/usr/tmp}"
WORK=$(mktemp -d "$ROOT_TMP/earnapp-rs-e2e.XXXXXX")
DATA=$(mktemp -d "$ROOT_TMP/earnapp-rs-data.XXXXXX")
EVIDENCE_FILE="${EVIDENCE_FILE:-$ROOT_TMP/earnapp-rs-evidence/termux-$RUN_ID.json}"
cleanup() { rm -rf "$WORK" "$DATA"; }
trap cleanup EXIT

expect_exit() {
  expected="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "perintah seharusnya gagal dengan exit $expected: $*" >&2
    exit 1
  else
    code=$?
    if [ "$code" -ne "$expected" ]; then
      echo "exit $code, seharusnya $expected: $*" >&2
      exit 1
    fi
  fi
}

gh run download "$RUN_ID" -R rifanasad/earnapp-rs \
  -n "earnapp-rs-android-$RUN_ID" -D "$WORK"
(cd "$WORK" && sha256sum -c SHA256SUMS)
chmod 755 "$WORK/earnappd"
readelf -l "$WORK/earnappd" | grep -F '/system/bin/linker64'
if readelf -d "$WORK/earnappd" | grep -E 'libssl|libcrypto'; then
  echo "artefak bergantung pada OpenSSL dinamis" >&2
  exit 1
fi

"$WORK/earnappd" --help >/dev/null
"$WORK/earnappd" version
"$WORK/earnappd" doctor --help >/dev/null
"$WORK/earnappd" --data-dir "$DATA" run --mode direct --dry-run > "$WORK/direct-plan.json"
"$WORK/earnappd" --data-dir "$DATA" run --mode proxy --dry-run > "$WORK/proxy-plan.json"
jq -e '.auto_proxy == true' "$WORK/proxy-plan.json" >/dev/null

for subcommand in run register probe doctor migrate; do
  "$WORK/earnappd" "$subcommand" --help >/dev/null
done
"$WORK/earnappd" run --help | grep -q -- '--mode'
"$WORK/earnappd" run --help | grep -q -- '--single-country'
if "$WORK/earnappd" run --help | grep -q -- '--country'; then
  echo "flag --country sudah dihapus dari run" >&2
  exit 1
fi
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --protocol-spoof --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" probe --protocol-spoof
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" doctor --protocol-spoof
"$WORK/earnappd" --data-dir "$DATA" run --mode proxy --dry-run > "$WORK/spoof-plan.json"
if jq -e 'has("protocol_spoof")' "$WORK/spoof-plan.json" >/dev/null; then
  echo "dry-run masih memuat key protocol_spoof" >&2
  exit 1
fi
"$WORK/earnappd" run --help | grep -q -- '--threads'
"$WORK/earnappd" run --help | grep -q -- '--nodes'
"$WORK/earnappd" run --help | grep -q -- '--max-workers'
"$WORK/earnappd" register --help | grep -q -- '--count'
"$WORK/earnappd" probe --help | grep -q -- '--json'
for hidden in --pin-file --max-tunnels \
  --pcq-frames --pcq-bytes --pcq-tunnel-bytes --pcq-max-streams; do
  if "$WORK/earnappd" run --help | grep -q -- "$hidden"; then
    echo "flag advanced tidak boleh tampil di help run: $hidden" >&2
    exit 1
  fi
done
for removed in --exit-policy --respect-deny --deny-country --country-seed; do
  expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run "$removed" x --dry-run
done
"$WORK/earnappd" --threads 2 --data-dir "$DATA" run --mode direct --dry-run >/dev/null
"$WORK/earnappd" --data-dir "$DATA" run --threads 2 --mode direct --dry-run >/dev/null
EARNAPPD_THREADS=2 "$WORK/earnappd" --data-dir "$DATA" run --mode direct --dry-run >/dev/null
"$WORK/earnappd" --data-dir "$DATA" run --max-tunnels 4 --mode direct --dry-run >/dev/null
expect_exit 2 "$WORK/earnappd" --threads 0 --data-dir "$DATA" run --mode direct --dry-run
expect_exit 2 "$WORK/earnappd" --threads 17 --data-dir "$DATA" run --mode direct --dry-run
expect_exit 2 env EARNAPPD_THREADS=0 "$WORK/earnappd" --data-dir "$DATA" run --mode direct --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --max-tunnels 0 --mode direct --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --max-tunnels 65 --mode direct --dry-run
EARNAPPD_MAX_WORKERS=2 "$WORK/earnappd" --data-dir "$DATA" run --mode direct --dry-run >/dev/null
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --max-workers 0 --mode direct --dry-run
if "$WORK/earnappd" register --help | grep -qE -- '--concurrency|--retries'; then
  echo "flag tuning register tidak boleh tampil di help" >&2
  exit 1
fi
if "$WORK/earnappd" probe --help | grep -qE -- '--concurrency|--timeout|--limit'; then
  echo "flag tuning probe tidak boleh tampil di help" >&2
  exit 1
fi
set +e
bare_err=$(env -u EARNAPPD_DATA_DIR HOME="$WORK/bare-home" XDG_DATA_HOME="$WORK/bare-xdg" \
  "$WORK/earnappd" 2>&1)
bare_code=$?
set -e
if [ "$bare_code" -ne 4 ] || ! printf '%s' "$bare_err" | grep -q "node belum terdaftar"; then
  echo "bare run: exit $bare_code, output: $bare_err" >&2
  exit 1
fi
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --mode direct --single-country US --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --single-country DE --country-seed 42 --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --respect-deny --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --single-country random,US --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --single-country --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --shutdown-grace 10 --dry-run
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --mode proxy --dry-run --test-mode
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --mode proxy --dry-run --proxy-file "$DATA/tidak-ada"

EARNAPPD_DATA_DIR="$DATA/env" "$WORK/earnappd" run --mode direct --dry-run > "$WORK/env-plan.json"
jq -e --arg expected "$DATA/env" '.data_dir == $expected' "$WORK/env-plan.json" >/dev/null
EARNAPPD_DATA_DIR="$DATA/env" "$WORK/earnappd" --data-dir "$DATA/flag" run --mode direct --dry-run > "$WORK/flag-plan.json"
jq -e --arg expected "$DATA/flag" '.data_dir == $expected' "$WORK/flag-plan.json" >/dev/null
env -u EARNAPPD_DATA_DIR HOME="$DATA/home" XDG_DATA_HOME="$DATA/xdg" \
  "$WORK/earnappd" run --mode direct --dry-run > "$WORK/xdg-plan.json"
jq -e --arg expected "$DATA/xdg/earnappd" '.data_dir == $expected' "$WORK/xdg-plan.json" >/dev/null
env -u EARNAPPD_DATA_DIR -u XDG_DATA_HOME HOME="$DATA/home" \
  "$WORK/earnappd" run --mode direct --dry-run > "$WORK/home-plan.json"
jq -e --arg expected "$DATA/home/.local/share/earnappd" '.data_dir == $expected' "$WORK/home-plan.json" >/dev/null

printf '%s\n' "sdk-node-0123456789abcdef0123456789abcdef" > "$WORK/alias-nodes.txt"
"$WORK/earnappd" --data-dir "$DATA" run --single-country US --dry-run > "$WORK/country-plan.json"
jq -e '.country == "US" and (has("exit_policy") | not)' "$WORK/country-plan.json" >/dev/null
"$WORK/earnappd" --data-dir "$DATA" -n "$WORK/alias-nodes.txt" -sc US \
  --dry-run > "$WORK/alias-plan.json"
jq -e --arg nodes "$WORK/alias-nodes.txt" \
  '.nodes_file == $nodes and .nodes_registered == 1 and .country == "US" and (has("exit_policy") | not)' \
  "$WORK/alias-plan.json" >/dev/null
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" run --nodes "$WORK/tidak-ada-nodes.txt" \
  --dry-run
"$WORK/earnappd" --data-dir "$DATA" --new 2 --dry-run > "$WORK/new-plan.json"
jq -e '.register_first == 2' "$WORK/new-plan.json" >/dev/null
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" status --json
expect_exit 2 "$WORK/earnappd" --data-dir "$DATA" doctor --offline
set +e
no_node_err=$(env -u EARNAPPD_TEST_MODE "$WORK/earnappd" --data-dir "$DATA" run --mode direct 2>&1)
no_node_code=$?
set -e
if [ "$no_node_code" -ne 4 ] || ! printf '%s' "$no_node_err" | grep -q "node belum terdaftar"; then
  echo "foreground tanpa node: exit $no_node_code, output: $no_node_err" >&2
  exit 1
fi
test -z "$(find "$DATA" -type f -print -quit)"

SIZE=$(stat -c %s "$WORK/earnappd")
SHA=$(sha256sum "$WORK/earnappd" | cut -d' ' -f1)
mkdir -p "$(dirname "$EVIDENCE_FILE")"
jq -n --arg run "$RUN_ID" --arg size "$SIZE" --arg sha "$SHA" \
  '{schema:1,run_id:$run,status:"passed",checks:["sha256","elf","all_help","help_ringkas","version","bare_run_guidance","exit_codes","doctor_help","direct_dry_run","auto_proxy_dry_run","spoof_flag_removed","removed_flags_rejected","cli_conflicts","duration_validation","precedence","legacy_aliases","single_country_flag","nodes_file_guard","no_daemon_cli","doctor_offline_removed","dry_run_no_writes","test_mode_guard","explicit_proxy_file_guard","threads_flag","threads_env","max_workers_flag","max_workers_env","max_tunnels_flag","advanced_hidden_flags"],size_bytes:($size|tonumber),sha256:$sha}' \
  > "$EVIDENCE_FILE"
echo "Termux E2E fondasi lulus; bukti: $EVIDENCE_FILE"
