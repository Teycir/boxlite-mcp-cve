#!/usr/bin/env bash
# One-command reproduction of the hardened proof.
# Writes only under a fresh /tmp/opencode run dir; never overwrites archived evidence.
set -euo pipefail

ENG="${ENG:-$(cd "$(dirname "$0")/.." && pwd)}"
REPO="${BOXLITE_REPO:-$HOME/lab/boxlite-mcp}"
VENV="${VENV:-$HOME/lab/venv-boxlite/bin/python}"
REALVENV="${REALVENV:-/tmp/opencode/venv-real/bin/python}"
PORT="${PORT:-8899}"
RUN="$(mktemp -d /tmp/opencode/verify_hardened.XXXXXX)"
mkdir -p "$RUN/evidence"
ln -s "$ENG/pocs" "$RUN/pocs"

cleanup() {
  if [[ -n "${LPID:-}" ]] && kill -0 "$LPID" 2>/dev/null; then
    kill "$LPID" 2>/dev/null || true
    wait "$LPID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

# Always rebuild into the run dir: never trust a committed/prebuilt .so —
# the tracer must match syscall_log.c, and the repo tree stays untouched.
gcc -O2 -shared -fPIC -o "$RUN/syscall_log.so" "$ENG/pocs/syscall_log.c" -ldl

"$VENV" "$ENG/pocs/exfil_listener.py" \
  --outdir "$RUN/evidence/exfil_received" --port "$PORT" \
  >"$RUN/evidence/listener_stdout.log" 2>&1 &
LPID=$!
sleep 1

ENG_DIR="$RUN" BOXLITE_REPO="$REPO" \
LD_PRELOAD="$RUN/syscall_log.so" \
SYSCALL_LOG="$RUN/evidence/syscall_full.log" \
SYSCALL_FILTER="fakehome,authorized_keys,loot,stolen,poc_authorized,passwd" \
"$VENV" "$ENG/pocs/poc_boxlite_mcp.py" >"$RUN/evidence/poc_stdout.log" 2>&1

cleanup
trap - EXIT

OUT="$RUN/evidence/real_sdk_conformance.json" \
  "$REALVENV" "$ENG/pocs/conformance_real_sdk.py" >"$RUN/evidence/conformance_stdout.log"

ENG_DIR="$RUN" BOXLITE_REPO="$REPO" \
  "$VENV" "$ENG/pocs/negative_control.py" >"$RUN/evidence/negative_stdout.log" 2>&1

SPID="$(grep 'cmdline=.*server.py' "$RUN/evidence/syscall_full.log" | awk '{print $1}' | head -1)"
fail=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }

check "poc_all_pass"        "jq -e '.all_pass == true' '$RUN/evidence/poc_results.json' >/dev/null"
check "real_sdk_forwarding" "jq -e '.all_forwarded_unchanged == true' '$RUN/evidence/real_sdk_conformance.json' >/dev/null"
check "negative_control"    "jq -e '.pass == true' '$RUN/evidence/negative_control.json' >/dev/null"
check "server_read_secret"  "grep -q '^$SPID .*id_rsa flags=0x80000' '$RUN/evidence/syscall_full.log'"
check "server_wrote_authkeys" "grep -q '^$SPID .*authorized_keys flags=0x80241' '$RUN/evidence/syscall_full.log'"
check "server_copied_secret" "grep -q '^$SPID .*copy_file_range in=.*id_rsa out=.*stolen_id_rsa bytes=152' '$RUN/evidence/syscall_full.log'"
check "exfil_received"      "test -s '$RUN/evidence/exfil_received/id_rsa' && test -s '$RUN/evidence/exfil_received/passwd'"

echo "RUN_DIR=$RUN"
if [[ "$fail" -ne 0 ]]; then
  echo "RESULT=FAIL"
  exit 1
fi
echo "RESULT=PASS"
