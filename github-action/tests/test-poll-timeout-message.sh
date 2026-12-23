#!/usr/bin/env bash
#
# When the wait runs out, the step must fail, say whether the scan is still
# running, and name the input that raises the limit. Runs the real run: block of
# the poll step with a stub curl and a clock that jumps to the deadline.
set -uo pipefail

ACTION="$(cd "$(dirname "$0")/.." && pwd)/action.yml"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
failures=0

python3 - "$ACTION" > "$TMP/poll.sh" <<'PY'
import sys, yaml
steps = yaml.safe_load(open(sys.argv[1]))["runs"]["steps"]
print(next(s["run"] for s in steps if s.get("id") == "poll"))
PY

# run_poll <http code> <body>: one poll, then the deadline has passed.
run_poll() {
  : > "$TMP/output"
  rm -f "$TMP/slept"
  (
    export GITHUB_OUTPUT="$TMP/output" SCAN_ID=scan-1 TIMEOUT_MINUTES=7
    export RAFTER_API_KEY=not-a-real-key RAFTER_URL=http://rafter.invalid
    export TMP CODE="$1" BODY="$2"
    curl() {
      while [ $# -gt 0 ]; do
        case "$1" in
          -o) printf '%s' "$BODY" > "$2"; shift ;;
          -D) : > "$2"; shift ;;
        esac
        shift
      done
      printf '%s' "$CODE"
    }
    sleep() { : > "$TMP/slept"; }
    date() { if [ -e "$TMP/slept" ]; then echo 1000420; else echo 1000000; fi; }
    export -f curl sleep date
    bash -eo pipefail "$TMP/poll.sh"
  ) > "$TMP/log" 2>&1
  code=$?
}

check() { # <label> <command...>
  local label="$1"; shift
  if "$@"; then echo "PASS: $label"; else
    echo "FAIL: $label"; sed 's/^::/  : :/; s/^/  /' "$TMP/log"; failures=$((failures+1)); fi
}

run_poll 200 '{"status":"processing"}'
check "a scan still running at the deadline fails the step" [ "$code" -eq 1 ]
check "its status is timeout" grep -qx 'status=timeout' "$TMP/output"
check "the error says the scan is still running" grep -q '^::error::Scan scan-1 is still running, and it goes on without this job' "$TMP/log"
check "the error names the input and its value" grep -q '^::error::To wait longer, raise the timeout-minutes input of this action (now 7)' "$TMP/log"

run_poll 500 '{"error":"no report"}'
check "an unread scan is only said to be possibly running" grep -q '^::error::Scan scan-1 may still be running' "$TMP/log"
check "its status is timeout too" grep -qx 'status=timeout' "$TMP/output"

run_poll 200 '{"status":"completed"}'
check "a completed scan passes" [ "$code" -eq 0 ]
check "and prints no error" bash -c "! grep -q '::error::' '$TMP/log'"

[ "$failures" -eq 0 ] || { echo "$failures check(s) failed"; exit 1; }
