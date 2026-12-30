#!/usr/bin/env bash
# The scan limits of a checked-out .rafter.yml: what lib/scan-limits.sh reads,
# and what the trigger step then does. Needs jq; curl is a stand-in.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
source "$HERE/lib/severity.sh"
source "$HERE/lib/scan-limits.sh"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
FAILED=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1"; echo "  want: $2"; echo "  got:  $3"; FAILED=1; fi; }

reads() { printf "$2" > "$TMP/f"; check "reads: $1" "$3" "$(rafter_read_limits "$TMP/f" | sort | paste -sd' ' -)"; }
reads "one key per line" 'scan:\n  cooldown: 24h\n  monthly_cap: 16\n  require_approval: true\n' 'cooldown=24h monthly_cap=16 require_approval=true'
reads "comments, quotes, CRLF, a byte order mark" '\xef\xbb\xbfscan: # limits\r\n\r\n  # no\r\n  cooldown: "7d" # a week\r\n  monthly_cap: 5\r\n' 'cooldown=7d monthly_cap=5'
reads "camelCase, snake_case wins" 'scan:\n    monthly_cap: 3\n    monthlyCap: 9\n    requireApproval: true\n' 'monthly_cap=3 require_approval=true'
reads "one line in braces" 'scan: {monthly_cap: 4, require_approval: true}\n' 'monthly_cap=4 require_approval=true'
reads "only the scan section, only its own keys" 'monthly_cap: 1\nscan:\n  custom_patterns:\n    - name: x\n      cooldown: 1h\n  exclude_paths: [a]\naudit:\n  monthly_cap: 2\n' ''
reads "keys after a list" 'scan:\n  exclude_paths:\n  - a\n  monthly_cap: 8\n' 'monthly_cap=8'

SCRIPT=$(python3 -c '
import sys, yaml
steps = yaml.safe_load(open(sys.argv[1] + "/action.yml"))["runs"]["steps"]
print(next(s for s in steps if s.get("id") == "scan")["run"].replace("${{ github.action_path }}", sys.argv[1]))' "$HERE")
mkdir -p "$TMP/bin" "$TMP/repo"
cat > "$TMP/bin/curl" <<'CURL'
#!/usr/bin/env bash
for a in "$@"; do [ "${prev:-}" = -o ] && out=$a; prev=$a; done
case "$prev" in
  */static/usage) echo "$USAGE" ;;
  *) echo POST >> "$POSTS"; echo '{"scan_id":"s1"}' > "$out"; printf 200 ;;
esac
CURL
chmod +x "$TMP/bin/curl"
# trigger YAML USAGE THRESHOLD OVERRIDE -> "exit posts outputs", log in $TMP/log
trigger() {
  printf "$1" > "$TMP/repo/.rafter.yml"; : > "$TMP/posts"; : > "$TMP/out"
  local code=0
  env -u GITHUB_SERVER_URL PATH="$TMP/bin:$PATH" USAGE="$2" POSTS="$TMP/posts" GITHUB_OUTPUT="$TMP/out" GITHUB_WORKSPACE="$TMP/repo" \
    RAFTER_API_KEY=k RAFTER_URL=http://api SCAN_MODE=fast GH_REPOSITORY=o/r GH_BRANCH=main PR_HEAD_REPO= \
    SEVERITY_THRESHOLD="$3" OVERRIDE_LIMIT="$4" bash -e -o pipefail -c "$SCRIPT" > "$TMP/log" 2>&1 || code=$?
  echo "$code $(wc -l < "$TMP/posts" | tr -d ' ') $(paste -sd' ' "$TMP/out")"
}
says() { check "$1" yes "$(grep -qF -- "$2" "$TMP/log" && echo yes || cat "$TMP/log")"; }
FULL='{"quota":{"fast":{"used":14},"plus":{"used":2},"quota_reset_date":"2027-01-17T05:03:53+00:00"}}'
CAP='scan:\n  monthly_cap: 16\n'

check "no limits: scans" "0 1 scan_id=s1" "$(trigger 'version: "1"\n' "$FULL" none "")"
check "cap reached: skipped" "0 0 status=skipped" "$(trigger "$CAP" "$FULL" none "")"
says "and says why" "::warning::NOT SCANNED. scan.monthly_cap is 16, and your Rafter account used 16 scans in this billing period. The count starts again 2027-01-17."
check "cap reached with a threshold: fails" "1 0 " "$(trigger "$CAP" "$FULL" high "")"
check "cap reached, overridden: scans" "0 1 scan_id=s1" "$(trigger "$CAP" "$FULL" high "Ann: 100% ok")"
says "and the log has the reason" "Reason given: Ann: 100%25 ok"
check "below the cap: scans" "0 1 scan_id=s1" "$(trigger 'scan:\n  monthly_cap: 17\n' "$FULL" high "")"
check "usage not readable: scans" "0 1 scan_id=s1" "$(trigger "$CAP" "<html>" high "")"
says "and warns" "::warning::scan.monthly_cap could not be checked"
check "approval: skipped" "0 0 status=skipped" "$(trigger 'scan:\n  require_approval: true\n' "$FULL" none "")"
check "yes means yes: skipped" "0 0 status=skipped" "$(trigger 'scan:\n  require_approval: yes\n' "$FULL" none "")"
check "a form it cannot read: scans" "0 1 scan_id=s1" "$(trigger 'scan: {\n  monthly_cap: 1 }\n' "$FULL" none "")"
says "and warns" "::warning::.rafter.yml names a scan limit in a form this action does not read"
check "a value on the next line: scans" "0 1 scan_id=s1" "$(trigger 'scan:\n  cooldown: off\n  require_approval:\n    true\n' "$FULL" none "")"
says "and warns" "::warning::.rafter.yml names a scan limit in a form this action does not read"
check "text cannot start a command: scans" "0 1 scan_id=s1" "$(trigger "$CAP" "${FULL/2027-01-17T/2027::error::x }" none "$(printf 'a\n::error::injected')")"
check "and the log has no such line" "0" "$(grep -c '^::error' "$TMP/log" || true)"
mv "$TMP/repo/.rafter.yml" "$TMP/kept"
for name in .rafter.yaml .rafter/config.yml .rafter/config.yaml; do
  mkdir -p "$TMP/repo/.rafter"; printf "$CAP" > "$TMP/repo/$name"
  check "reads $name" yes "$(RAFTER_API_KEY=k RAFTER_URL=http://api USAGE="$FULL" PATH="$TMP/bin:$PATH" rafter_limit_reached "$TMP/repo" | grep -q 'monthly_cap is 16' && echo yes)"
  rm "$TMP/repo/$name"
done
check "cooldown: scans" "0 1 scan_id=s1" "$(trigger 'scan:\n  cooldown: 7d\n' "$FULL" none "")"
says "and says that it is not checked" "::notice::scan.cooldown is not checked here"
exit $FAILED
