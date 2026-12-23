#!/usr/bin/env bash
#
# End-to-end test of the `scan-target` input. Runs the real `run:` blocks of
# action.yml (tests/run-action.py) against tests/mock-rafter-api.py.
#
# Part 1 runs each branch-scan case twice, once with the action.yml from
# BASELINE_REF and once with this checkout's, and compares the full traces:
# requests, logs, step outputs, report files, uploads, comment and exit code.
# BASELINE_REF is the last main commit without scan-target. Move it forward
# only with a deliberate change to what a branch scan does.
set -uo pipefail

BASELINE_REF="${BASELINE_REF:-e3237a3c1b9d338fa8d2613fce17f96fff09acb2}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ACTION_DIR="$(dirname "$HERE")"
TMP="$(mktemp -d)"
MOCK_PID=""
stop_mock() {
  if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" 2>/dev/null; wait "$MOCK_PID" 2>/dev/null; MOCK_PID=""; fi
}
trap 'stop_mock; rm -rf "$TMP"' EXIT
failures=0
total=0

check() {
  total=$((total+1))
  if [ "$2" = "$3" ]; then
    echo "PASS: $1"
  else
    echo "FAIL: $1"
    echo "      expected: $3"
    echo "      got:      $2"
    failures=$((failures+1))
  fi
}
has() {
  total=$((total+1))
  case "$2" in
    *"$3"*) echo "PASS: $1" ;;
    *) echo "FAIL: $1"; echo "      missing: $3"; echo "      in:      $2"; failures=$((failures+1)) ;;
  esac
}
lacks() {
  total=$((total+1))
  case "$2" in
    *"$3"*) echo "FAIL: $1"; echo "      must not contain: $3"; failures=$((failures+1)) ;;
    *) echo "PASS: $1" ;;
  esac
}

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')

# run DIR INPUTS_JSON GITHUB_JSON [MOCK_ENV=VALUE...]: sets TRACE and REQUESTS.
run() {
  local dir="$1" inputs="$2" github="$3"
  shift 3
  : > "$TMP/requests"
  env PORT="$PORT" FAIL_COUNT=0 COMPLETE_AFTER=1 REQUEST_LOG="$TMP/requests" "$@" \
    python3 "$HERE/mock-rafter-api.py" >"$TMP/mock.log" 2>&1 &
  MOCK_PID=$!
  local up=0
  for _ in $(seq 1 300); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then up=1; break; fi
    sleep 0.1
  done
  if [ "$up" -ne 1 ]; then echo "FAIL: mock API never started"; cat "$TMP/mock.log"; exit 1; fi
  local context
  context=$(jq -nc --argjson i "$inputs" --argjson g "$github" --arg url "http://127.0.0.1:$PORT" \
    '{inputs: ({"api-key": "not-a-real-key", "rafter-url": $url} + $i), github: ({repository: "owner/repo"} + $g)}')
  TRACE=$(python3 "$HERE/run-action.py" "$dir" "$TMP/work" "$context") || { echo "FAIL: runner crashed"; exit 1; }
  REQUESTS=$(cat "$TMP/requests")
  stop_mock
}
get() { printf '%s' "$TRACE" | jq -r "$1"; }
output() { get ".outputs[\"$1\"]"; }
log() { get '[.steps[].log // empty] | join("")'; }

PUSH='{"event_name":"push","ref_name":"main","event":{}}'
PR='{"event_name":"pull_request","ref_name":"42/merge","head_ref":"feature/x","event":{"pull_request":{"number":42}}}'

echo "== 1. a branch scan is the same as at $BASELINE_REF =="
mkdir -p "$TMP/baseline/lib"
for file in action.yml lib/severity.sh; do
  if ! git -C "$HERE" show "$BASELINE_REF:github-action/$file" > "$TMP/baseline/$file"; then
    echo "FAIL: cannot read github-action/$file at $BASELINE_REF. Fetch that commit first."
    exit 1
  fi
done
if grep -q 'scan-target' "$TMP/baseline/action.yml"; then
  echo "FAIL: $BASELINE_REF already has scan-target, so comparing against it proves nothing"
  exit 1
fi

# The poll log counts whole minutes left, which can differ by one between runs.
CLOCK='(.steps[].log // empty) |= gsub("[0-9]+m of 10m budget left"; "budget left")'
NEW_OUTPUTS='["introduced-count","resolved-count","suppressed-count","incomplete"]'
same_as_baseline() {
  local name="$1" inputs="$2" github="$3" target="$4"
  shift 4
  run "$TMP/baseline" "$inputs" "$github" "$@"
  local before_trace before_requests after
  before_trace=$(printf '%s' "$TRACE" | jq -S "$CLOCK")
  before_requests="$REQUESTS"
  has "$name: the baseline reached the API" "$before_requests" 'POST /api/static/scan {"repository_name":"owner/repo","branch_name":'
  if [ "$target" != unset ]; then
    inputs=$(printf '%s' "$inputs" | jq -c --arg t "$target" '. + {"scan-target": $t}')
  fi
  run "$ACTION_DIR" "$inputs" "$github" "$@"
  after=$(printf '%s' "$TRACE" | jq -S --argjson new "$NEW_OUTPUTS" '.outputs |= with_entries(select(.key as $k | $new | index($k) | not)) | '"$CLOCK")
  check "$name: same requests" "$REQUESTS" "$before_requests"
  check "$name: same trace" "$after" "$before_trace"
  check "$name: new outputs are empty" "$(get "[.outputs[${NEW_OUTPUTS}[]]] | join(\"\")")" ""
}
MIXED='{"status":"completed","vulnerabilities":[{"severity":"error"},{"severity":"warning"},{"severity":"note"},{"severity":"odd"}],"introduced":[],"partial":true}'
same_as_baseline "push, clean" '{}' "$PUSH" unset
same_as_baseline "pull_request, findings, report-only" '{}' "$PR" unset RESULTS_SHAPE=with-findings
same_as_baseline "pull_request, findings over the threshold" '{"severity-threshold":"high"}' "$PR" unset RESULTS_SHAPE=with-findings
same_as_baseline "pull_request, mixed severities" '{"severity-threshold":"critical"}' "$PR" unset JSON_BODY="$MIXED"
same_as_baseline "plus mode, no comment, no SARIF" '{"scan-mode":"plus","comment-on-pr":"false","upload-sarif":"false"}' "$PR" unset
same_as_baseline "unreadable report" '{}' "$PR" unset RESULTS_SHAPE=missing-key
same_as_baseline "failed scan" '{}' "$PR" unset JSON_BODY='{"status":"failed","error":"clone failed"}'
same_as_baseline "refused request" '{}' "$PR" unset POST_STATUS=400 POST_BODY='{"error":"Missing required fields."}'
same_as_baseline "feature-off code on a branch scan" '{}' "$PR" unset POST_STATUS=501 POST_BODY='{"code":"TARGET_SCANS_UNAVAILABLE"}'
same_as_baseline "a retried poll" '{}' "$PUSH" unset FAIL_ON=2 FAIL_COUNT=1 COMPLETE_AFTER=3
same_as_baseline "scan-target: branch" '{}' "$PR" branch RESULTS_SHAPE=with-findings
same_as_baseline "scan-target: auto on push" '{}' "$PUSH" auto

echo "== 2. what a pull request scan asks for =="
ACCEPTED='{"success":true,"scan_id":"pr-scan-1","kind":"pull_request","pr_number":42,"scans_charged":1}'
MD='{"markdown":"SERVER REPORT"}'
SARIF='{"version":"2.1.0","runs":[{"results":[]}]}'
# report INTRODUCED_JSON [EXTRA_JSON]
report() {
  jq -nc --argjson i "$1" --argjson extra "${2:-{\}}" \
    '{status: "completed", kind: "pull_request", partial: false, introduced: $i, resolved: [], vulnerabilities: $i,
      units: [{sha: "a", role: "base", status: "completed", partial: false}, {sha: "b", role: "head", status: "completed", partial: false}],
      comparison_summary: {introduced: ($i | length), resolved: 2, suppressed: 0}} + $extra'
}
# pr INPUTS REPORT [MOCK_ENV...]
pr() {
  local inputs="$1" body="$2"
  shift 2
  run "$ACTION_DIR" "$(printf '%s' "$inputs" | jq -c '{"scan-target": "pull-request"} + .')" "$PR" \
    POST_BODY="$ACCEPTED" JSON_BODY="$body" MD_BODY="$MD" SARIF_BODY="$SARIF" "$@"
}
posted() { printf '%s\n' "$REQUESTS" | sed -n 's#^POST /api/static/scan ##p'; }
gets() { printf '%s\n' "$REQUESTS" | grep -c '^GET' || true; }
BODY='{"repository_name":"owner/repo","scan_mode":"fast","pull_request":42}'

pr '{}' "$(report '[]')"
check "pull-request: exact request body, no branch_name" "$(posted)" "$BODY"
check "pull-request: a clean scan passes" "$(get .exit)" 0
has "pull-request: clean comment" "$(get .comment)" "**No new security findings in this pull request**"
has "pull-request: comment gives the scope" "$(get .comment)" "It is not a scan of the whole repository."
has "pull-request: comment has the server's report" "$(get .comment)" "SERVER REPORT"
has "pull-request: comments on the right pull request" "$(get .gh)" "pr comment 42 --body-file"
has "pull-request: scans charged is logged" "$(log)" "scans charged: 1"
check "pull-request: introduced-count" "$(output introduced-count)" 0
check "pull-request: resolved-count" "$(output resolved-count)" 2
check "pull-request: suppressed-count" "$(output suppressed-count)" 0
check "pull-request: incomplete" "$(output incomplete)" false
check "pull-request: SARIF has its own category" \
  "$(get '[.steps[] | select(.uses // "" | contains("upload-sarif")) | .with.category] | join(",")')" "rafter-pull-request-scan"

pr '{"scan-target":"auto"}' "$(report '[]')"
check "auto on pull_request sends the pull request" "$(posted)" "$BODY"

run "$ACTION_DIR" '{"scan-target":"pull-request"}' "$PUSH"
check "pull-request on push fails" "$(get .exit)" 1
has "pull-request on push says why" "$(log)" "no valid pull request number"
check "pull-request on push sends nothing" "$REQUESTS" ""
for bad in '"4 2"' '"0"' '"-1"' '"1;touch x"' '"42\n43"' '"99999999999"'; do
  run "$ACTION_DIR" '{"scan-target":"auto"}' "$(jq -nc --argjson n "$bad" --argjson pr "$PR" '$pr | .event.pull_request.number = $n')"
  check "bad PR number $bad fails" "$(get .exit)" 1
  check "bad PR number $bad sends nothing" "$REQUESTS" ""
done
run "$ACTION_DIR" '{"scan-target":"pr"}' "$PR"
check "unknown scan-target fails" "$(get .exit)" 1
check "unknown scan-target sends nothing" "$REQUESTS" ""

echo "== 3. servers that refuse =="
refused() { pr '{}' "$(report '[]')" POST_STATUS="$1" POST_BODY="$2"; }
for reply in '400 {"error":"Missing required fields."}' '501 {"error":"off","code":"TARGET_SCANS_UNAVAILABLE"}'; do
  refused "${reply%% *}" "${reply#* }"
  check "unsupported (${reply%% *}) fails" "$(get .exit)" 1
  has "unsupported (${reply%% *}) says so" "$(log)" "does not support pull request scans yet. Nothing was scanned."
  check "unsupported (${reply%% *}) does not fall back or poll" "$(printf '%s\n' "$REQUESTS" | wc -l)" 1
done
refused 200 '{"scan_id":"other-7"}'
check "no kind: fails" "$(get .exit)" 1
has "no kind: names the scan" "$(log)" "It started a different scan, other-7"
check "no kind: does not poll" "$(gets)" 0
refused 422 '{"code":"TOO_MANY_COMMITS","error":"This pull request has 900 commits; the limit is 250."}'
check "TOO_MANY_COMMITS fails" "$(get .exit)" 1
has "TOO_MANY_COMMITS shows the server's words" "$(log)" "::error::Server: This pull request has 900 commits; the limit is 250."
refused 404 '{"code":"PR_NOT_FOUND","error":"Pull request 42\n::set-output name=x::y\u001b[31m was not found."}'
has "PR_NOT_FOUND shows the server's words on one line, without control characters" "$(log)" \
  "::error::Server: Pull request 42::set-output name=x::y[31m was not found."

echo "== 4. counts and threshold use introduced findings =="
HIGH='[{"rule_id":"sql-injection","severity":"error","severity_label":"high","file_path":"db.php","line_start":12}]'
pr '{"severity-threshold":"high"}' "$(report "$HIGH")"
check "introduced high fails threshold high" "$(get .exit)" 1
check "introduced high: status is still completed" "$(output status)" completed
check "introduced high: high-count" "$(output high-count)" 1
has "introduced high: comment" "$(get .comment)" "**New security findings in this pull request: 1**"
pr '{"severity-threshold":"critical"}' "$(report "$HIGH")"
check "a finding labeled high passes threshold critical" "$(get .exit)" 0
pr '{"severity-threshold":"low"}' "$(report '[]' "{\"vulnerabilities\":$HIGH,\"resolved\":$HIGH,\"comparison_summary\":{\"introduced\":0,\"resolved\":1,\"suppressed\":3},\"summary\":{\"errors\":1}}")"
check "a finding the pull request did not introduce passes" "$(get .exit)" 0
check "a finding the pull request did not introduce is not counted" "$(output findings-count)" 0
check "suppressed findings pass, and are counted" "$(output suppressed-count)" 3
has "suppressed findings are in the comment" "$(get .comment)" 'hides through `.rafter.yml`: 3'
has "suppressed findings lead the comment" "$(get .comment)" '**No new security findings in this pull request; it hides 3 through `.rafter.yml`**'
has "suppressed findings do not get a check mark" "$(get .comment)" ":warning:"

EACH='[{"severity":"error","severity_label":"critical"},{"severity":"error"},{"severity":"HIGH"},{"severity":"error","severity_label":"medium"},{"severity":"warning"},{"severity":"note"},{"severity":"low"},{"severity":"odd"},{}]'
pr '{}' "$(report "$EACH")"
check "every finding lands in one bucket (total critical high medium low)" \
  "$(for o in findings critical high medium low; do output "$o-count"; done | tr '\n' ' ')" "9 1 2 2 2 "
has "unknown severities get a row" "$(get .comment)" "| Unknown | 2 |"
for finding in '{"severity":"odd"}' '{}' '{"severity":"error"}'; do
  pr '{"severity-threshold":"critical"}' "$(report "[$finding]")"
  check "$finding fails threshold critical" "$(get .exit)" 1
done

pr '{}' "$(report "$HIGH")" MD_STATUS=404
has "no markdown from the server: the comment lists findings" "$(get .comment)" '- high: `sql-injection` in `db.php:12`'

echo "== 5. a result that is not whole is not clean =="
incomplete() {
  local name="$1" extra="$2"
  pr '{"severity-threshold":"high"}' "$(report '[]' "$extra")"
  check "$name: fails with a threshold" "$(get .exit)" 1
  check "$name: incomplete output" "$(output incomplete)" true
  has "$name: comment says so" "$(get .comment)" "This scan is incomplete, so it is not a clean result."
  lacks "$name: comment never says no findings" "$(get .comment)" "No new security findings"
  lacks "$name: comment has no check mark" "$(get .comment)" "white_check_mark"
  check "$name: SARIF is not uploaded" "$(get '[.steps[] | select(.uses // "" | contains("upload-sarif"))] | length')" 0
}
incomplete "partial" '{"partial":true}'
incomplete "a commit that was not compared" '{"comparisons":[{"head":"b","comparison":"not_compared","side":"base"}]}'
incomplete "SCAN_PARTIAL warning" '{"warning_code":"SCAN_PARTIAL"}'
incomplete "failed unit" '{"units":[{"sha":"a","role":"head","status":"failed"}]}'
incomplete "more introduced than listed" '{"comparison_summary":{"introduced":4}}'
pr '{}' "$(report '[]' '{"partial":true}')"
check "partial without a threshold passes" "$(get .exit)" 0
has "partial without a threshold still says so" "$(get .comment)" "This scan is incomplete"

pr '{}' '{"status":"failed","error_code":"GITHUB_UNAVAILABLE","error":"GitHub did not answer."}'
check "failed scan fails" "$(get .exit)" 1
check "failed scan: status" "$(output status)" failed
has "failed scan shows the server's words" "$(log)" "::error::Server: GitHub did not answer."
check "failed scan: no comment" "$(get .comment)" null
unreadable() {
  pr '{}' "$(report '[]')" RESULTS_BODY="$2"
  check "$1: fails without a threshold" "$(get .exit)" 1
  check "$1: status" "$(output status)" unreadable
  check "$1: no counts" "$(output findings-count)$(output introduced-count)" ""
  check "$1: no comment" "$(get .comment)" null
}
unreadable "introduced missing" '{"status":"completed","vulnerabilities":[]}'
unreadable "introduced is not a list of findings" '{"status":"completed","introduced":["x"]}'
unreadable "report turned failed after the poll" '{"status":"failed","introduced":[]}'

echo "== 6. SARIF only when the server sends it =="
for reply in '404 {"error":"no SARIF"}' '200 {"status":"completed"}' '200 {"version":"2.1.0","runs":[]}' '500 {"error":"x"}'; do
  pr '{}' "$(report '[]')" SARIF_STATUS="${reply%% *}" SARIF_BODY="${reply#* }"
  check "SARIF reply $reply: passes" "$(get .exit)" 0
  check "SARIF reply $reply: no upload" "$(get '[.steps[] | select(.uses // "" | contains("upload-sarif"))] | length')" 0
  check "SARIF reply $reply: no file left for the artifact" "$(get '.files["rafter-results.sarif"]')" null
done

echo ""
echo "── results ──────────────────────────────────────────────"
echo "Total: $total   Failures: $failures"
[ "$failures" -eq 0 ] || exit 1
echo "OK: scan-target behaves, and a branch scan is unchanged"
