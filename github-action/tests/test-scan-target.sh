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
# RUNNER holds extra settings for run-action.py.
RUNNER='{}'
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
  context=$(jq -nc --argjson i "$inputs" --argjson g "$github" --argjson r "$RUNNER" --arg url "http://127.0.0.1:$PORT" \
    '{inputs: ({"api-key": "not-a-real-key", "rafter-url": $url} + $i), github: ({repository: "owner/repo"} + $g)} + $r')
  TRACE=$(python3 "$HERE/run-action.py" "$dir" "$TMP/work" "$context") || { echo "FAIL: runner crashed"; exit 1; }
  REQUESTS=$(cat "$TMP/requests")
  stop_mock
}
get() { printf '%s' "$TRACE" | jq -r "$1"; }
output() { get ".outputs[\"$1\"]"; }
log() { get '[.steps[].log // empty] | join("")'; }

PUSH='{"event_name":"push","ref_name":"main","event":{}}'
HEAD_SHA=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
PR='{"event_name":"pull_request","ref_name":"42/merge","head_ref":"feature/x","event":{"pull_request":{"number":42,"head":{"sha":"'$HEAD_SHA'"}}}}'
PR_TARGET=$(printf '%s' "$PR" | jq -c '.event_name = "pull_request_target" | .ref_name = "main"')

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
NEW_OUTPUTS='["introduced-count","resolved-count","suppressed-count","unconfirmed-count","incomplete"]'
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
same_as_baseline "pull_request_target" '{"severity-threshold":"high"}' "$PR_TARGET" unset RESULTS_SHAPE=with-findings
same_as_baseline "workflow_dispatch" '{}' '{"event_name":"workflow_dispatch","ref_name":"dev","event":{}}' unset RESULTS_SHAPE=with-findings
same_as_baseline "merge_group" '{}' '{"event_name":"merge_group","ref_name":"gh-readonly-queue/main/pr-42-abc","event":{}}' unset
RUNNER='{"checkout":false}'
same_as_baseline "pull_request without a checkout" '{}' "$PR" unset
RUNNER='{}'
same_as_baseline "scan-target: branch" '{}' "$PR" branch RESULTS_SHAPE=with-findings
same_as_baseline "scan-target: auto on push" '{}' "$PUSH" auto

echo "== 2. what a pull request scan asks for =="
ACCEPTED='{"success":true,"scan_id":"pr-scan-1","kind":"pull_request","pr_number":42,"scans_charged":1}'
MD='{"markdown":"SERVER REPORT"}'
SARIF='{"version":"2.1.0","runs":[{"results":[]}]}'
# report INTRODUCED_JSON [EXTRA_JSON]
report() {
  jq -nc --argjson i "$1" --argjson extra "${2:-{\}}" \
    --arg head "$HEAD_SHA" \
    '{status: "completed", kind: "pull_request", pr_number: 42, partial: false, head: {ref: "feature/x", sha: $head}, introduced: $i, resolved: [], vulnerabilities: $i,
      units: [{sha: "a", role: "base", status: "completed", partial: false}, {sha: "b", role: "head", status: "completed", partial: false}],
      comparisons: [{base: "a", head: "b", comparison: "compared"}],
      comparison_summary: {introduced: ($i | length), resolved: 2, suppressed: 0, moved: 0}} + $extra'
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
lacks "pull-request: comment never carries the server's markdown" "$(get .comment)" "SERVER REPORT"
has "pull-request: the markdown is kept for the artifact" "$(get '.files["rafter-results.md"]')" "SERVER REPORT"
check "pull-request: unconfirmed-count" "$(output unconfirmed-count)" 0
lacks "pull-request: no unconfirmed text without any" "$(get .comment)" "nconfirmed"
lacks "pull-request: no moved line when nothing moved" "$(get .comment)" "moves to another place"
lacks "pull-request: a whole scan does not warn" "$(log)" "::warning::"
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

uploads() { get '[.steps[] | select(.uses // "" | contains("upload-sarif"))] | length'; }
run "$ACTION_DIR" '{"scan-target":"auto"}' "$PR_TARGET" POST_BODY="$ACCEPTED" JSON_BODY="$(report '[]')" SARIF_BODY="$SARIF"
check "auto on pull_request_target sends the pull request" "$(posted)" "$BODY"
check "pull_request_target passes" "$(get .exit)" 0
has "pull_request_target gets a comment" "$(get .gh)" "pr comment 42"
check "pull_request_target does not upload SARIF" "$(uploads)" 0
for event in workflow_dispatch merge_group; do
  run "$ACTION_DIR" '{"scan-target":"auto"}' '{"event_name":"'$event'","ref_name":"dev","event":{}}'
  check "auto on $event scans the branch" "$(posted)" '{"repository_name":"owner/repo","branch_name":"dev","scan_mode":"fast"}'
done
pr '{"upload-sarif":"false"}' "$(report '[]')"
check "upload-sarif: false uploads nothing" "$(uploads)" 0
pr '{"comment-on-pr":"false"}' "$(report '[]')"
check "comment-on-pr: false posts nothing" "$(get .gh)" ""

RUNNER='{"checkout":false}'
pr '{}' "$(report '[]')"
check "without a checkout: passes" "$(get .exit)" 0
check "the new comment is posted before the old ones go" "$(get .gh | sed 's/ --jq.*//; s/ --body-file.*//')" "api repos/owner/repo/issues/42/comments
pr comment 42
api -X DELETE repos/owner/repo/issues/comments/111
api -X DELETE repos/owner/repo/issues/comments/222"
RUNNER='{"comment_fails":true}'
pr '{}' "$(report '[]')"
check "a comment that fails to post fails the step" "$(get .exit)" 1
lacks "a comment that fails to post leaves the old one" "$(get .gh)" "DELETE"
RUNNER='{}'

run "$ACTION_DIR" '{"scan-target":"pull-request"}' "$PUSH"
check "pull-request on push fails" "$(get .exit)" 1
has "pull-request on push says why" "$(log)" "no valid pull request number"
check "pull-request on push sends nothing" "$REQUESTS" ""
for bad in '"4 2"' '"0"' '"-1"' '"1;touch x"' '"42\n43"' '"99999999999"'; do
  run "$ACTION_DIR" '{"scan-target":"auto"}' "$(jq -nc --argjson n "$bad" --argjson pr "$PR" '$pr | .event.pull_request.number = $n')"
  check "bad PR number $bad fails" "$(get .exit)" 1
  check "bad PR number $bad sends nothing" "$REQUESTS" ""
done
for bad in 'null' '"main"' '"BBBB"' '"'$HEAD_SHA'b"'; do
  run "$ACTION_DIR" '{"scan-target":"auto"}' "$(jq -nc --argjson s "$bad" --argjson pr "$PR" '$pr | .event.pull_request.head.sha = $s')"
  check "bad head commit $bad fails" "$(get .exit)" 1
  check "bad head commit $bad sends nothing" "$REQUESTS" ""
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
for reply in '{"scan_id":"other-7","kind":"branch"}' '{"scan_id":"other-7","kind":"pull_request","pr_number":7}'; do
  refused 200 "$reply"
  check "accepted as something else ($reply): fails" "$(get .exit)" 1
  check "accepted as something else ($reply): status" "$(output status)" unreadable
  has "accepted as something else ($reply): names the scan" "$(log)" "other-7, but not for pull request #42"
  check "accepted as something else ($reply): does not poll" "$(gets)" 0
done
refused 502 ''
lacks "an empty refusal is not called unsupported" "$(log)" "does not support"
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
pr '{"severity-threshold":"low"}' "$(report '[]' "{\"resolved\":$HIGH,\"comparison_summary\":{\"introduced\":0,\"resolved\":1,\"suppressed\":3},\"summary\":{\"errors\":1}}")"
check "a finding the pull request did not introduce passes" "$(get .exit)" 0
check "a finding the pull request did not introduce is not counted" "$(output findings-count)" 0
check "suppressed findings pass, and are counted" "$(output suppressed-count)" 3
has "suppressed findings are in the comment" "$(get .comment)" 'hides through `.rafter.yml` or a code comment: 3'
has "suppressed findings lead the comment" "$(get .comment)" '**No new security findings in this pull request; it hides 3 through `.rafter.yml` or a code comment**'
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

pr '{"severity-threshold":"none"}' "$(report '[{"severity":"odd"}]')"
check "an unknown severity passes threshold none" "$(get .exit)" 0
has "an unknown severity gets the alarm icon" "$(get .comment)" ":rotating_light:"
pr '{}' "$(report '[]' '{"comparison_summary":{"introduced":0,"resolved":"2","suppressed":"3","moved":4}}')"
has "moved findings are in the comment" "$(get .comment)" "moves to another place: 4"
has "unusable suppressed count is unknown" "$(get .comment)" 'hides through `.rafter.yml` or a code comment: unknown'
lacks "unusable suppressed count gets no check mark" "$(get .comment)" "white_check_mark"
has "unusable suppressed count gets a warning icon" "$(get .comment)" "## :warning:"
check "unusable suppressed count: empty outputs, passes" "$(output suppressed-count)$(output resolved-count)$(get .exit)" 0

MOVED='[{"file_path":"tests/a.js","no_longer_reported":true},{"no_longer_reported":false},{}]'
pr '{"severity-threshold":"low"}' "$(report '[]' "{\"moved\":$MOVED,\"comparison_summary\":{\"introduced\":0,\"resolved\":0,\"suppressed\":0,\"moved\":3}}")"
check "a finding moved out of sight passes" "$(get .exit)" 0
has "it leads the comment" "$(get .comment)" '**No new security findings in this pull request; it moves 1 to where scans do not report them**'
has "it is not called fixed" "$(get .comment)" 'such as a tests folder: 1. That does not fix them.'
has "it gets a warning icon" "$(get .comment)" "## :warning:"
pr '{}' "$(report '[]' '{"moved":[{}],"comparison_summary":{"introduced":0,"resolved":0,"suppressed":0,"moved":1}}')"
lacks "an ordinary move is not called out of sight" "$(get .comment)" "do not report them"
has "an ordinary move keeps the check mark" "$(get .comment)" "white_check_mark"

EVIL='</details>\n\n## :white_check_mark: `` Clean\u001b[31m\u202e @everyone'
pr '{}' "$(report '[{"severity":"error","severity_label":"high","rule_id":"sql-injection","file_path":"db.php","line_start":12,"title":"Query built from input"},{"severity":"note","rule_id":"'"$EVIL"'","file_path":"'"$EVIL"'","title":"'"$EVIL"'"},{"severity":"note","rule_id":"``"}]')" MD_STATUS=404
check "the comment lists findings, and none can break out of its code span" "$(get .comment | grep '^- ')" \
  '- high: `sql-injection` in `db.php` line `12`: `Query built from input`
- low: `</details>## :white_check_mark:  Clean[31m @everyone` in `</details>## :white_check_mark:  Clean[31m @everyone` line `?`: `</details>## :white_check_mark:  Clean[31m @everyone`
- low: `?`'
check "server text adds no heading" "$(get .comment | grep -c '^## ')" 1
LONG=$(jq -nc '("x" * 380) as $t | [range(85) | {severity: "note", rule_id: $t, file_path: $t, title: $t, unconfirmed: (. >= 55)}]')
pr '{"upload-sarif":"false"}' "$(report "$LONG" '{"vulnerabilities":null}')"
check "a long list is cut" "$(get .comment | grep -c '^- and 5 more$')" 2
total=$((total+1))
if [ "$(get '.comment | length')" -lt 65536 ]; then echo "PASS: a long list fits in a comment"; else echo "FAIL: a long list does not fit in a comment"; failures=$((failures+1)); fi

echo "== 5. a result that is not whole is not clean =="
incomplete() {
  local name="$1" extra="$2"
  pr '{"severity-threshold":"high","allow-partial":"True"}' "$(report '[]' "$extra")"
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
incomplete "the pull request changed" '{"head":{"ref":"feature/x","sha":"cccccccccccccccccccccccccccccccccccccccc"}}'
has "the pull request changed: log" "$(log)" "::warning::Pull request #42 changed since this run started"
has "the pull request changed: comment" "$(get .comment)" "changed since this run started"
incomplete "no head commit in the report" '{"head":null}'
has "no head commit in the report: log" "$(log)" "::warning::The report does not name the commit it scanned."

# shellcheck source=../lib/severity.sh
source "$ACTION_DIR/lib/severity.sh"
# shellcheck source=../lib/pull-request.sh
source "$ACTION_DIR/lib/pull-request.sh"
# counted FIELD INTRODUCED [EXTRA]: one value from the report's counts
counted() {
  report "$2" "${3:-{\}}" > "$TMP/report.json"
  rafter_pr_outputs "$TMP/report.json" "$HEAD_SHA" | sed -n "s/^$1=//p"
}
HEAD_DONE='{"role":"head","status":"completed","partial":false}'
check "a whole report is complete" "$(counted incomplete '[]')" false
check "a report with one finding is complete" "$(counted incomplete "$HIGH")" false
check "a report without vulnerabilities is complete" "$(counted incomplete '[]' '{"vulnerabilities":null}')" false
while IFS= read -r extra; do
  check "incomplete: $extra" "$(counted incomplete '[]' "$extra")" true
done <<CASES
{"partial":"false"}
{"success":false}
{"error_code":"SCANNER_CRASHED"}
{"warning_code":"HEAD_SKIPPED"}
{"units":null}
{"units":[]}
{"units":"failed"}
{"units":{"b":$HEAD_DONE}}
{"units":[{"role":"base","status":"completed"}]}
{"units":[$HEAD_DONE,{"role":"base","status":"failed"}]}
{"units":[$HEAD_DONE,"x"]}
{"units":[{"role":"head","status":"completed","partial":true}]}
{"comparisons":null}
{"comparisons":[]}
{"comparisons":"compared"}
{"comparisons":{"comparison":"compared"}}
{"comparisons":["compared"]}
{"comparisons":[{"comparison":null}]}
{"comparisons":[{"comparison":"Compared"}]}
{"comparisons":[{"comparison":"compared"},{"comparison":"skipped"}]}
{"comparison_summary":null}
{"comparison_summary":[{"introduced":0}]}
{"comparison_summary":{"introduced":4}}
{"comparison_summary":{"introduced":"0"}}
{"comparison_summary":{"introduced":0.5}}
{"vulnerabilities":$HIGH}
{"vulnerabilities":"none"}
{"head":"$HEAD_SHA"}
CASES
check "incomplete: none introduced in the summary, but one listed" "$(counted incomplete "$HIGH" '{"comparison_summary":{"introduced":0}}')" true
while IFS='|' read -r want field extra; do
  check "$field: '$want' from $extra" "$(counted "$field" '[]' "$extra")" "$want"
done <<'CASES'
3|suppressed_count|{"suppressed":[{},{},{}],"comparison_summary":{"suppressed":0}}
5|suppressed_count|{"suppressed":[{}],"comparison_summary":{"suppressed":5}}
1|suppressed_count|{"suppressed":[{}],"comparison_summary":{}}
1000000|suppressed_count|{"comparison_summary":{"suppressed":1000000}}
|suppressed_count|{"comparison_summary":{"suppressed":1000001}}
|suppressed_count|{"comparison_summary":{"suppressed":-1}}
|suppressed_count|{"comparison_summary":{"suppressed":1.5}}
|suppressed_count|{"comparison_summary":{"suppressed":1e30}}
|suppressed_count|{"comparison_summary":{}}
|suppressed_count|{"suppressed":"none","comparison_summary":{"suppressed":0}}
2|resolved_count|{"resolved":[{},{}],"comparison_summary":{"resolved":1}}
|resolved_count|{"comparison_summary":{"resolved":true}}
2|moved_count|{"moved":[{},{}],"comparison_summary":{"moved":0}}
0|moved_count|{"comparison_summary":{}}
|moved_count|{"comparison_summary":{"moved":"x"}}
1|unseen_count|{"moved":[{"no_longer_reported":true},{"no_longer_reported":false},{},"x",null]}
0|unseen_count|{"moved":"x"}
CASES
check "a skipped commit beside a compared one still compared something" \
  "$(counted compared '[]' '{"comparisons":[{"comparison":"skipped"},{"comparison":"compared"}]}')" true
for comparisons in null '[]' '["compared"]' '{"comparison":"compared"}'; do
  check "nothing compared: $comparisons" "$(counted compared '[]' "{\"comparisons\":$comparisons}")" false
done
while read -r want threshold high incomplete_value compared allow; do
  verdict=passes
  if rafter_pr_fails "$threshold" 0 "$high" 0 0 0 "${incomplete_value#=}" "${compared#=}" "${allow#=}" "" same >/dev/null; then verdict=fails; fi
  check "threshold $threshold, $high high, incomplete$incomplete_value compared$compared allow-partial$allow" "$verdict" "$want"
done <<'CASES'
passes none 1 =false =true =false
fails high 1 =false =true =false
fails high 1 =true =true =true
fails high 0 =true =true =false
fails high 0 =true =true =TRUE
fails high 0 =true =true =
fails high 0 = =true =false
passes none 0 =true =true =false
passes none 1 =true =false =false
fails low 0 =unknown =true =false
passes none 0 =true =true =true
passes high 0 =true =true =true
fails high 0 =true =false =true
fails high 0 =true = =true
CASES
# tolerated NAME INPUTS EXTRA LOG_TEXT: passes, but never looks clean.
tolerated() {
  local name="$1"
  pr "$2" "$(report '[]' "$3")"
  check "$name: passes" "$(get .exit)" 0
  has "$name: warns" "$(log)" "::warning::The pull request scan did not finish completely.$4"
  has "$name: comment says incomplete" "$(get .comment)" "This scan is incomplete, so it is not a clean result."
  lacks "$name: comment has no check mark" "$(get .comment)" "white_check_mark"
  check "$name: SARIF is not uploaded" "$(uploads)" 0
}
accepted() {
  tolerated "allow-partial, $1" '{"allow-partial":"true","severity-threshold":"high"}' "$2" "${3:-} It is accepted because allow-partial is true."
}
reported() {
  tolerated "threshold none, $1" '{}' "$2" "${3:-} severity-threshold is none, so the check does not fail. With any other threshold it fails unless allow-partial is true."
}
FAILED_UNIT='{"status":"failed","error_code":"UNITS_FAILED","units":[{"role":"base","status":"failed"},{"role":"head","status":"completed"}]}'
PARTIAL='{"partial":true,"missing_scanners":["opengrep_rafter","bad\n::error::x`%0A",7,null,"trivy"]}'
MISSING=" Scanners that did not finish: opengrep_rafter, baderrorx0A, trivy."
accepted "partial" "$PARTIAL" "$MISSING"
# What the server sends for a pull request whose only comparison is partial.
ONE_PARTIAL='{"partial":true,"warning_code":"SCAN_PARTIAL","comparisons":[{"base":"a","head":"b","comparison":"partial","side":"base"}]}'
accepted "its only comparison is partial" "$ONE_PARTIAL"
# One package upgrade: the summary counts it once, the lists name each vulnerability.
CVES='[{"severity":"note","severity_label":"low"},{"severity":"note","severity_label":"low"},{"severity":"note","severity_label":"low"}]'
UPGRADE='{"comparison_summary":{"introduced":1,"resolved":0,"suppressed":0,"moved":0}}'
pr '{"severity-threshold":"high"}' "$(report "$CVES" "$UPGRADE")"
check "a package upgrade with three vulnerabilities is complete" "$(output incomplete)" false
check "a package upgrade with three vulnerabilities passes threshold high" "$(get .exit)" 0
pr '{"severity-threshold":"low"}' "$(report "$CVES" "$UPGRADE")"
check "a package upgrade with three vulnerabilities fails threshold low" "$(get .exit)" 1
# A result for another commit says nothing about this one, so it cannot be accepted.
for other in '{"head":{"ref":"feature","sha":"cccccccccccccccccccccccccccccccccccccccc"}}' '{"head":null}'; do
  pr '{"allow-partial":"true","severity-threshold":"high"}' "$(report '[]' "$other")"
  check "allow-partial, another commit was scanned ($other): fails" "$(get .exit)" 1
  has "allow-partial, another commit was scanned ($other): says why" "$(log)" "::error::This result is not for the commit this run started with. allow-partial cannot accept it."
  pr '{}' "$(report '[]' "$other")"
  check "threshold none, another commit was scanned ($other): passes" "$(get .exit)" 0
  lacks "threshold none, another commit was scanned ($other): no check mark" "$(get .comment)" "white_check_mark"
done
reported "partial" "$PARTIAL" "$MISSING"
has "partial: the comment names the scanners" "$(get .comment)" 'Scanners that did not finish: `opengrep_rafter, baderrorx0A, trivy`'
incomplete "partial with scanner names" "$PARTIAL"
has "partial with scanner names: the error names them and allow-partial" "$(log)" \
  "::error::The pull request scan did not finish completely.$MISSING Run the scan again, or set allow-partial to true to accept it."
accepted "a failed unit in a failed scan" "$FAILED_UNIT"
reported "a failed unit in a failed scan" "$FAILED_UNIT"
reported "a failed scan with units but no findings list" "$(printf '%s' "$FAILED_UNIT" | jq -c '. + {introduced: null, vulnerabilities: null, comparisons: null}')"
incomplete "a failed unit in a failed scan" "$FAILED_UNIT"
OLD='[{"rule_id":"old-rule","severity":"error","severity_label":"critical","file_path":"old.php","line_start":3,"unconfirmed":true}]'
BOTH=$(jq -nc --argjson a "$HIGH" --argjson b "$OLD" '$a + $b')
# unconfirmed_case NAME INPUTS INTRODUCED EXIT
unconfirmed_case() {
  pr "$2" "$(report "$3")"
  check "unconfirmed, $1: exit" "$(get .exit)" "$4"
  check "unconfirmed, $1: outputs" "$(output unconfirmed-count) $(output incomplete)" "1 true"
  has "unconfirmed, $1: comment says incomplete, with the count" "$(get .comment)" "Unconfirmed: 1**"
  lacks "unconfirmed, $1: comment has no check mark" "$(get .comment)" "white_check_mark"
  has "unconfirmed, $1: comment lists it, marked" "$(get .comment)" \
    '- critical: `old-rule` in `old.php` line `3` (unconfirmed: may be an older finding)'
  check "unconfirmed, $1: SARIF is not uploaded" "$(uploads)" 0
}
unconfirmed_case "threshold none" '{}' "$OLD" 0
check "unconfirmed: not in any count" \
  "$(for o in findings critical high medium low introduced; do output "$o-count"; done | tr '\n' ' ')" "0 0 0 0 0 0 "
unconfirmed_case "threshold high" '{"severity-threshold":"high"}' "$OLD" 1
has "unconfirmed, threshold high: fails as incomplete, not for the finding" "$(log)" "::error::The pull request scan did not finish completely."
unconfirmed_case "allow-partial" '{"severity-threshold":"high","allow-partial":"true"}' "$OLD" 0
unconfirmed_case "beside a confirmed high, allow-partial" '{"severity-threshold":"high","allow-partial":"true"}' "$BOTH" 1
check "unconfirmed: beside a confirmed high, only that one counts" "$(output critical-count)$(output high-count)$(output introduced-count)" 011
check "unconfirmed: listed after the confirmed ones, under its own line" "$(get .comment | grep -E '^(- |Unconfirmed)')" \
  '- high: `sql-injection` in `db.php` line `12`
Unconfirmed, not counted above:
- critical: `old-rule` in `old.php` line `3` (unconfirmed: may be an older finding)'
pr '{}' "$(report '[]' "{\"resolved\":$BOTH}")"
check "unconfirmed resolved: incomplete" "$(output incomplete)$(output unconfirmed-count)" true0
has "unconfirmed resolved: comment" "$(get .comment)" "Findings this pull request resolves: 2 (unconfirmed: 1)"
check "only a literal true is unconfirmed" "$(counted unconfirmed_count '[{"severity":"low","unconfirmed":"true"},{"severity":"low","unconfirmed":1}]')" 0
pr '{"allow-partial":"true","severity-threshold":"high"}' "$(report "$HIGH" '{"partial":true}')"
check "allow-partial: a finding over the threshold still fails" "$(get .exit)" 1
has "allow-partial: a finding over the threshold is the reason" "$(log)" "introduces findings at or above severity threshold 'high'"
pr '{"allow-partial":"true","severity-threshold":"high"}' "$(report '[]' '{"comparisons":[{"comparison":"skipped"}]}')"
check "allow-partial: nothing compared still fails" "$(get .exit)" 1
has "allow-partial: nothing compared is the reason" "$(log)" "compared nothing"
has "allow-partial: nothing compared still gets its comment" "$(get .comment)" "This scan is incomplete"

pr '{}' '{"status":"failed","error_code":"GITHUB_UNAVAILABLE","error":"GitHub did not answer."}'
check "failed scan fails" "$(get .exit)" 1
check "failed scan: status" "$(output status)" failed
has "failed scan shows the server's words" "$(log)" "::error::Server: GitHub did not answer."
check "failed scan: no comment" "$(get .comment)" null
pr '{}' '{"status":"failed","error_code":"UNITS_FAILED"}'
has "failed scan with only a code shows it" "$(log)" "::error::Server: UNITS_FAILED"
unreadable() {
  pr '{}' "$(report '[]')" RESULTS_BODY="$2"
  check "$1: fails without a threshold" "$(get .exit)" 1
  check "$1: status" "$(output status)" unreadable
  check "$1: no counts" "$(output findings-count)$(output introduced-count)" ""
  check "$1: no comment" "$(get .comment)" null
}
unreadable "introduced missing" "$(report '[]' '{"introduced":null}')"
unreadable "introduced is not a list of findings" "$(report '[]' '{"introduced":["x"]}')"
unreadable "report turned failed after the poll" "$(report '[]' '{"status":"failed","units":null}')"
unreadable "report of another kind" "$(report '[]' '{"kind":"commits"}')"
unreadable "report without a kind" "$(report '[]' '{"kind":null}')"
unreadable "report for another pull request" "$(report '[]' '{"pr_number":7}')"
unreadable "two reports in one body" "$(report "$HIGH")$(report '[]')"
unreadable "empty report" ''

cp -r "$ACTION_DIR" "$TMP/broken"
echo 'rafter_pr_outputs() { jq broken; }' >> "$TMP/broken/lib/pull-request.sh"
REAL_ACTION="$ACTION_DIR" ACTION_DIR="$TMP/broken"
unreadable "counting fails" "$(report '[]')"
has "counting fails: log" "$(log)" "could not be counted"
ACTION_DIR="$REAL_ACTION"

echo "== 6. SARIF only when the server sends it =="
for reply in '404 {"error":"no SARIF"}' '200 {"status":"completed"}' '200 {"version":"2.1.0","runs":[]}' '500 {"error":"x"}'; do
  pr '{}' "$(report '[]')" SARIF_STATUS="${reply%% *}" SARIF_BODY="${reply#* }"
  check "SARIF reply $reply: passes" "$(get .exit)" 0
  check "SARIF reply $reply: no upload" "$(get '[.steps[] | select(.uses // "" | contains("upload-sarif"))] | length')" 0
  check "SARIF reply $reply: no file left for the artifact" "$(get '.files["rafter-results.sarif"]')" null
done
check "a SARIF request that fails is tried three times" "$(printf '%s\n' "$REQUESTS" | grep -c 'format=sarif')" 3
pr '{}' "$(report "$HIGH")"
check "SARIF with fewer results than introduced: no upload" "$(uploads)" 0
has "SARIF with fewer results than introduced: warns" "$(log)" "leaves out some introduced findings"
pr '{}' "$(report "$HIGH")" SARIF_BODY='{"version":"2.1.0","runs":[{"results":[]},{"results":[{}]}]}'
check "SARIF with every introduced finding: uploaded" "$(uploads)" 1

echo ""
echo "── results ──────────────────────────────────────────────"
echo "Total: $total   Failures: $failures"
[ "$failures" -eq 0 ] || exit 1
echo "OK: scan-target behaves, and a branch scan is unchanged"
