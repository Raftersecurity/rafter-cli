#!/usr/bin/env bash
#
# Pull request scans, sourced by github-action/action.yml only when
# `scan-target` selects a pull request. A branch scan never loads this file.
#
# Sourced, never executed: no `set -e`, no side effects at load time.

# rafter_clean MAX_CHARS < TEXT
#
# Server text for one log line. A newline in it could start a forged workflow
# command, so every control character goes.
rafter_clean() {
  LC_ALL=C tr -d '\000-\037\177' | cut -c1-"$1"
}

# rafter_pr_number_ok VALUE
rafter_pr_number_ok() {
  case "$1" in
    ''|0*|*[!0-9]*) return 1 ;;
  esac
  [ "${#1}" -le 10 ]
}

# rafter_sha_ok VALUE
rafter_sha_ok() {
  case "$1" in
    *[!0-9a-f]*) return 1 ;;
  esac
  [ "${#1}" -eq 40 ] || [ "${#1}" -eq 64 ]
}

# rafter_pr_unsupported RESPONSE_BODY HTTP_CODE
#
# True when the server cannot scan pull requests: it is too old to know the
# request field, or the feature is turned off.
rafter_pr_unsupported() {
  printf '%s' "$1" | jq -es --arg http "$2" '
    length == 1 and (.[0] | type == "object" and (
      (.code // .error_code) == "TARGET_SCANS_UNAVAILABLE"
      or ($http == "400" and .error == "Missing required fields.")
    ))' >/dev/null 2>&1
}

# rafter_pr_matches PR_NUMBER < JSON
#
# True when a server reply is about this pull request.
rafter_pr_matches() {
  jq -es --argjson number "$1" '
    length == 1 and (.[0] | type == "object" and .kind == "pull_request"
      and (.pr_number == null or .pr_number == $number))' >/dev/null 2>&1
}

RAFTER_PR_JQ='
  def bucket: . as $word | {
    critical: "critical", high: "high", error: "high", medium: "medium",
    warning: "medium", low: "low", note: "low"
  }[$word];
  def word: if type == "string" then ascii_downcase else "" end;
  def rating:
    (.severity_label | word) as $labeled | (.severity | word) as $severity
    | if ($labeled | bucket) then $labeled
      elif ($severity | bucket) then $severity
      else "unknown" end;
  def severity_bucket: rating | bucket // "unknown";
  def whole: type == "number" and . >= 0 and . <= 1000000 and . == floor;
  def given: . != null and . != "";
  # The server could not tell whether the finding is older than the change.
  def unconfirmed: type == "object" and .unconfirmed == true;
  def optional($name): . == null or type == $name;
  def failed_in_part: .status == "failed" and (.units | type == "array" and length > 0);
  def readable: (.status == "completed" or failed_in_part)
    and ((.introduced | type == "array" and all(.[]; type == "object"))
         or (failed_in_part and .introduced == null));
'

# rafter_pr_readable RESULTS_FILE
#
# True when the report can be counted: one JSON document, for a finished scan,
# with a list of introduced findings. Anything else is not a clean result. A
# failed scan that lists its units is an incomplete result, not an unreadable one.
rafter_pr_readable() {
  jq -es "$RAFTER_PR_JQ"'length == 1 and (.[0] | type == "object" and readable)' \
    "$1" >/dev/null 2>&1
}

# rafter_pr_outputs RESULTS_FILE HEAD_SHA
#
# Prints key=value lines for $GITHUB_OUTPUT. A count is a whole number, or
# empty when the server's value is unusable.
#   findings_count and the severity counts leave out unconfirmed findings
#   maybe_critical_count  findings rated only "error", which can mean critical,
#                         and findings with an unknown severity
#   unseen_count          findings moved to a file that scans leave out
#   scanned_head          same, changed or missing, against HEAD_SHA
#   missing_scanners      names of scanners that did not finish, for messages
#   compared              true when any commit was compared at all, if only in part
#   incomplete            "false" only when every part of the report says the
#                         scan covered the whole pull request
rafter_pr_outputs() {
  jq -r --arg head "$2" "$RAFTER_PR_JQ"'
    .introduced |= (. // [])
    | . as $report
    | ([.introduced[] | select(unconfirmed | not)]) as $confirmed
    | ([$confirmed[] | severity_bucket]) as $buckets
    | ([.resolved | arrays | .[] | select(unconfirmed)] | length) as $unconfirmed_resolved
    | (.comparison_summary | if type == "object" then . else {} end) as $summary
    | (.head | if type == "object" then .sha else null end) as $scanned
    | (if $scanned == $head then "same" elif ($scanned | given) then "changed" else "missing" end) as $scanned_head
    | def tally($name): [$buckets[] | select(. == $name)] | length;
      def total($name):
        $summary[$name] as $stated | $report[$name] as $listed
        | if ($listed | optional("array") | not) then ""
          elif $stated == null then (if $listed == null then "" else $listed | length end)
          elif ($stated | whole) then [$stated, ($listed // [] | length)] | max
          else "" end;
      "findings_count=\($buckets | length)",
      "critical_count=\(tally("critical"))",
      "high_count=\(tally("high"))",
      "medium_count=\(tally("medium"))",
      "low_count=\(tally("low"))",
      "unknown_count=\(tally("unknown"))",
      "maybe_critical_count=\([$confirmed[] | rating | select(. == "error" or . == "unknown")] | length)",
      "introduced_count=\($buckets | length)",
      "unconfirmed_count=\((.introduced | length) - ($confirmed | length))",
      "unconfirmed_resolved_count=\($unconfirmed_resolved)",
      "resolved_count=\(total("resolved"))",
      "suppressed_count=\(total("suppressed"))",
      "moved_count=\(if $summary.moved == null and .moved == null then 0 else total("moved") end)",
      "unseen_count=\([.moved | arrays | .[] | objects | select(.no_longer_reported == true)] | length)",
      "scanned_head=\($scanned_head)",
      "missing_scanners=\([.missing_scanners | arrays | .[0:20][] | strings
        | gsub("[^A-Za-z0-9_. -]"; "") | .[0:60] | select(test("[A-Za-z0-9]"))] | join(", "))",
      "compared=\(.comparisons | type == "array" and any(.[]; type == "object" and (.comparison == "compared" or .comparison == "partial")))",
      "incomplete=\(
        .status != "completed"
        or (.partial != null and .partial != false)
        or (.success != null and .success != true)
        or (.warning_code | given)
        or (.error_code | given)
        or $scanned_head != "same"
        or (.units | type != "array"
            or any(.[]; type != "object" or .status != "completed"
                   or (.partial != null and .partial != false))
            or (any(.[]; .role == "head") | not))
        or (.comparisons | type != "array" or length == 0
            or any(.[]; type != "object" or .comparison != "compared"))
        or ($summary.introduced | whole | not)
        # One package upgrade counts once, but each of its vulnerabilities is listed.
        or $summary.introduced > (.introduced | length)
        or ($summary.introduced == 0 and (.introduced | length) > 0)
        or (.introduced | length) != ($confirmed | length)
        or $unconfirmed_resolved != 0
        or (.vulnerabilities | optional("array") | not)
        or (.vulnerabilities != null and (.vulnerabilities | length) != (.introduced | length))
      )"
  ' "$1"
}

# rafter_pr_findings_list RESULTS_FILE
#
# Markdown list for the comment. Server text can quote the pull request, so
# each piece goes in a code span it cannot close, and the list is bounded to
# fit in a GitHub comment.
rafter_pr_findings_list() {
  jq -r "$RAFTER_PR_JQ"'
    def code: tostring | .[0:200] | gsub("[[:cntrl:]\\p{Cf}`]"; "")
      | if test("[^ ]") then "`\(.)`" else "`?`" end;
    def entry: "- \(severity_bucket): \(.rule_id // "finding" | code)"
      + (if .file_path | given then " in \("\(.file_path)" | code) line \(.line_start // "?" | code)" else "" end)
      + (if .title | given then ": \(.title | code)" else "" end)
      + (if unconfirmed then " (unconfirmed: may be an older finding)" else "" end);
    def entries($max): (.[0:$max][] | entry), (length - $max | select(. > 0) | "- and \(.) more");
    (.introduced // []) as $all
    | ([$all[] | select(unconfirmed | not)]) as $confirmed
    | ([$all[] | select(unconfirmed)]) as $unconfirmed
    | (if $confirmed == [] then "None listed." else $confirmed | entries(50) end),
      (if $unconfirmed == [] then empty else
         "", "Unconfirmed, not counted above:", "", ($unconfirmed | entries(25)) end)
  ' "$1"
}

# rafter_pr_sarif_covers SARIF_FILE COUNT
#
# True when the file is a SARIF report with at least COUNT results.
rafter_pr_sarif_covers() {
  jq -es --argjson count "$2" 'length == 1 and (.[0].runs
    | type == "array" and length > 0
      and ([.[].results | if type == "array" then length else 0 end] | add) >= $count)' \
    "$1" >/dev/null 2>&1
}

# rafter_pr_fails THRESHOLD CRITICAL HIGH MEDIUM LOW MAYBE_CRITICAL INCOMPLETE COMPARED ALLOW_PARTIAL MISSING_SCANNERS SCANNED_HEAD
#
# Needs lib/severity.sh. Returns 0 when the build should fail. THRESHOLD "none"
# only reports. Any other fails on a finding at or above it, and on an
# incomplete scan unless ALLOW_PARTIAL accepts it; a scan that compared nothing,
# or that is not known to be of this run's commit, is never accepted. Only a literal "false" counts as complete, so a missing
# value does not.
rafter_pr_fails() {
  local threshold="$1" maybe_critical="$6" incomplete="$7" compared="$8" allow_partial="$9"
  local partial="The pull request scan did not finish completely.${10:+ Scanners that did not finish: ${10}.}"
  if [ "${11}" != "same" ]; then
    partial="This result is not for the commit this run started with."
  fi
  if [ "$threshold" = "none" ]; then
    if [ "$incomplete" != "false" ]; then
      echo "::warning::${partial} severity-threshold is none, so the check does not fail. With any other threshold it fails unless allow-partial is true."
    fi
    return 1
  fi
  if [ "${11}" != "same" ]; then
    echo "::error::${partial} allow-partial cannot accept it. If the pull request has a newer commit, the run for that commit gives the answer. Otherwise run the scan again."
    return 0
  fi
  if rafter_threshold_fails "$threshold" "$2" "$3" "$4" "$5"; then
    echo "::error::The pull request introduces findings at or above severity threshold '${threshold}'"
    return 0
  fi
  if [ "$maybe_critical" != "0" ]; then
    echo "::error::${maybe_critical} introduced findings have no exact severity and may be critical, so they count at every threshold."
    return 0
  fi
  if [ "$incomplete" = "false" ]; then
    return 1
  fi
  if [ "$compared" != "true" ]; then
    echo "::error::${partial} It compared nothing, so allow-partial cannot accept it. Run the scan again."
    return 0
  fi
  if [ "$allow_partial" = "true" ]; then
    echo "::warning::${partial} It is accepted because allow-partial is true."
    return 1
  fi
  echo "::error::${partial} Run the scan again, or set allow-partial to true to accept it."
  return 0
}
