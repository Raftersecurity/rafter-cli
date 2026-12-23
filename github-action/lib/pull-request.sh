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

# rafter_pr_unsupported RESPONSE_BODY HTTP_CODE
#
# True when the server cannot scan pull requests: it is too old to know the
# request field, or the feature is turned off.
rafter_pr_unsupported() {
  printf '%s' "$1" | jq -e --arg http "$2" '
    type == "object" and (
      (.code // .error_code) == "TARGET_SCANS_UNAVAILABLE"
      or ($http == "400" and .error == "Missing required fields.")
    )' >/dev/null 2>&1
}

RAFTER_PR_JQ='
  def bucket: . as $word | {
    critical: "critical", high: "high", error: "high", medium: "medium",
    warning: "medium", low: "low", note: "low"
  }[$word];
  def word: if type == "string" then ascii_downcase else "" end;
  def rating:
    (.severity_label | word) as $label | (.severity | word) as $severity
    | if ($label | bucket) then $label
      elif ($severity | bucket) then $severity
      else "unknown" end;
  def severity_bucket: rating | bucket // "unknown";
  def list: if type == "array" then . else [] end;
  def count_or($fallback): if type == "number" then floor else $fallback end;
'

# rafter_pr_readable RESULTS_FILE
#
# True when the report can be counted: a finished scan with a list of
# introduced findings. Anything else is not a clean result.
rafter_pr_readable() {
  jq -e 'type == "object" and .status == "completed"
    and (.introduced | type == "array") and all(.introduced[]; type == "object")' \
    "$1" >/dev/null 2>&1
}

# rafter_pr_outputs RESULTS_FILE
#
# Prints key=value lines for $GITHUB_OUTPUT. Every value is a number, a
# boolean or empty. maybe_critical_count covers findings the server rated only
# "error", which can mean critical, and findings with an unknown severity.
rafter_pr_outputs() {
  jq -r "$RAFTER_PR_JQ"'
    . as $report
    | ([.introduced[] | severity_bucket]) as $buckets
    | (if (.comparison_summary | type) == "object" then .comparison_summary else {} end) as $summary
    | def tally($name): [$buckets[] | select(. == $name)] | length;
      "findings_count=\($buckets | length)",
      "critical_count=\(tally("critical"))",
      "high_count=\(tally("high"))",
      "medium_count=\(tally("medium"))",
      "low_count=\(tally("low"))",
      "unknown_count=\(tally("unknown"))",
      "maybe_critical_count=\([.introduced[] | rating | select(. == "error" or . == "unknown")] | length)",
      "introduced_count=\($buckets | length)",
      "resolved_count=\($summary.resolved | count_or($report.resolved | if type == "array" then length else "" end))",
      "suppressed_count=\($summary.suppressed | count_or($report.suppressed | if type == "array" then length else "" end))",
      "incomplete=\(
        (.partial != null and .partial != false)
        or .warning_code == "SCAN_PARTIAL"
        or .error_code != null
        or any(.units | list | .[]; type != "object" or .status != "completed"
               or (.partial != null and .partial != false))
        or any(.comparisons | list | .[]; type == "object" and .comparison != null and .comparison != "compared")
        or (($summary.introduced | count_or(0)) > ($buckets | length))
      )"
  ' "$1"
}

# rafter_pr_findings_list RESULTS_FILE
#
# Markdown list for the comment when the server sends no report text.
rafter_pr_findings_list() {
  jq -r "$RAFTER_PR_JQ"'
    def code: tostring | gsub("[[:cntrl:]`]"; "") | .[0:200] | "`\(.)`";
    .introduced[0:50][]
    | "- \(severity_bucket): \(.rule_id // .title // "finding" | code)"
      + (if .file_path then " in \("\(.file_path):\(.line_start // "?")" | code)" else "" end)
  ' "$1"
  jq -r '(.introduced | length) - 50 | select(. > 0) | "- and \(.) more"' "$1"
}

# rafter_pr_threshold_fails THRESHOLD CRITICAL HIGH MEDIUM LOW MAYBE_CRITICAL INCOMPLETE
#
# Needs lib/severity.sh. Returns 0 when the build should fail. Only a literal
# "false" counts as complete, so a missing value fails too.
rafter_pr_threshold_fails() {
  local threshold="$1" maybe_critical="$6" incomplete="$7"
  if [ "$threshold" = "none" ]; then
    return 1
  fi
  if [ "$incomplete" != "false" ]; then
    echo "::error::The pull request scan is incomplete, so it cannot pass severity threshold '${threshold}'. Run the scan again."
    return 0
  fi
  if rafter_threshold_fails "$threshold" "$2" "$3" "$4" "$5"; then
    return 0
  fi
  if [ "$maybe_critical" != "0" ]; then
    echo "::error::${maybe_critical} introduced findings have no exact severity and may be critical, so they count at every threshold."
    return 0
  fi
  return 1
}
