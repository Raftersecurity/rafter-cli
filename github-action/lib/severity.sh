#!/usr/bin/env bash
#
# Severity-threshold logic shared by github-action/action.yml and the tests
# under github-action/tests/. ONE copy, sourced by both, so the tests exercise
# the code the action runs rather than a transcription of it (sable-1drb).
#
# Sourced, never executed: no `set -e`, no side effects at load time. Every
# function takes explicit arguments so a test can call it without staging
# environment variables, and prints only what the action wants in its log.

# rafter_clean MAX_CHARS < TEXT
#
# Server text for one log line. A newline in it would start a line of its own,
# so every control character goes. The runner reads `##[name]` anywhere in a
# line as a command, so that is broken up.
rafter_clean() {
  LC_ALL=C tr -d '\000-\037\177' | LC_ALL=C sed 's/##\[/# #[/g' | cut -c1-"$1"
}

# rafter_say LEVEL MESSAGE
#
# Prints an annotation. The runner decodes %0A, %0D and %25 in one, so a % in
# the message is encoded here and nowhere else.
rafter_say() {
  printf '::%s::%s\n' "$1" "${2//[%]/%25}"
}

# rafter_fit_report MAX_CHARS < MARKDOWN
#
# Prints the leading lines that fit in MAX_CHARS, closing a code block that the
# cut leaves open, then one last line with the number of lines left out.
rafter_fit_report() {
  LC_ALL=C awk -v max="$1" '
    left { left++; next }
    {
      # Without UTF-8 continuation bytes, length() counts characters.
      chars = $0
      gsub(/[\200-\277]/, "", chars)
      size += length(chars) + 1
      if (size > max) { left = 1; next }
      print
      if (match($0, /^ *(```+|~~~+)/)) {
        mark = substr($0, 1, RLENGTH)
        gsub(/ /, "", mark)
        if (fence == "") fence = mark
        else if (index(mark, fence) == 1 && substr($0, RLENGTH + 1) ~ /^[ \t\r]*$/) fence = ""
      }
    }
    END {
      if (left && fence != "") print fence
      print left + 0
    }'
}

# rafter_uncounted THRESHOLD UNKNOWN ERROR_RATED
#
# Prints a line for each group of findings that THRESHOLD does not check.
rafter_uncounted() {
  if [ "${2:-0}" -gt 0 ]; then
    echo "Findings with an unknown or missing severity: $2. They are in the total but in no severity count, and severity-threshold does not check them. Review them in the full report."
  fi
  if [ "$1" = "critical" ] && [ "${3:-0}" -gt 0 ]; then
    echo "Findings rated 'error': $3. Rafter uses that rating for its most serious findings and this action counts it as high, so severity-threshold: critical does not check them. To fail on them, set severity-threshold: high."
  fi
}

# rafter_threshold_fails THRESHOLD CRITICAL HIGH MEDIUM LOW
#
# Returns 0 when the findings exceed THRESHOLD (the build should fail) and 1
# otherwise. 'none' never fails. An unrecognised threshold behaves like
# 'high' and says so with a ::warning:: annotation.
rafter_threshold_fails() {
  local threshold="$1" critical="$2" high="$3" medium="$4" low="$5"
  local fail=0
  case "$threshold" in
    critical)
      [ "$critical" -gt 0 ] && fail=1
      ;;
    high)
      [ "$critical" -gt 0 ] || [ "$high" -gt 0 ] && fail=1
      ;;
    medium)
      [ "$critical" -gt 0 ] || [ "$high" -gt 0 ] || [ "$medium" -gt 0 ] && fail=1
      ;;
    low)
      [ "$critical" -gt 0 ] || [ "$high" -gt 0 ] || [ "$medium" -gt 0 ] || [ "$low" -gt 0 ] && fail=1
      ;;
    none)
      fail=0
      ;;
    *)
      echo "::warning::Unknown severity threshold '${threshold}', defaulting to 'high'"
      [ "$critical" -gt 0 ] || [ "$high" -gt 0 ] && fail=1
      ;;
  esac
  [ "$fail" -eq 1 ]
}

# rafter_partial_fails THRESHOLD PARTIAL ALLOW_PARTIAL
#
# Returns 0 when an incomplete scan should fail the build: the caller gates on
# severity and set allow-partial to false.
rafter_partial_fails() {
  [ "$2" = "true" ] && [ "$1" != "none" ] && [ "$3" = "false" ]
}

# rafter_partial_undecided THRESHOLD PARTIAL ALLOW_PARTIAL
#
# Returns 0 when a gating caller got an incomplete scan and has not said what
# to do with one. The build passes for now, so the log and comment must say so.
rafter_partial_undecided() {
  [ "$2" = "true" ] && [ "$1" != "none" ] && [ "$3" != "true" ] && [ "$3" != "false" ]
}

# rafter_report_only_tip FINDINGS_COUNT THRESHOLD
#
# Prints the report-only tip block for the PR comment iff there are findings
# AND the threshold is 'none' (the default), i.e. the run reported problems
# but was configured never to fail on them. Prints nothing otherwise.
rafter_report_only_tip() {
  local findings="$1" threshold="$2"
  if [ "$findings" -gt 0 ] && [ "$threshold" = "none" ]; then
    echo "> :information_source: This run is report-only. To fail the build on critical/high findings, set \`severity-threshold: high\` in your workflow."
    echo ""
  fi
}
