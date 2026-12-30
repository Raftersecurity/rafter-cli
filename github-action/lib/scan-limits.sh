# The limits on remote scans in a checked-out .rafter.yml, for the trigger step.
# Sourced by action.yml and by tests/test-scan-limits.sh.

# Prints "<key>=<value>" for scan.cooldown, scan.monthly_cap and
# scan.require_approval. The runner may have no YAML parser, so this reads what
# the docs show: a `scan:` section with one key per line, or on one line in braces.
rafter_read_limits() {
  tr -d '\r' < "$1" | awk '
    function entry(text,   key, value) {
      if (!match(text, /^[ \t]*["\047]?[A-Za-z_]+["\047]?[ \t]*:([ \t]|$)/)) return
      key = substr(text, 1, RLENGTH); value = substr(text, RLENGTH + 1)
      gsub(/[ \t"\047:]/, "", key)
      sub(/[ \t]+#.*$/, "", value); gsub(/^[ \t"\047]+|[ \t"\047]+$/, "", value)
      if (key == "monthlyCap") { key = "monthly_cap"; camel = 1 } else if (key == "requireApproval") { key = "require_approval"; camel = 1 } else camel = 0
      if (key != "cooldown" && key != "monthly_cap" && key != "require_approval") return
      if (!(key in found) || !camel) found[key] = value
    }
    NR == 1 { sub(/^\357\273\277/, "") }
    /^[ \t]*(#|$)/ { next }
    /^["\047]?scan["\047]?[ \t]*:[ \t]*\{/ {
      sub(/^[^{]*\{/, ""); sub(/\}.*$/, "")
      n = split($0, parts, ","); for (i = 1; i <= n; i++) entry(parts[i])
      next
    }
    /^["\047]?scan["\047]?[ \t]*:/ { inside = 1; level = 0; next }
    /^[^ \t]/ { inside = 0 }
    inside {
      match($0, /^[ \t]*/)
      if (!level) level = RLENGTH
      if (RLENGTH == level) entry($0)
    }
    END { for (key in found) print key "=" found[key] }
  '
}

# Says on stdout why the scan must not start, or nothing. $1 is the checkout.
# Uses RAFTER_API_KEY and RAFTER_URL. Notes for the log go to stderr.
rafter_limit_reached() {
  local file="" name settings cooldown cap approval usage used reset
  for name in .rafter.yml .rafter.yaml .rafter/config.yml .rafter/config.yaml; do
    if [ -f "$1/$name" ]; then file="$1/$name"; break; fi
  done
  [ -n "$file" ] || return 0
  settings=$(rafter_read_limits "$file")
  cooldown=$(printf '%s\n' "$settings" | sed -n 's/^cooldown=//p')
  cap=$(printf '%s\n' "$settings" | sed -n 's/^monthly_cap=//p')
  approval=$(printf '%s\n' "$settings" | sed -n 's/^require_approval=//p')

  # Every other YAML spelling of a limit is beyond this reader. Say so, rather than scan as if none were set.
  if printf '%s\n' "$settings" | grep -q '=$' || { [ -z "$settings" ] && grep -Eq "^[^#]*(cooldown|monthly_?[cC]ap)[\"']?[[:space:]]*:|^[^#]*require_?[aA]pproval[\"']?[[:space:]]*:[[:space:]]*[\"']?([Tt]rue|[Yy]es|[Oo]n)" "$file"; }; then
    echo "::warning::${file##*/} names a scan limit in a form this action does not read, so the limit does not count here. Write one key per line under 'scan:'." >&2
  fi

  case "$approval" in
    [Tt]rue|TRUE|[Yy]es|YES|[Oo]n|ON)
      echo "scan.require_approval is on in ${file##*/}: every remote scan needs a person's yes."
      return 0 ;;
  esac
  case "$cooldown" in
    ''|[Oo]ff|OFF|[Ff]alse|FALSE|[Nn]o|NO) ;;
    *) echo "::notice::scan.cooldown is not checked here: a CI runner keeps no record of earlier scans. Use the workflow's 'on:' triggers to scan less often." >&2 ;;
  esac
  case "$cap" in
    ''|[Oo]ff|OFF|[Ff]alse|FALSE|[Nn]o|NO) return 0 ;;
    *[!0-9]*) echo "::warning::scan.monthly_cap must be a whole number of scans, or \"off\"; ignoring it." >&2; return 0 ;;
  esac
  if [ "$((10#$cap))" -eq 0 ]; then
    echo "scan.monthly_cap is 0: no remote scan starts without a person's permission."
    return 0
  fi
  usage=$(curl -sS --connect-timeout 10 --max-time 20 -H "x-api-key: ${RAFTER_API_KEY}" "${RAFTER_URL}/api/static/usage" 2>/dev/null || true)
  used=$(printf '%s' "$usage" | jq -r '.quota | [.fast.used, .plus.used] | if all(type == "number" and . >= 0) then add | floor else empty end' 2>/dev/null || true)
  case "$used" in
    ''|*[!0-9]*) echo "::warning::scan.monthly_cap could not be checked: your Rafter account's usage could not be read." >&2; return 0 ;;
  esac
  if [ "$used" -ge "$((10#$cap))" ]; then
    reset=$(printf '%s' "$usage" | jq -r '.quota.quota_reset_date | strings | .[0:10]' 2>/dev/null | tr -cd '0-9-' || true)
    echo "scan.monthly_cap is $((10#$cap)), and your Rafter account used ${used} scans in this billing period.${reset:+ The count starts again ${reset}.}"
  fi
}
