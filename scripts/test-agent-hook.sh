#!/bin/bash
# Ask an installed rafter's PreToolUse hook about commits and about a command too
# long to check, and time the answers. On Windows this runs the second process
# that keeps the Python CLI's time limit.
# Runs on Linux, macOS and Windows (Git Bash).
#
# usage: test-agent-hook.sh <command that starts rafter...>
set -uo pipefail

WORK=$(mktemp -d)
HOME="$WORK/home dir"; mkdir "$HOME"; export HOME
case "$(uname -s)" in MINGW*|MSYS*) USERPROFILE=$(cygpath -w "$HOME"); export USERPROFILE ;; esac
export GIT_CONFIG_NOSYSTEM=1 RAFTER_DISABLE_AUTO_UPDATE=1
unset CLAUDE_PROJECT_DIR RAFTER_HOOK_SCAN_BUDGET_MS
FAILED=0
KEY="AKIA$(printf 'Z7Q2M4X9')$(printf 'K3L8WPRT')"

check() { # name, text the answer must hold ("" for no objection), file with the hook input
  local name=$1 want=$2 input=$3 out code start ms; shift 3
  start=$(date +%s%N)
  out=$(timeout 60 "$@" hook pretool < "$input" 2>&1); code=$?
  ms=$(( ($(date +%s%N) - start) / 1000000 ))
  # Cursor and Gemini stop the hook after 5 seconds, and then the command runs.
  if [ $code -ne 0 ] || [ $ms -ge 5000 ] ||
     { [ -z "$want" ] && [ "$out" != "{}" ]; } ||
     { [ -n "$want" ] && ! { printf '%s' "$out" | grep -q '"deny"' && printf '%s' "$out" | grep -qF "$want"; }; }; then
    echo "FAIL: $name (exit $code, $ms ms)"; printf '%s\n' "$out" | cut -c1-600 | sed 's/^/    /'; FAILED=1
  else
    echo "ok: $name ($ms ms)"
  fi
}
ask() { printf '{"tool_name":"Bash","tool_input":{"command":"%s"}}' "$1" > "$WORK/input"; }

git init -q "$WORK/a repo"; cd "$WORK/a repo" || exit 1
git config user.email ci@test.local; git config user.name CI
echo base > base.txt; git add .; git commit -qm base

ask 'echo hello'; check "a harmless command" "" "$WORK/input" "$@"
ask 'echo a |& cat'; check "an operator that is rarely used" "" "$WORK/input" "$@"
echo hello > new.txt
ask 'git add -A && git commit -m x'; check "commit a clean file" "" "$WORK/input" "$@"
echo "aws_key = $KEY" > new.txt
check "commit a key" "AWS Access Key" "$WORK/input" "$@"
ask 'echo Á; git add -A && git commit -m x'; check "commit a key, after a letter that is not ASCII" "AWS Access Key" "$WORK/input" "$@"
{ printf '\357\273\277'; cat "$WORK/input"; } > "$WORK/bom"; check "commit a key, input with a byte order mark" "AWS Access Key" "$WORK/bom" "$@"
ask 'f=new.txt; git add $f; git commit -m x'; check "commit a key, named by a variable" "To pass: " "$WORK/input" "$@"
{ printf '{"tool_name":"Bash","tool_input":{"command":"echo '; awk 'BEGIN { for (i = 0; i < 400000; i++) printf "a'\''b\\\" $x; git " }'; printf '"}}'; } > "$WORK/long"
check "a command too long to check" "not fully checked" "$WORK/long" "$@"

cd / && rm -rf "$WORK"
[ $FAILED = 0 ] && echo "AGENT HOOK OK"
exit $FAILED
