#!/bin/bash
# Commit and push through the git hooks an installed rafter writes, with a PATH
# that has no rafter, Node or Python: how git runs hooks from an editor or a GUI.
# Runs on Linux, macOS and Windows (Git Bash).
#
# usage: test-git-hooks.sh <command that starts rafter...>
set -uo pipefail

WORK=$(mktemp -d)
HOME="$WORK/home dir"; mkdir "$HOME"; export HOME
export GIT_CONFIG_NOSYSTEM=1
case "$(uname -s)" in
  MINGW*|MSYS*)
    USERPROFILE=$(cygpath -w "$HOME"); export USERPROFILE
    SHORT="$(dirname "$(command -v git)"):/usr/bin"
    ;;
  *)
    SHORT="$WORK/short"; mkdir "$SHORT"
    for tool in git bash sh env cat head sleep; do ln -s "$(command -v $tool)" "$SHORT/$tool"; done
    ;;
esac
for tool in rafter node python python3; do
  if PATH="$SHORT" command -v $tool >/dev/null; then echo "FAIL: $tool is on the short PATH, so this proves nothing"; exit 1; fi
done

FAILED=0
KEY="AKIA$(printf 'Z7Q2M4X9')$(printf 'K3L8WPRT')"
# A rafter that is on PATH but cannot start, as when its node is not on PATH.
mkdir "$WORK/broken"; printf '#!/usr/bin/env no-such-runtime\n' > "$WORK/broken/rafter"; chmod +x "$WORK/broken/rafter"

check() { # name, wanted exit (0 or 1), PATH, git arguments
  local name=$1 want=$2 path=$3 out code; shift 3
  out=$(PATH="$path" git "$@" 2>&1 </dev/null); code=$?
  [ $code -ne 0 ] && code=1
  # Blocking for another reason than the key, or passing unscanned, is a failure:
  # a blocked key must be named.
  if [ $code -ne "$want" ] || printf '%s' "$out" | grep -qE 'could not start|NOT scanned|did not finish|could not list|cannot run' ||
     { [ "$want" = 0 ] && ! printf '%s' "$out" | grep -q 'No secrets detected'; } ||
     { [ "$want" = 1 ] && ! printf '%s' "$out" | grep -q 'AWS Access Key'; }; then
    echo "FAIL: $name (exit $code, want $want)"; printf '%s\n' "$out" | sed 's/^/    /'; FAILED=1
  else
    echo "ok: $name"
  fi
}

git init -q --bare "$WORK/origin.git"
git init -q "$WORK/a repo"; cd "$WORK/a repo" || exit 1
git config user.email ci@test.local; git config user.name CI
git remote add origin "$WORK/origin.git"
echo base > base.txt; git add .; git commit -qm base; git push -q origin HEAD:refs/heads/main

"$@" agent install-hook || { echo "FAIL: install-hook"; exit 1; }
grep -E '^RAFTER_(RUNTIME|ENTRY)=' .git/hooks/pre-commit

n=0
for where in short broken; do
  path=$SHORT; [ $where = broken ] && path="$WORK/broken:$SHORT"
  n=$((n + 1))
  echo "aws_key = $KEY" > "key$n.txt"; git add .
  check "commit a key, $where PATH" 1 "$path" commit -qm key
  git rm -qf --cached "key$n.txt"; rm "key$n.txt"
  echo "hello $n" > "clean$n.txt"; git add .
  check "commit a clean file, $where PATH" 0 "$path" commit -m clean
done

"$@" agent install-hook --push || { echo "FAIL: install-hook --push"; exit 1; }
check "push a clean commit" 0 "$SHORT" push origin HEAD:refs/heads/main
echo "aws_key = $KEY" > pushed.txt; git add .; git commit -qm key --no-verify
check "push a key" 1 "$SHORT" push origin HEAD:refs/heads/main

# What is pushed counts, not what is checked out.
git branch holds-a-key; git reset -q --hard HEAD~1; echo more > more.txt; git add .; git commit -qm more --no-verify
check "push a branch that is not checked out" 1 "$SHORT" push origin holds-a-key
check "push only the clean branch" 0 "$SHORT" push origin HEAD:refs/heads/clean
git checkout -q --orphan own-root; echo "aws_key = $KEY" > root.txt; git add .; git commit -qm root --no-verify
check "push a key in a new branch's root commit" 1 "$SHORT" push origin own-root

cd / && rm -rf "$WORK"
[ $FAILED = 0 ] && echo "GIT HOOKS OK"
exit $FAILED
