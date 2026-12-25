#!/bin/bash
# Rafter Security Pre-Commit Hook
# Scans staged files for secrets before allowing commits

# Filled in by `rafter agent install-hook`: how to start rafter when PATH has no
# rafter, or one that cannot start (its node or Python is not on PATH either).
RAFTER_RUNTIME=
RAFTER_RUNTIME_2=
RAFTER_ENTRY=

# Colors for output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m' # No Color

# Does this rafter start? 0 yes, 1 no, 2 it was killed while starting.
starts() {
    "$@" --version > /dev/null 2>&1 < /dev/null
    case $? in 0) return 0 ;; 12[89]|1[3-9][0-9]|2[0-9][0-9]) return 2 ;; *) return 1 ;; esac
}

# Only run a stored file that you or root own and that nobody else can change.
# Windows has neither notion in Git Bash.
trusted() {
    case "$OSTYPE" in msys*|cygwin*) return 0 ;; esac
    # A symbolic link must be yours or root's too, not only the file it points to.
    [ -n "$(PATH="$PATH:/usr/bin:/bin" find "$1" -prune \( -user 0 -o -user "$EUID" \) 2>/dev/null)" ] &&
        [ -n "$(PATH="$PATH:/usr/bin:/bin" find -L "$1" -prune \( -user 0 -o -user "$EUID" \) ! -perm -0002 2>/dev/null)" ]
}

# Choose the rafter to run, before anything is scanned: once a scan has started,
# only its own clean result lets git continue. RAFTER_STATE is one of
#   ready      RAFTER holds the command
#   killed     rafter was killed while starting
#   broken     rafter is on PATH but does not start, and no stored one does
#   missing, untrusted, stale     none on PATH, and the stored one is gone, not
#              safe to run, or does not start
find_rafter() {
    local runtime
    RAFTER_STATE=missing
    if command -v rafter > /dev/null 2>&1; then
        starts rafter
        case $? in
            0) RAFTER=(rafter); RAFTER_STATE=ready; return ;;
            2) RAFTER_STATE=killed; return ;;
        esac
        RAFTER_STATE=broken
    fi
    for runtime in "$RAFTER_RUNTIME" "$RAFTER_RUNTIME_2"; do
        [ -n "$runtime" ] && [ -x "$runtime" ] || continue
        [ -z "$RAFTER_ENTRY" ] || [ -f "$RAFTER_ENTRY" ] || continue
        if ! trusted "$runtime" || { [ -n "$RAFTER_ENTRY" ] && ! trusted "$RAFTER_ENTRY"; }; then
            [ $RAFTER_STATE = broken ] || RAFTER_STATE=untrusted
            continue
        fi
        starts "$runtime" ${RAFTER_ENTRY:+"$RAFTER_ENTRY"}
        case $? in
            0) RAFTER=("$runtime" ${RAFTER_ENTRY:+"$RAFTER_ENTRY"}); RAFTER_STATE=ready; return ;;
            2) RAFTER_STATE=killed; return ;;
        esac
        [ $RAFTER_STATE = broken ] || RAFTER_STATE=stale
    done
}

# Without a rafter that runs, say why and stop. $1 is commit or push, $2 the
# option for install-hook.
need_rafter() {
    local why
    find_rafter
    case $RAFTER_STATE in
        ready) return ;;
        killed)
            echo -e "${RED}❌ $1 blocked: the scan did not finish, rafter was killed while starting${NC}"
            echo "   This does not mean a secret was found. Try again."
            echo "$BYPASS"
            exit 1
            ;;
        broken)
            echo -e "${RED}❌ $1 blocked: the rafter on PATH could not start, so nothing was scanned${NC}"
            echo "   This does not mean a secret was found. Its node or Python is probably not on PATH here."
            echo "   Fix: run 'rafter agent install-hook$2' again from a terminal where rafter works."
            echo "$BYPASS"
            exit 1
            ;;
        untrusted) why="the stored rafter was not run, because others can change it or it is not yours" ;;
        stale) why="the stored rafter could not start" ;;
        *) why="rafter was not found" ;;
    esac
    echo -e "${YELLOW}⚠️  Warning: $why, so this $1 was NOT scanned for secrets${NC}"
    echo "   Install: npm install -g @rafter-security/cli"
    echo "   Then, in this repository: rafter agent install-hook$2"
    exit 0
}

# Run a scan, pass its messages on, and add up what exclusions hid, so the last
# line is not a plain all-clear when something was hidden.
HIDDEN=0
run_scan() {
    local messages code line hidden='\(([0-9]+) finding\(s\) hidden by'
    { messages=$("${RAFTER[@]}" secrets "$@" --quiet 2>&1 >&3 < /dev/null); code=$?; } 3>&1
    [ -z "$messages" ] || echo "$messages" >&2
    while IFS= read -r line; do
        [[ $line =~ $hidden ]] && HIDDEN=$((HIDDEN + BASH_REMATCH[1]))
    done <<< "$messages"
    return $code
}

all_clear() {
    if [ $HIDDEN -gt 0 ]; then
        echo -e "${GREEN}✓ No secrets detected${NC} ($HIDDEN hidden by exclusions)"
    else
        echo -e "${GREEN}✓ No secrets detected${NC}"
    fi
}

BYPASS="   To bypass (NOT recommended): git commit --no-verify"

# Get list of staged files
if ! STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACMRT); then
    echo -e "${RED}❌ commit blocked: git could not list the staged files, so nothing was scanned${NC}"
    echo "$BYPASS"
    exit 1
fi

if [ -z "$STAGED_FILES" ]; then
    # No files staged
    exit 0
fi

need_rafter commit ""

echo "🔍 Rafter: Scanning staged files for secrets..."

run_scan --staged
EXIT_CODE=$?

if [ $EXIT_CODE -gt 1 ]; then
    echo -e "${RED}❌ commit blocked: the scan did not finish (exit code $EXIT_CODE)${NC}"
    echo "   This does not mean a secret was found. To see why: rafter secrets --staged"
fi
if [ $EXIT_CODE -ne 0 ]; then
    echo "$BYPASS"
    exit 1
fi

all_clear
exit 0
