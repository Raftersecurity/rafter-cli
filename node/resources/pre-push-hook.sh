#!/bin/bash
# Rafter Security Pre-Push Hook
# Scans commits being pushed for secrets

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
    local help
    help=$(COLUMNS=200 "$@" secrets --help 2>/dev/null < /dev/null)
    case $? in 0) ;; 12[89]|1[3-9][0-9]|2[0-9][0-9]) return 2 ;; *) return 1 ;; esac
    # The option came with 0.11.3.
    case "$help" in *--range*) ;; *) return 1 ;; esac
    # Without this option a range also holds commits the remote has by another branch.
    CAN_EXCLUDE=
    case "$help" in *--range-exclude*) CAN_EXCLUDE=1 ;; esac
    return 0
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
            echo -e "${RED}❌ $1 blocked: the rafter on PATH could not start or is too old, so nothing was scanned${NC}"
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

BYPASS="   To bypass (NOT recommended): git push --no-verify"
FOUND_SECRETS=0
UNFINISHED=0

# What the remote has, as far as earlier fetches know. A push to a URL has no
# remote of its own: then the remotes with that URL count, and with none the whole
# history is scanned.
KNOWN=()
while read -r name; do
    if [ "$name" = "$1" ] || [ "$(git remote get-url "$name" 2>/dev/null)" = "$2" ]; then
        KNOWN+=("--remotes=$name")
    fi
done < <(git remote)

# Set RANGE to what a ref sends: from the last commit the remote has to the
# pushed one, whatever is checked out. An annotated tag is sent with its message,
# so the range ends at the tag itself. Empty when there is nothing new. A branch
# with its own root commit starts at the empty tree, so that commit counts too.
# Set EXCLUDE to what the remote has, so that a merge of its commits into the
# pushed ones does not scan them again.
find_range() {
    local tip old commits first known
    RANGE=
    tip=$(git rev-parse -q --verify "$1^{commit}") || return 1
    # Unknown when someone else moved the remote branch: then only what earlier
    # fetches show the remote to have is left out.
    old=$(git rev-parse -q --verify "$2^{commit}" 2>/dev/null) || old=
    EXCLUDE=()
    if [ -n "$CAN_EXCLUDE" ]; then
        # Always one, matching nothing: it tells rafter that the hook says what
        # the remote has, so that no other remote's default branch is left out.
        EXCLUDE+=(--range-exclude refs/rafter/hook)
        for known in ${KNOWN[@]+"${KNOWN[@]}"}; do
            EXCLUDE+=(--range-exclude "refs/remotes/${known#--remotes=}")
        done
        [ -z "$old" ] || EXCLUDE+=(--range-exclude "$old")
    fi
    commits=$(git rev-list --topo-order --reverse "$tip" --not ${old:+"$old"} ${KNOWN[@]+"${KNOWN[@]}"}) || return 1
    if [ -z "$commits" ]; then
        # A new tag on a commit the remote has.
        [ "$(git cat-file -t "$1")" != tag ] || RANGE="$tip..$1"
        return 0
    fi
    first=${commits%%$'\n'*}
    old=$(git rev-parse -q --verify "$first^" 2>/dev/null) || old=$(git hash-object -t tree --stdin < /dev/null) || return 1
    RANGE="$old..$1"
}

# One line per pushed ref: <local ref> <local sha> <remote ref> <remote sha>.
# An all-zero local sha deletes the remote ref and sends nothing.
REFS=()
while read -r local_ref local_sha remote_ref remote_sha; do
    [ -n "${local_sha//0/}" ] && REFS+=("$local_ref $local_sha $remote_ref $remote_sha")
done

if [ ${#REFS[@]} -eq 0 ]; then
    exit 0
fi

need_rafter push " --push"

for ref in "${REFS[@]}"; do
    read -r local_ref local_sha remote_ref remote_sha <<< "$ref"

    if ! find_range "$local_sha" "$remote_sha"; then
        echo -e "${RED}git could not list the commits of $local_ref${NC}"
        UNFINISHED=128
        continue
    fi
    if [ -z "$RANGE" ]; then
        # The remote has every commit of this ref already.
        continue
    fi

    echo "🔍 Rafter: Scanning commits being pushed ($local_ref)..."

    run_scan --range "$RANGE" ${EXCLUDE[@]+"${EXCLUDE[@]}"}
    EXIT_CODE=$?

    if [ $EXIT_CODE -eq 1 ]; then
        FOUND_SECRETS=1
    elif [ $EXIT_CODE -ne 0 ]; then
        UNFINISHED=$EXIT_CODE
    fi
done

if [ $FOUND_SECRETS -ne 0 ]; then
    echo -e "${RED}❌ Push blocked: Secrets detected in commits being pushed${NC}"
    echo ""
    echo "   Run: rafter secrets --range <remote-sha>..<your-branch>"
    echo "   To see details and remediate."
    echo "   A later commit that removes a key does not help: every commit is pushed."
    echo "   Rewrite the commits that carry it, and rotate the key."
    echo ""
    echo "$BYPASS"
    exit 1
fi

if [ $UNFINISHED -ne 0 ]; then
    echo -e "${RED}❌ push blocked: the scan did not finish (exit code $UNFINISHED)${NC}"
    echo "   This does not mean a secret was found. To see why: rafter secrets --range <remote-sha>..<your-branch>"
    echo "$BYPASS"
    exit 1
fi

all_clear
exit 0
