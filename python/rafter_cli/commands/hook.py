"""Hook handlers for agent platform integration."""
from __future__ import annotations

import contextlib
import json
import re
import math
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

import typer

from ..utils.time_budget import OutOfTime, TimeBudget, TimeUp, at_most, can_interrupt
from ..core.audit_logger import AuditLogger
from ..core.risk_rules import SCAN_LIMIT_RULE, modifies_rafter_security_config
from ..core.command_interceptor import CommandInterceptor
from ..core.usage_counters import count_hook
from ..scanners.regex_scanner import RegexScanner

# allow_extra_args / ignore_unknown_options: tolerate extra flags/args the host
# harness appends to the hook command (e.g. Claude Code adds `--hook-json <data>`).
# Hook input comes from stdin, so anything else is unused — discard, don't error.
hook_app = typer.Typer(
    name="hook",
    help="Hook handlers for agent platform integration",
    no_args_is_help=True,
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)

_RISK_LABELS = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW",
}

_RISK_DESCRIPTIONS = {
    "critical": "irreversible system damage",
    "high": "significant system changes",
    "medium": "moderate risk operation",
    "low": "minimal risk",
}


def _format_blocked_message(command: str, evaluation) -> str:
    cmd_display = command[:60] + "..." if len(command) > 60 else command
    # rf-vnxs: say what actually happened. "irreversible system damage" is the
    # wrong sentence for a config write, and a wrong reason teaches the agent to
    # go looking for a way around a rule it was never told the shape of.
    if modifies_rafter_security_config(command):
        return (
            f"\u2717 Rafter blocked: {cmd_display}\n"
            f"  Rule: rafter security configuration is protected (rf-vnxs)\n"
            f"  Risk: CRITICAL\u2014this command reconfigures or removes rafter's own\n"
            f"        guardrail. The gate cannot approve its own disarming. A person\n"
            f"        must make this change outside an agent session."
        )
    rule = evaluation.matched_pattern or evaluation.reason or "policy violation"
    label = _RISK_LABELS.get(evaluation.risk_level, evaluation.risk_level.upper())
    desc = _RISK_DESCRIPTIONS.get(evaluation.risk_level, "")
    return f"\u2717 Rafter blocked: {cmd_display}\n  Rule: {rule}\n  Risk: {label}\u2014{desc}"


def _format_approval_message(command: str, evaluation) -> str:
    cmd_display = command[:60] + "..." if len(command) > 60 else command
    rule = evaluation.matched_pattern or evaluation.reason or "policy match"
    label = _RISK_LABELS.get(evaluation.risk_level, evaluation.risk_level.upper())
    desc = _RISK_DESCRIPTIONS.get(evaluation.risk_level, "")
    return (
        f"\u26a0 Rafter: approval required\n"
        f"  Command: {cmd_display}\n"
        f"  Rule: {rule}\n"
        f"  Risk: {label}\u2014{desc}\n"
        f"\n"
        # The command is echoed into a suggested shell invocation, so it must
        # be quoted as data, not interpolated raw into a double-quoted string
        # \u2014 that lets a command containing `"`, `$`, or a backtick break out
        # of the quoting or get shell-expanded when pasted (issue #231 item 5).
        f"To approve: a person must run `rafter agent exec {shlex.quote(command)}` at an\n"
        f"            interactive terminal and confirm. There is no flag that\n"
        f"            skips the prompt."
    )


_STDIN_TIMEOUT_S = 5

def _stdin_timeout_s() -> float:
    # Bound the stdin read so a hung/never-closing stdin can't wedge the hook.
    # Overridable via env (milliseconds, parity with the Node hook) as an
    # operator safety valve / for tests.
    raw = os.environ.get("RAFTER_HOOK_STDIN_TIMEOUT_MS")
    if raw:
        try:
            ms = float(raw)
            # Require finite and positive (parity with the Node `Number.isFinite`
            # check). `inf`/`nan` must NOT pass — `join(timeout=inf)` would
            # reintroduce the exact unbounded hang this bound exists to prevent.
            if math.isfinite(ms) and ms > 0:
                return ms / 1000.0
        except ValueError:
            pass
    return _STDIN_TIMEOUT_S

def _read_stdin() -> str:
    import threading
    result: list[str] = [""]
    def _reader() -> None:
        try:
            # Agents send UTF-8, whatever the locale says: on Windows text mode reads
            # cp1252, and an input it cannot read must not end as an empty one.
            raw = getattr(sys.stdin, "buffer", None)
            # -sig: some Windows tools start UTF-8 with a byte order mark, which JSON refuses.
            result[0] = sys.stdin.read() if raw is None else raw.read().decode("utf-8-sig", "replace")
        except Exception:
            pass
    # daemon=True: if stdin never closes, the abandoned reader thread does not
    # block interpreter exit, so the process exits after the join timeout.
    t = threading.Thread(target=_reader, daemon=True)
    t.start()
    t.join(timeout=_stdin_timeout_s())
    return result[0]


def _write_pretool_decision(decision: dict, fmt: str = "claude") -> None:
    """Write a PreToolUse hook decision in the platform's expected format.

    The hook never approves: an internal "allow" means "rafter has no
    objection", and is written as the platform's no-decision form so the
    platform's own permission settings still apply. Approving would skip those
    settings (a Claude Code PreToolUse "allow" skips the permission prompt),
    making an agent more permissive with rafter installed than without it.
    Cursor is the one exception; see below.
    """
    is_deny = decision.get("decision") == "deny"
    reason = decision.get("reason", "")

    if fmt == "cursor":
        # Cursor has no neutral answer: its permission hooks block on an empty
        # or schema-invalid response, so "allow" is the only way to let a call
        # proceed. "ask" would force a prompt on every call, overriding the
        # user's own allowlist in the other direction.
        out: dict = {"permission": "deny" if is_deny else "allow"}
        if is_deny and reason:
            out["agentMessage"] = reason
            out["userMessage"] = reason
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    elif fmt == "gemini":
        if is_deny:
            sys.stdout.write(json.dumps({"decision": "deny", "reason": reason}) + "\n")
        else:
            sys.stdout.write("{}\n")
        sys.stdout.flush()
    elif fmt == "windsurf":
        if is_deny:
            sys.stderr.write(reason + "\n")
            sys.stderr.flush()
            sys.exit(2)
        # No decision: exit 0 (no output needed)
    else:
        # Claude Code / Codex / Continue.dev: hookSpecificOutput envelope for a
        # deny; `{}` (no permissionDecision) leaves the call to the normal flow.
        if not is_deny:
            sys.stdout.write("{}\n")
            sys.stdout.flush()
            return
        output = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask" if decision.get("ask") else "deny",
                "permissionDecisionReason": reason,
            },
        }
        sys.stdout.write(json.dumps(output) + "\n")
        sys.stdout.flush()


# Deeper than any real tool response; bounds work on a hostile payload.
_MAX_REDACT_DEPTH = 32


def _redact_deep(value, scanner, counter: list, depth: int):
    """Copy of `value` with every secret in every string redacted, keys and shape
    unchanged. Claude Code ignores an updatedToolOutput that does not match the
    tool's own output schema and shows the original instead, so the redacted
    response keeps the structure it came in with: Bash returns {stdout, stderr,
    ...}, Read nests the text under file.content, MCP tools return content
    arrays (sable-qp1g)."""
    if isinstance(value, str):
        if not value or not scanner.has_secrets(value):
            return value
        counter[0] += len(scanner.scan_text(value))
        return scanner.redact(value)
    if depth >= _MAX_REDACT_DEPTH:
        return value
    if isinstance(value, list):
        return [_redact_deep(v, scanner, counter, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: _redact_deep(v, scanner, counter, depth + 1) for k, v in value.items()}
    return value


def _write_posttool_output(output: dict, fmt: str = "claude") -> None:
    """Write a PostToolUse hook output in the platform's expected format."""
    is_modify = output.get("action") == "modify" and "tool_response" in output

    if fmt == "cursor":
        if is_modify:
            sys.stdout.write(json.dumps({"agentMessage": "Rafter redacted secrets from tool output"}) + "\n")
            sys.stdout.flush()
    elif fmt == "gemini":
        if is_modify:
            sys.stdout.write(json.dumps({"systemMessage": "Rafter redacted secrets from tool output"}) + "\n")
        else:
            sys.stdout.write("{}\n")
        sys.stdout.flush()
    elif fmt == "windsurf":
        if is_modify:
            sys.stderr.write("Rafter: secrets redacted from tool output\n")
            sys.stderr.flush()
    else:
        # Claude Code / Codex / Continue.dev
        hook_output: dict = {
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
            },
        }
        if is_modify:
            # Claude Code reads updatedToolOutput, for built-in and MCP tools
            # alike; modifiedToolResult was never a field it read (sable-qp1g).
            # Kept for the other platforms that share this envelope.
            hso = hook_output["hookSpecificOutput"]
            hso["updatedToolOutput"] = output["tool_response"]
            hso["modifiedToolResult"] = output["tool_response"]
            hso["additionalContext"] = (
                "Rafter redacted secrets from this tool output before you saw it. Do not try to recover them."
            )
        sys.stdout.write(json.dumps(hook_output) + "\n")
        sys.stdout.flush()


def _normalize_pretool_input(raw: dict, fmt: str) -> tuple[str, dict]:
    """Normalize platform-specific stdin into (tool_name, tool_input)."""
    if fmt == "cursor":
        event = raw.get("hook_event_name", "")
        if event == "beforeShellExecution":
            return "Bash", {"command": raw.get("command", "")}
        elif event == "beforeReadFile":
            return "Read", raw.get("tool_input", {})
        elif event == "afterFileEdit":
            return "Write", raw.get("tool_input", {})
        return raw.get("tool_name", "unknown"), raw.get("tool_input", {})

    if fmt == "windsurf":
        action = raw.get("agent_action_name", "")
        tool_info = raw.get("tool_info", {})
        if "run_command" in action:
            return "Bash", {"command": tool_info.get("command_line", "")}
        elif "write_code" in action:
            return "Write", tool_info
        elif "read_code" in action:
            return "Read", tool_info
        return tool_info.get("mcp_tool_name", "unknown"), tool_info

    # Claude, Codex, Continue, Gemini
    return raw.get("tool_name", ""), raw.get("tool_input") or {}


def _normalize_posttool_input(raw: dict, fmt: str) -> tuple[str, dict | None]:
    """Normalize platform-specific PostToolUse stdin into (tool_name, tool_response)."""
    if fmt == "windsurf":
        tool_info = raw.get("tool_info", {})
        action = raw.get("agent_action_name", "")
        name = "Bash" if "run_command" in action else (tool_info.get("mcp_tool_name", "unknown"))
        return name, {"output": tool_info.get("stdout", ""), "error": tool_info.get("stderr", "")}

    if fmt == "cursor":
        event = raw.get("hook_event_name", "")
        name = "Bash" if event == "afterShellExecution" else raw.get("tool_name", "unknown")
        resp = raw.get("tool_response") or {}
        return name, {"output": raw.get("output", resp.get("output", "")),
                       "content": raw.get("content", resp.get("content", "")),
                       "error": raw.get("error", resp.get("error", ""))}

    # Claude, Codex, Continue, Gemini
    return raw.get("tool_name", "unknown"), raw.get("tool_response")


def _load_scan_config(cwd: str | None = None):
    """Load the policy-merged scan config + suppression list the same way
    scan.py does, so hook decisions match ``rafter secrets`` (sable-55u).
    Policy discovery and ``.rafterignore`` key off the process cwd, so the
    load runs in ``cwd``.

    Returns ``(scan_cfg, suppressions, custom_patterns)``. The hook is
    patterns-only by design (no betterleaks subprocess — it runs on every
    tool call and must stay fast), so betterleaks version skew can never
    affect it; it still honors custom patterns, ``exclude_paths``, and
    ``ignore`` from ``.rafter.yml``.
    """
    from ..core.config_manager import ConfigManager
    from ..core.custom_patterns import load_suppressions, policy_ignore_to_suppressions

    with contextlib.chdir(cwd or os.getcwd()):
        cfg = ConfigManager().load_with_policy()
        scan_cfg = cfg.agent.scan
        custom_patterns = (
            [{"name": p.name, "regex": p.regex, "severity": p.severity} for p in scan_cfg.custom_patterns]
            if scan_cfg and scan_cfg.custom_patterns else None
        )
        # Policy ignore rules first so an explicit reason wins over a bare
        # .rafterignore line covering the same finding.
        suppressions = policy_ignore_to_suppressions(scan_cfg.ignore if scan_cfg else None) + load_suppressions()
    return scan_cfg, suppressions, custom_patterns


# Cap on individual findings listed in a deny reason before truncating.
_MAX_REASON_FINDINGS = 10

# Left for starting Python and loading this program, before the hook can count.
_STARTUP_S = 0.5
_scan_budget = TimeBudget()


def _scan_budget_ms() -> float:
    """Time for the git scans, counted from process start. The hooks we install
    for Cursor and Gemini are stopped after 5 seconds, and a stopped hook lets the
    command through, so an answer has to be out before that.
    RAFTER_HOOK_SCAN_BUDGET_MS overrides it, for tests and slow machines."""
    try:
        ms = float(os.environ.get("RAFTER_HOOK_SCAN_BUDGET_MS", ""))
    except ValueError:
        return 4000
    return ms if math.isfinite(ms) and ms > 0 else 4000


# A `git` call wherever the shell can start one: at the start, after a separator,
# behind a wrapper such as sudo, or as the script of `bash -c "..."`. Group 1 is
# git's own options; append the subcommand.
_GIT_CALL = (
    r"""(?:^|[\n;&|({!`][^\S\n]*|\s-\w*c\s+["'][^\S\n]*|"""
    r"\b(?:sudo|doas|env|command|time|exec|nohup|nice|timeout|do|then|else|elif|if|while|until)\s+(?:-\S+\s+|\d+\s+)*)(?:\w+=\S*[^\S\n]+)*(?:[\w.-]*/)*git((?:\s+(?:-[Cc]\s+\S+|--(?:git-dir|work-tree|namespace|exec-path|config-env)(?:=\S+|\s+\S+)|--[\w-]+|-[a-zA-Z]))*)\s+"
)

# What each git scan reads, for its deny reasons.
# For a command the hook cannot fully read, so it scans more than the command may need.
_HOW_TO_PASS = "\nTo pass: stage and commit in one plain command of its own, such as git add <files> && git commit -m <message>."

_GIT_SCAN_KINDS = {
    "staged": {"are": "is", "subject": "staged diff", "files": "staged file(s)", "verb": "commit", "cli": "rafter secrets --staged"},
    "to_stage": {"are": "are", "subject": "files this command commits", "files": "file(s) this command would commit", "verb": "commit", "cli": "git add <files> && rafter secrets --staged"},
    "unpushed": {"are": "are", "subject": "unpushed commits", "files": "file(s) of commits not yet pushed", "verb": "push", "cli": "rafter secrets --history"},
}


def _printable(path: str) -> str:
    """A path with bytes that are not UTF-8 as U+FFFD, as Node reads them. They
    arrive as lone surrogates, which are not valid in the JSON the hook writes."""
    return path.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _format_staged_secret_reason(result: dict) -> str:
    """Render a deny reason that names each offending file + pattern (+ line
    when known) instead of a bare count, so the agent knows what to fix
    without a second ``rafter secrets`` run. Truncates long lists.
    """
    repo_root = result.get("repo_root") or os.getcwd()
    lines: list[str] = []
    shown = 0
    for r in result["findings"]:
        try:
            rel = os.path.relpath(r.file, repo_root)
        except ValueError:
            rel = os.path.basename(r.file)
        rel = _printable(rel)
        for m in r.matches:
            if shown >= _MAX_REASON_FINDINGS:
                lines.append(f"  …and {result['count'] - shown} more")
                break
            loc = f":{m.line}" if m.line else ""
            lines.append(f"  {rel}{loc} — {m.pattern.name}")
            shown += 1
        else:
            continue
        break
    what = _GIT_SCAN_KINDS[result.get("kind", "staged")]
    # --history reads no messages.
    cli = ("rafter secrets --range <remote>/<branch>..HEAD"
           if any(r.file.endswith(" message") for r in result["findings"]) else what["cli"])
    return "\n".join([
        f"{result['count']} secret(s) detected in {result['files']} {what['files']}:",
        *lines,
        "Hook scan is pattern-only (betterleaks version is irrelevant). "
        f"Run '{cli}' for full detail, or add an exclude_paths/ignore "
        "rule to .rafter.yml if this is a false positive.",
    ])


def _scan_staged_files(cwd: str | None = None, git_opts: list[str] | None = None) -> dict:
    """Scan git staged files, routed through the SAME config-aware pipeline
    as ``rafter secrets --staged`` (sable-55u). Previously the hook ran
    RegexScanner directly on the raw staged list with no config, so it
    phantom-blocked commits on findings the CLI would suppress. ``git_opts``
    are the ``--git-dir``/``--work-tree`` options the command gave git.
    """
    from ..utils.git_diff import DIFF_PREFIXES

    opts = git_opts or []
    return _scan_git_patch(
        "staged", ["git", *opts, "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", *DIFF_PREFIXES, "--cached", "--diff-filter=ACMRT"], cwd or os.getcwd(), opts,
    )


def _scan_unpushed_commits(revisions: list[str], cwd: str | None = None, git_opts: list[str] | None = None) -> dict:
    """Scan every line added by a commit no remote has yet among ``revisions``:
    what ``git push`` sends. Staged files are not pushed, so the staged scan
    alone let a secret committed earlier go out (sable-5nv3). Candidates that
    do not name a commit (a remote name, an option's value) are dropped.
    """
    cwd = cwd or os.getcwd()
    opts = git_opts or []
    # Not a revision: it sends the annotated tags of the commits being pushed.
    follow_tags = "--follow-tags" in revisions
    revs = [r for r in revisions if r != "--follow-tags" and (r.startswith("--") or _resolves_to_commit(r, cwd, opts))]
    if not revs:
        return {"kind": "unpushed", "secrets_found": False, "count": 0, "files": 0, "findings": [], "repo_root": cwd}
    from ..scanners.git_history_scan import LOG_CONFIG, LOG_PATCH

    sent = [*revs, "--not", "--remotes"]

    def messages() -> list:
        from ..scanners.git_range_scan import commit_message_lines, message_args, tag_message_lines
        from ..utils.git_diff import decode_patch

        log = _scan_budget.run(["git", *opts, *message_args(sent)], capture_output=True, cwd=cwd, check=True)
        commits = commit_message_lines(decode_patch(log.stdout, "replace"))[1]
        named = [line for rev in revs if not rev.startswith("--")
                 for line in tag_message_lines(cwd, rev, opts, _scan_budget)]
        sent_tags = (_all_tag_lines(cwd, opts) if "--tags" in revs
                     else _all_tag_lines(cwd, opts, {line.commit for line in commits}) if follow_tags else [])
        seen = {line.file for line in named}
        return [*commits, *named, *(line for line in sent_tags if line.file not in seen)]

    return _scan_git_patch(
        "unpushed", ["git", *opts, "--no-replace-objects", *LOG_CONFIG, *LOG_PATCH, *sent], cwd, opts, messages)


def _all_tag_lines(cwd: str, git_opts: list[str], targets: set | None = None) -> list:
    """The messages of the annotated tags, or of those on one of ``targets``, in one git call."""
    from ..utils.git_diff import AddedDiffLine, decode_patch

    out = _scan_budget.run(
        ["git", *git_opts, "--no-replace-objects", "for-each-ref",
         "--format=%(objecttype)%00%(refname:lstrip=2)%00%(*objectname)%00%(contents)%00", "refs/tags"],
        capture_output=True, cwd=cwd, check=True,
    )
    fields = decode_patch(out.stdout, "replace").split("\0")
    lines: list = []
    for i in range(0, len(fields) - 3, 4):
        kind, name, target, message = fields[i].strip(), fields[i + 1], fields[i + 2], fields[i + 3]
        if kind != "tag" or (targets is not None and target not in targets):
            continue
        lines += [AddedDiffLine(file=f"tag {name} message", line=n + 1, text=t) for n, t in enumerate(message.split("\n"))]
    return lines


def _resolves_to_commit(rev: str, cwd: str, git_opts: list[str]) -> bool:
    try:
        r = subprocess.run(
            ["git", *git_opts, "rev-parse", "--verify", "-q", "--end-of-options", f"{rev}^{{commit}}"],
            capture_output=True, cwd=cwd,
        )
    except OSError:
        return False
    return r.returncode == 0


def _git_targets(command: str, cwd: str) -> list[dict]:
    """Each repo ``command`` commits or pushes in, starting from ``cwd``, as
    ``{"dir", "git_opts", "pushed"}``. ``dir`` is where git starts: the
    shell's directory at that point, then each ``-C``. ``git_opts`` are the
    ``--git-dir``/``--work-tree`` options given. ``pushed`` is what a push there
    could send: HEAD, every source a refspec names (``feat``, ``+feat``,
    ``feat:main``), all branches for ``--all``/``--mirror`` and all tags for
    ``--tags``; empty when the command only commits there. Leaning wide only
    costs a scan of commits that are not on a remote.

    A scan of the hook's own directory missed ``git -C ../other push`` and
    ``cd ../other && git push`` (sable-7xal). A directory the hook cannot work
    out (``cd "$DIR"``) leaves the scan in ``cwd``. Twin of gitTargets in
    node/src/commands/hook/pretool.ts.
    """
    targets: dict[tuple, dict] = {}
    for m in _GIT_COMMIT_OR_PUSH.finditer(command):
        shell_dir = _shell_dir_at(command[:m.start()], cwd)
        where = _git_option_dir(m.group(1), shell_dir if shell_dir is not None else cwd) or (cwd, [])
        t = targets.setdefault((where[0], tuple(where[1])), {"dir": where[0], "git_opts": where[1], "pushed": {}})
        if not m.group(0).endswith("push"):
            continue
        t["pushed"]["HEAD"] = None
        args = re.split(r"[\n;&|)`]", command[m.end():], maxsplit=1)[0]
        for tok in args.split():
            if tok in ("--all", "--mirror"):
                t["pushed"]["--branches"] = None
            elif tok in ("--tags", "--follow-tags"):
                t["pushed"][tok] = None
            elif not tok.startswith("-"):
                src = tok.lstrip("+").split(":")[0]
                if src:
                    t["pushed"][src] = None
    return [{**t, "pushed": list(t["pushed"])} for t in targets.values()]


_SHELL_CD = re.compile(r"^\s*(cd|pushd|popd)(?:\s+(?:-[LPe@]+\s+)*([^\s<>]+))?")


def _shell_dir_at(prefix: str, cwd: str) -> str | None:
    """The shell's directory at the end of ``prefix``, following ``cd`` and
    ``pushd`` and dropping a subshell's when it closes. None when a step cannot
    be resolved statically.
    """
    dirs: list[str | None] = [cwd]
    for part in re.split(r"([;&|\n()])", prefix):
        if part == "(":
            dirs.append(dirs[-1])
        elif part == ")":
            if len(dirs) > 1:
                dirs.pop()
        else:
            m = _SHELL_CD.match(part)
            if not m:
                continue
            arg = None if m.group(1) == "popd" or m.group(2) == "-" else _shell_word(m.group(2) or "~")
            cur = dirs[-1]
            dirs[-1] = (
                None if arg is None
                else arg if os.path.isabs(arg)
                else None if cur is None
                else os.path.normpath(os.path.join(cur, arg))
            )
    return dirs[-1]


_GIT_VALUE_OPTS = re.compile(r"^(?:-[Cc]|--(?:git-dir|work-tree|namespace|exec-path|config-env))$")


def _git_option_dir(opts: str, d: str) -> tuple[str, list[str]] | None:
    """Apply git's ``-C`` options to ``d``, and keep ``--git-dir``/``--work-tree``."""
    git_opts: list[str] = []
    toks = opts.split()
    i = 0
    while i < len(toks):
        name, value = toks[i], None
        eq = re.match(r"^(--[\w-]+)=(.*)$", name)
        if eq:
            name, value = eq.group(1), eq.group(2)
        elif _GIT_VALUE_OPTS.match(name) and i + 1 < len(toks):
            i += 1
            value = toks[i]
        i += 1
        if value is None or name not in ("-C", "--git-dir", "--work-tree"):
            continue
        v = _shell_word(value)
        if v is None:
            return None
        if name == "-C":
            d = os.path.realpath(os.path.join(d, v))
        else:
            git_opts.append(f"{name}={v}")
    return d, git_opts


def _shell_word(word: str) -> str | None:
    """A shell word's literal value, or None when it expands to something unknown."""
    w = word
    q = re.match(r"""^(["'])(.*)\1$""", w)
    if q:
        w = q.group(2)
    elif w == "~" or w.startswith("~/"):
        w = os.path.expanduser("~") + w[1:]
    return None if re.search(r"""[$`*?\[\\"'~]""", w) else w


_COMMIT_CALL = re.compile(_GIT_CALL + r"commit(?![\w-])")
# The rest of one command: up to a separator outside quotes.
_COMMAND_REST = re.compile(r"""(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*'|[^;&|\n"']+)*""")
# A shell word with its quotes, so that nothing inside a quoted message reads as an option.
_SHELL_WORD = re.compile(r"""(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^']*'|[^\s"'()<>]+)+""")
# `-F`, alone or after flags that take no value, or `--file`; then the name when it is attached.
_FILE_OPTION = re.compile(r"^(?:-[aeinqsv]*F|--file(?:=|$))(.*)$", re.S)


def _message_file_names(rest: str) -> list[str]:
    """The file names the ``-F`` and ``--file`` options among ``rest`` give."""
    words = iter(_SHELL_WORD.findall(rest))
    names = []
    for word in words:
        option = _FILE_OPTION.match(word)
        if option:
            names.append(option.group(1) or next(words, ""))
    return [n for n in names if n]

_MAX_MESSAGE_FILE = 1024 * 1024
_COMMAND_TEXT = "command text"


def _message_file_lines(command: str, cwd: str) -> tuple[list, str | None]:
    """The lines of each file a literal ``git commit -F`` in ``command`` reads and
    that exists by now, and the name of one too large to read. A file the command
    writes itself has its text in the command."""
    from ..utils.git_diff import AddedDiffLine

    lines: list = []
    for m in _COMMIT_CALL.finditer(command):
        shell_dir = _shell_dir_at(command[:m.start()], cwd)
        where = _git_option_dir(m.group(1), shell_dir if shell_dir is not None else cwd)
        directory = where[0] if where else cwd
        rest = _COMMAND_REST.match(command, m.end()).group(0)
        for word in _message_file_names(rest):
            name = _shell_word(word)
            if name is None or name == "-":
                continue
            file = os.path.join(directory, name)
            try:
                if not os.path.isfile(file):
                    continue
                if os.path.getsize(file) > _MAX_MESSAGE_FILE:
                    return lines, name
                with open(file, "rb") as f:
                    text = f.read().decode("utf-8", errors="replace")
            except (OSError, ValueError):
                continue  # git cannot read it either.
            lines += [AddedDiffLine(file=f"message file {name}", line=i + 1, text=t)
                      for i, t in enumerate(text.split("\n"))]
    return lines, None


def _scan_message_text(command: str, cwd: str) -> dict | None:
    """A secret in the text of a command that could commit, or in the file it
    takes its message from. The message is pushed with the commit, and no diff
    holds it."""
    from ..core.custom_patterns import apply_suppressions
    from ..scanners.git_diff_scan import scan_added_diff_lines
    from ..utils.git_diff import AddedDiffLine

    file_lines, too_large = _message_file_lines(command, cwd)
    lines = [AddedDiffLine(file=_COMMAND_TEXT, line=i + 1, text=t) for i, t in enumerate(command.split("\n"))]
    _cfg, suppressions, custom_patterns = _load_scan_config(cwd)
    unfinished = False
    try:
        raw = scan_added_diff_lines(lines + file_lines, cwd, custom_patterns, _scan_budget)
    except TimeUp as exc:
        unfinished = True
        raw = exc.partial
    kept, _suppressed = apply_suppressions(raw, suppressions)
    if kept:
        audit = AuditLogger()
        found = []
        for r in kept:
            rel = os.path.relpath(r.file, cwd)
            audit.log_secret_detected(rel, ", ".join(dict.fromkeys(m.pattern.name for m in r.matches)), "blocked")
            found += [f"  {rel}:{m.line} — {m.pattern.name}" for m in r.matches]
        return {
            "audit_reason": "secret in the text of a command that could commit",
            "reason": "\n".join([
                "Rafter: secret in the text of a command that could commit:",
                *found[:_MAX_REASON_FINDINGS],
                "A commit message is pushed with its commit. Take the secret out. If it is not meant for the commit, "
                "run that part in a command of its own, or add an ignore rule to .rafter.yml if this is a false positive.",
            ]),
        }
    if unfinished or too_large:
        what = f"message file {too_large} is too large" if too_large else "command text is too large to scan in time"
        return {
            "approval": True,
            "audit_reason": "commit message not fully scanned",
            "reason": f"Rafter: not fully scanned for secrets. The {what}.",
        }
    return None


def _scan_git_patch(kind: str, git_args: list[str], cwd: str, git_opts: list[str], messages=None) -> dict:
    def read_patch() -> str:
        from ..utils.git_diff import decode_patch

        diff = _scan_budget.run(git_args, capture_output=True, cwd=cwd)
        if diff.returncode != 0:
            raise RuntimeError(decode_patch(diff.stderr, "replace").strip() or f"git exited {diff.returncode}")
        return decode_patch(diff.stdout)

    return _scan_patch(kind, read_patch, cwd, git_opts, messages)


def _scan_patch(kind: str, read_patch, cwd: str, git_opts: list[str], messages=None) -> dict:
    """``messages`` returns lines of no file, which ``exclude_paths`` cannot name."""
    empty = {"kind": kind, "secrets_found": False, "count": 0, "files": 0, "findings": [], "repo_root": cwd}
    try:
        rev = subprocess.run(
            ["git", *git_opts, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, encoding=sys.getfilesystemencoding(), errors="surrogateescape", cwd=cwd,
        )
    except OSError:
        return empty
    if rev.returncode != 0:
        return empty  # Not a git repo: no staged files to scan.
    repo_root = rev.stdout.strip() or cwd
    try:
        output = read_patch()
        from ..utils.git_diff import parse_unified_diff_added_lines
        from ..scanners.git_diff_scan import scan_added_diff_lines
        from ..core.custom_patterns import apply_suppressions
        from .agent import _apply_exclude_paths

        from ..scanners.git_history_scan import merged_binary_lines

        binaries: list[tuple[str, str]] = []
        added = parse_unified_diff_added_lines(output, _scan_budget, lambda c, f: binaries.append((c, f)))
        message_lines = messages() if messages else []
        if not added and not message_lines and not binaries:
            return {**empty, "repo_root": repo_root}

        scan_cfg, suppressions, custom_patterns = _load_scan_config(cwd)
        unfinished = False
        def scan(lines: list) -> list:
            nonlocal unfinished
            try:
                return scan_added_diff_lines(lines, repo_root, custom_patterns, _scan_budget)
            except TimeUp as exc:
                unfinished = True
                return exc.partial

        # Messages first: there is little of them.
        in_messages = scan(message_lines)
        exclude = scan_cfg.exclude_paths if scan_cfg else None
        in_files = scan(added)
        # One file at a time, so what is found before the time ends still denies.
        try:
            for commit, file in binaries:
                in_files += scan(merged_binary_lines(repo_root, commit, file, git_opts, _scan_budget))
        except TimeUp:
            unfinished = True
        after_exclude = [*_apply_exclude_paths(in_files, exclude, repo_root), *in_messages]
        kept, _suppressed = apply_suppressions(after_exclude, suppressions)
        total = sum(len(r.matches) for r in kept)
        return {
            "kind": kind,
            "secrets_found": len(kept) > 0,
            "count": total,
            "files": len(kept),
            "findings": kept,
            "repo_root": repo_root,
            "unfinished": unfinished,
        }
    except TimeUp:
        return {**empty, "repo_root": repo_root, "unfinished": True}
    except Exception as exc:
        # Inside a repo, a scan that could not run must not read as "no secrets".
        return {**empty, "repo_root": repo_root, "scan_error": str(exc)}


# True when `command` runs `git commit` or `git push` anywhere, not only at the
# start: `cd x && git commit`, `git -C . push`, `FOO=1 git push`, `sudo git
# commit`. A prefix check let all of those skip the staged-secret scan
# (sable-5nv3). Leaning wide only costs a scan. Twin of invokesGitCommitOrPush
# in node/src/commands/hook/pretool.ts.
_GIT_COMMIT_OR_PUSH = re.compile(_GIT_CALL + r"(?:commit|push)(?![\w-])")


def _invokes_git_commit_or_push(command: str) -> bool:
    return bool(_GIT_COMMIT_OR_PUSH.search(command))


def _agent_cwd(cwd) -> str:
    """The payload's cwd when it names a directory, else the hook's own."""
    if isinstance(cwd, str) and os.path.isabs(cwd) and os.path.isdir(cwd):
        return cwd
    return os.getcwd()


def _evaluate_bash(command: str, control=None, cwd: str | None = None) -> dict:
    # The production caller (the pretool dispatch) always passes a resolved
    # control. `control=None` defaults to fully-enabled — fail-safe, and keeps
    # the function callable from focused tests that exercise interception/scan
    # without constructing a control object.
    if control is None:
        from ..core.hook_control import HookControl

        control = HookControl(
            hook_enabled=True,
            secret_scan_enabled=True,
            command_policy_enabled=True,
            source_hook="default",
            source_secret_scan="default",
            source_command_policy="default",
        )
    audit = AuditLogger()
    risk = "none"

    # Command-risk interception — gated by command_policy. When disabled, skip the
    # block/approval logic but still fall through to the staged-secret scan below.
    if control.command_policy_enabled:
        interceptor = CommandInterceptor()
        evaluation = interceptor.evaluate(command)
        risk = evaluation.risk_level

        # Blocked — hard deny
        if not evaluation.allowed and not evaluation.requires_approval:
            audit.log_command_intercepted(command, False, "blocked", evaluation.reason)
            return {"decision": "deny", "reason": _format_blocked_message(command, evaluation), "risk": risk}

        # Requires approval — deny (hook can't prompt interactively)
        if evaluation.requires_approval:
            audit.log_command_intercepted(command, False, "blocked", evaluation.reason)
            # Denied, except that Claude Code can put it to the person instead
            # (sable-g73z; see _claude_can_ask).
            return {"decision": "deny", "approval": True, "reason": _format_approval_message(command, evaluation), "risk": risk}

    # Git commit/push — scan staged files, and on push also the commits it
    # sends, in each repo the command runs git in. Gated by secret_scan so the
    # git-commit secret check survives command_policy being disabled on its own.
    scans = []
    unknown_dir = False
    how_to_pass = ""
    if control.secret_scan_enabled:
        from .hook_would_stage import commit_plan, stage_step_patch

        plan = commit_plan(command, cwd or os.getcwd())
        # Before the git scans: a finding here is certain, whatever time they need.
        in_text = _scan_message_text(command, cwd or os.getcwd()) if plan["commits"] else None
        if in_text:
            audit.log_command_intercepted(command, False, "blocked", in_text.pop("audit_reason"))
            return {"decision": "deny", **in_text, "risk": risk}
        unknown_dir = plan["unknown_dir"]
        how_to_pass = _HOW_TO_PASS if plan["wide"] else ""
        for d in plan["staged"]:
            scans.append(("staged", lambda d=d: _scan_staged_files(d)))
        for step in plan["steps"]:
            scans.append(("to_stage", lambda s=step: _scan_patch("to_stage", lambda: stage_step_patch(s, _scan_budget), s["dir"], s["git_opts"])))
        for t in _git_targets(command, cwd or os.getcwd()):
            # A push sends commits, so when time runs out it is them it is said of.
            if t["pushed"]:
                scans.append(("unpushed", lambda t=t: _scan_unpushed_commits(t["pushed"], t["dir"], t["git_opts"])))
            scans.append(("staged", lambda t=t: _scan_staged_files(t["dir"], t["git_opts"])))
    for kind, scan in scans:
        result = {**scan(), "kind": kind}
        what = _GIT_SCAN_KINDS[kind]
        if result.get("scan_error"):
            audit.log_command_intercepted(
                command, False, "blocked", f"secret scan could not run: {result['scan_error']}"
            )
            return {
                "decision": "deny",
                "reason": f"Rafter: secret scan of the {what['subject']} could not run ({result['scan_error']}); "
                f"{what['verb']} blocked rather than allowed unscanned. Run '{what['cli']}' to investigate.{how_to_pass}",
                "risk": risk,
            }
        if result["secrets_found"]:
            # Audit per file so the log records WHICH file + pattern, not a bare count.
            repo_root = result.get("repo_root") or os.getcwd()
            for r in result["findings"]:
                try:
                    rel = os.path.relpath(r.file, repo_root)
                except ValueError:
                    rel = os.path.basename(r.file)
                names = list({m.pattern.name for m in r.matches})
                audit.log_secret_detected(_printable(rel), ", ".join(names), "blocked")
            return {
                "decision": "deny",
                "reason": _format_staged_secret_reason(result) + (how_to_pass if kind == "to_stage" else ""),
                "risk": risk,
            }
        if result.get("unfinished"):
            audit.log_command_intercepted(
                command, False, "blocked", f"secret scan of the {what['subject']} not finished in time"
            )
            return {
                "decision": "deny",
                "approval": True,
                "reason": f"Rafter: not fully scanned for secrets. The {what['subject']} {what['are']} too large to scan in the "
                f"{_scan_budget_ms() / 1000:g} seconds the hook has. Nothing was found in the part that was scanned. "
                f"Run '{what['cli']}' to scan everything, or {what['verb']} in smaller parts.{how_to_pass}",
                "risk": risk,
            }

    if unknown_dir:
        audit.log_command_intercepted(command, False, "blocked", "cannot tell which repository this command commits in")
        return {
            "decision": "deny",
            "approval": True,
            "reason": "Rafter: not scanned for secrets. This command changes to a directory only the shell can work out, "
            f"and may commit there. Write the directory out.{_HOW_TO_PASS}",
            "risk": risk,
        }

    audit.log_command_intercepted(command, True, "allowed")
    return {"decision": "allow", "risk": risk}


def _writes_rafter_security_config(file_path: str) -> bool:
    """True if this write targets rafter's own configuration directory.

    rf-vnxs, fourth route. Blocking the CLI invocation is not enough: the config
    is a FILE, and an agent with a Write/Edit tool does not need the CLI to
    disable the hook — it can write ``~/.rafter/config.json`` directly. Three
    independent routes to the unblockable tier had already been found one at a
    time in this codebase; this is the one that would have been the fourth.
    """
    if not file_path:
        return False
    try:
        from ..core.config_schema import get_rafter_dir

        target = Path(file_path).expanduser().resolve()
        rafter_dir = get_rafter_dir().expanduser().resolve()
    except Exception:
        return False
    return target == rafter_dir or rafter_dir in target.parents


def _evaluate_write(tool_input: dict) -> dict:
    # rf-vnxs: checked FIRST, and before the no-content early return, because a
    # truncating write with empty content disables the hook just as well as one
    # carrying JSON. apply_patch names its targets only in the patch headers.
    targets = [tool_input.get("file_path", ""), *tool_input.get("patch_paths", [])]
    if any(_writes_rafter_security_config(t) for t in targets):
        return {
            "decision": "deny",
            "reason": (
                "\u2717 Rafter blocked: write to rafter's own configuration\n"
                "  Rule: rafter security configuration is protected (rf-vnxs)\n"
                "  Risk: CRITICAL\u2014editing this file reconfigures or removes the\n"
                "        guardrail. The gate cannot approve its own disarming. A\n"
                "        person must make this change outside an agent session."
            ),
            "risk": "critical",
        }

    content = tool_input.get("content", "") or tool_input.get("new_string", "")
    return _scan_content(content, tool_input.get("file_path") or "file content")


def _evaluate_mcp(tool_name: str, tool_input: dict) -> dict:
    """Scan every string in an MCP call's input as one text.

    Its target is not known to be a file, so rafter's own-config guard does
    not apply. A path-like field still keys exclude_paths and suppressions.
    """
    strings: list[str] = []
    _collect_strings(tool_input, 0, strings)
    target = next((tool_input[k] for k in ("file_path", "path", "filepath") if isinstance(tool_input.get(k), str)), None)
    return _scan_content("\n".join(strings), target if target is not None else tool_name)


def _overrides_limit_over_mcp(tool_name: str, tool_input: dict) -> bool:
    """A scan past a limit the user set, asked for through rafter's own MCP server."""
    from ..core.config_manager import ConfigManager

    return (
        tool_name.endswith(("__sites_create", "__sites_scan"))
        and tool_input.get("override_limit") is not None
        and ConfigManager().load_with_policy().agent.command_policy.mode == "approve-dangerous"
    )


def _ask_for_scan(tool_name: str) -> dict:
    AuditLogger().log({
        "eventType": "command_intercepted",
        "action": {"tool": tool_name, "riskLevel": "high"},
        "securityCheck": {"passed": False, "reason": SCAN_LIMIT_RULE},
        "resolution": {"actionTaken": "blocked"},
    })
    return {
        "decision": "deny",
        "approval": True,
        "reason": f"\u26a0 Rafter: approval required\n  Tool: {tool_name}\n  Rule: {SCAN_LIMIT_RULE}\n\n"
        "Where no one can be asked here, a person can start the scan with\n`rafter sites scan` at a terminal and confirm.",
        "risk": "high",
    }


def _collect_strings(value, depth: int, out: list[str]) -> None:
    if isinstance(value, str):
        out.append(value)
    elif depth < _MCP_MAX_DEPTH and isinstance(value, (dict, list)):
        for v in value.values() if isinstance(value, dict) else value:
            _collect_strings(v, depth + 1, out)


def _scan_content(content: str, file_path: str) -> dict:
    if not content:
        return {"decision": "allow"}

    # Route through the same config pipeline as scan.py so the hook honors
    # custom patterns, exclude_paths, and ignore rules from .rafter.yml.
    from ..core.custom_patterns import apply_suppressions
    from ..scanners.regex_scanner import ScanResult
    from .agent import _apply_exclude_paths

    scan_cfg, suppressions, custom_patterns = _load_scan_config()
    scanner = RegexScanner(custom_patterns)
    matches = scanner.scan_text(content)
    if not matches:
        return {"decision": "allow"}

    # Apply exclude_paths + suppressions keyed on the target file path, so a
    # write to a policy-excluded path is allowed (matching `rafter secrets`).
    exclude = scan_cfg.exclude_paths if scan_cfg else None
    after_exclude = _apply_exclude_paths([ScanResult(file=file_path, matches=matches)], exclude, os.getcwd())
    kept, _suppressed = apply_suppressions(after_exclude, suppressions)
    kept_matches = kept[0].matches if kept else []
    if not kept_matches:
        return {"decision": "allow"}

    names = list({m.pattern.name for m in kept_matches})
    audit = AuditLogger()
    audit.log_secret_detected(file_path, ", ".join(names), "blocked")
    return {"decision": "deny", "reason": f"Secret detected in {file_path}: {', '.join(names)}"}


@hook_app.callback()
def _hook() -> None:
    from ..core.policy_loader import leave_out_unknown_keys

    leave_out_unknown_keys()


@hook_app.command(
    "pretool",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def pretool(
    format: str = typer.Option("claude", "--format", help="Output format: claude (default, also Codex/Continue), cursor, gemini, windsurf"),
):
    """PreToolUse hook handler. Reads tool input JSON from stdin, writes decision to stdout."""
    global _scan_budget
    start = time.monotonic() - _STARTUP_S
    _scan_budget = TimeBudget(start + _scan_budget_ms() / 1000)
    raw = ""
    try:
        # The scans keep their own time and report what they had found. This limit
        # holds for everything else, such as rating a very long command.
        end = max(start + _scan_budget_ms() / 1000 + 0.3, time.monotonic() + 0.5)
        with at_most(end - time.monotonic()):
            raw = _read_stdin()
            if can_interrupt():
                decision = decide_pretool(raw, format)
            else:
                decision = _decide_in_child(raw, format, end)
    except OutOfTime:
        decision = _out_of_time(raw, format)
    except Exception as exc:
        decision = _deny_on_error(exc)
    finally:
        _scan_budget = TimeBudget()
    count_hook(decision.get("tool"), "error" if decision.get("error") else decision.get("decision"), decision.get("risk"))
    _write_pretool_decision(decision, format)
    # Once a day after an upgrade: bring installed skill and rule files up to this version.
    sys.stdout.flush()
    try:
        from .auto_update import run_hook_auto_update

        run_hook_auto_update()
    except Exception:
        pass  # the decision is written; exiting non-zero now would make the agent ignore it


def _decide_in_child(raw: str, fmt: str, end: float) -> dict:
    """``decide_pretool`` in a process of its own, stopped at ``end``. For Windows:
    a thread could not answer in time, since a regular expression lets no other
    thread run while it matches."""
    left = end - time.monotonic()
    # The scans inside stop earlier, so that what they found is still reported.
    scan = max(0.1, left - _STARTUP_S - 0.3)
    code = "import sys; from rafter_cli.commands.hook import _child_main; _child_main(sys.argv[1], float(sys.argv[2]))"
    try:
        # -P: a package of the same name in the current directory is not ours.
        r = subprocess.run(
            [sys.executable, "-P", "-c", code, fmt, str(scan)], input=json.dumps(raw).encode("ascii"),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=max(0.1, left),
        )
    except subprocess.TimeoutExpired:
        raise OutOfTime() from None
    if r.returncode != 0:
        raise RuntimeError(f"the check stopped with exit code {r.returncode}")
    return json.loads(r.stdout)


def _child_main(fmt: str, scan_seconds: float) -> None:
    global _scan_budget
    _scan_budget = TimeBudget(time.monotonic() + scan_seconds)
    decision = decide_pretool(json.loads(sys.stdin.buffer.read()), fmt)
    sys.stdout.buffer.write(json.dumps(decision).encode("ascii"))


def _out_of_time(raw: str, fmt: str) -> dict:
    try:
        ask = _claude_can_ask(json.loads(raw), fmt)
    except (ValueError, AttributeError):
        ask = False
    return {
        "decision": "deny",
        "approval": True,
        "ask": ask,
        "reason": f"Rafter: not fully checked. This call is too large to check in the {_scan_budget_ms() / 1000:g} seconds "
        "the hook has. Split it into smaller calls.",
    }


def decide_pretool(raw: str, fmt: str) -> dict:
    """Decide one PreToolUse call from its raw stdin text.

    Input that is not a JSON object is allowed (nothing to evaluate). Any
    exception raised while evaluating fails CLOSED: an unexpected error is not
    evidence the call is safe. Conditions the loaders already handle (a
    malformed .rafter.yml warns and falls back to defaults) never raise, so
    they do not reach this.
    """
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {"decision": "allow"}
    if not isinstance(payload, dict):
        return {"decision": "allow"}
    try:
        decision = _evaluate_tool_call(payload, fmt)
        if decision.get("approval") and _claude_can_ask(payload, fmt):
            decision["ask"] = True
        return decision
    except Exception as exc:
        return _deny_on_error(exc)


def _payload_cwd(raw: dict, fmt: str):
    """The agent's working directory, when the platform sends one."""
    if fmt == "windsurf":
        info = raw.get("tool_info")
        return info.get("cwd") if isinstance(info, dict) else None
    return raw.get("cwd")


def _claude_can_ask(payload: dict, fmt: str) -> bool:
    """Whether an approval-tier command can be put to the person as Claude Code's
    ``permissionDecision: "ask"`` rather than denied (sable-g73z). Claude Code
    shows "ask" as its own permission prompt, and in a ``-p`` run with no one to
    answer it denies the call and hands Claude the reason, so headless runs stay
    denied. Codex and Continue share this output format and may not know "ask",
    so it needs both signals Claude Code documents for hooks: the
    CLAUDE_PROJECT_DIR it exports and the ``permission_mode`` input field."""
    return (
        fmt == "claude"
        and isinstance(payload.get("permission_mode"), str)
        and bool(os.environ.get("CLAUDE_PROJECT_DIR"))
    )


def _evaluate_tool_call(payload: dict, fmt: str) -> dict:
    tool_name, tool_input = _normalize_pretool_input(payload, fmt)
    if not isinstance(tool_input, dict):
        tool_input = {}

    # Honor the (trusted-source-only) hook off-switch before doing any work.
    from ..core.hook_control import resolve_hook_control

    # "tool" and "risk" feed the local usage counters only; never written to the platform.
    tool = "shell" if tool_name in _SHELL_TOOLS else "write" if tool_name in _WRITE_TOOLS else "other"
    control = resolve_hook_control()
    if not control.hook_enabled:
        return {"decision": "allow", "tool": tool}

    if tool == "shell":
        return {**_evaluate_bash(tool_input.get("command", ""), control, _agent_cwd(_payload_cwd(payload, fmt))), "tool": tool}
    if tool == "write":
        if not control.secret_scan_enabled:
            return {"decision": "allow", "tool": tool}
        return {**_evaluate_write(_normalize_write_input(tool_name, tool_input)), "tool": tool}
    if tool_name.startswith(_MCP_TOOL_PREFIX):
        if control.command_policy_enabled and _overrides_limit_over_mcp(tool_name, tool_input):
            return {**_ask_for_scan(tool_name), "tool": tool}
        if not control.secret_scan_enabled:
            return {"decision": "allow", "tool": tool}
        return {**_evaluate_mcp(tool_name, tool_input), "tool": tool}
    return {"decision": "allow", "tool": tool}


# Shell and file-write tools under each platform's own name, so the same
# policy applies whatever the tool is called.
#   Shell: Bash (Claude Code, Codex, Continue), Shell (Cursor preToolUse),
#          run_shell_command (Gemini CLI).
#   Write: Write/Edit (Claude Code, Continue, Cursor), MultiEdit (Claude Code,
#          Continue), write_file/replace (Gemini CLI), apply_patch (Codex).
_SHELL_TOOLS = frozenset({"Bash", "Shell", "run_shell_command"})
_WRITE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit", "write_file", "replace", "apply_patch"})

# Claude Code names MCP tools ``mcp__<server>__<tool>`` in hook input. Their
# inputs have no common shape, and many of them carry text off the machine (a
# file pushed to GitHub, a Slack message), so every string in the input is scanned.
_MCP_TOOL_PREFIX = "mcp__"
_MCP_MAX_DEPTH = 32


def _normalize_write_input(tool_name: str, tool_input: dict) -> dict:
    """Map each write tool's input onto the {file_path, content} shape _evaluate_write reads.

    Continue's Write names its path ``filepath``; Claude Code's NotebookEdit
    carries ``notebook_path`` and ``new_source``; MultiEdit and Windsurf's
    pre_write_code carry ``edits[].new_string``; Codex's apply_patch carries
    the whole patch in ``command``, with its target paths in the patch
    headers (``patch_paths``).
    """
    out = dict(tool_input)
    if "file_path" not in out and isinstance(tool_input.get("filepath"), str):
        out["file_path"] = tool_input["filepath"]
    if "file_path" not in out and isinstance(tool_input.get("notebook_path"), str):
        out["file_path"] = tool_input["notebook_path"]
    if not out.get("content") and isinstance(tool_input.get("new_source"), str):
        out["content"] = tool_input["new_source"]
    if not out.get("content") and not out.get("new_string"):
        edits = tool_input.get("edits")
        if isinstance(edits, list):
            out["content"] = "\n".join(
                e["new_string"] for e in edits if isinstance(e, dict) and isinstance(e.get("new_string"), str)
            )
        elif tool_name == "apply_patch" and isinstance(tool_input.get("command"), str):
            out["content"] = tool_input["command"]
    if tool_name == "apply_patch" and isinstance(tool_input.get("command"), str):
        out["patch_paths"] = _apply_patch_paths(tool_input["command"])
    return out


# The apply_patch format carries its targets only in hunk headers, which Codex
# matches on the trimmed line (codex-rs/apply-patch, apply_patch.lark).
_APPLY_PATCH_HEADERS = ("*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: ")


def _apply_patch_paths(patch: str) -> list[str]:
    """Every path an apply_patch names."""
    paths = []
    for raw in patch.split("\n"):
        line = raw.strip()
        for header in _APPLY_PATCH_HEADERS:
            if line.startswith(header):
                paths.append(line[len(header):].strip())
                break
    return paths


def _deny_on_error(exc: Exception) -> dict:
    reason = f"rafter hook error: {type(exc).__name__}: {exc}; denying to be safe"
    print(reason, file=sys.stderr)
    return {"decision": "deny", "reason": reason, "error": True}


@hook_app.command(
    "posttool",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def posttool(
    format: str = typer.Option("claude", "--format", help="Output format: claude (default, also Codex/Continue), cursor, gemini, windsurf"),
):
    """PostToolUse hook handler. Reads tool response JSON from stdin, redacts secrets in output, writes action to stdout."""
    try:
        raw = _read_stdin()

        try:
            payload = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            _write_posttool_output({"action": "continue"}, format)
            return

        # Validate payload is a dict
        if not isinstance(payload, dict):
            _write_posttool_output({"action": "continue"}, format)
            return

        tool_name, tool_response = _normalize_posttool_input(payload, format)

        # No response body — pass through
        if not tool_response or not isinstance(tool_response, dict):
            _write_posttool_output({"action": "continue"}, format)
            return

        scanner = RegexScanner()
        counter = [0]
        redacted = _redact_deep(tool_response, scanner, counter, 0)

        if counter[0]:
            audit = AuditLogger()
            audit.log_content_sanitized(f"{tool_name} tool response", counter[0])
            _write_posttool_output({"action": "modify", "tool_response": redacted}, format)
            return

        _write_posttool_output({"action": "continue"}, format)
    except Exception:
        # Any unexpected error -> fail open
        _write_posttool_output({"action": "continue"}, format)
