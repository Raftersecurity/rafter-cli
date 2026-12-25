"""What a shell command stages before it commits.

The PreToolUse hook runs before the command, so ``git add -A && git commit`` and
``git commit -am x`` show it an index that does not hold the change yet
(sable-k770). This finds the ``git add`` and ``git commit`` calls in the command
and reads the lines they would add, without touching the repository.

Twin of node/src/commands/hook/would-stage.ts.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile

from ..utils.git_diff import decode_patch
from ..utils.time_budget import TimeBudget

_WHOLE_TREE = ":/"
_HEREDOC_WORD = re.compile(r"""^"\$\(\s*cat\s+<<-?\s*(['"]?)(\w+)\1[\s\S]*?\n[ \t]*\2[ \t]*\n?\s*\)\"""")
_REDIRECT = re.compile(r"\d*(?:>>|>&|<&|>|<)&?[ \t]*[^\s;&|)]*")

# Short and long options of ``git commit`` whose value is the next word.
_COMMIT_VALUE_SHORT = "mFCct"
_COMMIT_VALUE_LONG = {
    "--message", "--file", "--author", "--date", "--template", "--cleanup", "--trailer", "--fixup", "--squash",
    "--reuse-message", "--reedit-message", "--pathspec-from-file",
}


def _enclosing_quote(command: str, index: int) -> str:
    """The quote character ``index`` sits inside, as in ``bash -c "git add x"``."""
    quote = ""
    i = 0
    while i < index:
        c = command[i]
        if c == "\\" and quote != "'":
            i += 1
        elif quote:
            if c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        i += 1
    return quote


def _argument_words(s: str, enclosing: str) -> list[tuple[str | None, bool]]:
    """The words after a git subcommand, up to the end of that command.

    Each is ``(text, glob)``. ``text`` is None when the shell expands it to
    something unknown; ``glob`` marks an unquoted ``*``, ``?`` or ``[``, which
    the shell expands without crossing ``/``.
    """
    words: list[tuple[str | None, bool]] = []
    n = len(s)
    i = 0

    def end(k: int) -> bool:
        return k >= n or s[k] in "\n;&|)`" or (enclosing != "" and s[k] == enclosing)

    while i < n:
        while i < n and (s[i] in " \t" or s.startswith("\\\n", i)):
            i += 2 if s[i] == "\\" else 1
        if end(i):
            break
        redirect = _REDIRECT.match(s, i)
        if redirect:
            i = redirect.end()
            continue
        if s[i] == "#":
            break
        text = ""
        known = True
        glob = False
        while not end(i) and s[i] not in " \t<>":
            c = s[i]
            if c == "\\":
                nxt = s[i + 1:i + 2]
                text += "" if nxt == "\n" else nxt
                i += 2
                continue
            heredoc = _HEREDOC_WORD.match(s[i:]) if c == '"' else None
            if heredoc:
                known = False
                i += heredoc.end()
                continue
            if c in "\"'":
                j = i + 1
                while j < n and s[j] != c:
                    j += 2 if c == '"' and s[j] == "\\" else 1
                inner = s[i + 1:j]
                if c == '"' and re.search(r"[$`]", inner):
                    known = False
                text += re.sub(r'\\(["\\$`])', r"\1", inner) if c == '"' else inner
                i = j + 1
                continue
            if c in "${":
                known = False
            if c in "*?[":
                glob = True
            text += c
            i += 1
            if c == "$" and s[i:i + 1] == "(":
                close = s.find(")", i)
                i = n if close == -1 else close + 1
        if known and (text == "~" or text.startswith("~/")):
            text = os.path.expanduser("~") + text[1:]
        words.append((text if known else None, glob))
    return words


def _stage_step(verb: str, words: list[tuple[str | None, bool]]) -> dict | None:
    """The files one ``git add`` or ``git commit`` takes from the working tree, or None."""
    add = verb != "commit"
    specs: list[str] = []
    take_all = update = force = unknown = False
    options = True
    i = -1
    while i + 1 < len(words):
        i += 1
        text, glob = words[i]
        if text is None:
            unknown = True
            continue
        if options and text == "--":
            options = False
            continue
        if options and text.startswith("--"):
            name = text.split("=", 1)[0]
            if name == "--dry-run":
                return None
            if name == "--all" or (add and name == "--no-ignore-removal"):
                take_all = True
            elif name == "--update":
                update = True
            elif name == "--force":
                force = True
            elif name == "--pathspec-from-file":
                unknown = True
            if not add and name in _COMMIT_VALUE_LONG and "=" not in text:
                i += 1
            continue
        if options and len(text) > 1 and text.startswith("-"):
            for k in range(1, len(text)):
                flag = text[k]
                if add:
                    if flag == "n":
                        return None
                    take_all = take_all or flag == "A"
                    update = update or flag == "u"
                    force = force or flag == "f"
                else:
                    take_all = take_all or flag == "a"
                    if flag in _COMMIT_VALUE_SHORT:
                        if k == len(text) - 1:
                            i += 1
                        break
                    if flag in "Su":
                        break
            continue
        if text:
            specs.append(f":(glob){text}" if glob and not text.startswith(":") else text)
    # A name the shell fills in could be any file, so take what the call could reach.
    if unknown:
        specs = [_WHOLE_TREE]
    elif not specs:
        if not take_all and not update:
            return None
        specs = [_WHOLE_TREE]
    return {"specs": specs, "untracked": add and not update, "force": add and force}


def stage_steps(command: str, cwd: str) -> list[dict]:
    """Every step that stages files for a later (or the same) ``git commit`` in ``command``."""
    from .hook import _GIT_CALL, _git_option_dir, _shell_dir_at

    steps: list[dict] = []
    commits: list[tuple[int, str]] = []
    for m in re.finditer(_GIT_CALL + r"(add|stage|commit)(?![\w-])", command):
        shell_dir = _shell_dir_at(command[:m.start()], cwd)
        directory, git_opts = _git_option_dir(m[1], shell_dir if shell_dir is not None else cwd) or (cwd, [])
        if m[2] == "commit":
            commits.append((m.start(), directory))
        step = _stage_step(m[2], _argument_words(command[m.end():], _enclosing_quote(command, m.end())))
        if step:
            steps.append({**step, "dir": directory, "git_opts": git_opts, "index": m.start()})

    def root(directory: str) -> str:
        try:
            r = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=directory, capture_output=True, text=True)
        except OSError:
            return directory
        return r.stdout.strip() if r.returncode == 0 else directory

    return [
        s for s in steps
        if any(at >= s["index"] and (d == s["dir"] or root(d) == root(s["dir"])) for at, d in commits)
    ]


def stage_step_patch(step: dict, budget: TimeBudget | None = None) -> str:
    """The ``git diff -U0`` patch of what ``step`` would add to the index."""

    budget = budget or TimeBudget()

    def git(args: list[str], cwd: str, stdin: str | None = None, env: dict | None = None) -> str:
        r = budget.run(
            ["git", *step["git_opts"], "-c", "core.fsmonitor=false", *args], cwd=cwd, env=env,
            input=(stdin or "").encode("utf-8", "surrogateescape"), capture_output=True,
        )
        if r.returncode != 0:
            raise RuntimeError(decode_patch(r.stderr, "replace").strip() or f"git exited {r.returncode}")
        return decode_patch(r.stdout)

    directory, specs = step["dir"], step["specs"]
    tmp = None
    try:
        env = dict(os.environ)
        if step["untracked"]:
            exclude = [] if step["force"] else ["--exclude-standard"]
            found = git(["ls-files", "-o", "-z", "--full-name", *exclude, "--", *specs], directory)
            # A trailing slash is a repository inside this one, which git does not add file by file.
            files = [f for f in found.split("\0") if f and not f.endswith("/")]
            if files:
                # Listed as empty files in a copy of the index, git diff shows their
                # whole content as added. The empty object goes to a directory of our own
                # too, so the repository stays untouched.
                tmp = tempfile.mkdtemp(prefix="rafter-index-")
                index, objects = os.path.join(tmp, "index"), os.path.join(tmp, "objects")
                os.mkdir(objects)
                current, shared = (
                    os.path.abspath(os.path.join(directory, git(["rev-parse", "--git-path", name], directory).strip()))
                    for name in ("index", "objects")
                )
                if os.path.exists(current):
                    shutil.copyfile(current, index)
                alternates = [shared, os.environ.get("GIT_ALTERNATE_OBJECT_DIRECTORIES")]
                env.update({
                    "GIT_INDEX_FILE": index, "GIT_OBJECT_DIRECTORY": objects,
                    "GIT_ALTERNATE_OBJECT_DIRECTORIES": os.pathsep.join(a for a in alternates if a),
                })
                empty = git(["hash-object", "-w", "--stdin"], directory, "", env).strip()
                top = git(["rev-parse", "--show-toplevel"], directory).strip()
                git(["update-index", "-z", "--index-info"], top, "".join(f"100644 {empty}\t{f}\0" for f in files), env)
        # Without autoRefreshIndex=false, git diff rewrites the index with fresh timestamps.
        return git([
            "-c", "core.quotePath=false", "-c", "diff.autoRefreshIndex=false", "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text",
            "--diff-filter=ACMRT", "--", *specs,
        ], directory, env=env)
    except RuntimeError as exc:
        # git add refuses the same names, and then stages nothing.
        if re.search(r"pathspec|outside repository", str(exc), re.IGNORECASE):
            return ""
        raise
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
