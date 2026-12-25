"""What a shell command may commit, for the PreToolUse hook.

The hook runs before the command, so the index does not hold yet what the
command stages itself (sable-k770). One rule: a command that could commit has
every change to a tracked file scanned, besides what is staged, and untracked
files as far as something in the command could add them: none, the paths its
literal ``git add`` calls name, or all of them when a variable, an alias, xargs
or anything else unread could be a ``git add``. The scan narrows further only
when the whole command is plain: literal ``git add`` and ``git commit`` calls with
options known here, and programs that neither write files nor run others. So a
spelling nobody thought of costs a scan and not a leak.

Two gaps are accepted, and the git pre-commit hook covers both: what the
command writes to a file itself is not on disk yet, and a script or make
target that runs ``git add`` inside is not seen.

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

# ── Reading a command ────────────────────────────────────────────────

_HEREDOC_MESSAGE = re.compile(r"""^"\$\(\s*cat\s+<<-?\s*(['"])(\w+)\1[\s\S]*?\n[ \t]*\2[ \t]*\n?\s*\)\"""")
_HARMLESS_REDIRECT = re.compile(
    r"^(?:\d*(?:>>?|<)[ \t]*/dev/null|&>>?[ \t]*/dev/null|\d*>&\d)(?=[\s;&|]|$)", re.ASCII)
_HEREDOC = re.compile(r"""^<<-?\s*(['"])(\w+)\1""")
_OPERATOR = re.compile(r"^(?:&&|\|\||;|\|)(?![;&|])")
_SPACE = " \t\n\r\f\v"


def _read_plain(s: str) -> list[dict] | None:
    """The simple commands of ``s`` as ``{"words", "before", "after"}``, or None when
    it is more than a list of them. A word is ``(text, glob)``: ``text`` is None when
    it holds a variable, ``glob`` marks an unquoted ``*``, ``?`` or ``[``."""
    segments: list[dict] = []
    words: list[tuple[str | None, bool]] = []
    before = ""
    heredocs: list[str] = []
    n = len(s)
    i = 0

    def close(after: str) -> None:
        nonlocal words, before
        if words:
            segments.append({"words": words, "before": before, "after": after})
        words = []
        before = after

    while i < n:
        if s[i] in " \t":
            i += 1
            continue
        if s.startswith("\\\n", i):
            i += 2
            continue
        if s[i] == "\n":
            close(";")
            i += 1
            while heredocs:
                end = re.search(rf"^[\t]*{heredocs.pop(0)}$", s[i:], re.MULTILINE)
                if not end:
                    return None
                i += end.end()
            continue
        if s[i] == "#":
            while i < n and s[i] != "\n":
                i += 1
            continue
        redirect = _HARMLESS_REDIRECT.match(s[i:i + 40])
        if redirect:
            i += redirect.end()
            continue
        heredoc = _HEREDOC.match(s[i:i + 80])
        if heredoc:
            heredocs.append(heredoc[2])
            i += heredoc.end()
            continue
        op = _OPERATOR.match(s[i:i + 3])
        if op:
            close(op[0])
            i += op.end()
            continue
        if s[i] in "&()<>`":
            return None

        text = ""
        known = True
        glob = False
        while i < n and s[i] not in _SPACE and s[i] not in ";&|()<>`":
            c = s[i]
            if c == "\\":
                if s[i + 1:i + 2] != "\n":
                    text += s[i + 1:i + 2]
                i += 2
            elif c == "'":
                end_at = s.find("'", i + 1)
                if end_at == -1:
                    return None
                text += s[i + 1:end_at]
                i = end_at + 1
            elif c == '"':
                message = _HEREDOC_MESSAGE.match(s[i:])
                if message:
                    known = False
                    i += message.end()
                    continue
                j = i + 1
                while j < n and s[j] != '"':
                    if s[j] == "`" or s.startswith("$(", j):
                        return None
                    if s[j] == "$" and re.match(r"[\w{]", s[j + 1:j + 2], re.ASCII):
                        known = False
                    j += 2 if s[j] == "\\" else 1
                if j >= n:
                    return None
                text += re.sub(r'\\([\\"$`])', r"\1", s[i + 1:j])
                i = j + 1
            else:
                if c == "$":
                    if s[i + 1:i + 2] in ("(", "'", '"'):
                        return None
                    known = False
                if c == "{":
                    known = False
                if c in "*?[":
                    glob = True
                text += c
                i += 1
        if known and (text == "~" or text.startswith("~/")):
            text = os.path.expanduser("~") + text[1:]
        words.append((text if known else None, glob))
    if heredocs:
        return None
    close("")
    return segments


# Programs that write no file and run no other program, whatever their arguments.
_READ_ONLY = frozenset({
    "echo", "printf", "true", "false", ":", "pwd", "ls", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep",
    "sleep", "test", "[", "exit", "basename", "dirname", "cut",
})
# git subcommands that change neither the index nor the working tree.
_GIT_READ_ONLY = frozenset({
    "status", "log", "diff", "show", "rev-parse", "rev-list", "ls-files", "ls-tree", "ls-remote", "fetch", "push",
    "remote", "describe", "blame", "shortlog", "merge-base", "cat-file", "for-each-ref", "check-ignore", "grep",
    "reflog", "diff-tree", "diff-index", "name-rev", "version", "help", "show-ref", "count-objects", "whatchanged",
})
# git subcommands that can end in a commit.
_GIT_COMMITS = frozenset({
    "commit", "merge", "cherry-pick", "revert", "pull", "am", "rebase", "citool", "gui", "commit-tree", "subtree",
    "fast-import", "filter-branch", "stash",
})
# git subcommands that cannot commit, whatever else they change.
_GIT_OTHER = frozenset({
    "add", "stage", "apply", "archive", "bisect", "branch", "bundle", "checkout", "clean", "clone", "config", "fsck",
    "gc", "init", "maintenance", "mv", "notes", "prune", "read-tree", "repack", "reset", "restore", "rm", "sparse-checkout",
    "submodule", "switch", "symbolic-ref", "tag", "update-index", "update-ref", "worktree", "format-patch", "hash-object",
})

_ADD_OPTIONS = frozenset({"--all", "--no-ignore-removal", "--update", "--force", "--verbose", "--no-all", "--ignore-errors", "--renormalize"})
_COMMIT_FLAGS = frozenset({
    "--all", "--amend", "--no-edit", "--allow-empty", "--allow-empty-message", "--no-verify", "--verify", "--quiet", "--verbose",
    "--signoff", "--no-signoff", "--no-gpg-sign", "--gpg-sign", "--reset-author", "--only", "--include", "--no-post-rewrite",
    "--status", "--no-status", "--short", "--porcelain", "--long", "--edit",
})
_COMMIT_VALUES = frozenset({
    "--message", "--file", "--author", "--date", "--template", "--cleanup", "--trailer", "--fixup", "--squash",
    "--reuse-message", "--reedit-message",
})


def _taken(verb: str, words: list[tuple[str | None, bool]]) -> dict | str | None:
    """What a literal ``git add`` or ``git commit`` takes from the working tree,
    ``"nothing"``, or None when it cannot be told."""
    add = verb != "commit"
    specs: list[str] = []
    take_all = update = force = dry_run = False
    options = True
    i = -1
    while i + 1 < len(words):
        i += 1
        text, glob = words[i]
        if text is None:
            return None
        if options and text == "--":
            options = False
            continue
        if options and text.startswith("--"):
            name = text.split("=", 1)[0]
            if name == "--dry-run":
                dry_run = True
            elif not add and name in _COMMIT_VALUES:
                if "=" not in text:
                    i += 1
            elif name not in (_ADD_OPTIONS if add else _COMMIT_FLAGS):
                return None
            elif name in ("--all", "--no-ignore-removal"):
                take_all = True
            elif name == "--update":
                update = True
            elif name == "--force":
                force = True
            continue
        if options and len(text) > 1 and text.startswith("-"):
            for k in range(1, len(text)):
                flag = text[k]
                if add:
                    if flag == "A":
                        take_all = True
                    elif flag == "u":
                        update = True
                    elif flag == "f":
                        force = True
                    elif flag == "n":
                        dry_run = True
                    elif flag != "v":
                        return None
                elif flag == "a":
                    take_all = True
                elif flag in "mFCct":
                    if k == len(text) - 1:
                        i += 1
                    break
                elif flag in "Su":
                    break
                elif flag not in "qvsneoi":
                    return None
            continue
        specs.append(f":(glob){text}" if glob and not text.startswith(":") else text)
    if dry_run:
        return "nothing"
    if not specs:
        if not take_all and not update:
            return "nothing"
        specs.append(_WHOLE_TREE)
    return {"specs": specs, "untracked": add and not update, "force": add and force}


_ASSIGNMENT = re.compile(r"^\w+=", re.ASCII)
_SENSITIVE_ASSIGNMENT = re.compile(r"^(?:GIT_\w*|PATH|HOME|IFS|BASH_ENV|ENV|LD_\w*|CDPATH)=", re.ASCII)
_HARMLESS_CONFIG = re.compile(r"^(?:user|author|committer|color|advice|core\.pager|commit\.gpgsign)\b", re.IGNORECASE)


def _plain_plan(command: str, cwd: str) -> dict | None:
    """The plan of a plain command, or None when it is not plain enough to narrow the scan."""
    segments = _read_plain(command)
    if segments is None:
        return None
    steps: list[dict] = []
    commits: list[tuple[int, str]] = []
    directory = cwd
    for at, segment in enumerate(segments):
        words = segment["words"]
        k = 0
        while k < len(words) and _ASSIGNMENT.match(words[k][0] or ""):
            if _SENSITIVE_ASSIGNMENT.match(words[k][0]):
                return None
            k += 1
        if k == len(words):
            continue
        program, glob = words[k]
        if program is None or glob:
            return None
        args = words[k + 1:]
        if program == "cd":
            to = args[0][0] if len(args) == 1 and not args[0][1] else None
            if not to or to.startswith("-") or segment["before"] in ("||", "|") or segment["after"] == "|":
                return None
            directory = os.path.abspath(os.path.join(directory, to))
            if not os.path.isdir(directory):
                return None
        elif program == "git":
            j = 0
            here = directory
            while j < len(args) and (args[j][0] or "").startswith("-"):
                option = args[j][0]
                value = args[j + 1] if j + 1 < len(args) else (None, False)
                if option == "-C" and value[0] and not value[1]:
                    here = os.path.abspath(os.path.join(here, value[0]))
                    j += 2
                elif option == "-c" and _HARMLESS_CONFIG.match(value[0] or ""):
                    j += 2
                elif option in ("--no-pager", "-P"):
                    j += 1
                else:
                    return None
            verb = args[j][0] if j < len(args) else None
            if verb in ("add", "stage", "commit"):
                what = _taken(verb, args[j + 1:])
                if what is None or not os.path.isdir(here):
                    return None
                if what != "nothing":
                    steps.append({"dir": here, "git_opts": [], **what, "at": at})
                if verb == "commit":
                    commits.append((at, here))
            elif not verb or verb not in _GIT_READ_ONLY:
                return None
        elif program not in _READ_ONLY:
            return None
    kept = [
        s for s in steps
        if any(at >= s["at"] and (d == s["dir"] or _top_level(d) == _top_level(s["dir"])) for at, d in commits)
    ]
    return {"steps": kept, "staged": [d for _, d in commits], "unknown_dir": False, "wide": False}


# ── The wide scan ────────────────────────────────────────────────────

_GIT_WORD = re.compile(
    r"(?:^|[^\w./@:-])(?:[\w.~/-]+/)?git(?![\w.:@=/-])((?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S+)?)*)\s*([^\s;|&)]*)", re.ASCII)
_UNKNOWN_PROGRAM = re.compile(
    r"""(?:^|[\n;&|({!`]\s*|\b(?:then|do|else|sudo|env|exec|command|xargs)\s+)(?:["']?\$[\w{(]|`|eval\b)""", re.ASCII)


_SEPARATOR_IN_VALUE = re.compile(r"""\s-[cC]\s+[^\s"'`$]*(?:["'][^"']*[\n;&|]|["']?[^\s"']*(?:\$\(|`))""")


def _words_of_call(command: str, bare: str, call: re.Match) -> list[str]:
    """Every word of a git call. An option's value can hold spaces, as in
    ``git -c user.name="A B" commit``, so the word after the options need not be the verb.
    Where a value holds a separator, that is every word up to the end of the command."""
    rest = bare[call.start() + 1:]
    if not _SEPARATOR_IN_VALUE.search(command):
        rest = re.split(r"[\n;&|]", rest, maxsplit=1)[0]
    return re.split(r"[\s()`;&|]+", rest)


def _could_commit(command: str, bare: str, cwd: str, depth: int = 0) -> bool:
    """Could anything in ``command`` commit? ``bare`` is the command without its quotes."""
    for m in _GIT_WORD.finditer(bare):
        options, verb = m[1], m[2]
        if re.search(r"\balias\.", options, re.IGNORECASE):
            return True
        if not verb:
            if re.search(r"\b(?:xargs|parallel)\b", bare):
                return True
            continue
        if re.search(r"[$`*?{<(]", verb) or verb in _GIT_COMMITS:
            return True
        if options and _GIT_COMMITS.intersection(_words_of_call(command, bare, m)):
            return True
        if verb in _GIT_READ_ONLY or verb in _GIT_OTHER or not re.fullmatch(r"[\w-]+", verb, re.ASCII):
            continue
        alias = _git_alias(verb, cwd)
        if not alias:
            continue
        expanded = f"git {alias}"
        if alias.startswith("!") or depth > 5 or _could_commit(expanded, re.sub(r"[\"'\\]", "", expanded), cwd, depth + 1):
            return True
    # The program itself is only known to the shell: `$g commit`, eval "$x".
    return bool(_UNKNOWN_PROGRAM.search(command) and re.search(r"(?<![\w./-])(?:git|commit)(?![\w./-])", bare, re.ASCII))


def _git_alias(name: str, cwd: str) -> str:
    try:
        r = subprocess.run(["git", "config", "--get", f"alias.{name}"], cwd=cwd, capture_output=True, timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return decode_patch(r.stdout, "replace").strip()


def _named_dirs(command: str, cwd: str) -> tuple[list[str], bool]:
    """Every directory the command names with cd or -C, as far as it can be worked
    out, and whether there is one that cannot."""
    # Variables given a literal value once in the command itself.
    values: dict[str, str | None] = {"HOME": os.path.expanduser("~"), "PWD": cwd}
    for m in re.finditer(r"""(?:^|[\n;&|({]\s*|\bexport\s+)(\w+)=("[^"\n]*"|'[^'\n]*'|[^\s;&|)]*)""", command, re.ASCII):
        values[m[1]] = None if m[1] in values else re.sub(r"""^(["'])(.*)\1$""", r"\2", m[2])

    def literal(word: str) -> str | None:
        w = re.sub(r"[\"']", "", re.sub(r"""^(["'])(.*)\1$""", r"\2", word))
        for _ in range(5):
            if "$" not in w:
                break
            w = re.sub(r"\$\{?(\w+)\}?", lambda m: m[0] if values.get(m[1]) is None else values[m[1]], w, flags=re.ASCII)
        if w == "~" or w.startswith("~/"):
            w = os.path.expanduser("~") + w[1:]
        return None if re.search(r"[$`*?\[\\]", w) else w

    dirs = [cwd]
    unknown = False
    pattern = (
        r"""(?:(?:^|[\n;&|({]\s*|\b(?:then|do|else)\s+)(?:cd|pushd)|\bgit(?:\s+--?[\w-]+(?:=\S+)?)*\s+-C)[ \t]+"""
        r"""("(?:[^"\\]|\\.)*"|'[^']*'|\$\([^)]*\)|[^\s;&|)]+)"""
    )
    for m in re.finditer(pattern, command, re.ASCII):
        if m[1] in ("-", "--"):
            continue
        if re.match(r'^"?\$\(\s*git rev-parse --show-toplevel\s*\)"?$', m[1]):
            continue
        to = literal(m[1])
        if to is None:
            unknown = True
            continue
        # A relative directory may start from any one named before it.
        for start in [cwd] if os.path.isabs(to) else list(dirs):
            d = os.path.abspath(os.path.join(start, to))
            if d not in dirs and os.path.isdir(d):
                dirs.append(d)
    return dirs, unknown


def _top_level(directory: str) -> str | None:
    try:
        r = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=directory, capture_output=True, timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (decode_patch(r.stdout).strip() or None) if r.returncode == 0 else None


def commit_plan(command: str, cwd: str) -> dict:
    """What to scan before ``command`` runs, because it may commit it: ``steps`` in
    the working tree, ``staged`` repositories to scan besides those a literal
    ``git commit`` names, ``unknown_dir`` when the command changes to a
    directory only the shell can work out, and ``wide`` when it is not a plain
    command, so more than its own files may be scanned."""
    plain = _plain_plan(command, cwd)
    if plain is not None:
        return plain
    # Commas and brackets too: run(["git", "commit"]) in a script on the command line.
    bare = re.sub(r"[,\[\]]", " ", re.sub(r"[\"'\\]", "", command.replace("\\\n", " ")))
    if not _could_commit(command, bare, cwd):
        return {"steps": [], "staged": [], "unknown_dir": False, "wide": False}
    dirs, unknown = _named_dirs(command, cwd)
    roots = list(dict.fromkeys(t for t in map(_top_level, dirs) if t is not None))
    added = _added_paths(command, bare, cwd, dirs)
    # Ignored files too when something is added by force.
    force = bool(re.search(r"(?<![\w-])(?:add|stage)\b[^;&|\n]*\s-(?:[A-Za-z]*f|-f)", bare, re.ASCII))
    return {
        "steps": [
            *({"dir": d, "git_opts": [], "specs": [_WHOLE_TREE], "untracked": added is None, "force": added is None and force}
              for d in roots),
            *(added or []),
        ],
        "staged": roots,
        "unknown_dir": unknown,
        "wide": True,
    }


_MAYBE_CD = re.compile(r"<<|\|\||\(\)|\b(?:if|case|for|while|until|function)\b")
# Verbs that put an untracked file into the index.
_GIT_ADDS = frozenset({"add", "stage", "update-index", "gui", "citool"})


def _added_paths(command: str, bare: str, cwd: str, dirs: list[str]) -> list[dict] | None:
    """The untracked files ``command`` could add: what its ``git add`` calls name
    when all of them are literal, nothing when it has none, None for any of them."""
    from .hook import _GIT_CALL, _git_option_dir, _shell_dir_at

    count = _count_adds(command, bare, cwd)
    if count is None or (
        _UNKNOWN_PROGRAM.search(command) and re.search(r"(?<![\w./-])(?:git|add)(?![\w./-])", bare, re.ASCII)
    ):
        return None
    steps: list[dict] = []
    read = 0
    for m in re.finditer(_GIT_CALL + r"(?:add|stage)(?![\w-])", command):
        start = _shell_dir_at(command[:m.start()], cwd)
        where = None if start is None else _git_option_dir(m[1], start)
        call = _read_plain("git add " + re.split(r"[\n;&|)]", command[m.end():], maxsplit=1)[0])
        what = _taken("add", call[0]["words"][2:]) if call and len(call) == 1 else None
        if where is None or what is None or not os.path.isdir(where[0]):
            return None
        read += 1
        if what == "nothing":
            continue
        steps.append({"dir": where[0], "git_opts": where[1], **what})
        # The directory is a guess when a cd before it may not run, or is text for a file.
        if _MAYBE_CD.search(command[:m.start()]):
            for d in dirs:
                other = _git_option_dir(m[1], d)
                if other is not None and os.path.isdir(other[0]) and other[0] != where[0]:
                    steps.append({"dir": other[0], "git_opts": other[1], **what})
    return steps if read >= count else None


def _count_adds(command: str, bare: str, cwd: str, depth: int = 0) -> int | None:
    """How many calls in ``bare`` could add untracked files, or None when that cannot be told."""
    count = 0
    for m in _GIT_WORD.finditer(bare):
        options, verb = m[1], m[2]
        if re.search(r"\balias\.", options, re.IGNORECASE):
            return None
        if not verb:
            if re.search(r"\b(?:xargs|parallel)\b", bare):
                return None
            continue
        if re.search(r"[$`*?{<(]", verb):
            return None
        if verb in _GIT_ADDS:
            count += 1
        elif options and _GIT_ADDS.intersection(_words_of_call(command, bare, m)):
            return None
        if verb in _GIT_READ_ONLY or verb in _GIT_OTHER or verb in _GIT_COMMITS or not re.fullmatch(r"[\w-]+", verb, re.ASCII):
            continue
        alias = _git_alias(verb, cwd)
        if not alias:
            continue
        if alias.startswith("!") or depth > 5:
            return None
        expanded = f"git {alias}"
        if _count_adds(expanded, re.sub(r"[\"'\\]", "", expanded), cwd, depth + 1) != 0:
            return None
    return count


# ── Reading the changes ──────────────────────────────────────────────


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
            "-c", "core.quotePath=false", "-c", "diff.autoRefreshIndex=false", "diff", "-U0", "--no-color", "--no-ext-diff",
            "--no-textconv", "--text", "--diff-filter=ACMRT", "--", *specs,
        ], directory, env=env)
    except RuntimeError as exc:
        # git add refuses the same names, and then stages nothing.
        if re.search(r"pathspec|outside repository", str(exc), re.IGNORECASE):
            return ""
        raise
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
