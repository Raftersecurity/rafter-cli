"""What a shell command may commit, for the PreToolUse hook.

The hook runs before the command, so the index does not hold yet what the
command stages itself (sable-k770). One rule: a command that could commit has
every change to a tracked file scanned, besides what is staged, and untracked
files as far as something in the command could add them: none, the paths its
literal ``git add`` calls name, or all of them when a variable, an alias, xargs
or anything else unread could be a ``git add``. The scan narrows further only
for a plain command, and plain is small on purpose (_read_plain, _plain_plan):
what the reader does not know makes the scan wider, never narrower.

This stops an agent that commits a key by accident. One that tries to hide a key
can always win against a check that reads command text; the git hook is the real
gate.

The git pre-commit hook covers what is accepted here: what the command writes to
a file itself is not on disk yet, a script or make target that runs ``git add``
inside is not seen, and neither is what comes from a patch or another commit.

Twin of node/src/commands/hook/would-stage.ts.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile

from ..utils.git_diff import DIFF_PREFIXES, decode_patch
from ..utils.time_budget import TimeBudget

_WHOLE_TREE = ":/"

# ── Reading a plain command ──────────────────────────────────────────

# Safe characters and simple quoted strings. Not ``~``, which only the shell expands.
_WORD = re.compile(r"""(?:[A-Za-z0-9_./@%+=:,-]+|'[^'\r]*'|"[^"$`\\\r]*")+""")
# The one way to write a message as a heredoc.
_HEREDOC_MESSAGE = re.compile(r"""\"\$\(cat <<'(\w+)'(?=\n)""", re.ASCII)
_NEXT = re.compile(r"[ \t]*(&&|;|\n|\Z)[ \t\n]*|[ \t]+")


def _read_plain(command: str) -> list[tuple[list[str], str]] | None:
    """The commands of a list joined by ``&&``, ``;`` or line ends, made of plain
    words, each with the operator after it. None for anything else, and at the
    first character it does not know."""
    s = command.strip()
    segments: list[tuple[list[str], str]] = []
    words: list[str] = []
    at = 0
    while at < len(s):
        word = _WORD.match(s, at)
        if word:
            words.append(re.sub(r"""'([^']*)'|"([^"]*)\"""", lambda m: m[1] if m[1] is not None else m[2], word[0]))
            at = word.end()
        else:
            heredoc = _HEREDOC_MESSAGE.match(s, at)
            if not heredoc:
                return None
            # The shell ends it at the first line that is the delimiter.
            end = f"\n{heredoc[1]}\n"
            close = s.find(end, heredoc.end())
            if close == -1 or not s.startswith(')"', close + len(end)):
                return None
            words.append(s[heredoc.end() + 1:close])
            at = close + len(end) + 2
        following = _NEXT.match(s, at)
        if not following:
            return None
        at = following.end()
        if following[1] is not None:
            segments.append((words, following[1]))
            words = []
    return None if words else segments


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

# The options read, with how many words each takes after it. Any other makes a command not plain.
_OPTIONS: dict[str, dict[str, int]] = {
    "add": {"-A": 0, "--all": 0, "-u": 0, "--update": 0, "-f": 0, "--force": 0, "-v": 0, "--verbose": 0},
    "commit": {
        "-m": 1, "--message": 1, "-am": 1, "-qm": 1, "-qam": 1, "-aqm": 1, "-F": 1, "--file": 1, "--author": 1,
        "-a": 0, "--all": 0, "-q": 0, "--quiet": 0, "-s": 0, "--signoff": 0, "-v": 0, "--verbose": 0, "-n": 0, "--no-verify": 0,
        "--amend": 0, "--no-edit": 0, "--allow-empty": 0,
    },
    "status": {"-s": 0, "--short": 0, "-b": 0, "--branch": 0, "-sb": 0, "--porcelain": 0},
    "diff": {"--cached": 0, "--staged": 0, "--stat": 0, "--name-only": 0, "--name-status": 0},
    "log": {"--oneline": 0, "--stat": 0, "-n": 1, "-1": 0, "-2": 0, "-3": 0, "-5": 0, "-10": 0},
}


def _taken(verb: str, args: list[str]) -> dict | str | None:
    """What a plain git call takes from the working tree, ``"nothing"``, or None when
    an option is not known."""
    known = _OPTIONS.get(verb)
    if known is None:
        return None
    used: set[str] = set()
    specs: list[str] = []
    options = True
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if options and arg == "--":
            options = False
        elif not arg.startswith("-"):
            specs.append(arg)
        else:
            name = arg.split("=", 1)[0] if arg.startswith("--") else arg
            takes = known.get(name) if options else None
            if takes is None or (arg != name and takes == 0):
                return None
            if takes == 1 and arg == name:
                if i == len(args):
                    return None
                i += 1
            used.add(name)
    if verb not in ("add", "commit"):
        return "nothing"
    update = bool(used & {"-u", "--update"})
    if not specs:
        if not update and not used & {"-A", "-a", "--all", "-am", "-qam", "-aqm"}:
            return "nothing"
        specs.append(_WHOLE_TREE)
    return {"specs": specs, "untracked": verb == "add" and not update, "force": verb == "add" and bool(used & {"-f", "--force"})}


# A directory CDPATH has no say in.
_EXPLICIT_DIR = re.compile(r"^(?:\.\.?)?/|^\.\.?\Z")


def _plain_plan(command: str, cwd: str) -> dict | None:
    """The plan of a plain command, or None when it is not plain enough to narrow the scan."""
    segments = _read_plain(command)
    if segments is None or os.environ.get("CDPATH"):
        return None
    directory = cwd
    if segments and segments[0][0][0] == "cd":
        words, after = segments.pop(0)
        if len(words) != 2 or after != "&&" or not _EXPLICIT_DIR.match(words[1]):
            return None
        directory = os.path.abspath(os.path.join(cwd, words[1]))
        if not _is_directory(directory):
            return None
    steps: list[dict] = []
    up_to_commit = 0
    commits = False
    for words, _ in segments:
        what = _taken(words[1], words[2:]) if words[0] == "git" and len(words) > 1 else None
        if what is None:
            return None
        if what != "nothing":
            steps.append({"dir": directory, "git_opts": [], **what})
        if words[1] == "commit":
            commits = True
            up_to_commit = len(steps)
    return {"steps": steps[:up_to_commit], "staged": [directory] if commits else [], "unknown_dir": False, "wide": False, "commits": commits}


# ── The wide scan ────────────────────────────────────────────────────

_GIT_WORD = re.compile(
    r"(?:^|[^\w./@:-]|\s-O)(?:[\w.~/-]+/)?git(?![\w.:@=/-])((?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S+)?)*)\s*([^\s;|&)]*)", re.ASCII)
# An alias the command sets itself: git does not know it yet.
_ALIAS_SET = re.compile(r"\balias\.", re.IGNORECASE)
_SUBMODULE_COMMANDS = re.compile(r"\bsubmodule\b.*\bforeach\b", re.DOTALL)
# Only horizontal space follows a separator: a newline is a separator itself, so a
# run of newlines is not rescanned from each one.
_UNKNOWN_PROGRAM = re.compile(
    r"""(?:^|[\n;&|({!`][^\S\n]*|\b(?:then|do|else|sudo|env|exec|command|xargs)\s+)(?:["']?\$[\w{(]|`|eval\b)""", re.ASCII)


# Each run stops at the first character that decides the match, so no run is
# rescanned from each of its positions.
_SEPARATOR_IN_VALUE = re.compile(
    r"""\s-[cC]\s+(?:[^\s"'`$]*["'][^"'\n;&|]*[\n;&|]|(?:[^\s"'`$]*["'])?(?:[^\s"'`$]|\$(?!\())*(?:\$\(|`))""")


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
    if _ALIAS_SET.search(bare):
        return True
    for m in _GIT_WORD.finditer(bare):
        options, verb = m[1], m[2]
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
        if to is None or (os.environ.get("CDPATH") and not _EXPLICIT_DIR.match(to)):
            unknown = True
            continue
        # A relative directory may start from any one named before it.
        for start in [cwd] if os.path.isabs(to) else list(dirs):
            # ``git -C`` follows symbolic links before "..", the shell's cd does not.
            d = (os.path.realpath if "git" in m[0] else os.path.abspath)(os.path.join(start, to))
            if d not in dirs and _is_directory(d):
                dirs.append(d)
    return dirs, unknown


def _is_directory(directory: str) -> bool:
    """A directory the shell can change to."""
    return os.path.isdir(directory) and os.access(directory, os.X_OK)


def _submodules(root: str) -> list[str] | None:
    """The submodules of ``root``, which ``git submodule foreach`` runs its command in.
    None when git cannot say."""
    try:
        r = subprocess.run(["git", "submodule", "--quiet", "foreach", "--recursive", "pwd"], cwd=root, capture_output=True, timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return [d for d in decode_patch(r.stdout).split("\n") if d] if r.returncode == 0 else None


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
    directory only the shell can work out, ``wide`` when it is not a plain
    command, so more than its own files may be scanned, and ``commits`` when it
    could commit, so its own text may become a commit message."""
    plain = _plain_plan(command, cwd)
    if plain is not None:
        return plain
    # Commas and brackets too: run(["git", "commit"]) in a script on the command line.
    bare = re.sub(r"[,\[\]]", " ", re.sub(r"[\"'\\]", "", command.replace("\\\n", " ")))
    segments = _read_plain(command)
    only_echo = segments is not None and all(words[0] == "echo" for words, _ in segments)
    if only_echo or not _could_commit(command, bare, cwd):
        return {"steps": [], "staged": [], "unknown_dir": False, "wide": False, "commits": False}
    dirs, unknown = _named_dirs(command, cwd)
    roots = list(dict.fromkeys(t for t in map(_top_level, dirs) if t is not None))
    if _SUBMODULE_COMMANDS.search(bare):
        for root in list(roots):
            inside = _submodules(root)
            if inside is None:
                unknown = True
            else:
                roots += [d for d in inside if d not in roots]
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
        "commits": True,
    }


_MAYBE_CD = re.compile(
    r"<<|\|\||\(\)|\b(?:if|case|for|while|until|function|pushd|popd)\b|\bcd\b[^\n;&|]*\|")


def _maybe_cd(before: str) -> bool:
    """Whether a cd in ``before`` may not have run, or is text for a file."""
    chained = re.search(r"&&\s*cd\b", before)
    return bool(_MAYBE_CD.search(before) or (chained and re.search(r"[;\n]", before[chained.start() + 2:].lstrip())))


# Verbs that put an untracked file into the index.
_GIT_ADDS = frozenset({"add", "stage", "update-index", "gui", "citool"})


def _added_paths(command: str, bare: str, cwd: str, dirs: list[str]) -> list[dict] | None:
    """The untracked files ``command`` could add: what its ``git add`` calls name
    when all of them are literal, nothing when it has none, None for any of them."""
    from .hook import _GIT_CALL, _git_option_dir, _shell_dir_at

    count = _count_adds(command, bare, cwd)
    # A file moved or copied first is still under its old name.
    if count is None or re.search(r"(?<![\w./-])(?:mv|cp)\s", bare, re.ASCII) or (
        _UNKNOWN_PROGRAM.search(command) and re.search(r"(?<![\w./-])(?:git|add)(?![\w./-])", bare, re.ASCII)
    ):
        return None
    steps: list[dict] = []
    read = 0
    for m in re.finditer(_GIT_CALL + r"(?:add|stage)(?![\w-])", command):
        start = _shell_dir_at(command[:m.start()], cwd)
        where = None if start is None else _git_option_dir(m[1], start)
        rest = re.sub(r"[ \t]\d?>(?:&\d|[ \t]*/dev/null)(?=[ \t;&|)]|\Z)", "", command[m.end():].split("\n", 1)[0])
        call = _read_plain("git add " + re.split(r"[;&|)]", rest, maxsplit=1)[0])
        what = _taken("add", call[0][0][2:]) if call and len(call) == 1 else None
        if where is None or what is None or not _is_directory(where[0]):
            return None
        read += 1
        if what == "nothing":
            continue
        steps.append({"dir": where[0], "git_opts": where[1], **what})
        # Then the directory is a guess.
        if _maybe_cd(command[:m.start() + 1]):
            for d in dirs:
                other = _git_option_dir(m[1], d)
                if other is not None and _is_directory(other[0]) and other[0] != where[0]:
                    steps.append({"dir": other[0], "git_opts": other[1], **what})
    return steps if read >= count else None


def _count_adds(command: str, bare: str, cwd: str, depth: int = 0) -> int | None:
    """How many calls in ``bare`` could add untracked files, or None when that cannot be told."""
    if _ALIAS_SET.search(bare) or _SUBMODULE_COMMANDS.search(bare):
        return None
    count = 0
    for m in _GIT_WORD.finditer(bare):
        options, verb = m[1], m[2]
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
            "--no-textconv", "--text", *DIFF_PREFIXES, "--diff-filter=ACMRT", "--", *specs,
        ], directory, env=env)
    except RuntimeError as exc:
        # git add refuses the same names, and then stages nothing.
        if re.search(r"pathspec|outside repository", str(exc), re.IGNORECASE):
            return ""
        raise
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
