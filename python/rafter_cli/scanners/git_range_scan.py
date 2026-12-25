"""What a commit range carries: the lines each of its commits adds, the commit
messages, and the message of an annotated tag at its end. A key added in one
commit and removed in the next is in none of the range's ends, but it is pushed
all the same.

Twin of node/src/scanners/git-range-scan.ts.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field

from ..utils.git_diff import DIFF_PREFIXES, AddedDiffLine, decode_patch, parse_unified_diff_added_lines
from ..utils.time_budget import TimeBudget
from .git_history_scan import LOG_CONFIG, LOG_PATCH, Findings, read_added_lines
from .regex_scanner import RegexScanner, ScanResult

# Replace refs change what git shows here, not what a push sends.
_NO_REPLACE = "--no-replace-objects"


@dataclass
class Range:
    # Arguments for `git log` that select the range's commits; empty when there are none to walk.
    revs: list[str] = field(default_factory=list)
    # The revision at the end, whose tag messages count.
    tip: str | None = None
    # Also scan `git diff <this>`, for a form that is not a list of commits.
    diff: str | None = None
    # The two ends of an a..b range, as commits or trees.
    ends: tuple[str, str] | None = None
    # `a...b`, which compares from the merge base.
    three_dot: bool = False


class CutOffRange(Exception):
    """A range whose ends cannot be compared in this clone."""


class BadRange(Exception):
    """A range git cannot read."""


def parse_range(cwd: str | None, range_: str, excludes: list[str] | None = None) -> Range:
    """Read `a..b`, `a...b` (the same commits: those in b and not in a), or a single
    revision, which stands for its commits up to HEAD and the uncommitted changes.
    ``excludes`` are revisions, or ref prefixes such as refs/remotes/origin, whose
    commits are left out.
    """
    def resolve(rev: str, type_: str) -> str | None:
        r = subprocess.run(
            ["git", _NO_REPLACE, "rev-parse", "--verify", "-q", "--end-of-options", f"{rev}^{{{type_}}}"],
            cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        return r.stdout.strip() if r.returncode == 0 else None

    def commit(rev: str) -> str:
        sha = resolve(rev, "commit")
        if not sha:
            raise BadRange(f"not a commit: {rev}")
        return sha

    skip = ["--not", *(f"--glob={e}" if e.startswith("refs/") else commit(e) for e in excludes)] if excludes else []

    parts = re.match(r"^(.*?)\.\.\.?(.*)$", range_)
    if not parts:
        # rev^! and rev^- are git's own ways to write a set of commits.
        if re.search(r"\^(?:!|-\d*)$", range_):
            return Range(revs=[range_, *skip])
        return Range(revs=[f"{commit(range_)}..{commit('HEAD')}", *skip], diff=range_)
    from_, to = parts.group(1) or "HEAD", parts.group(2) or "HEAD"
    end = resolve(to, "commit")
    start = resolve(from_, "commit")
    # Two trees have no commits between them.
    if not end:
        if not resolve(to, "tree") or not resolve(from_, "tree"):
            raise BadRange(f"bad range: {range_}")
        return Range(diff=range_)
    # The empty tree, the start of a range that includes a first commit.
    if not start and not resolve(from_, "tree"):
        raise BadRange(f"bad range: {range_}")
    return Range(revs=[f"{start}..{end}" if start else end, *skip], tip=to,
                 ends=(start or resolve(from_, "tree"), end), three_dot="..." in range_)


def _message_lines(label: str, message: str, commit: str | None = None) -> list[AddedDiffLine]:
    lines = message.rstrip("\n").split("\n")
    return [AddedDiffLine(file=label, line=i + 1, text=text, commit=commit) for i, text in enumerate(lines)]


def message_args(revs: list[str]) -> list[str]:
    """`git <these>` prints the messages of ``revs``, for ``commit_message_lines``."""
    return [_NO_REPLACE, "-c", "log.showSignature=false", "log", "-z", "--reverse", "--no-color", "--format=%H%n%B", *revs]


def commit_message_lines(output: str) -> tuple[int, list[AddedDiffLine]]:
    """The number of commits and the lines of their messages."""
    records = [r for r in output.split("\0") if r]
    lines: list[AddedDiffLine] = []
    for record in records:
        sha, _, message = record.partition("\n")
        lines += _message_lines(f"commit {sha[:12]} message", message, sha)
    return len(records), lines


def tag_message_lines(
    cwd: str | None, rev: str, git_opts: list[str] | None = None, budget: TimeBudget | None = None,
) -> list[AddedDiffLine]:
    """The message of ``rev`` when it is an annotated tag, and of each tag it tags."""
    def git(*args: str) -> str:
        return decode_patch((budget or TimeBudget()).run(
            ["git", *(git_opts or []), _NO_REPLACE, *args], cwd=cwd, capture_output=True, check=True,
        ).stdout, "replace")

    lines: list[AddedDiffLine] = []
    obj = git("rev-parse", "--verify", "--end-of-options", rev).strip()
    while git("cat-file", "-t", obj).strip() == "tag":
        header, blank, message = git("cat-file", "tag", obj).partition("\n\n")
        name = re.search(r"^tag (.*)$", header, re.M)
        if blank:
            lines += _message_lines(f"tag {name.group(1) if name else obj[:12]} message", message)
        obj = re.search(r"^object ([0-9a-f]+)$", header, re.M).group(1)
    return lines


@dataclass
class RangeScan:
    # Findings in files, at absolute paths under the repo root.
    files: list[ScanResult]
    # Findings in commit and tag messages.
    messages: list[ScanResult]
    commits: int
    added_lines: int
    # Set in a shallow clone when the result cannot be exact: (commits not scanned, ends compared).
    cut_off: tuple[list[str], bool] | None = None


def _shallow_boundary(cwd: str | None, git) -> set[str]:
    """The commits whose parents a shallow clone does not have."""
    file = os.path.join(cwd or os.getcwd(), git(["rev-parse", "--git-path", "shallow"]).strip())
    if not os.path.exists(file):
        return set()
    with open(file, encoding="utf-8") as f:
        return set(f.read().split())


def scan_git_range(repo_root: str, cwd: str | None, range_: Range, custom_patterns=None) -> RangeScan:
    """Scan ``range_`` with the patterns engine. Each finding names the first commit that added it."""
    scanner = RegexScanner(custom_patterns)
    files = Findings(scanner)
    messages = Findings(scanner)
    commits = 0
    added_lines = 0

    # git shows a commit at a shallow boundary as adding every file it holds.
    not_scanned: dict[str, None] = {}

    def add_file(added: AddedDiffLine) -> None:
        nonlocal added_lines
        if added.commit in not_scanned:
            return
        added_lines += 1
        files.add(os.path.join(repo_root, added.file), added.line, added.text, added.commit)

    def add_message(line: AddedDiffLine) -> None:
        messages.add(line.file, line.line, line.text, line.commit)

    def git(args: list[str]) -> str:
        return decode_patch(subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=True).stdout, "replace")

    parentless: list[str] = []
    shallow = False
    if range_.revs:
        boundary = _shallow_boundary(cwd, git)
        shallow = bool(boundary)
        if shallow:
            def rev_list(*args: str) -> list[str]:
                return git([_NO_REPLACE, "rev-list", *args, "--"]).split()

            parentless = rev_list("--max-parents=0", *range_.revs)
            # A root commit in the range while the history of its start is cut off: git
            # cannot tell which commits are new, so none of their changes can be trusted.
            is_commit = range_.ends and git([_NO_REPLACE, "cat-file", "-t", range_.ends[0]]).strip() == "commit"
            lost = (is_commit and any(sha not in boundary for sha in parentless)
                    and any(sha in boundary for sha in rev_list("--max-parents=0", range_.ends[0])))
            skip = rev_list(*range_.revs) if lost else [sha for sha in parentless if sha in boundary]
            not_scanned.update(dict.fromkeys(skip))
        read_added_lines(
            repo_root, [_NO_REPLACE, *LOG_CONFIG, *LOG_PATCH, "--reverse", *range_.revs, "--"], add_file)
        commits, lines = commit_message_lines(git(message_args([*range_.revs, "--"])))
        for line in lines:
            add_message(line)
    if range_.tip:
        for line in tag_message_lines(cwd, range_.tip):
            add_message(line)
    # In place of the commits left out: what differs between the two ends.
    diffs = [range_.diff] if range_.diff else None
    if not diffs and not_scanned and range_.ends:
        start, end = range_.ends
        if range_.three_dot and git([_NO_REPLACE, "cat-file", "-t", start]).strip() == "commit":
            try:
                start = git([_NO_REPLACE, "merge-base", start, end]).strip()
            except subprocess.CalledProcessError:
                raise CutOffRange("the two sides have no common commit in this clone, so they cannot be compared") from None
        diffs = [start, end]
    if diffs:
        patch = git(["-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "-c", "diff.relative=false", "diff", "-U0", "--no-color", "--no-ext-diff",
                     "--no-textconv", "--text", *DIFF_PREFIXES, *diffs, "--"])
        for added in parse_unified_diff_added_lines(patch):
            add_file(added)
    in_messages = messages.results()
    for r in in_messages:
        r.not_a_file = True
    found = files.results()
    # Where history is cut off, git can also count old commits as part of the range.
    inexact = shallow and bool(parentless or found or in_messages)
    return RangeScan(
        files=found, messages=in_messages, commits=commits, added_lines=added_lines,
        cut_off=(list(not_scanned), bool(diffs)) if inexact else None,
    )
