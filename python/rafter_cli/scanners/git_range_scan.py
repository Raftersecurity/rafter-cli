"""What a commit range carries: the lines each of its commits adds. A key added
in one commit and removed in the next is in neither end of the range, but it
is pushed all the same.

Twin of node/src/scanners/git-range-scan.ts.
"""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field

from ..utils.git_diff import AddedDiffLine, decode_patch, parse_unified_diff_added_lines
from .git_history_scan import LOG_CONFIG, LOG_PATCH, Findings, read_added_lines
from .regex_scanner import RegexScanner, ScanResult

# Replace refs change what git shows here, not what a push sends.
_NO_REPLACE = "--no-replace-objects"


@dataclass
class Range:
    # Arguments for `git log` that select the range's commits; empty when there are none to walk.
    revs: list[str] = field(default_factory=list)
    # Also scan `git diff <this>`, for a form that is not a list of commits.
    diff: str | None = None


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
            cwd=cwd, capture_output=True, text=True,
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
    return Range(revs=[f"{start}..{end}" if start else end, *skip])


@dataclass
class RangeScan:
    # Findings at absolute paths under the repo root.
    files: list[ScanResult]
    commits: int
    added_lines: int


def scan_git_range(repo_root: str, cwd: str | None, range_: Range, custom_patterns=None) -> RangeScan:
    """Scan ``range_`` with the patterns engine. Each finding names the first commit that added it."""
    files = Findings(RegexScanner(custom_patterns))
    commits = 0
    added_lines = 0

    def add_file(added: AddedDiffLine) -> None:
        nonlocal added_lines
        added_lines += 1
        files.add(os.path.join(repo_root, added.file), added.line, added.text, added.commit)

    def git(args: list[str]) -> str:
        return decode_patch(subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=True).stdout, "replace")

    if range_.revs:
        read_added_lines(
            repo_root, [_NO_REPLACE, *LOG_CONFIG, *LOG_PATCH, "--reverse", *range_.revs, "--"], add_file)
        commits = int(git([_NO_REPLACE, "rev-list", "--count", *range_.revs, "--"]).strip())
    if range_.diff:
        patch = git(["-c", "core.fsmonitor=false", "-c", "diff.relative=false", "diff", "-U0", "--no-color", "--no-ext-diff",
                     "--no-textconv", "--text", range_.diff, "--"])
        for added in parse_unified_diff_added_lines(patch):
            add_file(added)
    return RangeScan(files=files.results(), commits=commits, added_lines=added_lines)
