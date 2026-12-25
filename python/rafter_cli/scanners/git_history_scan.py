"""Scan a repository's git history with the patterns engine (sable-28lv)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile

from ..utils.git_diff import DIFF_PREFIXES, AddedDiffLine, AddedLineParser
from ..utils.time_budget import TimeBudget
from .git_diff_scan import readable_text
from .regex_scanner import RegexScanner, ScanResult


def git_repo_root(dir_path: str) -> str:
    """The repository root containing dir_path.

    Raises when dir_path is not inside a git work tree, so `--history` never
    reports a clean scan of a history it could not read.
    """
    try:
        r = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=dir_path, capture_output=True, text=True, encoding=sys.getfilesystemencoding(), errors="surrogateescape",
        )
    except OSError as exc:
        raise RuntimeError(f"--history: git is not available: {exc}") from exc
    if r.returncode != 0:
        raise RuntimeError(f"--history: not a git repository: {dir_path}")
    return r.stdout.strip()


# git options for reading the lines commits add. No repository setting may leave a
# line out (`log.showRoot`, `diff.relative`) or change it (drivers).
LOG_CONFIG = [
    "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", "-c", "log.showRoot=true", "-c", "diff.relative=false",
]
# `--cc` shows what a merge added by itself, such as a conflict resolution.
LOG_PATCH = [
    "log", "-p", "-U0", "--cc", "--no-color", "--no-ext-diff", "--no-textconv", "--no-show-signature", "--text", *DIFF_PREFIXES,
    "--format=commit %H",
]


def merged_binary_lines(
    repo_root: str, commit: str, file: str, git_opts: list[str] | None = None, budget: TimeBudget | None = None,
) -> list[AddedDiffLine]:
    """The lines of a binary file a merge wrote, which its combined diff does not
    show: those no parent's copy holds."""
    def git(*args: str) -> str:
        return (budget or TimeBudget()).run(
            ["git", *(git_opts or []), "--no-replace-objects", *args], cwd=repo_root, capture_output=True, check=True,
        ).stdout.decode("utf-8", errors="replace")

    content = git("cat-file", "blob", f"{commit}:{file}").split("\n")
    held: set[str] = set()
    for parent in git("rev-parse", f"{commit}^@").split():
        try:
            held.update(git("cat-file", "blob", f"{parent}:{file}").split("\n"))
        except subprocess.CalledProcessError:
            pass  # This parent has no such file.
    return [AddedDiffLine(file=file, line=i + 1, text=text, commit=commit)
            for i, text in enumerate(content) if text not in held]


def read_added_lines(repo_root: str, args: list[str], on_added) -> None:
    """Run `git <args>`, a patch log, and hand each added line to ``on_added``.
    Streamed line by line, so memory holds one line whatever the size of the
    history."""
    binaries: list[tuple[str, str]] = []
    parser = AddedLineParser(lambda commit, file: binaries.append((commit, file)))
    # stderr goes to a file: a pipe nobody drains until stdout ends could fill
    # and stall git.
    with tempfile.TemporaryFile() as errf:
        proc = subprocess.Popen(["git", *args], cwd=repo_root, stdout=subprocess.PIPE, stderr=errf)
        assert proc.stdout is not None
        # Split on \n only (as the Node scanner does); a bare CR inside a line
        # is content, not a line break.
        for raw in proc.stdout:
            line = raw.decode("utf-8", errors="replace").rstrip("\n")
            if line.endswith("\r"):
                line = line[:-1]
            added = parser.feed(line)
            if added is not None:
                on_added(added)
        code = proc.wait()
        errf.seek(0)
        stderr = errf.read().decode("utf-8", errors="replace")
    # An empty repository has no history to read; git says so with exit 128.
    if code != 0 and "does not have any commits" not in stderr:
        raise RuntimeError(f"git log failed (exit {code}): {stderr.strip()}")
    for commit, file in binaries:
        for added in merged_binary_lines(repo_root, commit, file):
            on_added(added)


class Findings:
    """Findings by file, one for each place and secret."""

    def __init__(self, scanner: RegexScanner) -> None:
        self._scanner = scanner
        self._by_file: dict[str, dict[tuple, object]] = {}

    def add(self, file: str, line: int, text: str, commit: str | None = None, known: set | None = None) -> None:
        """``known`` holds ``(file, secret)`` for what is reported already, at whatever line."""
        for m in self._scanner.scan_line(readable_text(text), line):
            if known and (file, m.match) in known:
                continue
            found = self._by_file.setdefault(file, {})
            key = (m.line, m.column, m.match)
            # The same secret re-added at the same place in a later commit is one finding.
            if key not in found:
                m.commit = commit
                found[key] = m

    def results(self) -> list[ScanResult]:
        return [ScanResult(file=f, matches=list(found.values())) for f, found in self._by_file.items()]


def scan_git_history(dir_path: str, custom_patterns=None) -> list[ScanResult]:
    """Scan every line ever added in the repository's history.

    Reads the same commits as `betterleaks git` (`git log -p -U0
    --full-history --all`).

    Files are reported as absolute paths under the repo root and lines as the
    line number in the commit that added them, the same shape betterleaks
    history results take once made absolute, so the union merges the two.
    """
    repo_root = git_repo_root(dir_path)
    findings = Findings(RegexScanner(custom_patterns))
    try:
        read_added_lines(
            repo_root, [*LOG_CONFIG, *LOG_PATCH, "--full-history", "--all"],
            lambda added: findings.add(os.path.join(repo_root, added.file), added.line, added.text),
        )
    except (RuntimeError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(f"--history: {exc}") from exc
    return findings.results()
