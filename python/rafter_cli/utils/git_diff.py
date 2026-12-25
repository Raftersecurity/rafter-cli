"""Parse unified git diff output for added/modified lines (+ side only)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .time_budget import TimeBudget

# The path prefixes the parser expects, whatever `diff.noprefix`,
# `diff.mnemonicPrefix` or `diff.srcPrefix` say: without them a directory named
# `a` or `b` is read as a prefix.
DIFF_PREFIXES = ["--src-prefix=a/", "--dst-prefix=b/"]

_ESCAPES = {"a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r"}


def unquote_path(p: str) -> str:
    """A path as git quotes one that holds a quote, a backslash or a control character."""
    if not (len(p) > 1 and p.startswith('"') and p.endswith('"')):
        return p
    out = bytearray()
    for octal, char, plain in re.findall(r"\\([0-7]{3})|\\(.)|([^\\]+)", p[1:-1]):
        out += bytes([int(octal, 8) & 0xFF]) if octal else (plain or _ESCAPES.get(char, char)).encode("utf-8", "surrogateescape")
    return out.decode("utf-8", "surrogateescape")


HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
NO_NEWLINE_RE = re.compile(r"^\\ No newline at end of file$")
# A merge's combined diff: one more "@" than it has parents.
COMBINED_HUNK_RE = re.compile(r"^(@{3,}) (?:-\d+(?:,\d+)? )+\+(\d+)(?:,\d+)? @{3,}")
COMMIT_RE = re.compile(r"^commit ([0-9a-f]{40,64})$")
COMBINED_DIFF_RE = re.compile(r"^diff --(?:cc|combined) (.*)$")


@dataclass(frozen=True)
class AddedDiffLine:
    """One added line from a unified diff."""

    file: str  # repo-relative, forward slashes
    line: int  # 1-based line in the post-change file
    text: str  # content without leading '+'
    commit: str | None = None  # set when the patch is a log with "commit <sha>" lines


def normalize_diff_path(raw: str) -> str:
    """Strip git's a/ or b/ prefix from a diff path header."""
    p = raw.strip()
    # In a quoted name a backslash is a character of the name, not a separator.
    p = unquote_path(p) if p.startswith('"') else p.replace("\\", "/")
    if p.startswith("b/"):
        p = p[2:]
    elif p.startswith("a/"):
        p = p[2:]
    return p


def decode_patch(raw: bytes, errors: str = "surrogateescape") -> str:
    """git's output as text. Never ``text=True``: that turns a lone carriage return
    into a line break, and what follows it no longer starts with ``+``."""
    return raw.decode("utf-8", errors)


def parse_unified_diff_added_lines(
    patch: str, budget: TimeBudget | None = None, on_merged_binary=None,
) -> list[AddedDiffLine]:
    """Extract added lines from a unified diff. Ignores context and deletions."""
    parser = AddedLineParser(on_merged_binary)
    # Split on \n / \r\n ONLY (mirror the Node parser). str.splitlines() also
    # breaks on bare CR, form-feed, NEL, U+2028/2029 — which would split an
    # added line's content onto a token that no longer starts with '+', silently
    # dropping a secret that the Node side catches (parity-critical).
    results = []
    for n, raw_line in enumerate(re.split(r"\r?\n", patch)):
        if budget and n % 4096 == 0:
            budget.check()
        added = parser.feed(raw_line)
        if added is not None:
            results.append(added)
    return results


class AddedLineParser:
    """The same parser, one line at a time, for diffs too large to hold in
    memory (`git log -p` over a whole history). Lines must arrive without
    their trailing newline.

    In a merge's combined diff (`--cc`) a line counts as added when no parent has
    it. git shows a binary file there as "differ" even with `--text`, so
    `on_merged_binary` gets its commit and name."""

    def __init__(self, on_merged_binary=None) -> None:
        self.current_file: str | None = None
        self.new_line = 0
        self.commit: str | None = None
        self.parents = 1
        self.combined_path: str | None = None
        self.on_merged_binary = on_merged_binary

    def feed(self, raw_line: str) -> AddedDiffLine | None:
        if NO_NEWLINE_RE.match(raw_line):
            return None

        header = COMMIT_RE.match(raw_line)
        combined = COMBINED_DIFF_RE.match(raw_line)
        if header or combined or raw_line.startswith("diff --git "):
            if header:
                self.commit = header.group(1)
            self.combined_path = unquote_path(combined.group(1)) if combined else None
            self.parents = 1
            self.current_file = None
            self.new_line = 0
            return None

        if self.combined_path is not None and self.new_line <= 0:
            if raw_line.startswith("deleted file mode "):
                self.combined_path = None
            elif raw_line == "Binary files differ" and self.on_merged_binary:
                self.on_merged_binary(self.commit or "", self.combined_path)

        if raw_line.startswith("Binary files ") and raw_line.endswith(" differ"):
            self.current_file = None
            self.new_line = 0
            return None

        # `+++ `/`--- ` are file headers ONLY in the file-header region (before
        # the first `@@`, where new_line is still 0). Inside a hunk body
        # (new_line > 0) a line like `++ x` serializes as `+++ x` and is ADDED
        # CONTENT, not a header — guarding on new_line keeps it from corrupting
        # current_file.
        if self.new_line <= 0 and raw_line.startswith("+++ "):
            path_part = raw_line[4:].strip()
            if path_part == "/dev/null":
                self.current_file = None
            else:
                self.current_file = normalize_diff_path(path_part)
            self.new_line = 0
            return None

        if self.new_line <= 0 and raw_line.startswith("--- "):
            return None

        hunk = HUNK_HEADER_RE.match(raw_line)
        if hunk:
            self.new_line = int(hunk.group(1))
            return None

        merge_hunk = COMBINED_HUNK_RE.match(raw_line)
        if merge_hunk:
            self.parents = len(merge_hunk.group(1)) - 1
            self.new_line = int(merge_hunk.group(2))
            return None

        if not self.current_file or self.new_line <= 0:
            return None

        if self.parents > 1:
            # One column per parent. A "-" marks a line the result does not have.
            columns = raw_line[:self.parents]
            if "-" in columns:
                return None
            at = self.new_line
            self.new_line += 1
            if columns != "+" * self.parents:
                return None
            return AddedDiffLine(file=self.current_file, line=at, text=raw_line[self.parents:], commit=self.commit)

        # Any '+' line here is added content (real headers were consumed above
        # while new_line <= 0). Do NOT exclude '+++...': an added line whose
        # content starts with '++' would otherwise be dropped, missing a secret.
        if raw_line.startswith("+"):
            added = AddedDiffLine(file=self.current_file, line=self.new_line, text=raw_line[1:], commit=self.commit)
            self.new_line += 1
            return added

        if raw_line.startswith(" "):
            self.new_line += 1
        return None
