import os
import re

from ..scanners.regex_scanner import RegexScanner, ScanResult
from ..utils.git_diff import AddedDiffLine
from ..utils.time_budget import TimeBudget, TimeUp


_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1f\x7f]")
# UTF-16 or UTF-32.
_WIDE_TEXT = re.compile(r"(?:[\x20-\x7e]\x00{1,3}){8}")
_READABLE = re.compile(r"[\t\x20-\x7e]{8,}")


def readable_text(text: str) -> str:
    """A line as text, or the readable stretches of a line of a binary file, one per
    line. One NUL byte makes git call a file binary, and a key beside it is still a
    key (sable-bjwl). Compressed data, as in images and archives, holds next to no
    readable stretches, so it costs little and matches nothing."""
    if not _CONTROL.search(text):
        return text
    stretches = _READABLE.findall(text)
    if _WIDE_TEXT.search(text):
        stretches += _READABLE.findall(text.replace("\x00", ""))
    return "\n".join(stretches)


_PART = 65_536
# Longer than any token a pattern can match, so none is lost between two parts.
_OVERLAP = 8_192


def _scan_parts(scanner: RegexScanner, text: str, line: int, budget: TimeBudget | None) -> list:
    """Scan a very long line in parts, so the budget is checked between them."""
    if budget is None or len(text) <= _PART:
        return scanner.scan_line(text, line, budget)
    found: dict = {}
    for start in range(0, len(text), _PART - _OVERLAP):
        for m in scanner.scan_line(text[start:start + _PART], line, budget):
            found[(m.pattern.name, m.match)] = m
    return list(found.values())


def scan_added_diff_lines(
    added_lines: list[AddedDiffLine],
    repo_root: str,
    custom_patterns=None,
    budget: TimeBudget | None = None,
) -> list[ScanResult]:
    """Scan parsed git diff added lines with the patterns engine."""
    if not added_lines:
        return []

    scanner = RegexScanner(custom_patterns)
    by_file: dict[str, list] = {}

    def results() -> list[ScanResult]:
        return [ScanResult(file=f, matches=m) for f, m in by_file.items() if m]

    try:
        for entry in added_lines:
            matches = _scan_parts(scanner, readable_text(entry.text), entry.line, budget)
            if matches:
                by_file.setdefault(os.path.join(repo_root, entry.file), []).extend(matches)
    except TimeUp as exc:
        exc.partial = results()
        raise

    return results()
