import os

from ..scanners.regex_scanner import RegexScanner, ScanResult
from ..utils.git_diff import AddedDiffLine
from ..utils.time_budget import TimeBudget, TimeUp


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
            matches = scanner.scan_line(entry.text, entry.line, budget)
            if matches:
                by_file.setdefault(os.path.join(repo_root, entry.file), []).extend(matches)
    except TimeUp as exc:
        exc.partial = results()
        raise

    return results()
