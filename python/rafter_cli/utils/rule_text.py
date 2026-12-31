"""Read a file of rules that a person writes: policy, ignore list, patterns."""
from __future__ import annotations

import sys
from pathlib import Path


def read_rule_text(path: Path) -> str:
    """UTF-8, with or without a byte order mark. A byte that is not UTF-8 reads
    as U+FFFD, as in Node, so one bad byte does not drop the other rules. The
    rule holding it can no longer match, so say so."""
    data = path.read_bytes()
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        print(
            f"Warning: {path} is not valid UTF-8; rules with other characters will not match. Save it as UTF-8.",
            file=sys.stderr,
        )
        return data.decode("utf-8-sig", "replace")
