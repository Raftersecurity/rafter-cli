"""Warnings on stderr, each printed once per process."""
from __future__ import annotations

import re
import sys

#: Characters a terminal acts on or hides: C0/C1 controls, line separators,
#: zero-width and bidirectional marks, and surrogates. Same set as
#: node/src/core/warn-once.ts.
_UNSAFE = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff\\ud800-\\udfff]")

_seen: set[str] = set()


def escape_unsafe(text: str) -> str:
    """``text`` with every unsafe character written as a ``\\uXXXX`` escape."""
    return _UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def warn_once(message: str) -> None:
    """Print a warning to stderr, once per process: one command loads the config
    and the policy several times. Newlines pass; other control characters are
    escaped, because a message may quote text from a file in the repository.
    """
    if message in _seen:
        return
    _seen.add(message)
    print("\n".join(escape_unsafe(line) for line in message.split("\n")), file=sys.stderr)


def reset_warnings() -> None:
    """For tests, which run many "processes" in one."""
    _seen.clear()
