"""Warnings on stderr, each printed once per content of the file it is about."""
from __future__ import annotations

import re
import sys

#: Characters a terminal acts on or hides: C0/C1 controls, soft hyphen, line
#: separators, zero-width, bidirectional and tag marks, and surrogates. Same
#: set as node/src/core/warn-once.ts.
_UNSAFE = re.compile("[\\x00-\\x1f\\x7f-\\x9f\\xad\\u061c\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff\\ud800-\\udfff\\U000e0000-\\U000e007f]")

#: What was said about each file, for the content it had then.
_files: dict[str, tuple[bytes, set[str]]] = {}
_said: set[str] = set()


def escape_unsafe(text: str) -> str:
    """``text`` with every unsafe character written as a ``\\uXXXX`` escape
    (``\\u{XXXXX}`` above U+FFFF)."""

    def escape(m: re.Match) -> str:
        code = ord(m.group())
        return f"\\u{{{code:x}}}" if code > 0xFFFF else f"\\u{code:04x}"

    return _UNSAFE.sub(escape, text)


def reading_file(path, content: bytes) -> None:
    """The warnings that follow are about this file. Once it has changed, they are due again."""
    global _said
    file = _files.get(str(path))
    if file is None or file[0] != content:
        file = _files[str(path)] = (content, set())
    _said = file[1]


def warn_once(message: str) -> None:
    """Print a warning to stderr, once per content of the file it is about: one
    command loads the config and the policy several times, and the MCP server
    runs for days. Newlines pass; other control characters are escaped, because
    a message may quote text from a file in the repository.
    """
    if message in _said:
        return
    _said.add(message)
    print("\n".join(escape_unsafe(line) for line in message.split("\n")), file=sys.stderr)


def reset_warnings() -> None:
    """For tests, which run many "processes" in one."""
    global _said
    _files.clear()
    _said = set()
