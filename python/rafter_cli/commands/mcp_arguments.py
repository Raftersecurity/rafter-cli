"""Read an MCP tool call's arguments. Keep in step with node/src/commands/mcp/arguments.ts.

Both read fixtures/mcp-argument-cases.json in their tests.
"""
from __future__ import annotations

import functools
import json
import math
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

_MAX_SAFE_INTEGER = 2**53 - 1
_NUMBER = re.compile(r"[+-]?[0-9]+(?:_[0-9]+)*(?:\.[0-9]*)?(?:[eE][+-]?[0-9]{1,3})?")
_TRUE = ("true", "t", "yes", "y", "on", "1")
_FALSE = ("false", "f", "no", "n", "off", "0")


class InvalidArguments(ValueError):
    def __init__(self, tool: str, problem: str):
        super().__init__(f'Invalid arguments for "{tool}": {problem}')


def check_arguments(tool: str, schema: dict, args: dict | None) -> dict:
    """A tool call's arguments as the types in the tool's inputSchema, or an
    InvalidArguments error that names the argument.

    Lenient where the meaning is clear, because clients differ: "5", 5.0 and
    " 5 " are the integer 5, "yes" and 1 are true, '["a"]' is a list, 5 is the
    text "5". An optional argument that is null counts as left out, and so does
    an empty one, except a list, and the text "null". An argument the tool does
    not have is ignored.
    """
    args = args or {}
    out: dict = {}
    for name, prop in schema.get("properties", {}).items():
        required = name in schema.get("required", [])
        value = args.get(name)
        if value == "null" and not required and name != "rules":
            value = None
        if value is None:
            if required:
                raise InvalidArguments(tool, f'missing required field "{name}"')
            continue
        if value == "" and name != "rules":
            # An empty command is a command that does nothing.
            if tool == "evaluate_command":
                out[name] = value
            elif required:
                raise InvalidArguments(tool, f'"{name}" must not be empty')
            continue
        # The SDK describes ``X | None`` as anyOf X and null.
        kind = next((o for o in prop.get("anyOf", []) if o.get("type") != "null"), prop).get("type")
        reader, expected = _READERS.get(kind, (lambda v: v, ""))
        read = [] if value == "" else reader(value)
        if read is None:
            raise InvalidArguments(tool, f'"{name}" must be {expected}')
        # An empty list of rules would hide everything under the path.
        if name == "rules" and not any(rule.strip() for rule in read):
            raise InvalidArguments(tool, '"rules" must name a rule. Leave it out to cover every rule')
        out[name] = read
    return out


def _read_text(value) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    # JSON has one number type: 5.0 is 5, as in Node.
    return str(int(value) if float(value).is_integer() and abs(value) < 1e21 else value)


def _read_integer(value) -> int | None:
    if isinstance(value, str):
        text = value.strip()
        if not _NUMBER.fullmatch(text):
            return None
        value = float(text.replace("_", ""))
    if not isinstance(value, (int, float)) or value != value:
        return None
    return int(max(-_MAX_SAFE_INTEGER, min(_MAX_SAFE_INTEGER, value)))


def _read_boolean(value) -> bool | None:
    if not isinstance(value, (str, int, float)):
        return None
    text = (value if isinstance(value, (str, bool)) else _read_text(value))
    text = str(text).strip().lower()
    return True if text in _TRUE else False if text in _FALSE else None


def _read_list(value) -> list[str] | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return None
    if not isinstance(value, list):
        return None
    texts = [_read_text(item) for item in value]
    return None if None in texts else texts


_READERS = {
    "string": (_read_text, "a string"),
    "integer": (_read_integer, "an integer"),
    "boolean": (_read_boolean, "true or false"),
    "array": (_read_list, "a list of strings"),
}


def parse_timestamp(text: str) -> datetime | None:
    """The time a ``since`` argument names, in UTC, or None: ISO 8601,
    milliseconds since 1970, or RFC 2822. Without an offset it is UTC."""
    text = text.strip()
    if re.fullmatch(r"[0-9]{11,15}", text):
        reads = [lambda: datetime.fromtimestamp(int(text) / 1000, timezone.utc)]
    elif re.fullmatch(r"[0-9]{4}(-[0-9]{2})?", text):
        reads = [lambda: datetime.fromisoformat(f"{text}-01-01"[:10])]
    else:
        reads = [lambda: datetime.fromisoformat(text.upper())]
        if re.search(r"[0-9] [A-Za-z]{3} [0-9]", text):
            reads.append(lambda: parsedate_to_datetime(text))
        # What Node's Date reads besides, as far as it has one meaning.
        reads += [functools.partial(datetime.strptime, text.replace(",", ""), form)
                  for form in ("%Y/%m/%d", "%b %d %Y", "%B %d %Y", "%d %b %Y", "%d %B %Y")]
    for read in reads:
        try:
            time = read()
            return (time if time.tzinfo else time.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        except (ValueError, OverflowError, OSError, TypeError, IndexError):
            continue
    return None
