"""Read a config file that rafter is about to add to. Twin of node/src/utils/config-file.ts."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .user_file import LeftAlone, write_user_file
from .yaml_edit import by_hand, edit_yaml

#: The events rafter adds hooks to; each holds a list of objects.
_HOOK_EVENTS = (
    "PreToolUse", "PostToolUse", "SessionStart", "BeforeTool", "AfterTool",
    "preToolUse", "postToolUse", "beforeShellExecution",
)


class UnusableConfig(LeftAlone):
    """The file holds something that cannot be merged into, so it must be left alone."""


def load_config(path: Path, kind: str = "JSON", *, server_list: bool = False) -> dict[str, Any]:
    """The mapping in ``path``; empty when the file is missing or blank.

    Raises rather than answering empty when there is content it cannot read, or
    a part rafter changes has a shape it does not know: the caller writes the
    answer back. ``server_list`` allows Continue's list of MCP servers.
    """
    if not path.exists():
        return {}
    text = read_config_text(path).removeprefix("\ufeff")
    if not text.strip():
        return {}
    try:
        data = json.loads(text) if kind == "JSON" else yaml.safe_load(text)
    except (ValueError, RecursionError, yaml.YAMLError) as e:
        raise unusable(path, f"it is not valid {kind} ({' '.join(str(e).split())})") from None
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise unusable(path, f"its {kind} is not a mapping of keys to values")
    _check_shape(path, data, server_list, kind)
    return data


def read_config_text(path: Path) -> str:
    """The text of ``path``, byte order mark and line endings included.

    Strict: a byte that is not UTF-8 would be lost when the file is written back.
    """
    try:
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise unusable(path, "it is not UTF-8") from None


def _check_shape(path: Path, data: dict, server_list: bool, kind: str) -> None:
    """An absent part is filled in; one of an unexpected type is refused. In
    YAML a key with nothing under it is an empty block to add to."""

    def part(holder: dict, key: str, kinds: tuple, name: str) -> Any:
        if kind == "YAML" and key in holder and holder[key] is None:
            del holder[key]
        value = holder.get(key)
        if key in holder and not isinstance(value, kinds):
            raise unusable(path, f'"{name}" is not a shape rafter can add to')
        return value

    def objects(items: Any, name: str) -> None:
        if any(not isinstance(i, dict) for i in items or []):
            raise unusable(path, f'"{name}" is not a shape rafter can add to')

    for key in ("mcp", "mcp_servers"):
        part(data, key, (dict,), key)
    servers = part(data, "mcpServers", (dict, list) if server_list else (dict,), "mcpServers")
    if isinstance(servers, list):
        objects(servers, "mcpServers")
    hooks = part(data, "hooks", (dict,), "hooks")
    for event in _HOOK_EVENTS if hooks else ():
        entries = part(hooks, event, (list,), f"hooks.{event}")
        objects(entries, f"hooks.{event}")
        for entry in entries or []:
            inner = part(entry, "hooks", (list,), f"hooks.{event}[].hooks")
            objects(inner, f"hooks.{event}[].hooks")


def write_yaml(path: Path, data: dict, old: str | None = None) -> bool:
    """Change a YAML file someone keeps by hand to hold ``data``, line by line.
    ``old`` is its text when the caller has already taken something out of it."""
    if old is None:
        old = read_config_text(path) if path.exists() else ""
    text = edit_yaml(old, data)
    if text is None:
        before = yaml.safe_load(old.removeprefix("\ufeff")) or {}
        raise left_for_hand(path, by_hand(before, data))
    return write_user_file(path, text)


def left_for_hand(path: Path, lines: str) -> UnusableConfig:
    return UnusableConfig(f"Left {path} unchanged: rafter cannot change it without rewriting it. {lines}")


def write_json(path: Path, data: Any, *, final_newline: bool = True) -> bool:
    """Write ``data`` as JSON, keeping the file's byte order mark and line endings."""
    old = path.read_bytes() if path.exists() else b""
    text = json.dumps(data, indent=2, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:  # half of a surrogate pair, written as an escape
        text = json.dumps(data, indent=2)
    if final_newline:
        text += "\n"
    if b"\r\n" in old:
        text = text.replace("\n", "\r\n")
    if old.startswith(b"\xef\xbb\xbf"):
        text = "\ufeff" + text
    return write_user_file(path, text)


def unusable(path: Path, why: str) -> UnusableConfig:
    return UnusableConfig(f"Left {path} unchanged: {why}. Fix the file and run this again.")
