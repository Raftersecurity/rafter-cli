"""Read a config file that rafter is about to add to. Twin of node/src/utils/config-file.ts."""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

import yaml

from .user_file import LeftAlone, write_user_file
from .yaml_edit import by_hand, edit_yaml, load_yaml

#: The events rafter adds hooks to; each holds a list of objects.
_HOOK_EVENTS = (
    "PreToolUse", "PostToolUse", "SessionStart", "BeforeTool", "AfterTool",
    "preToolUse", "postToolUse", "beforeShellExecution",
)


class UnusableConfig(LeftAlone):
    """The file holds something that cannot be merged into, so it must be left alone."""


#: The program in front of ``hook`` is rafter, its module or package, or the Node CLI's entry script.
_RAFTER_HOOK = re.compile(
    r"""(?:^|[\s/\\"'])(?:rafter(?:\.exe|\.cmd)?|rafter_cli|@rafter-security/cli(?:@[\w.^~-]+)?|dist[/\\]index\.js)["']?\s+hook\s+(pretool|posttool|session-start)(?![\w-])"""
)


def is_rafter_hook(command: Any, sub: str) -> bool:
    """Is ``command`` one rafter wrote for ``hook <sub>``? ``lefthook pretool`` is not."""
    return any(m[1] == sub for m in _RAFTER_HOOK.finditer(str(command or "")))


def without_rafter_hooks(entries: Any, *subs: str) -> list:
    """``entries`` less rafter's own hooks. An entry is a hook, or a group of
    them; a group goes only when this emptied it."""

    def ours(hook: Any) -> bool:
        return isinstance(hook, dict) and any(is_rafter_hook(hook.get("command"), sub) for sub in subs)

    kept = []
    for entry in entries if isinstance(entries, list) else []:
        inner = entry.get("hooks") if isinstance(entry, dict) else None
        if not isinstance(inner, list):
            if not ours(entry):
                kept.append(entry)
            continue
        others = [h for h in inner if not ours(h)]
        if len(others) == len(inner):
            kept.append(entry)
        elif others:
            kept.append({**entry, "hooks": others})
    return kept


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
    changed: list[str] = []

    def number(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            changed.append(token)
        return value

    try:
        data = json.loads(text, parse_float=number, parse_constant=number) if kind == "JSON" else load_yaml(text)
    except (ValueError, RecursionError, yaml.YAMLError) as e:
        raise unusable(path, f"it is not valid {kind} ({' '.join(str(e).split())})") from None
    if changed:
        raise unusable(path, f"it holds a number rafter cannot write back unchanged ({changed[0]})")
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
        value = holder.get(key)
        if kind == "YAML" and value is None:
            return None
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


_AIDER_READ_ENTRY = "RAFTER.md"
_AIDER_LEGACY_KEY = "mcp-server-command"
#: The top-level line an older install added, with its comment. Aider has no MCP.
_AIDER_LEGACY_LINES = re.compile(
    r"^(?:#[ \t]*Rafter security MCP server[ \t]*\r?\n(?:[ \t]*\r?\n)*)?"
    r"mcp-server-command:[ \t]*rafter[ \t]+mcp[ \t]+serve[ \t]*\r?(?:\n|$)",
    re.MULTILINE,
)


def add_aider_read(path: Path) -> None:
    """Put RAFTER.md under ``read:`` in ``.aider.conf.yml``, and take out the
    lines an older install added."""
    raw = read_config_text(path) if path.exists() else ""

    def parse(text: str) -> dict:
        try:
            loaded = load_yaml(text) if text.strip() else None
        except yaml.YAMLError as e:
            why = " ".join(str(e).split())
            raise unusable(path, f"it is not valid YAML ({why}); it needs {_AIDER_READ_ENTRY} under read:") from None
        if loaded is not None and not isinstance(loaded, dict):
            raise unusable(path, "its YAML is not a mapping of keys to values")
        return loaded or {}

    # The file as it is comes first: taking lines out could hide what is wrong with it.
    parsed = parse(raw)
    if not isinstance(parsed.get("read"), (str, list, type(None))):
        raise unusable(path, '"read" is not what rafter expects there')

    if parsed.get(_AIDER_LEGACY_KEY) == "rafter mcp serve":
        bom = "\ufeff" if raw.startswith("\ufeff") else ""
        stripped = bom + _AIDER_LEGACY_LINES.sub("", raw[len(bom) :])
        if stripped != raw:
            del parsed[_AIDER_LEGACY_KEY]
            if parse(stripped) != parsed:
                raise unusable(path, "taking out the old rafter lines would change other settings")
            raw = stripped

    read = parsed.get("read")
    reads = [str(p) for p in read] if isinstance(read, list) else [read] if isinstance(read, str) else []
    if _AIDER_READ_ENTRY not in reads:
        reads.append(_AIDER_READ_ENTRY)
    parsed["read"] = reads
    # The text with the old lines taken out is what gets edited.
    write_yaml(path, parsed, raw)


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
