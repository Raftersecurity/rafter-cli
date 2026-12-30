"""The keys ``rafter agent config set`` accepts, with the type each one takes.

A key nothing reads, or a value the loader discards, must fail at ``set``: a
success message there left users with a safety setting that was never on.

``*`` matches one segment. Same table as node/src/core/config-keys.ts, checked
by tests/test_config_keys.py.
"""
from __future__ import annotations

import re
import sys

from .config_schema import get_default_config
from .scan_limits import (
    COOLDOWN_EXPECTED,
    INVALID,
    MONTHLY_CAP_EXPECTED,
    parse_cooldown,
    parse_monthly_cap,
    strictest_cooldown,
    strictest_monthly_cap,
)
from .warn_once import warn_once

CONFIG_KEYS: dict[str, str] = {
    "backend.apiKey": "string",
    "backend.endpoint": "string",
    "agent.riskLevel": "minimal|moderate|aggressive",
    "agent.environments.*.enabled": "boolean",
    "agent.environments.*.skillPath": "string",
    "agent.environments.*.skillsDir": "string",
    "agent.environments.*.mcpPath": "string",
    "agent.environments.*.configPath": "string",
    "agent.skills.autoUpdate": "boolean",
    "agent.skills.installOnInit": "boolean",
    "agent.skills.backupBeforeUpdate": "boolean",
    "agent.commandPolicy.mode": "allow-all|approve-dangerous|deny-list",
    "agent.commandPolicy.blockedPatterns": "string[]",
    "agent.commandPolicy.requireApproval": "string[]",
    "agent.commandPolicy.allowedPatterns": "string[]",
    "agent.commandPolicy.allowProjectOverride": "boolean",
    "agent.outputFiltering.redactSecrets": "boolean",
    "agent.outputFiltering.blockPatterns": "boolean",
    "agent.usage.enabled": "boolean",
    "agent.audit.logAllActions": "boolean",
    "agent.audit.retentionDays": "number",
    "agent.audit.logLevel": "debug|info|warn|error",
    "agent.audit.logPath": "string",
    "agent.notifications.webhook": "string",
    "agent.notifications.minRiskLevel": "high|critical",
    "agent.hooks.enabled": "boolean",
    "agent.hooks.secretScan": "boolean",
    "agent.hooks.commandPolicy": "boolean",
    "agent.scan.excludePaths": "string[]",
    "agent.scan.customPatterns": "object[]",
    "agent.scan.ignore": "object[]",
    "agent.scan.autoUpdateBetterleaks": "boolean",
    "agent.scan.plusRequiresApproval": "boolean",
    "agent.scan.cooldown": "cooldown",
    "agent.scan.monthlyCap": "scan count",
    "agent.scan.requireApproval": "boolean",
}


def _to_snake(name: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()


def _to_camel(name: str) -> str:
    return re.sub(r"_([a-z0-9])", lambda m: m.group(1).upper(), name)


def _spellings(name: str) -> list[str]:
    """The two spellings a key may have in the file: the Node CLI writes
    camelCase, this one snake_case."""
    return list(dict.fromkeys([_to_camel(name), _to_snake(name)]))


_ENTRIES = [([_to_snake(s) for s in key.split(".")], type_) for key, type_ in CONFIG_KEYS.items()]


def _is_component_path(segments: list[str]) -> bool:
    """Component IDs under ``agent.components`` are data, not field names."""
    return segments[:2] == ["agent", "components"]


def canonical_config_key(key: str) -> str:
    """The stored spelling of a user-typed key: snake_case, and under ``agent.``
    for the ``scan.*`` form that ``.rafter.yml`` and the docs use."""
    segments = key.split(".")
    if segments[0] == "scan":
        segments.insert(0, "agent")
    return ".".join(segments if _is_component_path(segments) else [_to_snake(s) for s in segments])


def _matches(pattern: list[str], segments: list[str]) -> bool:
    return len(pattern) >= len(segments) and all(p in ("*", s) for p, s in zip(pattern, segments))


def _type_error(key: str, type_: str, value) -> str | None:
    if type_ == "string":
        return None if isinstance(value, str) else f"{key} must be a string"
    if type_ == "boolean":
        return None if isinstance(value, bool) else f"{key} must be true or false"
    if type_ == "number":
        ok = isinstance(value, (int, float)) and not isinstance(value, bool) and abs(value) <= sys.float_info.max
        return None if ok else f"{key} must be a number"
    if type_ == "cooldown":
        return None if parse_cooldown(value) is not INVALID else f"{key} must be {COOLDOWN_EXPECTED}"
    if type_ == "scan count":
        return None if parse_monthly_cap(value) is not INVALID else f"{key} must be {MONTHLY_CAP_EXPECTED}"
    if type_ == "string[]":
        ok = isinstance(value, list) and all(isinstance(v, str) for v in value)
        return None if ok else f"{key} must be a JSON array of strings"
    if type_ == "object[]":
        ok = isinstance(value, list) and all(isinstance(v, dict) for v in value)
        return None if ok else f"{key} must be a JSON array of objects"
    choices = type_.split("|")
    return None if value in choices else f"{key} must be one of: {', '.join(choices)}"


def config_set_error(key: str, value) -> str | None:
    """Why ``value`` cannot be stored at canonical ``key``, or None when it can."""
    segments = key.split(".")
    if _is_component_path(segments):
        return None
    for pattern, type_ in _ENTRIES:
        if len(pattern) == len(segments) and _matches(pattern, segments):
            return _type_error(key, type_, value)

    if not any(_matches(pattern, segments) for pattern, _ in _ENTRIES):
        known = any(_matches(pattern, ["agent", *segments]) for pattern, _ in _ENTRIES)
        return f"Unknown config key: {key}" + (f" (did you mean agent.{key}?)" if known else "")
    if not isinstance(value, dict):
        return f"{key} is a section: set one of its keys, or pass a JSON object"
    for k, v in value.items():
        error = config_set_error(f"{key}.{k}", v)
        if error:
            return error
    return None


def is_string_config_key(key: str) -> bool:
    """Is ``key`` stored as free text? Then ``config set`` keeps the argument as typed."""
    segments = key.split(".")
    return any(t == "string" and len(p) == len(segments) and _matches(p, segments) for p, t in _ENTRIES)


def canonical_config_value(key: str, value):
    """Rename an object value's field names to the stored spelling."""
    if not isinstance(value, dict) or _is_component_path(key.split(".")):
        return value
    return {_to_snake(k): canonical_config_value(f"{key}.{_to_snake(k)}", v) for k, v in value.items()}


_EXPECTED = {
    "string": "a string",
    "boolean": "a boolean",
    "number": "a number",
    "string[]": "an array of strings",
    "object[]": "an array",
    "cooldown": COOLDOWN_EXPECTED,
    "scan count": MONTHLY_CAP_EXPECTED,
}


def _is_strings(value) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _valid_custom_patterns(entries: list) -> list:
    """Entries of ``agent.scan.custom_patterns`` that can be scanned for."""
    valid = []
    for p in entries:
        if not (isinstance(p, dict) and all(isinstance(p.get(k), str) and p[k] for k in ("name", "regex"))):
            warn_once("Warning: skipping malformed scan.customPatterns entry — must have name and regex.")
            continue
        try:
            re.compile(p["regex"])
        except (re.error, OverflowError, RecursionError):
            warn_once(f'Warning: skipping custom pattern "{p["name"]}" — invalid regex.')
            continue
        severity = p.get("severity")
        if severity not in ("low", "medium", "high", "critical"):
            if severity is not None:
                warn_once(f'Warning: custom pattern "{p["name"]}" — severity must be one of: low, medium, high, critical — using "high".')
            p["severity"] = "high"
        valid.append(p)
    return valid


def _valid_ignore_rules(entries: list) -> list:
    """Entries of ``agent.scan.ignore`` that hide what they say they hide. One
    with unusable ``rules`` is dropped: without them it would hide every finding."""
    valid = []
    for r in entries:
        if not (
            isinstance(r, dict) and _is_strings(r.get("paths")) and r["paths"] and all(r["paths"])
            and (r.get("rules") is None or _is_strings(r["rules"]))
        ):
            warn_once('Warning: skipping malformed scan.ignore entry — "paths" must be a non-empty array of strings, and "rules" an array of strings.')
            continue
        valid.append(r)
    return valid


_LIST_ENTRIES = {
    "agent.scan.custom_patterns": _valid_custom_patterns,
    "agent.scan.ignore": _valid_ignore_rules,
}


#: Keys of the file that ``config set`` does not offer.
_FILE_ENTRIES = [*_ENTRIES, (["version"], "string"), (["initialized"], "string")]

#: Values that have always worked in the file, beyond the ones ``config set`` offers.
_FILE_CHOICES = {"agent.notifications.min_risk_level": "low|medium|high|critical"}

def _allow(safe: bool):
    return lambda values: safe if safe in values else values[0]


def _join(lists: list[list]) -> list:
    return list(dict.fromkeys(v for values in lists for v in values))


def _in_all(lists: list[list]) -> list:
    return [v for v in lists[0] if all(v in values for values in lists[1:])]


def _first_of(*order: str):
    return lambda values: next(v for v in order if v in values)


#: What counts when the file gives a key more than once, for the keys that can
#: loosen a protection: only as much as every copy allows. Older releases wrote
#: a second section on ``config set``. For other keys the first copy counts.
_COMBINE = {
    "agent.hooks.enabled": _allow(True),
    "agent.hooks.secret_scan": _allow(True),
    "agent.hooks.command_policy": _allow(True),
    "agent.command_policy.mode": _first_of("approve-dangerous", "deny-list", "allow-all"),
    "agent.command_policy.blocked_patterns": _join,
    "agent.command_policy.require_approval": _join,
    "agent.command_policy.allowed_patterns": _in_all,
    "agent.command_policy.allow_project_override": _allow(False),
    "agent.output_filtering.redact_secrets": _allow(True),
    "agent.output_filtering.block_patterns": _allow(True),
    "agent.audit.log_all_actions": _allow(True),
    "agent.audit.retention_days": max,
    "agent.notifications.min_risk_level": _first_of("low", "medium", "high", "critical"),
    "agent.scan.exclude_paths": _in_all,
    "agent.scan.plus_requires_approval": _allow(True),
    "agent.scan.cooldown": strictest_cooldown,
    "agent.scan.monthly_cap": strictest_monthly_cap,
    "agent.scan.require_approval": _allow(True),
}


def _default_of(path: list[str]):
    node = get_default_config()
    for name in path:
        node = getattr(node, name)
    return node


def _known_name(path: list[str], key: str) -> str | None:
    """The table's name for a key of the section at ``path``, or None when it has
    none. Whether ``key`` has the exact letter case is for the caller to check."""
    child = [*path, _to_snake(key)]
    return child[-1] if _is_component_path(child) or any(_matches(p, child) for p, _ in _FILE_ENTRIES) else None


def _shown(path: list[str]) -> str:
    return ".".join(path if _is_component_path(path) else map(_to_camel, path))


def _valid_components(components: dict) -> dict:
    """Keep the entries of ``agent.components`` that are objects."""
    for id_, value in components.items():
        if value is not None and not isinstance(value, dict):
            warn_once(f'Warning: config "agent.components.{id_}" must be an object — using default.')
    return {k: v for k, v in components.items() if isinstance(v, dict)}


def _read_value(path: list[str], found_per_section: list[list]):
    """The value of one known key, from what each section of the file holds under its spellings."""
    found = [v for section in found_per_section for v in section]
    key = ".".join(path)
    type_ = _FILE_CHOICES.get(key) or next((t for p, t in _FILE_ENTRIES if len(p) == len(path) and _matches(p, path)), None)

    def usable(value) -> bool:
        if type_ is None:
            return isinstance(value, dict)
        return isinstance(value, list) if type_ == "object[]" else _type_error(key, type_, value) is None

    values = [v for v in found if usable(v)]
    if any(v is not None and not usable(v) for v in found):
        expected = "an object" if type_ is None else _EXPECTED.get(type_) or f"one of: {', '.join(type_.split('|'))}"
        warn_once(f'Warning: config "{_shown(path)}" must be {expected} — using {"its other spelling" if values else "default"}.')
    if not values:
        return None
    if key == "agent.components":
        return _valid_components(values[0])
    if type_ is None:
        return read_config_file(values, path)
    if key in _LIST_ENTRIES:
        return _LIST_ENTRIES[key](values[0])
    if key not in _COMBINE:
        return values[0]
    copies = []
    for section in found_per_section:
        # A section without the key asks for its default.
        copies += [v for v in section if usable(v)] or [_default_of(path)]
    return _COMBINE[key](copies)


def read_config_file(sections: list[dict], path: list[str] | None = None) -> dict:
    """The usable content of the config file: its known keys, in snake_case.
    What is missing, null (saving writes it for "not set") or of the wrong type
    is left out, so the caller fills in the default: a hand-written file must
    never crash the hook or switch a protection off by accident.

    ``sections`` has more than one member when the file spells a section both
    ways. Only known sections are entered, so nesting elsewhere costs nothing.
    """
    path = path or []
    names = dict.fromkeys(name for s in sections for name in (_known_name(path, k) for k in s) if name)
    out = {}
    for name in names:
        value = _read_value([*path, name], [[s[k] for k in _spellings(name) if k in s] for s in sections])
        if value is not None:
            out[name] = value
    return out


def has_top_level_plus_approval(raw: dict) -> bool:
    """Is the Plus gate on under ``scan`` at the top level? The docs also give
    it there, and Node releases through 0.13.0 wrote it there."""
    scan = raw.get("scan")
    return isinstance(scan, dict) and any(scan.get(k) is True for k in _spellings("plus_requires_approval"))


def _with_command_lists(policy: dict) -> dict:
    """A command policy without its lists makes the Node CLI up to 0.13.1, which
    may be installed beside this one, deny every command."""
    defaults = get_default_config().agent.command_policy
    lists = {"blocked_patterns": defaults.blocked_patterns, "require_approval": defaults.require_approval}
    return {**{k: v for k, v in lists.items() if not any(s in policy for s in _spellings(k))}, **policy}


def set_in_config_file(raw: dict, path: list[str], value) -> str | None:
    """Set one value in the parsed config file and leave everything else in it
    as it was, also what this version cannot use. An existing spelling is kept.

    A section on the way that holds something else is not replaced: its key is
    returned, and ``raw`` is then not to be saved."""

    def names(i: int) -> list[str]:
        known = None if _is_component_path(path) and i > 1 else _known_name(path[:i], path[i])
        return _spellings(known) if known else [path[i]]

    sections = [raw]
    for i, name in enumerate(path[:-1]):
        found = [s[k] for s in sections for k in names(i) if isinstance(s.get(k), dict)]
        if not found:
            stored = next((k for k in names(i) if k in sections[0]), name)
            if sections[0].get(stored) is not None:
                return ".".join([*path[:i], stored])
            found = [_with_command_lists({}) if path[: i + 1] == ["agent", "command_policy"] else {}]
            sections[0][stored] = found[0]
        sections = found
    if path == ["agent", "command_policy"] and isinstance(value, dict):
        value = _with_command_lists(value)
    # Every section gets the value: one that lacks it would ask for the default.
    for section in sections:
        stored, *others = [k for k in names(len(path) - 1) if k in section] or [path[-1]]
        for k in others:
            del section[k]
        section[stored] = value

    if ".".join(path) in ("agent", "agent.scan", "agent.scan.plus_requires_approval") and isinstance(raw.get("scan"), dict):
        for k in _spellings("plus_requires_approval"):
            raw["scan"].pop(k, None)
        if not raw["scan"]:
            del raw["scan"]
