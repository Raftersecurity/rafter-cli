"""The keys ``rafter agent config set`` accepts, with the type each one takes.

A key nothing reads, or a value the loader discards, must fail at ``set``: a
success message there left users with a safety setting that was never on.

``*`` matches one segment. Same table as node/src/core/config-keys.ts, checked
by tests/test_config_keys.py.
"""
from __future__ import annotations

import re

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
}


def _to_snake(name: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()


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
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        return None if ok else f"{key} must be a number"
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
