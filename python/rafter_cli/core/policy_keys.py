"""The keys of the policy file, and warnings for the ones nothing reads."""
from __future__ import annotations

import re

from .warn_once import escape_unsafe

#: Every key the policy file may hold, per section, in snake_case. To add a
#: key, add it here: the camelCase spelling and the unknown-key warnings follow.
#: ``x[]`` is the shape of each entry of the list ``x``; "" is the top level.
#: Same table as POLICY_KEYS in node/src/core/policy-keys.ts, checked by
#: tests/test_policy_key_warnings.py.
POLICY_KEYS: dict[str, list[str]] = {
    "": ["version", "risk_level", "command_policy", "scan", "ignore", "audit", "docs", "exclude_paths", "custom_patterns"],
    "command_policy": ["mode", "blocked_patterns", "require_approval", "allowed_patterns"],
    "scan": ["exclude_paths", "custom_patterns", "auto_update_betterleaks", "plus_requires_approval", "cooldown", "monthly_cap", "require_approval"],
    "scan.custom_patterns[]": ["name", "regex", "severity", "description"],
    "custom_patterns[]": ["name", "regex", "severity", "description"],
    "ignore[]": ["paths", "rules", "reason"],
    "audit": ["retention_days", "log_level", "log_path"],
    "docs[]": ["id", "path", "url", "description", "tags", "cache"],
    "docs[].cache": ["ttl_seconds"],
}

#: Where to look for a key that sits in the wrong section, in this order.
_HOMES = ["scan", "command_policy", "audit", ""]

#: Words too general for their presence elsewhere to say what was meant.
_GENERAL = {"mode", "version"}

#: A policy file comes with the repository, so what it can make us print is bounded.
_MAX_WARNINGS = 20
_MAX_KEY_LENGTH = 60


def _to_camel(name: str) -> str:
    return re.sub(r"_([a-z])", lambda m: m.group(1).upper(), name)


def camel_aliases(section: str) -> dict[str, str]:
    """camelCase spelling -> snake_case key, for the multi-word keys of a section."""
    return {_to_camel(k): k for k in POLICY_KEYS[section] if "_" in k}


#: Accepted spelling -> snake_case key, per section.
_KNOWN = {s: {**{k: k for k in keys}, **camel_aliases(s)} for s, keys in POLICY_KEYS.items()}


def _plain(name: str) -> str:
    return re.sub(r"[_-]", "", name.lower())


def _edit_distance(a: str, b: str) -> int:
    """Edits (insert, delete, replace, swap neighbors) that turn ``a`` into ``b``."""
    before: list[int] = []
    last = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        row = [i]
        for j in range(1, len(b) + 1):
            best = min(last[j] + 1, row[j - 1] + 1, last[j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, before[j - 2] + 1)
            row.append(best)
        before, last = last, row
    return last[-1]


def _suggestion(section: str, prefix: str, key: str) -> str | None:
    """The key ``key`` was probably meant to be, quoted for the warning, or None."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,40}", key):
        return None
    typed = _plain(key)

    for k in POLICY_KEYS[section]:
        if _plain(k) == typed:
            return f'"{prefix}{k}"'

    if "[]" not in section:
        for home in _HOMES:
            if home == section:
                continue
            for k in POLICY_KEYS[home]:
                if _plain(k) == typed and k not in _GENERAL:
                    return f'"{home}.{k}"' if home else f'the top-level key "{k}"'

    best = None
    best_distance = min(2, len(typed) // 3) + 1
    for k in POLICY_KEYS[section]:
        distance = _edit_distance(typed, _plain(k))
        if distance < best_distance:
            best, best_distance = k, distance
    return f'"{prefix}{best}"' if best else None


def _key_text(key) -> str:
    """The YAML spelling of a key that did not parse as a string."""
    if key is None:
        return "null"
    if isinstance(key, bool):
        return "true" if key else "false"
    if isinstance(key, float) and key.is_integer():
        return str(int(key))
    return str(key)


def _shown_key(key: str) -> str:
    return escape_unsafe(key[:_MAX_KEY_LENGTH] + "…" if len(key) > _MAX_KEY_LENGTH else key)


def unknown_key_warnings(policy: dict) -> list[str]:
    """One warning for each key in a parsed policy file that the CLI does not read."""
    warnings: list[str] = []

    # Returns False once the limit is reached, which ends the whole walk.
    def visit(node, section: str, prefix: str) -> bool:
        if not isinstance(node, dict):
            return True
        for raw_key, value in node.items():
            key = _key_text(raw_key)
            name = _KNOWN[section].get(key)
            if name is None:
                if len(warnings) == _MAX_WARNINGS:
                    warnings.append("Warning: More unknown policy keys follow.")
                    return False
                meant = _suggestion(section, prefix, key)
                warnings.append(
                    f'Warning: Unknown policy key "{prefix}{_shown_key(key)}" — the rafter CLI ignores it.'
                    + (f" Did you mean {meant}?" if meant else "")
                )
                continue
            child = f"{section}.{name}" if section else name
            if child in _KNOWN:
                if not visit(value, child, f"{prefix}{key}."):
                    return False
            elif f"{child}[]" in _KNOWN and isinstance(value, list):
                for i, entry in enumerate(value):
                    if not visit(entry, f"{child}[]", f"{prefix}{key}[{i}]."):
                        return False
        return True

    visit(policy, "", "")
    return warnings
