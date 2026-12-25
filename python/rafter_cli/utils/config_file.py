"""Read a config file that rafter is about to add to. Twin of node/src/utils/config-file.ts."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml


class UnusableConfig(RuntimeError):
    """The file holds something that cannot be merged into, so it must be left alone."""


def load_config(path: Path, kind: str = "JSON") -> dict[str, Any]:
    """The mapping in ``path``; empty when the file is missing or blank.

    Raises rather than answering empty when there is content it cannot read:
    the caller writes the answer back, which would replace the file.
    """
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8-sig", errors="replace")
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
    return data


def unusable(path: Path, why: str) -> UnusableConfig:
    return UnusableConfig(f"Left {path} unchanged: {why}. Fix the file and run this again.")
