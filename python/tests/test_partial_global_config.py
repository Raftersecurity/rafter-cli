"""Hand-written ``~/.rafter/config.json`` files. The Node suite runs the same fixture."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from rafter_cli.core.config_keys import CONFIG_KEYS, canonical_config_key
from rafter_cli.core.config_manager import ConfigManager
from rafter_cli.core.config_schema import get_default_config

ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / "fixtures/partial-global-config.json").read_text(encoding="utf-8"))


def _at(config, key: str):
    node = asdict(config)
    for k in canonical_config_key(key).split("."):
        node = node[k]
    if isinstance(node, list):
        return [{k: v for k, v in e.items() if v is not None} if isinstance(e, dict) else e for e in node]
    return node


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_missing_and_bad_values_get_the_default(case, tmp_path, capsys):
    file = tmp_path / "config.json"
    file.write_text(json.dumps(case["config"]))
    loaded = ConfigManager(file).load()
    for key in (k for k in CONFIG_KEYS if "*" not in k):
        want = case["values"][key] if key in case["values"] else _at(get_default_config(), key)
        assert _at(loaded, key) == want, key
    assert capsys.readouterr().err.split("\n")[:-1] == case["warnings"]
    assert json.loads(file.read_text()) == case["config"]


@pytest.mark.parametrize("config", [
    {"agent": {"commandPolicy": {"mode": "approve-dangerous"}}},
    {"agent": {"commandPolicy": [], "audit": None, "hooks": False}},
])
def test_the_hook_decides_and_logs_as_with_no_config(config, tmp_path):
    (tmp_path / ".rafter").mkdir()
    (tmp_path / ".rafter/config.json").write_text(json.dumps(config))

    def hook(command: str) -> str:
        return subprocess.run(
            [sys.executable, "-m", "rafter_cli", "hook", "pretool"],
            input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}),
            capture_output=True, text=True, cwd=tmp_path, timeout=60,
            env={**os.environ, "HOME": str(tmp_path), "RAFTER_DISABLE_AUTO_UPDATE": "1"},
        ).stdout

    assert "deny" not in hook("ls")
    decision = json.loads(hook("git push --force"))["hookSpecificOutput"]["permissionDecision"]
    assert decision in ("ask", "deny")
    assert "git push --force" in (tmp_path / ".rafter/audit.jsonl").read_text()
