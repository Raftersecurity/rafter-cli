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


BLOCKED = '"commandPolicy":{"blockedPatterns":["mycmd"]}'


def _cli(home, *args, input=None):
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", *args], input=input, capture_output=True, text=True, cwd=home, timeout=60,
        env={**os.environ, "HOME": str(home), "RAFTER_DISABLE_AUTO_UPDATE": "1"},
    )


def _hook(home, command: str) -> str:
    return _cli(home, "hook", "pretool", input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})).stdout


@pytest.fixture
def home_file(tmp_path):
    (tmp_path / ".rafter").mkdir()
    return tmp_path / ".rafter/config.json"


@pytest.mark.parametrize("content", [
    ('{"agent":{%s,"note":"caf\xe9"}}' % BLOCKED).encode("latin-1"),
    ('\ufeff{"agent":{%s}}' % BLOCKED).encode(),
    ('{"agent":{%s,"zz":%s}}' % (BLOCKED, "[" * 1200 + "]" * 1200)).encode(),
    ('{"agent":{%s,"audit":{"retentionDays":1e999}}}' % BLOCKED).encode(),
    ('{"agent":{%s,"scan":{"customPatterns":[{"name":"n","regex":"x{4294967296}"}]}}}' % BLOCKED).encode(),
    ('{"agent":{%s,"scan":{"customPatterns":[{"name":"n","regex":"%s"}]}}}' % (BLOCKED, "(" * 3000 + "a" + ")" * 3000)).encode(),
], ids=["a byte that is not UTF-8", "a byte order mark", "deep nesting", "a number out of range", "a regex too large", "a regex too deep"])
def test_one_bad_part_costs_none_of_the_rest(content, tmp_path):
    (tmp_path / "config.json").write_bytes(content)
    agent = ConfigManager(tmp_path / "config.json").load().agent
    assert agent.command_policy.blocked_patterns == ["mycmd"]
    assert agent.audit.retention_days == 30
    assert agent.scan.custom_patterns == []


def test_the_hook_denies_when_the_config_cannot_be_read_for_an_unexpected_reason(home_file, tmp_path):
    home_file.write_text('{"agent":{%s,"zz":%s}}' % (BLOCKED, "[" * 200_000 + "]" * 200_000))
    assert '"deny"' in _hook(tmp_path, "mycmd x")


@pytest.mark.parametrize("why,content", [
    ("is not valid UTF-8", ('{"agent":{%s,"note":"caf\xe9"}}' % BLOCKED).encode("latin-1")),
    ("is not valid JSON", ('{"agent":{%s,}}' % BLOCKED).encode()),
    ("is not a JSON object", b"[]"),
])
def test_config_set_refuses_a_file_it_cannot_read_in_full(why, content, home_file, tmp_path):
    home_file.write_bytes(content)
    r = _cli(tmp_path, "agent", "config", "set", "agent.riskLevel", "minimal")
    assert r.returncode == 2
    assert why in " ".join(r.stderr.split())
    assert home_file.read_bytes() == content


def test_config_set_changes_one_value_and_leaves_the_rest_of_the_file_alone(home_file, tmp_path):
    agent = {
        "risk_level": "minimal", "riskLevel": "aggressive", "audit": {"logLevel": "loud"}, "newThing": {"some_key": 1},
        "components": {"my_Comp.x": {"enabled": False}, "cursor.mcp": True},
    }
    home_file.write_text(json.dumps({"version": "0.9", "scan": {"plus_requires_approval": True, "other": 1}, "agent": agent}))
    r = _cli(tmp_path, "agent", "config", "set", "agent.riskLevel", "moderate")
    assert '"agent.audit.logLevel" must be' in " ".join(r.stderr.split())
    _cli(tmp_path, "agent", "config", "set", "scan.plus_requires_approval", "false")
    manager = ConfigManager(home_file)
    manager.record(["agent", "components", "a.b"], {"enabled": True})
    del agent["risk_level"]
    agent.update(riskLevel="moderate", scan={"plus_requires_approval": False})
    agent["components"]["a.b"] = {"enabled": True}
    assert json.loads(home_file.read_text()) == {"version": "0.9", "scan": {"other": 1}, "agent": agent}
    assert manager.get("agent.components") == {"my_Comp.x": {"enabled": False}, "a.b": {"enabled": True}}


@pytest.mark.parametrize("config", [
    {"agent": {"commandPolicy": {"mode": "approve-dangerous"}}},
    {"agent": {"commandPolicy": [], "audit": None, "hooks": False}},
])
def test_the_hook_decides_and_logs_as_with_no_config(config, home_file, tmp_path):
    home_file.write_text(json.dumps(config))
    assert "deny" not in _hook(tmp_path, "ls")
    decision = json.loads(_hook(tmp_path, "git push --force"))["hookSpecificOutput"]["permissionDecision"]
    assert decision in ("ask", "deny")
    assert "git push --force" in (tmp_path / ".rafter/audit.jsonl").read_text()
