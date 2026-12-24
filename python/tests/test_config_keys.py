"""`agent config set/get`: a setting that reports success must take effect.

The Plus cases run the real CLI against a closed port: exit 5 is the approval
gate, anything else means the paid scan would have been submitted.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from rafter_cli.core.config_keys import CONFIG_KEYS

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def cli(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {
        **os.environ,
        "HOME": str(tmp_path),
        "RAFTER_API_KEY": "fake",
        "https_proxy": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
    }

    def run(*args):
        return subprocess.run(
            [sys.executable, "-m", "rafter_cli", *args],
            capture_output=True, text=True, cwd=repo, env=env, timeout=60, stdin=subprocess.DEVNULL,
        )

    run.config = tmp_path / ".rafter" / "config.json"
    return run


def plus_scan(cli):
    return cli("run", "--mode", "plus", "--repo", "o/r", "--branch", "main").returncode


def test_table_matches_node():
    src = (ROOT / "node/src/core/config-keys.ts").read_text(encoding="utf-8")
    table = src[src.index("CONFIG_KEYS"):src.index("};")]
    node = dict(re.findall(r'^  "([^"]+)": "([^"]+)",$', table, re.M))
    assert len(node) > 20
    assert node == CONFIG_KEYS


@pytest.mark.parametrize("key", [
    "scan.plus_requires_approval",
    "scan.plusRequiresApproval",
    "agent.scan.plus_requires_approval",
    "agent.scan.plusRequiresApproval",
])
def test_global_plus_approval_stops_an_unattended_plus_scan(cli, key):
    assert plus_scan(cli) != 5
    assert cli("agent", "config", "set", key, "true").returncode == 0
    assert cli("agent", "config", "get", key).stdout.strip().lower() == "true"
    assert plus_scan(cli) == 5
    assert cli("agent", "config", "set", key, "false").returncode == 0
    assert plus_scan(cli) != 5


def test_top_level_key_already_in_the_config_is_honored_until_turned_off(cli):
    cli.config.parent.mkdir()
    cli.config.write_text(json.dumps({"scan": {"plus_requires_approval": True}}))
    assert plus_scan(cli) == 5
    cli("agent", "config", "set", "agent.scan.plus_requires_approval", "false")
    assert plus_scan(cli) != 5


@pytest.mark.parametrize("key,value,message", [
    ("custom.nested.key", "hello", "Unknown config key"),
    ("hooks.enabled", "false", "did you mean agent.hooks.enabled"),
    ("agent.scan.plus_requires_approval", "yes", "must be true or false"),
    ("agent.risk_level", "low", "must be one of"),
    ("agent.scan", "true", "is a section"),
    ("agent.scan", '{"nope": 1}', "Unknown config key"),
])
def test_bad_key_or_value_is_refused_and_writes_nothing(cli, key, value, message):
    r = cli("agent", "config", "set", key, value)
    assert r.returncode == 2
    assert message in " ".join(r.stderr.split())
    assert not cli.config.exists()


def test_either_spelling_and_whole_sections_store_the_same_value(cli):
    assert cli("agent", "config", "set", "agent.commandPolicy.mode", "deny-list").returncode == 0
    assert cli("agent", "config", "get", "agent.command_policy.mode").stdout.strip() == "deny-list"
    assert cli("agent", "config", "set", "agent.scan", '{"plusRequiresApproval": true}').returncode == 0
    assert plus_scan(cli) == 5


@pytest.mark.parametrize("key", ["agent.commandPolicy.allowProjectOverride", "agent.command_policy.allow_project_override"])
def test_setting_one_key_keeps_the_rest_of_its_section(cli, key):
    cli.config.parent.mkdir()
    cli.config.write_text(json.dumps({"agent": {"commandPolicy": {"mode": "deny-list", "blockedPatterns": ["mycorp"]}}}))
    assert cli("agent", "config", "set", key, "true").returncode == 0
    for stored, want in [("allowProjectOverride", "True"), ("mode", "deny-list"), ("blockedPatterns", "['mycorp']")]:
        assert cli("agent", "config", "get", f"agent.commandPolicy.{stored}").stdout.strip() == want


def test_a_numeric_string_stays_a_string(cli):
    assert cli("agent", "config", "set", "backend.api_key", "12345").returncode == 0
    assert json.loads(cli.config.read_text())["backend"]["api_key"] == "12345"
