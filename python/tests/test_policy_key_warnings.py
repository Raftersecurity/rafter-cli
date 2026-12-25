"""Unknown keys in ``.rafter.yml``. The Node suite runs the same fixture."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from rafter_cli.core.policy_keys import POLICY_KEYS
from rafter_cli.core.policy_loader import load_policy

ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / "fixtures/policy-key-warnings.json").read_text(encoding="utf-8"))


def test_table_matches_node():
    src = (ROOT / "node/src/core/policy-keys.ts").read_text(encoding="utf-8")
    table = re.search(r"POLICY_KEYS: Record<string, string\[\]> = (\{.*?\n\});", src, re.S).group(1)
    assert json.loads(re.sub(r",\s*\}$", "}", table)) == POLICY_KEYS


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_unknown_keys(case, tmp_path, capsys):
    (tmp_path / ".rafter.yml").write_text(case["yaml"], encoding="utf-8")
    load_policy(tmp_path)
    load_policy(tmp_path)
    assert capsys.readouterr().err.split("\n")[:-1] == case["warnings"]


def test_a_scan_warns_once_on_stderr_only_and_its_result_does_not_change(tmp_path):
    (tmp_path / "a.txt").write_text("nothing here\n")

    def scan(yaml: str):
        (tmp_path / ".rafter.yml").write_text(yaml)
        return subprocess.run(
            [sys.executable, "-m", "rafter_cli", "secrets", ".", "--engine", "patterns", "--json"],
            capture_output=True, text=True, cwd=tmp_path, timeout=60,
            env={**os.environ, "HOME": str(tmp_path), "RAFTER_DISABLE_AUTO_UPDATE": "1"},
        )

    clean = scan("scan: {}\naudit: {}\n")
    warned = scan("scan: {exclude_path: [a.txt]}\naudit: {log_path: x}\n")
    assert "Warning" not in clean.stderr
    assert warned.returncode == clean.returncode
    assert json.loads(warned.stdout) == json.loads(clean.stdout)
    assert warned.stderr.count('Unknown policy key "scan.exclude_path"') == 1
    assert warned.stderr.count('ignoring "audit.log_path"') == 1


def test_a_changed_file_and_another_file_warn_again(tmp_path, capsys):
    def read(name: str, yaml: str) -> int:
        (tmp_path / name).mkdir(exist_ok=True)
        (tmp_path / name / ".rafter.yml").write_text(yaml)
        load_policy(tmp_path / name)
        load_policy(tmp_path / name)
        return capsys.readouterr().err.count("Unknown policy key")

    assert [read("a", "zz: 1\n"), read("a", "scan: {}\n"), read("a", "zz: 1\n"), read("b", "zz: 1\n")] == [1, 0, 1, 1]


@pytest.mark.parametrize("closed", [False, True], ids=["stderr open", "stderr closed"])
def test_the_hook_answers_without_unknown_keys_and_keeps_stdout_clean(tmp_path, closed):
    (tmp_path / ".rafter.yml").write_text("zz: 1\ncommand_policy: {mode: strictest}\n")
    call = {"tool_name": "Bash", "tool_input": {"command": "git push --force"}}
    r = subprocess.run(
        ["sh", "-c", 'exec "$0" -m rafter_cli hook pretool' + (" 2>&-" if closed else ""), sys.executable],
        input=json.dumps(call), capture_output=True, text=True, cwd=tmp_path, timeout=60,
        env={**os.environ, "HOME": str(tmp_path), "RAFTER_DISABLE_AUTO_UPDATE": "1"},
    )
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "Unknown policy key" not in r.stderr
    assert ("command_policy.mode" in r.stderr) is not closed
