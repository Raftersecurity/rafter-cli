"""Strict command mode (command_policy.strict): a program that is not written out
needs approval. Both batteries are shared with node/tests/strict-mode.test.ts.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from rafter_cli.core.command_interceptor import CommandInterceptor
from rafter_cli.core.strict_mode import find_dynamic_program

_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "battery"
_COMMANDS = json.loads((_FIXTURES / "strict-mode-battery.json").read_text())
_HELD = [c for c in _COMMANDS if c["held"]]
_PASSED = [c for c in _COMMANDS if not c["held"]]
_POLICIES = json.loads((_FIXTURES / "strict-mode-policy-battery.json").read_text())


@pytest.fixture
def home(tmp_path, monkeypatch):
    # Stops the policy walk here.
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("RUN", "touch")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _write_config(home: Path, policy: dict) -> None:
    (home / ".rafter").mkdir(exist_ok=True)
    defaults = {"mode": "approve-dangerous", "blockedPatterns": [], "requireApproval": ["rm -rf"]}
    (home / ".rafter" / "config.json").write_text(
        json.dumps({"version": "1.0.0", "agent": {"commandPolicy": {**defaults, **policy}}})
    )


def _rafter(*args: str, input: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", *args], input=input, capture_output=True, text=True, timeout=60,
    )


@pytest.mark.parametrize("case", _HELD, ids=[c["label"] for c in _HELD])
def test_holds(case):
    finding = find_dynamic_program(case["cmd"])
    assert finding is not None
    assert finding.word == case["word"]


@pytest.mark.parametrize("case", _PASSED, ids=[c["label"] for c in _PASSED])
def test_passes(case):
    assert find_dynamic_program(case["cmd"]) is None


def test_reads_a_very_long_command_in_linear_time():
    # CPU time: wall time fails on a loaded machine.
    start = time.process_time()
    assert find_dynamic_program("echo " + "\"$(ls)\" '(' " * 10_000) is None
    assert find_dynamic_program("su " + "a " * 60_000) is None
    assert find_dynamic_program("((" * 60_000).word is None
    assert time.process_time() - start < 20


@pytest.mark.parametrize("case", _POLICIES, ids=[c["label"] for c in _POLICIES])
def test_from_the_config_files_to_the_verdict(home, capsys, case):
    _write_config(home, case["policy"])
    if case["project"]:
        (home / ".rafter.yml").write_text(case["project"])

    got = CommandInterceptor().evaluate(case["cmd"])
    assert ("allowed" if got.allowed else "approval" if got.requires_approval else "blocked") == case["want"]
    if "rule" in case:
        assert got.matched_pattern == case["rule"]
        assert got.risk_level == "high"
    warnings = capsys.readouterr().err
    if "warns" in case:
        assert case["warns"] in warnings
    else:
        assert warnings == ""


def test_the_pretool_hook_denies_with_the_word_and_what_to_do(home):
    _write_config(home, {"strict": True})
    key = "ghp_" + ("a1B2c3D4e5" * 4)[:36]

    def call(command: str) -> dict:
        out = _rafter("hook", "pretool", input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}))
        return json.loads(out.stdout or "{}").get("hookSpecificOutput", {})

    held = call("$CC -o x x.c")
    assert held["permissionDecision"] == "deny"
    assert "Rafter: approval required" in held["permissionDecisionReason"]
    assert "Reason: Strict mode: what runs depends on $CC," in held["permissionDecisionReason"]
    assert "Write the program out literally, or have the user approve" in held["permissionDecisionReason"]
    assert call("gcc -o x x.c").get("permissionDecision") != "deny"

    call(f"$(echo {key}) --version")
    log = [json.loads(line) for line in (home / ".rafter" / "audit.jsonl").read_text().splitlines()]
    entry = next(e for e in log if "$(echo" in (e["securityCheck"].get("reason") or ""))
    assert entry["action"]["riskLevel"] == "high"
    assert key not in json.dumps(entry)


def test_the_hook_cuts_a_long_word_between_characters(home):
    _write_config(home, {"strict": True})
    command = f"$(echo {chr(0x1F600) * 60}) a"
    out = _rafter("hook", "pretool", input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})).stdout
    reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    assert f"depends on $(echo {chr(0x1F600) * 53}..., which" in reason


def test_agent_exec_refuses_a_dynamic_program_without_a_terminal(home):
    _write_config(home, {"strict": True})
    held = _rafter("agent", "exec", "sh -c '$RUN marker'", input="yes\n")
    assert held.returncode == 1
    assert "Reason: Strict mode: what runs depends on $RUN," in held.stdout
    assert not (home / "marker").exists()
    assert _rafter("agent", "exec", "--dry-run", "sh -c '$RUN marker'").returncode == 2

    assert _rafter("agent", "exec", "touch marker").returncode == 0
    assert (home / "marker").exists()


def test_agent_exec_runs_the_dynamic_program_when_strict_mode_is_off(home):
    _write_config(home, {})
    assert _rafter("agent", "exec", "sh -c '$RUN marker'").returncode == 0
    assert (home / "marker").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="needs a pseudo-terminal")
@pytest.mark.parametrize("answer,ran", [("yes", True), ("no", False)])
def test_agent_exec_asks_at_a_terminal(home, answer, ran):
    _write_config(home, {"strict": True})
    main, side = os.openpty()
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "rafter_cli", "agent", "exec", "sh -c '$RUN marker'"],
            stdin=side, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        os.write(main, f"{answer}\n".encode())
        out, _ = proc.communicate(timeout=60)
    finally:
        os.close(main)
        os.close(side)
    assert "Reason: Strict mode" in out
    assert proc.returncode == (0 if ran else 1)
    assert (home / "marker").exists() is ran


def test_config_set_agent_status_and_policy_export_know_the_setting(home):
    _write_config(home, {})
    assert json.loads(_rafter("agent", "status", "--json").stdout)["hook_control"]["command_policy_strict"] is False
    assert "Strict mode" not in _rafter("agent", "status").stdout
    assert "strict" not in _rafter("policy", "export", "--format", "codex").stdout

    assert _rafter("agent", "config", "set", "agent.commandPolicy.strict", "true").returncode == 0
    assert _rafter("agent", "config", "get", "agent.commandPolicy.strict").stdout.strip() == "True"
    assert json.loads(_rafter("agent", "status", "--json").stdout)["hook_control"]["command_policy_strict"] is True
    assert "Strict mode:  on" in _rafter("agent", "status").stdout
    assert "# commandPolicy.strict is on" in _rafter("policy", "export", "--format", "codex").stdout
