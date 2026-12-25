"""The hook answers in time whatever it is given, and never by allowing. Twin of
node/tests/hook-time-limit.test.ts."""
import io
import json
import os
import re
import subprocess
import sys
import time

import pytest

from rafter_cli.commands import hook
from rafter_cli.core.pattern_engine import PatternEngine
from rafter_cli.scanners.secret_patterns import DEFAULT_SECRET_PATTERNS
from rafter_cli.utils.time_budget import OutOfTime, at_most, can_interrupt

LONG = "echo " + "a'b\" $x; git " * 400_000


def _hook(command, **env):
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"], capture_output=True, text=True, env={**os.environ, **env},
        input=json.dumps({"tool_name": "Bash", "permission_mode": "default", "tool_input": {"command": command}}),
    ).stdout


@pytest.mark.skipif(not can_interrupt(), reason="no SIGALRM")
def test_a_regular_expression_still_matching_is_stopped():
    start = time.monotonic()
    with pytest.raises(OutOfTime), at_most(0.2):
        re.match(r"^(a+)+$", "a" * 40 + "b")
    assert time.monotonic() - start < 2


def test_a_command_too_long_to_check_in_time_is_refused_or_asked_about():
    start = time.monotonic()
    out = _hook(LONG, RAFTER_HOOK_SCAN_BUDGET_MS="1000")
    assert '"deny"' in out and "not fully checked" in out
    assert time.monotonic() - start < 5
    out = _hook(LONG, RAFTER_HOOK_SCAN_BUDGET_MS="1000", CLAUDE_PROJECT_DIR=os.getcwd())
    assert '"ask"' in out and "not fully checked" in out
    assert "deny" not in _hook("echo hi")


@pytest.mark.parametrize("command,budget,expected", [
    pytest.param("git status", 20_000, "{}", id="answered"),
    pytest.param("git push --force origin main", 20_000, "approval required", id="risky"),
    pytest.param(LONG, 1500, "not fully checked", id="out of time"),
])
def test_without_sigalrm_a_child_process_holds_the_limit(monkeypatch, capsys, command, budget, expected):
    """What Windows does."""
    monkeypatch.setattr(hook, "can_interrupt", lambda: False)
    monkeypatch.setenv("RAFTER_HOOK_SCAN_BUDGET_MS", str(budget))
    used = []
    in_child = hook._decide_in_child
    monkeypatch.setattr(hook, "_decide_in_child", lambda *a: used.append(1) or in_child(*a))
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})))
    start = time.monotonic()
    hook.pretool(format="claude")
    assert used and time.monotonic() - start < budget / 1000 + 1.5
    assert expected in capsys.readouterr().out


def test_without_sigalrm_a_failed_child_is_no_answer(monkeypatch):
    monkeypatch.setattr(sys, "executable", "/bin/false")
    with pytest.raises(RuntimeError):
        hook._decide_in_child("{}", "claude", time.monotonic() + 10)


# Strings that make a pattern start over and over without ever matching.
UNITS = [
    "0", "a", "A", "_", "-", "/", "=", "0-", "a.", "eyJ", "eyJa.", "ghp_", "AKIA", "sk-", "sk_live_", "xoxb-1-", "://", "a:b@",
    "postgres://", "postgres://a:", "mysql://a:b", "https://", "https://a:", "password=", "secret: ", "api_key='", "token ", "-----BEGIN ",
    "Bearer ", "AIza", "ya29.", "SG.", "key-", "npm_", "pypi-",
]


@pytest.mark.parametrize("pattern", DEFAULT_SECRET_PATTERNS, ids=lambda p: p.name)
def test_every_pattern_takes_linear_time(pattern):
    engine = PatternEngine([pattern])
    for unit in UNITS:
        text = unit * (60_000 // len(unit) + 1)
        start = time.monotonic()
        engine.scan_with_position(text)
        # Quadratic takes seconds here; linear takes a few milliseconds.
        assert time.monotonic() - start < 0.6, unit
