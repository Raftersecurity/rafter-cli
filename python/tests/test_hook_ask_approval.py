"""sable-g73z: approval-tier commands ask in Claude Code, deny elsewhere.

The pretool hook denied approval-tier commands outright, so in Claude Code the
person could not say yes. In Claude Code it now answers "ask" (a permission
prompt; a deny in a ``-p`` run with no one to answer). Other platforms, and
hard blocks, keep deny. Shared with node/tests/hook-ask-approval.test.ts.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

_BATTERY = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "battery" / "sable-g73z-ask-battery.json").read_text()
)


@pytest.mark.parametrize("case", _BATTERY, ids=[c["label"] for c in _BATTERY])
def test_ask_approval(tmp_path, case):
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
    env["HOME"] = str(tmp_path)
    if case["project_dir"]:
        env["CLAUDE_PROJECT_DIR"] = str(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": case["cmd"]}}
    if case["permission_mode"]:
        payload["permission_mode"] = case["permission_mode"]
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool", "--format", case["format"]],
        input=json.dumps(payload), capture_output=True, text=True, cwd=tmp_path, env=env, timeout=60,
    )
    out = json.loads(r.stdout or "{}")
    if case["format"] == "cursor":
        got, want = out.get("permission"), ("allow" if case["want"] == "none" else case["want"])
    else:
        got, want = out.get("hookSpecificOutput", {}).get("permissionDecision", "none"), case["want"]
    assert got == want, r.stdout + r.stderr
