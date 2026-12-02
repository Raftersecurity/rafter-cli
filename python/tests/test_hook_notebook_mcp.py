"""sable-5nv3: NotebookEdit and MCP tool inputs are scanned for secrets.

The pretool hook scanned only Bash and Write/Edit/MultiEdit, so a secret
written into a notebook cell, or sent out through an MCP tool (a file pushed
to GitHub, a Slack message), passed unscanned. Driven through the CLI.
Shared with node/tests/hook-notebook-mcp.test.ts.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

_BATTERY = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "battery" / "sable-5nv3-notebook-mcp-battery.json").read_text()
)
_SECRET = "ghp_" + "a1B2c3D4e5" * 3 + "abcdef"


@pytest.mark.parametrize("case", _BATTERY, ids=[c["tool_name"] + ("-deny" if c["denied"] else "-allow") for c in _BATTERY])
def test_notebook_mcp_scanned(tmp_path, case):
    payload = json.dumps({"tool_name": case["tool_name"], "tool_input": case["tool_input"]}).replace("{SECRET}", _SECRET)
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"], input=payload, capture_output=True,
        text=True, cwd=tmp_path, env={**os.environ, "HOME": str(tmp_path)}, timeout=60,
    )
    out = json.loads(r.stdout or "{}")
    decision = out.get("hookSpecificOutput", {}).get("permissionDecision", "allow")
    assert decision == ("deny" if case["denied"] else "allow"), r.stdout + r.stderr
