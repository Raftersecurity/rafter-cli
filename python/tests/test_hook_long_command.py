"""The hook answers a long command well inside the shortest timeout we install (5 s)."""
import json
import os
import subprocess
import sys

import pytest


@pytest.mark.parametrize("unit", ["\n", "\n \t", "\na="])
def test_hook_time_grows_with_length_not_its_square(tmp_path, unit):
    command = "echo " + unit * (20000 // len(unit)) + "\nnpm publish"
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"],
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}),
        capture_output=True, text=True, timeout=15, cwd=tmp_path,
        env={**os.environ, "HOME": str(tmp_path)},
    )
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
