"""sable-5nv3: git commit/push is scanned wherever it appears in the command.

The pretool hook scanned staged files only when the command STARTED with
``git commit``/``git push``, so ``cd . && git commit`` and ``git -C . push``
committed a staged secret unscanned. Driven through the CLI in a repo with a
staged secret. Shared with node/tests/hook-git-commit-position.test.ts.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

_BATTERY = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "battery" / "sable-5nv3-git-commit-push-battery.json").read_text()
)


@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    d = tmp_path_factory.mktemp("rafter-5nv3")
    subprocess.run("git init -q && git config user.email t@t && git config user.name t", shell=True, cwd=d, check=True)
    (d / "cfg.py").write_text('t = "ghp_' + "a1B2c3D4e5" * 3 + 'abcdef"\n')
    subprocess.run(["git", "add", "cfg.py"], cwd=d, check=True)
    return d


@pytest.mark.parametrize("case", _BATTERY, ids=[c["cmd"] for c in _BATTERY])
def test_git_commit_push_position(repo, case):
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": case["cmd"]}})
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"], input=payload, capture_output=True,
        text=True, cwd=repo, env={**os.environ, "HOME": str(repo)}, timeout=60,
    )
    out = json.loads(r.stdout or "{}")
    decision = out.get("hookSpecificOutput", {}).get("permissionDecision", "allow")
    assert decision == ("deny" if case["scanned"] else "allow"), r.stdout + r.stderr
