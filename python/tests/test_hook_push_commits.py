"""sable-5nv3: git push scans the commits it sends, not only staged files.

The hook scanned the staged diff on ``git push``, which is not what a push
sends, so a secret committed earlier went out unscanned. Each case builds a
repo with a pushed base commit on ``origin``, runs its setup, then the hook.
Cases that clone ``../other`` check the scan follows the command into that
repo (sable-7xal).
Shared with node/tests/hook-push-commits.test.ts.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

_BATTERY = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "battery" / "sable-5nv3-push-commits-battery.json").read_text()
)
_SECRET = "ghp_" + "a1B2c3D4e5" * 3 + "abcdef"
_GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


@pytest.mark.parametrize("case", _BATTERY, ids=[c["name"] for c in _BATTERY])
def test_push_scans_unpushed_commits(tmp_path, case):
    env = {**os.environ, **_GIT_ENV, "HOME": str(tmp_path)}
    remote, repo = tmp_path / "remote.git", tmp_path / "repo"
    sh = lambda script, cwd: subprocess.run(script, shell=True, cwd=cwd, env=env, check=True)
    sh(f"git init -q --bare -b main {remote} && git init -q -b main {repo}", tmp_path)
    sh(f"git remote add origin {remote} && echo base > README && git add README && git commit -qm base && git push -q origin main", repo)
    sh(case["setup"].replace("{SECRET}", _SECRET), repo)
    payload = {"tool_name": "Bash", "tool_input": {"command": case["cmd"]}}
    if case.get("payload_cwd"):
        payload["cwd"] = str((repo / case["payload_cwd"]).resolve())
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"], input=json.dumps(payload), capture_output=True,
        text=True, cwd=repo, env=env, timeout=60,
    )
    out = json.loads(r.stdout or "{}")
    decision = out.get("hookSpecificOutput", {}).get("permissionDecision", "allow")
    assert decision == ("deny" if case["denied"] else "allow"), r.stdout + r.stderr
