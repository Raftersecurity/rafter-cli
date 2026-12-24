"""The PreToolUse hook scans what the same command stages before it commits
(sable-k770). Every row was checked against git: ``deny`` is true exactly when
running the command commits the key."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROWS = json.loads((Path(__file__).resolve().parents[2] / "fixtures/battery/hook-would-stage-battery.json").read_text())
KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT"


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "sub").mkdir()
    (tmp_path / "tracked.txt").write_text("one\n")
    (tmp_path / "sub" / "tracked.txt").write_text(f"committed before = {KEY}\n")
    (tmp_path / ".gitignore").write_text("ignored.txt\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "-c", "user.email=a@b.c", "-c", "user.name=x", "commit", "-qm", "base")
    return tmp_path


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _hook(repo, command):
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"], capture_output=True, text=True,
        input=json.dumps({"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": command}}),
    ).stdout


@pytest.mark.parametrize("row", ROWS, ids=lambda r: f"{r['key']}: {r['cmd'][:50]}")
def test_deny_exactly_when_git_would_commit_the_key(repo, row):
    with open(repo / row["key"], "a") as fh:
        fh.write(f"k = {KEY}\n")
    out = _hook(repo, row["cmd"])
    assert ('"deny"' in out) is row["deny"], out
    if row["deny"]:
        assert row["key"] in out


def test_index_and_object_store_are_left_alone(repo):
    (repo / "new.txt").write_text("hello\n")
    # Same content, new timestamp: git diff would rewrite the index for this.
    later = (repo / "tracked.txt").stat().st_mtime + 5
    os.utime(repo / "tracked.txt", (later, later))

    def state():
        files = sorted(str(p) for p in (repo / ".git").rglob("*") if p.is_file())
        return files, hashlib.sha256((repo / ".git" / "index").read_bytes()).hexdigest()

    before = state()
    assert "deny" not in _hook(repo, "git add -A && git commit -am x")
    assert state() == before


def test_binary_file_on_an_unborn_branch_is_not_an_error(repo):
    shutil.rmtree(repo / ".git")
    _git(repo, "init", "-q")
    (repo / "sub" / "tracked.txt").write_text("clean\n")
    (repo / "b.bin").write_bytes(bytes([0, 1, 2, 0, 255]))
    assert "deny" not in _hook(repo, "git add -A && git commit -m first")
