"""The PreToolUse hook scans what the same command stages before it commits
(sable-k770). Every row was checked against git: ``deny`` is true when
running the command commits the key, and on the few rows marked
``git_commits_it: false``, where the hook does not read the command closely
enough to know better."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from rafter_cli.scanners.git_diff_scan import scan_added_diff_lines
from rafter_cli.utils.git_diff import AddedDiffLine
from rafter_cli.utils.time_budget import TimeBudget, TimeUp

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


def _hook(repo, command, **env):
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"], capture_output=True, text=True, env={**os.environ, **env},
        input=json.dumps({"tool_name": "Bash", "cwd": str(repo), "permission_mode": "default", "tool_input": {"command": command}}),
    ).stdout


@pytest.mark.parametrize("row", ROWS, ids=lambda r: f"{r['key']}: {r['cmd'][:50]}")
def test_deny_when_git_would_commit_the_key(repo, row):
    with open(repo / row["key"], "a") as fh:
        fh.write(f"k = {KEY}\n")
    out = _hook(repo, row["cmd"])
    assert ('"deny"' in out) is row["deny"], out
    if row["deny"]:
        assert row["key"] in out


def test_an_alias_is_followed_and_an_unknown_directory_asked_about(repo):
    _git(repo, "config", "alias.everything", "add -A")
    _git(repo, "config", "alias.snap", "!git add -A && git commit -m")
    (repo / "new.txt").write_text(f"k = {KEY}\n")
    assert "new.txt" in _hook(repo, "git everything && git commit -m x")
    assert "new.txt" in _hook(repo, "git snap x")
    (repo / "new.txt").unlink()
    assert "deny" not in _hook(repo, "git snap x")
    out = _hook(repo, 'cd "$(cat where)" && git commit -m x')
    assert '"deny"' in out and "Write the directory out" in out


def test_a_refusal_says_how_to_pass_when_more_was_scanned_than_needed(repo):
    (repo / "new.txt").write_text(f"k = {KEY}\n")
    how = "To pass: stage and commit in one plain command of its own"
    assert how in _hook(repo, "f=tracked.txt; git add $f; git commit -m x")
    assert how not in _hook(repo, "git add -A && git commit -m x")
    assert "deny" not in _hook(repo, "git add tracked.txt && git commit --allow-empty -m x")


def test_the_submodules_a_foreach_runs_in_are_scanned(repo, tmp_path_factory):
    inner = tmp_path_factory.mktemp("inner")
    _git(inner, "init", "-q")
    _git(inner, "-c", "user.email=a@b.c", "-c", "user.name=x", "commit", "-q", "--allow-empty", "-m", "i")
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(inner), "mod")
    _git(repo, "-c", "user.email=a@b.c", "-c", "user.name=x", "commit", "-qm", "mod")
    command = "git submodule foreach 'git add -A && git commit -m x'"
    assert "deny" not in _hook(repo, command)
    (repo / "mod" / "k.txt").write_text(f"k = {KEY}\n")
    assert "k.txt" in _hook(repo, command)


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


def test_a_commit_there_was_no_time_to_scan_is_never_allowed(repo):
    (repo / "new.txt").write_text("hello\n")
    command = "git add -A && git commit -m x"
    short = {"RAFTER_HOOK_SCAN_BUDGET_MS": "1"}
    assert "deny" not in _hook(repo, command)
    out = _hook(repo, command, **short)
    assert '"deny"' in out and "not fully scanned" in out
    out = _hook(repo, command, CLAUDE_PROJECT_DIR=str(repo), **short)
    assert '"ask"' in out and "not fully scanned" in out
    _git(repo, "add", ".")
    assert "not fully scanned" in _hook(repo, "git commit -m x", **short)
    assert "not fully scanned" in _hook(repo, "git push origin main", **short)
    assert "deny" not in _hook(repo, "git status", **short)


def test_findings_are_kept_when_the_time_runs_out(tmp_path):
    lines = [AddedDiffLine("k.txt", 1, f"k = {KEY}")] + [AddedDiffLine("big.txt", i, "const value = 1;") for i in range(500_000)]
    with pytest.raises(TimeUp) as stopped:
        scan_added_diff_lines(lines, str(tmp_path), None, TimeBudget(time.monotonic() + 0.06))
    assert len(stopped.value.partial) == 1
