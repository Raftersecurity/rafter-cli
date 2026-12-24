"""A key added to a renamed file, or to a symlink turned regular file, was
skipped by every git-diff scan: they filtered on --diff-filter=ACM, and git
reports those files as R and T (sable-2tpo)."""
from __future__ import annotations

import json
import os
import pathlib
import site
import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks and sh hook")

# Assembled at runtime so this file holds no key-shaped literal.
KEY = "AKIA" + "IOSFODNN7ABCDEFG"
PRE_COMMIT_HOOK = pathlib.Path(__file__).resolve().parents[1] / "rafter_cli" / "resources" / "pre-commit-hook.sh"
_USER_BASE = site.getuserbase()


def _run(args, cwd, stdin=""):
    env = {
        **os.environ,
        "HOME": str(cwd),
        "PYTHONUSERBASE": _USER_BASE,
        "RAFTER_DISABLE_AUTO_UPDATE": "1",
        "PATH": f"{cwd / '.bin'}{os.pathsep}{os.environ['PATH']}",
    }
    return subprocess.run(args, cwd=cwd, input=stdin, capture_output=True, text=True, env=env, timeout=60)


def _rafter(*args, cwd, stdin=""):
    return _run([sys.executable, "-m", "rafter_cli", *args], cwd, stdin)


def _git(cwd, *args) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def _repo(tmp: pathlib.Path) -> str:
    _git(tmp, "init", "-q")
    _git(tmp, "config", "user.email", "t@example.com")
    _git(tmp, "config", "user.name", "t")
    _git(tmp, "config", "core.hooksPath", "/dev/null")
    (tmp / ".bin").mkdir()
    shim = tmp / ".bin" / "rafter"
    shim.write_text(f"#!/bin/sh\nexec '{sys.executable}' -m rafter_cli \"$@\"\n")
    shim.chmod(0o755)
    (tmp / ".git" / "info" / "exclude").write_text(".bin/\n")
    (tmp / "old.py").write_text("".join(f"line {i}\n" for i in range(200)))
    (tmp / "link.py").symlink_to("old.py")
    _git(tmp, "add", "-A")
    _git(tmp, "commit", "-qm", "base")
    return _git(tmp, "rev-parse", "HEAD")


def _rename_with_key(tmp):
    _git(tmp, "mv", "old.py", "new.py")
    with open(tmp / "new.py", "a") as f:
        f.write(f'key = "{KEY}"\n')


def _symlink_to_file_with_key(tmp):
    (tmp / "link.py").unlink()
    (tmp / "link.py").write_text(f'key = "{KEY}"\n')


@pytest.fixture(params=[_rename_with_key, _symlink_to_file_with_key], ids=["rename", "typechange"])
def staged(request, tmp_path):
    base = _repo(tmp_path)
    request.param(tmp_path)
    _git(tmp_path, "add", "-A")
    return tmp_path, base


def test_secrets_staged_fails(staged):
    repo, _ = staged
    assert _rafter("secrets", "--staged", "--engine", "patterns", "--quiet", cwd=repo).returncode == 1


def test_pre_commit_hook_fails(staged):
    repo, _ = staged
    assert _run(["bash", str(PRE_COMMIT_HOOK)], repo).returncode == 1


def test_pretool_hook_denies_git_commit(staged):
    repo, _ = staged
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git commit -m c"}, "cwd": str(repo)})
    out = _rafter("hook", "pretool", cwd=repo, stdin=payload).stdout
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_agent_exec_blocks_git_commit(staged):
    repo, _ = staged
    _rafter("agent", "exec", "git commit -qm c", cwd=repo)
    assert _git(repo, "rev-list", "--count", "HEAD") == "1"


def test_range_and_diff_fail_once_committed(staged):
    repo, base = staged
    _git(repo, "commit", "-qm", "change")
    assert _rafter("secrets", "--range", f"{base}..HEAD", "--engine", "patterns", "--quiet", cwd=repo).returncode == 1
    assert _rafter("secrets", "--diff", base, "--engine", "patterns", "--quiet", cwd=repo).returncode == 1


def test_pure_rename_does_not_re_report_an_old_key(tmp_path):
    _repo(tmp_path)
    with open(tmp_path / "old.py", "a") as f:
        f.write(f'key = "{KEY}"\n')
    _git(tmp_path, "commit", "-qam", "key")
    _git(tmp_path, "mv", "old.py", "new.py")
    assert _rafter("secrets", "--staged", "--engine", "patterns", "--quiet", cwd=tmp_path).returncode == 0
