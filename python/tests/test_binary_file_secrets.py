"""A key in a file git calls binary, or behind a carriage return, is found by
every scan of git changes (sable-bjwl, sable-726s). Twin of
node/tests/binary-file-secrets.test.ts."""
import json
import os
import subprocess
import sys
import time

import pytest

from rafter_cli.scanners.git_diff_scan import readable_text

KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT"
LINE = f"aws = {KEY}\n"


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "a@b.c")
    _git(tmp_path, "config", "user.name", "x")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "base")
    return tmp_path


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _rafter(repo, *args, stdin=""):
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", *args], cwd=repo, input=stdin, capture_output=True, text=True,
        env={**os.environ, "HOME": str(repo)},
    )


def _hook(repo, command):
    return _rafter(repo, "hook", "pretool", stdin=json.dumps({"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": command}})).stdout


@pytest.mark.parametrize("content,attributes", [
    pytest.param(f"\0{LINE}".encode(), "", id="a NUL byte"),
    pytest.param(LINE.encode("utf-16-le"), "", id="UTF-16"),
    pytest.param(LINE.encode("utf-32-le"), "", id="UTF-32"),
    pytest.param(LINE.encode(), "*.dat -diff\n", id="a -diff attribute"),
    pytest.param(LINE.encode(), "*.dat binary\n", id="a binary attribute"),
    pytest.param(f"x\r{LINE}".encode(), "", id="a lone carriage return"),
])
def test_key_is_found(repo, content, attributes):
    if attributes:
        (repo / ".gitattributes").write_text(attributes)
    (repo / "f.dat").write_bytes(content)
    assert '"deny"' in _hook(repo, "git add -A && git commit -m x")
    _git(repo, "add", "-A")
    assert '"deny"' in _hook(repo, "git commit -m x")
    assert _rafter(repo, "secrets", "--staged", "--quiet").returncode == 1
    _git(repo, "commit", "-qm", "x")
    assert _rafter(repo, "secrets", "--diff", "HEAD~1", "--quiet").returncode == 1
    assert _rafter(repo, "secrets", "--history", "--quiet").returncode == 1


def test_compressed_data_is_quiet_and_quick(repo):
    (repo / "image.png").write_bytes(os.urandom(5_000_000))
    _git(repo, "add", "-A")
    start = time.monotonic()
    assert _rafter(repo, "secrets", "--staged", "--quiet").returncode == 0
    assert time.monotonic() - start < 6
    assert "deny" not in _hook(repo, "git commit -m x")


def test_only_the_readable_stretches_of_a_binary_line_are_read():
    assert readable_text("plain text é") == "plain text é"
    assert readable_text("short\0a longer stretch\x01\x02") == "a longer stretch"


def test_bearer_token_across_two_parts_of_a_very_long_line(repo):
    token = "abcdefghij" + "0123456789klmnop"
    (repo / "f.txt").write_text(f"{'x ' * 32_730}Authorization: Bearer{' ' * 60}{token} {'y ' * 5000}\n")
    assert "Bearer Token" in _hook(repo, "git add -A && git commit -m x")
