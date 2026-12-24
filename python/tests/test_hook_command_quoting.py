"""GH #389: hook commands survive ``sh -c`` when the rafter path has a space."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from rafter_cli.commands.agent import (
    _check_claude_code,
    _install_claude_code_hooks,
    _install_cursor_hooks,
    _quote_hook_path,
)

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")

CRITICAL = json.dumps({
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "rm -rf / --no-preserve-root"},
    "permission_mode": "default",
    "cwd": "/",
})


def _sh_words(words: str) -> list[str]:
    out = subprocess.run(
        ["sh", "-c", f'set -- {words}; for a in "$@"; do printf \'%s\\n\' "$a"; done'],
        capture_output=True, text=True,
    ).stdout
    return out.split("\n")[:-1]


def test_plain_posix_path_is_unchanged():
    assert _quote_hook_path("/usr/local/bin/rafter", "linux") == "/usr/local/bin/rafter"


def test_windows_path_gets_forward_slashes_and_quotes_when_spaced():
    assert _quote_hook_path("C:\\Program Files\\rafter.exe", "win32") == '"C:/Program Files/rafter.exe"'
    assert _quote_hook_path("C:\\tools\\rafter.exe", "win32") == "C:/tools/rafter.exe"


@pytest.mark.parametrize("raw,plat,want", [
    ("C:\\Program Files\\Python\\Scripts\\rafter.exe", "win32", "C:/Program Files/Python/Scripts/rafter.exe"),
    ("C:\\Users\\a b\\$x\\rafter.exe", "win32", "C:/Users/a b/$x/rafter.exe"),
    ("/opt/my tools/it's/rafter", "linux", "/opt/my tools/it's/rafter"),
    ("/tmp/a`b`/$HOME/rafter", "darwin", "/tmp/a`b`/$HOME/rafter"),
])
def test_sh_reads_each_quoted_path_as_one_word(raw, plat, want):
    assert _sh_words(f"{_quote_hook_path(raw, plat)} hook pretool") == [want, "hook", "pretool"]


@pytest.fixture
def spaced_rafter(tmp_path):
    """A working rafter executable whose path contains a space."""
    d = tmp_path / "Program Files" / "rafter's bin"
    d.mkdir(parents=True)
    exe = d / "rafter"
    exe.write_text(f"#!/bin/sh\nexec {sys.executable} -m rafter_cli \"$@\"\n")
    exe.chmod(0o755)
    return str(exe)


def test_installed_claude_code_hook_runs_and_blocks(tmp_path, spaced_rafter):
    home = tmp_path / "home"
    home.mkdir()
    with patch("rafter_cli.commands.agent._resolve_rafter_path", return_value=spaced_rafter):
        _install_claude_code_hooks(home, quiet=True)
        _install_claude_code_hooks(home, quiet=True)
    settings = json.loads((home / ".claude" / "settings.json").read_text())
    pre = settings["hooks"]["PreToolUse"]
    matchers = [e["matcher"] for e in pre]
    assert len(matchers) == len(set(matchers)), "re-install must replace, not duplicate"
    cmd = pre[0]["hooks"][0]["command"]
    r = subprocess.run(["sh", "-c", cmd], input=CRITICAL, capture_output=True, text=True,
                       env={"HOME": str(home), "PATH": "/usr/bin:/bin"})
    assert r.returncode != 127, r.stderr
    assert json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_cursor_reinstall_replaces_a_quoted_command(tmp_path, spaced_rafter):
    with patch("rafter_cli.commands.agent._resolve_rafter_path", return_value=spaced_rafter):
        _install_cursor_hooks(tmp_path, quiet=True)
        _install_cursor_hooks(tmp_path, quiet=True)
    hooks = json.loads((tmp_path / ".cursor" / "hooks.json").read_text())["hooks"]
    assert [len(v) for v in hooks.values()] == [1, 1, 1]


def test_verify_sees_a_node_style_absolute_hook(tmp_path):
    (tmp_path / ".claude").mkdir()
    cmd = '"C:/Program Files/nodejs/node.exe" C:/npm/cli/dist/index.js hook pretool'
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(
        {"hooks": {"PreToolUse": [{"hooks": [{"command": cmd}]}]}}
    ))
    with patch("pathlib.Path.home", return_value=tmp_path):
        assert _check_claude_code().passed


def test_reinstall_replaces_an_unquoted_windows_hook(tmp_path, spaced_rafter):
    (tmp_path / ".claude").mkdir()
    old = "C:\\Program Files\\Python\\Scripts\\rafter.exe hook pretool"
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(
        {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": old}]}]}}
    ))
    with patch("rafter_cli.commands.agent._resolve_rafter_path", return_value=spaced_rafter):
        _install_claude_code_hooks(tmp_path, quiet=True)
    pre = json.loads((tmp_path / ".claude" / "settings.json").read_text())["hooks"]["PreToolUse"]
    assert old not in [h["command"] for e in pre for h in e["hooks"]]
