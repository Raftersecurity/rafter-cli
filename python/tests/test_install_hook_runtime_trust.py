"""install-hook says at install time when the hook will not run the stored
rafter: the hook only runs a stored file that you or root own and that nobody
else can change. Shared expectations with node/tests/install-hook-runtime-trust.test.ts.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rafter_cli.commands import agent
from rafter_cli.commands.agent import _shell_quote, _untrusted_stored_paths, agent_app

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Git Bash has no owner or mode check")


def _file(tmp_path: Path, name: str, mode: int) -> str:
    f = tmp_path / name
    f.write_text("#!/bin/sh\n")
    f.chmod(mode)
    return str(f)


def _paths(runtime: str, entry: str, runtime2: str = "") -> dict[str, str]:
    return {"RAFTER_RUNTIME": runtime, "RAFTER_RUNTIME_2": runtime2, "RAFTER_ENTRY": entry}


def test_a_runtime_others_can_change_is_named(tmp_path):
    runtime = _file(tmp_path, "python", 0o777)
    entry = _file(tmp_path, "rafter", 0o755)
    assert _untrusted_stored_paths(_paths(runtime, entry)) == [(runtime, "others can change it")]


def test_an_entry_others_can_change_is_named(tmp_path):
    runtime = _file(tmp_path, "python", 0o755)
    entry = _file(tmp_path, "rafter", 0o777)
    assert _untrusted_stored_paths(_paths(runtime, entry)) == [(entry, "others can change it")]


def test_a_second_usable_runtime_is_enough(tmp_path):
    bad = _file(tmp_path, "python", 0o777)
    good = _file(tmp_path, "python2", 0o755)
    entry = _file(tmp_path, "rafter", 0o755)
    assert _untrusted_stored_paths(_paths(bad, entry, good)) == []


@pytest.mark.skipif(os.getuid() == 0, reason="root owns the files, which counts as trusted")
def test_a_file_owned_by_someone_else_is_named(tmp_path):
    runtime = _file(tmp_path, "python", 0o755)
    entry = _file(tmp_path, "rafter", 0o755)
    other = os.getuid() + 1
    assert _untrusted_stored_paths(_paths(runtime, entry), uid=other) == [
        (runtime, "it is not yours or root's"),
        (entry, "it is not yours or root's"),
    ]


def test_install_hook_warns_and_names_the_fix(tmp_path, monkeypatch):
    runtime = _file(tmp_path, "python", 0o777)
    entry = _file(tmp_path, "rafter", 0o755)
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    monkeypatch.chdir(repo)
    monkeypatch.setattr(agent, "_stored_paths", lambda: _paths(runtime, entry))
    monkeypatch.setenv("COLUMNS", "1000")  # rich wraps long lines at the terminal width
    result = CliRunner().invoke(agent_app, ["install-hook"])
    assert result.exit_code == 0
    out = result.output
    assert f"will not run {runtime}, because others can change it" in out
    assert f"Fix: chmod o-w {_shell_quote(runtime)}" in out
    assert "[/" not in out


def test_install_hook_says_nothing_when_the_runtime_is_safe(tmp_path, monkeypatch):
    runtime = _file(tmp_path, "python", 0o755)
    entry = _file(tmp_path, "rafter", 0o755)
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    monkeypatch.chdir(repo)
    monkeypatch.setattr(agent, "_stored_paths", lambda: _paths(runtime, entry))
    result = CliRunner().invoke(agent_app, ["install-hook"])
    assert result.exit_code == 0
    assert "will not run" not in result.output
