"""The installed git hooks, run by real commits with a PATH that has no rafter or no Python."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from rafter_cli.commands import agent
from rafter_cli.commands.agent import _get_hook_template, _is_unmodified_hook, _render_hook

KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT"
PATHS = re.compile(r"^RAFTER_(RUNTIME|RUNTIME_2|ENTRY)=.*$", re.MULTILINE)


class Repo:
    def __init__(self, root: Path):
        self.root, self.dir, self.sys = root, root / "repo x", root / "sys"
        for d in (self.dir, self.sys, root / "home"):
            d.mkdir()
        for tool in ("git", "bash", "sh", "env", "cat", "head"):
            (self.sys / tool).symlink_to(shutil.which(tool))
        # The real Python may be a file others can change, as on GitHub's runners,
        # and then the hooks do not run it. This one is ours.
        own = root / "own python"
        own.write_text(f"#!/bin/sh\nexec '{sys.executable}' \"$@\"\n")
        own.chmod(0o755)
        # A console script as pip writes it, in a directory with a space.
        script = root / "it's bin" / "rafter"
        script.parent.mkdir()
        script.write_text(f"#!{sys.executable}\nimport sys\nsys.executable = {str(own)!r}\nfrom rafter_cli.__main__ import app\napp()\n")
        script.chmod(0o755)
        self.script = script
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "a@b.c")
        self.git("config", "user.name", "x")
        (self.dir / "a").write_text("a\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.hook = self.dir / ".git" / "hooks" / "pre-commit"

    def run(self, cmd, path=None, cwd=None):
        env = {"PATH": path or str(self.sys), "HOME": str(self.root / "home"), "GIT_CONFIG_NOSYSTEM": "1",
               "PYTHONPATH": os.environ["PYTHONPATH"]}
        return subprocess.run(cmd, cwd=cwd or self.dir, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def git(self, *args):
        return self.run(["git", *args])

    def install(self, *args, cwd=None):
        return self.run([sys.executable, str(self.script), "agent", "install-hook", *args], cwd=cwd)

    def commit(self, content, *first):
        (self.dir / "f.txt").write_text(content)
        self.git("add", ".")
        r = self.run(["git", "commit", "-qm", "x"], ":".join([*map(str, first), str(self.sys)]))
        return r.returncode == 0, r.stdout + r.stderr

    def bin(self, name, text):
        d = self.root / f"bin{len(list(self.root.glob('bin*')))}"
        d.mkdir()
        (d / name).write_text(text)
        (d / name).chmod(0o755)
        return d


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def test_key_is_blocked_and_clean_file_passes(repo):
    assert repo.install().returncode == 0
    assert repo.commit(f"aws_key = {KEY}\n")[0] is False
    passed, out = repo.commit("hello\n")
    assert passed and "No secrets detected" in out


def test_rafter_on_path_without_its_python(repo):
    repo.install()
    broken = repo.bin("rafter", "#!/usr/bin/env no-such-python\n")
    assert repo.commit(f"aws_key = {KEY}\n", broken)[0] is False
    passed, out = repo.commit("hello\n", broken)
    assert passed and "No secrets detected" in out


def test_pushed_commits_are_scanned(repo):
    repo.install("--push")
    bare = f"{repo.dir}.git"
    repo.git("init", "-q", "--bare", bare)
    repo.git("remote", "add", "origin", bare)
    repo.git("push", "-q", "--no-verify", "origin", "main")
    repo.commit("hello\n")
    assert repo.git("push", "-q", "origin", "main").returncode == 0
    repo.commit(f"aws_key = {KEY}\n")
    assert repo.git("push", "-q", "origin", "main").returncode == 1


def test_push_scans_what_is_pushed_not_what_is_checked_out(repo):
    """sable-8mnw; the other forms are in the Node twin, the hook text is the same."""
    def add(file, text):
        (repo.dir / file).write_text(text)
        repo.git("add", ".")
        repo.git("commit", "-qm", file, "--no-verify")

    def push(*refs):
        return repo.git("push", "-q", "origin", *refs).returncode

    repo.install("--push")
    repo.git("init", "-q", "--bare", f"{repo.dir}.git")
    repo.git("remote", "add", "origin", f"{repo.dir}.git")
    repo.git("push", "-q", "--no-verify", "origin", "main")
    repo.git("checkout", "-qb", "a")
    add("k.txt", f"aws_key = {KEY}\n")
    repo.git("tag", "-a", "v1", "-m", "x")
    repo.git("checkout", "-qb", "b", "main")
    add("b", "b\n")
    assert [push("a"), push("a", "b"), push("v1"), push("b")] == [1, 1, 1, 0]
    repo.git("checkout", "-q", "--orphan", "own-root")
    add("k.txt", f"aws_key = {KEY}\n")
    assert push("own-root") == 1

    # By URL, without what the remotes already have.
    repo.git("push", "-q", "--no-verify", "origin", "own-root")
    add("l", "l\n")
    assert repo.git("push", "-q", f"{repo.dir}.git", "own-root:later").returncode == 0
    # What only another remote has is new to this one.
    repo.git("init", "-q", "--bare", f"{repo.dir}-public.git")
    assert repo.git("push", "-q", f"{repo.dir}-public.git", "own-root").returncode == 1

    bare = f"{repo.dir}-bare.git"
    repo.git("clone", "-q", "--bare", str(repo.dir), bare)
    (Path(bare) / "hooks").mkdir(exist_ok=True)
    shutil.copy2(repo.hook.parent / "pre-push", Path(bare) / "hooks" / "pre-push")
    repo.run(["git", "remote", "set-url", "origin", f"{repo.dir}.git"], cwd=bare)
    assert repo.run(["git", "push", "-q", "origin", "a"], cwd=bare).returncode == 1
    assert repo.run(["git", "push", "-q", "origin", "main:y"], cwd=bare).returncode == 0


def test_cannot_start_is_not_called_a_secret(repo):
    repo.install()
    repo.hook.write_text(PATHS.sub(r"RAFTER_\1=/gone", repo.hook.read_text()))
    passed, out = repo.commit("hello\n")
    assert passed and "NOT scanned" in out
    passed, out = repo.commit("again\n", repo.bin("rafter", "#!/usr/bin/env no-such-python\n"))
    assert not passed and "could not start" in out and "does not mean a secret was found" in out


def _store(repo, script):
    """Point the hook at ``script`` as its stored rafter."""
    repo.install()
    file = repo.bin("fake", script) / "fake"
    text = PATHS.sub(r"RAFTER_\1=", repo.hook.read_text())
    repo.hook.write_text(text.replace("RAFTER_RUNTIME=\n", f"RAFTER_RUNTIME={agent._shell_quote(str(file))}\n"))
    return file


def test_killed_rafter_blocks_before_and_during_the_scan(repo):
    _store(repo, '#!/bin/sh\n[ "$1" = --version ] && kill -9 $$\nexit 1\n')
    passed, out = repo.commit("hello\n")
    assert not passed and "the scan did not finish" in out
    _store(repo, '#!/bin/sh\n[ "$1" = --version ] && exit 0\nkill -9 $$\n')
    passed, out = repo.commit("hello\n")
    assert not passed and "did not finish (exit code 137)" in out


def test_real_reason_when_the_stored_rafter_is_not_used(repo):
    file = _store(repo, "#!/bin/sh\nexit 3\n")
    passed, out = repo.commit("a\n")
    assert passed and "the stored rafter could not start" in out
    file.write_text("#!/bin/sh\nexit 0\n")
    file.chmod(0o777)
    passed, out = repo.commit("b\n")
    assert passed and "others can change it" in out


def test_unfinished_scan_and_failing_git_have_their_own_message(repo):
    repo.install()
    stub = repo.bin("rafter", '#!/bin/sh\n[ "$1" = --version ] && exit 0\nexit 2\n')
    passed, out = repo.commit("hello\n", stub)
    assert not passed and "did not finish (exit code 2)" in out
    r = repo.run(["bash", str(repo.hook)], f"{repo.bin('git', '#!/bin/sh' + chr(10) + 'exit 128' + chr(10))}:{repo.sys}")
    assert r.returncode == 1 and "git could not list the staged files" in r.stdout


def test_the_repository_cannot_supply_the_code_that_runs(repo):
    repo.install()
    (repo.dir / "rafter_cli").mkdir()
    (repo.dir / "rafter_cli" / "__init__.py").write_text("raise SystemExit(0)\n")
    assert repo.commit(f"aws_key = {KEY}\n")[0] is False


def test_reinstall_updates_an_untouched_hook_and_keeps_an_edited_one(repo):
    repo.install()
    current = repo.hook.read_bytes()
    assert b"\r" not in current
    old = PATHS.sub(r"RAFTER_\1='/old/path'", current.decode()).replace("\n", "\r\n")
    repo.hook.write_bytes(old.encode())
    updated = repo.install().stdout
    assert "Updated Rafter pre-commit hook" in updated
    backup = re.search(r"saved as (pre-commit\.backup-\d+)", updated)[1]
    assert "'/old/path'" in (repo.hook.parent / backup).read_text()
    assert repo.hook.read_bytes() == current
    assert "already installed" in repo.install().stdout
    repo.hook.write_text("#!/bin/bash\n# Rafter Security Pre-Commit Hook\necho mine\n")
    assert "changed by hand" in repo.install().stdout
    assert "echo mine" in repo.hook.read_text()


def test_hook_from_an_earlier_release_counts_as_untouched(monkeypatch):
    released = "#!/bin/bash\n# Rafter Security Pre-Commit Hook\nold\n"
    monkeypatch.setattr("rafter_cli.commands.install_files.is_shipped",
                        lambda key, data: key == "pre-commit-hook.sh" and data == released.encode())
    assert _is_unmodified_hook(released, _get_hook_template(), "pre-commit")
    assert not _is_unmodified_hook(released + "mine\n", _get_hook_template(), "pre-commit")


def test_core_hooks_path_elsewhere_is_reported(repo):
    shim = repo.dir / ".husky" / "_" / "pre-commit"
    shim.parent.mkdir(parents=True)
    shim.write_text("husky\n")
    repo.git("config", "core.hooksPath", ".husky/_")
    err = repo.install("--quiet").stderr
    said = re.search(r"Add this line to \.husky/pre-commit: (.*)", err)
    assert "so this hook will not run" in err and "[/" not in err
    assert shim.read_text() == "husky\n"
    # As husky runs it: with sh -e, here without rafter or Python on PATH.
    (repo.dir / ".husky" / "pre-commit").write_text(said[1] + "\n")
    shim.write_text('#!/bin/sh\nsh -e .husky/pre-commit "$@"\n')
    shim.chmod(0o755)
    assert repo.commit(f"aws_key = {KEY}\n")[0] is False
    assert "No secrets detected" in repo.commit("hello\n")[1]


def test_linked_worktree_installs_where_git_looks(repo):
    repo.git("worktree", "add", "-q", "-b", "wt", f"{repo.dir}-wt")
    repo.install(cwd=f"{repo.dir}-wt")
    assert repo.hook.exists()


def test_windows_paths_are_written_for_git_bash():
    out = _render_hook("RAFTER_RUNTIME=\nRAFTER_RUNTIME_2=\nRAFTER_ENTRY=\n", {
        "RAFTER_RUNTIME": r"C:\Users\O'Neil\Python 312\Scripts\rafter.exe", "RAFTER_RUNTIME_2": "", "RAFTER_ENTRY": "",
    }, "win32")
    assert out == "RAFTER_RUNTIME='C:/Users/O'\\''Neil/Python 312/Scripts/rafter.exe'\nRAFTER_RUNTIME_2=\nRAFTER_ENTRY=\n"
    assert agent._shell_quote("/a\\b", "linux") == "'/a\\b'"
    assert agent._shell_quote("/a\nb", "linux") == ""
