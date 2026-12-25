"""--range leaves out what a remote's default branch already has.
Twin of node/tests/secrets-range-default-branch.test.ts.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from .test_secrets_range_commits import KEY, PRE_PUSH, Repo

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX sh hook")

ZEROS = "0" * 40


def _bare(r: Repo, name: str) -> None:
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(r.top / f"{name}.git")], env=r.env, check=True)
    r.git("remote", "add", name, str(r.top / f"{name}.git"))


@pytest.fixture
def repo(tmp_path):
    r = Repo(tmp_path)
    _bare(r, "origin")
    r.git("push", "-q", "origin", "main")
    return r


def _commit(r: Repo, file: str, content: str | None = None) -> str:
    r.write(file, content if content is not None else f"{file}\n")
    return r.commit(file)


@pytest.fixture
def old_key(repo):
    """A pushed feature branch, then a key that main added and removed, pushed."""
    repo.git("checkout", "-qb", "feature")
    repo.before = _commit(repo, "feature")
    repo.git("push", "-q", "origin", "feature")
    repo.git("checkout", "-q", "main")
    repo.add_then_remove("old.py")
    repo.git("push", "-q", "origin", "main")
    repo.git("checkout", "-q", "feature")
    return repo


def test_main_merged_in_is_not_reported(old_key):
    old_key.git("merge", "-q", "--no-edit", "origin/main")
    for range_ in ("HEAD~1..HEAD", f"{old_key.before}..HEAD", "origin/feature..HEAD"):
        code, files, data = old_key.scan(range_)
        assert (code, files) == (0, [])
        assert data["_on_default_branch"] == {"commits": 2, "refs": ["origin/main"]}
        r = old_key.rafter("secrets", "--range", range_, "--engine", "patterns")
        assert "2 commit(s) already on origin/main left out\n" in r.stderr
        assert "2 commit(s) on origin/main left out" in r.stdout


def test_a_rebase_onto_main_is_not_reported(old_key):
    old = old_key.git("rev-parse", "HEAD")
    old_key.git("rebase", "-q", "origin/main")
    assert old_key.scan(f"{old}..HEAD")[0] == 0


def test_a_push_to_main_is_still_scanned(repo):
    before = repo.git("rev-parse", "HEAD")
    repo.git("checkout", "-qb", "feature")
    repo.add_then_remove("k.py")
    repo.git("checkout", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "--no-edit", "feature")
    repo.git("push", "-q", "origin", "main")
    assert repo.scan(f"{before}..HEAD")[:2] == (1, ["k.py"])
    repo.git("remote", "set-head", "origin", "main")
    assert repo.scan(f"{before}..HEAD")[0] == 1


def test_a_key_on_another_pushed_branch_is_reported(repo):
    repo.git("checkout", "-qb", "other")
    repo.add_then_remove("k.py")
    repo.git("push", "-q", "origin", "other")
    assert repo.scan("main..HEAD")[0] == 1


@pytest.mark.parametrize("conflict", [False, True], ids=["evil-merge", "conflict-resolution"])
def test_a_key_only_the_merge_holds_is_found(repo, conflict):
    _commit(repo, "f.txt", "a\n")
    repo.git("push", "-q", "origin", "main")
    repo.git("checkout", "-qb", "feature")
    _commit(repo, "f.txt" if conflict else "feature", "feature\n")
    repo.git("checkout", "-q", "main")
    _commit(repo, "f.txt" if conflict else "main", "main\n")
    repo.git("push", "-q", "origin", "main")
    repo.git("checkout", "-q", "feature")
    try:
        repo.git("merge", "-q", "--no-commit", "origin/main")
    except subprocess.CalledProcessError:
        pass  # the conflict
    repo.write("f.txt", f'k = "{KEY}"\n')
    repo.commit("merge")
    assert repo.scan("HEAD~1..HEAD")[1] == ["f.txt"]


def test_only_the_remote_the_range_starts_at_counts(repo):
    _bare(repo, "upstream")
    repo.git("push", "-q", "upstream", "main")
    repo.add_then_remove("fork.py")
    repo.git("push", "-q", "origin", "main")
    repo.git("checkout", "-qb", "feature")
    _commit(repo, "feature")
    assert repo.scan("upstream/main..HEAD")[1] == ["fork.py"]
    assert repo.scan("upstream/main...HEAD")[1] == ["fork.py"]
    assert repo.scan("origin/main..HEAD")[0] == 0


def test_nothing_is_left_out_without_the_ref_or_with_range_exclude(old_key):
    old_key.git("merge", "-q", "--no-edit", "origin/main")
    assert old_key.scan("HEAD~1..HEAD", "--range-exclude", "refs/rafter/none")[0] == 1
    old_key.git("update-ref", "-d", "refs/remotes/origin/main")
    assert old_key.scan("HEAD~1..HEAD")[0] == 1


def test_a_key_between_two_releases_on_main_is_reported(repo):
    repo.git("tag", "v1")
    repo.add_then_remove("k.py")
    repo.git("tag", "v2")
    repo.git("push", "-q", "origin", "main", "v1", "v2")
    assert repo.scan("v1..v2")[0] == 1


def test_a_start_of_all_zeros_says_what_to_do(repo):
    r = repo.rafter("secrets", "--range", f"{ZEROS}..HEAD", "--engine", "patterns")
    assert r.returncode == 2 and "origin/<default>..HEAD" in r.stderr


def test_the_shallow_warning_is_one_line(repo):
    before = repo.git("rev-parse", "HEAD")
    _commit(repo, "new")
    repo.git("config", "uploadpack.allowAnySHA1InWant", "true")
    clone = repo.top / "clone"

    def git(*args: str, cwd) -> None:
        subprocess.run(["git", *args], cwd=cwd, env=repo.env, check=True, capture_output=True, stdin=subprocess.DEVNULL)

    git("clone", "-q", "--depth", "1", f"file://{repo.dir}", str(clone), cwd=repo.top)
    git("fetch", "-q", "--depth", "1", "origin", before, cwd=clone)
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "secrets", "--range", f"{before}..HEAD", "--engine", "patterns", "--quiet"],
        cwd=clone, env=repo.env, capture_output=True, text=True, timeout=60,
    )
    assert [line for line in r.stderr.splitlines() if "Shallow clone" in line and "fetch-depth: 0" in line], r.stderr


def _hook(repo, command: str, **env) -> str:
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(repo.dir)})
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"], input=payload, cwd=repo.dir, env={**repo.env, **env},
        capture_output=True, text=True, timeout=60,
    ).stdout


@pytest.mark.skipif(sys.platform != "linux", reason="other file systems refuse the name")
def test_the_reason_is_valid_text_for_a_name_that_is_not_utf8(repo):
    with open(os.fsencode(str(repo.dir)) + b"/bad\xff.py", "w") as f:
        f.write(f'k = "{KEY}"\n')
    repo.git("add", "-A")
    reason = json.loads(_hook(repo, "git commit -m c"))["hookSpecificOutput"]["permissionDecisionReason"]
    assert "bad\ufffd.py" in reason
    reason.encode("utf-8")


def test_a_push_out_of_time_names_the_unpushed_commits(repo):
    _commit(repo, "big", "x = 1\n" * 400_000)
    assert "The unpushed commits are too large to scan" in _hook(repo, "git push", RAFTER_HOOK_SCAN_BUDGET_MS="1")


def test_a_key_the_default_branch_has_and_the_end_holds_is_reported_once(repo):
    repo.git("checkout", "-qb", "feature")
    _commit(repo, "feature")
    repo.git("checkout", "-q", "main")
    _commit(repo, "live.py", f'k = "{KEY}"\n')
    repo.git("push", "-q", "origin", "main")
    repo.git("checkout", "-q", "feature")
    repo.git("merge", "-q", "--no-edit", "origin/main")
    for range_ in ("HEAD~1..HEAD", "HEAD~1...HEAD"):
        code, files, data = repo.scan(range_)
        assert (code, files) == (1, ["live.py"])
        assert data["_on_default_branch"]["commits"] == 1
    # A key a commit of the range adds is reported by the commit only.
    _commit(repo, "own.py", f'top\n\nk = "{KEY}"\n')
    results = repo.scan("HEAD~2..HEAD")[2]["results"]
    assert [len(r["matches"]) for r in results if r["file"].endswith("own.py")] == [1]


OLD_HOOK = PRE_PUSH.parents[3] / "fixtures" / "hooks" / "pre-push-0.13.2.sh"


@pytest.mark.parametrize("hook, keep", [(PRE_PUSH, False), (OLD_HOOK, True)], ids=["new-hook", "0.13.2-hook-key-present"])
def test_a_push_to_an_empty_remote_and_a_bare_url_is_blocked(repo, hook, keep):
    if keep:
        _commit(repo, "live.py", f'k = "{KEY}"\n')
    else:
        repo.add_then_remove("k.py")
    repo.git("push", "-q", "origin", "main")
    _commit(repo, "more")
    installed = repo.dir / ".git" / "hooks" / "pre-push"
    installed.write_bytes(hook.read_bytes())
    installed.chmod(0o755)
    for name in ("public", "unnamed"):
        subprocess.run(["git", "init", "-q", "--bare", str(repo.top / f"{name}.git")], env=repo.env, check=True)
    repo.git("remote", "add", "public", str(repo.top / "public.git"))
    for to in ("public", str(repo.top / "unnamed.git")):
        p = subprocess.run(["git", "push", "-q", to, "main"], cwd=repo.dir, env=repo.env, capture_output=True,
                           text=True, stdin=subprocess.DEVNULL, timeout=60)
        assert p.returncode != 0, p.stdout + p.stderr


def test_nothing_is_left_out_when_the_default_branch_is_unknown(old_key):
    old_key.git("merge", "-q", "--no-edit", "origin/main")
    # As a CI checkout of one branch has it: no origin/HEAD, no origin/main.
    old_key.git("update-ref", "refs/remotes/origin/trunk", "origin/main")
    old_key.git("update-ref", "-d", "refs/remotes/origin/main")
    code, files, data = old_key.scan("HEAD~1..HEAD")
    assert (code, files) == (1, ["old.py"])
    assert "_on_default_branch" not in data


@pytest.mark.parametrize("removes", [False, True], ids=["keeps", "removes-again"])
def test_a_branch_merged_into_local_main_and_not_pushed_is_found(repo, removes):
    repo.git("checkout", "-qb", "feature")
    _commit(repo, "k.py", f'k = "{KEY}"\n')
    if removes:
        repo.git("rm", "-q", "k.py")
        repo.git("commit", "-qm", "remove")
    repo.git("checkout", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "--no-edit", "feature")
    for range_ in ("origin/main..main", "HEAD~1..HEAD"):
        assert repo.scan(range_)[:2] == (1, ["k.py"])
