"""PR/commit/range targets (sable-aytn). Mirror of node/tests/commit-target.test.ts.

Real git: a bare "remote", a clone with pushed and unpushed commits, and a
depth-1 clone. The worker fetches by SHA from the remote, so the CLI must refuse
what the remote cannot serve before quota is reserved.
"""
from __future__ import annotations

import os
import subprocess

import pytest

from rafter_cli.commands.commit_target import TargetError, resolve_commit_target

ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


def sh(cwd, *args) -> str:
    return subprocess.run(["git", *args], cwd=cwd, env=ENV, capture_output=True, text=True, check=True).stdout.strip()


def in_dir(d):
    return lambda args: sh(d, *args)


@pytest.fixture(scope="module")
def repos(tmp_path_factory):
    root = tmp_path_factory.mktemp("commits")
    bare = root / "remote.git"
    sh(root, "init", "-q", "--bare", "-b", "main", str(bare))
    clone = root / "clone"
    sh(root, "clone", "-q", str(bare), str(clone))
    pushed = []
    for n in (1, 2, 3):
        (clone / "f.txt").write_text(f"{n}\n")
        sh(clone, "add", "f.txt")
        sh(clone, "commit", "-qm", f"c{n}")
        pushed.append(sh(clone, "rev-parse", "HEAD"))
    sh(clone, "push", "-q", "origin", "main")
    (clone / "f.txt").write_text("local\n")
    sh(clone, "commit", "-qam", "local only")
    unpushed = sh(clone, "rev-parse", "HEAD")
    shallow = root / "shallow"
    sh(root, "clone", "-q", "--depth", "1", f"file://{bare}", str(shallow))
    outside = root / "nogit"
    outside.mkdir()
    return {"clone": clone, "shallow": shallow, "outside": outside, "pushed": pushed, "unpushed": unpushed}


def test_expands_pushed_short_sha_and_sends_range_as_two_full_shas(repos):
    p, g = repos["pushed"], in_dir(repos["clone"])
    assert resolve_commit_target(commit=p[1][:7], g=g) == ({"commit": p[1]}, None)
    assert resolve_commit_target(range_=f"{p[0][:8]}..{p[2][:8]}", g=g) == ({"range": {"base": p[0], "head": p[2]}}, None)


def test_refuses_a_commit_the_remote_does_not_have(repos):
    with pytest.raises(TargetError, match="not on any remote branch.*push it first"):
        resolve_commit_target(commits=f"{repos['pushed'][0]},{repos['unpushed'][:7]}", g=in_dir(repos["clone"]))


def test_names_the_shallow_clone_when_a_short_sha_cannot_be_resolved(repos):
    with pytest.raises(TargetError, match="shallow clone.*fetch --unshallow"):
        resolve_commit_target(commit=repos["pushed"][0][:7], g=in_dir(repos["shallow"]))


def test_outside_a_checkout_accepts_only_full_shas(repos):
    g = in_dir(repos["outside"])
    with pytest.raises(TargetError):
        resolve_commit_target(commit="abc1234", g=g)
    assert resolve_commit_target(commit=repos["pushed"][0], g=g) == ({"commit": repos["pushed"][0]}, None)


def test_reads_repo_from_pr_url_and_rejects_two_targets(repos):
    g = in_dir(repos["clone"])
    assert resolve_commit_target(pr="https://github.com/acme/app/pull/42", g=g) == ({"pull_request": 42}, "acme/app")
    with pytest.raises(TargetError, match="only one of"):
        resolve_commit_target(pr="7", commit=repos["pushed"][0], g=g)
    with pytest.raises(TargetError, match="is not a commit"):
        resolve_commit_target(range_="--output=x..HEAD", g=g)
