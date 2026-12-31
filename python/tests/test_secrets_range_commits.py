"""A range is scanned commit by commit: a key added and removed again inside it
is still pushed (sable-218j).
Twin of node/tests/secrets-range-commits.test.ts.
"""
from __future__ import annotations

import json
import os
import shutil
import site
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX sh hook")

# Assembled at runtime so this file holds no key-shaped literal.
KEY = "AKIA" + "IOSFODNN7ABCDEFG"
PRE_PUSH = Path(__file__).resolve().parents[1] / "rafter_cli" / "resources" / "pre-push-hook.sh"
_USER_BASE = site.getuserbase()


class Repo:
    def __init__(self, top: Path) -> None:
        self.top, self.dir = top, top / "repo"
        self.dir.mkdir()
        (top / "bin").mkdir()
        shim = top / "bin" / "rafter"
        shim.write_text(f"#!/bin/sh\nexec '{sys.executable}' -m rafter_cli \"$@\"\n")
        shim.chmod(0o755)
        self.env = {
            **os.environ, "HOME": str(top), "XDG_CONFIG_HOME": str(top / ".config"), "GIT_CONFIG_NOSYSTEM": "1",
            "PYTHONUSERBASE": _USER_BASE, "RAFTER_DISABLE_AUTO_UPDATE": "1",
            "PATH": f"{top / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
        }
        self.git("init", "-q", "-b", "main")
        self.write("f.txt", "a\nb\n")
        self.base = self.commit("base")

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.dir, env=self.env, check=True, capture_output=True, text=True,
            stdin=subprocess.DEVNULL,
        ).stdout.strip()

    def write(self, file: str, content: str) -> None:
        (self.dir / file).parent.mkdir(parents=True, exist_ok=True)
        (self.dir / file).write_text(content)

    def remove(self, file: str) -> None:
        (self.dir / file).unlink()

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def rafter(self, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-m", "rafter_cli", *args], cwd=self.dir, env=self.env, input=stdin,
            capture_output=True, text=True, timeout=60,
        )

    def scan(self, range_: str, *more: str):
        r = self.rafter("secrets", "--range", range_, "--engine", "patterns", "--json", *more)
        data = json.loads(r.stdout) if r.stdout else {}
        return r.returncode, [os.path.basename(x["file"]) for x in data.get("results", [])], data

    def origin(self) -> None:
        self.git("init", "-q", "--bare", str(self.top / "o.git"))
        self.git("remote", "add", "origin", str(self.top / "o.git"))
        self.git("push", "-q", "origin", "main")

    def add_then_remove(self, file: str) -> str:
        self.write(file, f'k = "{KEY}"\n')
        added = self.commit("add")
        self.remove(file)
        self.commit("remove")
        return added

    def resolved(self, content: str) -> str:
        """A merge whose conflict resolution writes ``content``, which neither side has."""
        self.git("checkout", "-qb", "side")
        self.write("f.txt", "a\nside\n")
        self.commit("side")
        self.git("checkout", "-q", "main")
        self.write("f.txt", "a\nmain\n")
        self.commit("main")
        with pytest.raises(subprocess.CalledProcessError):
            self.git("merge", "-q", "side")
        self.write("f.txt", content)
        return self.commit("merge")


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def test_finds_a_key_added_and_then_deleted_and_names_the_commit(repo):
    added = repo.add_then_remove("gone.py")
    code, files, data = repo.scan(f"{repo.base}..HEAD")
    assert (code, files) == (1, ["gone.py"])
    match = data["results"][0]["matches"][0]
    assert (match["line"], match["commit"]) == (1, added)
    text = repo.rafter("secrets", "--range", f"{repo.base}..HEAD", "--engine", "patterns")
    assert f"added by commit {added[:12]}" in text.stdout


def test_three_dots_and_a_first_commit(repo):
    repo.add_then_remove("gone.py")
    repo.git("config", "log.showRoot", "false")
    assert repo.scan(f"{repo.base}...HEAD")[0] == 1
    empty = repo.git("hash-object", "-t", "tree", "--stdin")
    assert repo.scan(f"{empty}..HEAD")[0] == 1


def test_finds_a_key_on_a_side_branch_merged_inside_the_range(repo):
    repo.git("checkout", "-qb", "side")
    repo.add_then_remove("s.py")
    repo.git("checkout", "-q", "main")
    repo.write("m.txt", "m\n")
    repo.commit("main")
    repo.git("merge", "-q", "--no-edit", "side")
    assert repo.scan(f"{repo.base}..HEAD")[1] == ["s.py"]


def test_finds_a_key_only_a_merge_resolution_held(repo):
    merge = repo.resolved(f'a\nmain\nk = "{KEY}"\nside\n')
    repo.write("f.txt", "a\n")
    repo.commit("remove")
    code, _, data = repo.scan(f"{repo.base}..HEAD")
    assert code == 1
    match = data["results"][0]["matches"][0]
    assert (match["line"], match["commit"]) == (3, merge)
    assert repo.rafter("secrets", "--history", "--engine", "patterns", "--quiet").returncode == 1


def test_finds_it_when_the_resolved_file_is_binary(repo):
    repo.resolved(f'a\0\nk = "{KEY}"\n')
    repo.write("f.txt", "a\n")
    repo.commit("remove")
    assert repo.scan(f"{repo.base}..HEAD")[1] == ["f.txt"]


def test_clean_for_an_ordinary_merge_and_a_key_from_before_the_range(repo):
    repo.write("old.py", f'k = "{KEY}"\n')
    start = repo.commit("old key")
    repo.remove("old.py")
    repo.commit("remove")
    repo.resolved("a\nmain\nside\n")
    assert repo.scan(f"{start}..HEAD")[0] == 0


def test_range_exclude(repo):
    repo.git("checkout", "-qb", "published")
    repo.add_then_remove("p.py")
    repo.git("update-ref", "refs/remotes/origin/published", "HEAD")
    repo.git("checkout", "-q", "main")
    repo.write("m.txt", "m\n")
    repo.commit("main")
    repo.git("merge", "-q", "--no-edit", "published")
    assert repo.scan(f"{repo.base}..HEAD")[0] == 1
    assert repo.scan(f"{repo.base}..HEAD", "--range-exclude", "refs/remotes/origin")[0] == 0
    assert repo.scan(f"{repo.base}..HEAD", "--range-exclude", "published")[0] == 0
    assert repo.rafter("secrets", "--range-exclude", "published").returncode == 2


def test_exclusions_stay_per_file_with_counts(repo):
    repo.write(".rafter.yml", "scan:\n  exclude_paths: [fixtures]\n")
    repo.write(".rafterignore", "ignored.py\n")
    for file in ("fixtures/a.py", "ignored.py", "kept.py"):
        repo.write(file, f'k = "{KEY}"\n')
    repo.commit("add")
    _, files, data = repo.scan(f"{repo.base}..HEAD")
    assert files == ["kept.py"]
    assert sorted(s["source"] for s in data["_suppressed"]) == [".rafterignore", "scan.exclude_paths"]


def test_a_single_revision_includes_uncommitted_changes(repo):
    repo.write("f.txt", f'k = "{KEY}"\n')
    assert repo.scan("HEAD")[0] == 1


def test_diff_stays_a_net_diff(repo):
    repo.add_then_remove("gone.py")
    assert repo.rafter("secrets", "--diff", repo.base, "--engine", "patterns", "--quiet").returncode == 0


def test_pretool_denies_a_push_of_a_key_only_a_merge_held(repo):
    repo.origin()
    repo.resolved(f'a\nk = "{KEY}"\n')
    repo.write("f.txt", "a\n")
    repo.commit("remove")
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git push origin main"}, "cwd": str(repo.dir)})
    assert '"deny"' in repo.rafter("hook", "pretool", stdin=payload).stdout


def _with_hook(repo):
    repo.origin()
    hook = repo.dir / ".git" / "hooks" / "pre-push"
    shutil.copy(PRE_PUSH, hook)
    hook.chmod(0o755)


def _push(repo, ref):
    return subprocess.run(
        ["git", "push", "-q", "origin", ref], cwd=repo.dir, env=repo.env, capture_output=True, text=True,
        stdin=subprocess.DEVNULL, timeout=60,
    )


def test_pre_push_blocks_a_key_added_and_deleted(repo):
    _with_hook(repo)
    repo.add_then_remove("gone.py")
    assert _push(repo, "main").returncode != 0


def test_pre_push_lets_a_published_key_merged_into_a_new_branch_pass(repo):
    _with_hook(repo)
    repo.git("checkout", "-qb", "feature")
    repo.write("feature.txt", "x\n")
    repo.commit("feature")
    repo.git("checkout", "-q", "main")
    repo.add_then_remove("p.py")
    repo.git("push", "-q", "--no-verify", "origin", "main")
    repo.git("checkout", "-q", "feature")
    repo.git("merge", "-q", "--no-edit", "main")
    p = _push(repo, "feature")
    assert p.returncode == 0, p.stdout + p.stderr


# ── Commit and tag messages (sable-q9nw)


def test_range_reports_a_message_as_the_commit_and_exclude_paths_cannot_hide_it(repo):
    repo.write(".rafter.yml", "scan:\n  exclude_paths: ['*']\n")
    repo.git("add", "-A")
    repo.git("commit", "-qm", "deploy", "-m", f"use {KEY}")
    sha = repo.git("rev-parse", "HEAD")
    code, _, data = repo.scan(f"{repo.base}..HEAD")
    assert code == 1
    assert [r["file"] for r in data["results"]] == [f"commit {sha[:12]} message"]
    match = data["results"][0]["matches"][0]
    assert (match["line"], match["commit"]) == (3, sha)
    sarif = repo.rafter("secrets", "--range", f"{repo.base}..HEAD", "--engine", "patterns", "--format", "sarif")
    location = json.loads(sarif.stdout)["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == f"commit-{sha[:12]}-message"


def test_range_reads_the_message_of_a_tag_at_its_end(repo):
    repo.git("tag", "-a", "v1", "-m", f"use {KEY}")
    assert repo.scan(f"{repo.base}..v1")[2]["results"][0]["file"] == "tag v1 message"


def test_pre_push_blocks_a_key_in_a_commit_message(repo):
    _with_hook(repo)
    repo.write("m.txt", "m\n")
    repo.commit(f"use {KEY}")
    assert _push(repo, "main").returncode != 0


def test_pre_push_blocks_a_key_in_a_tag_message(repo):
    _with_hook(repo)
    repo.git("tag", "-a", "published", "-m", f"use {KEY}")
    assert _push(repo, "published").returncode != 0
    repo.write("m.txt", "m\n")
    repo.commit("m")
    repo.git("tag", "-a", "new", "-m", f"use {KEY}")
    assert _push(repo, "new").returncode != 0
    repo.git("tag", "-a", "fine", "-m", "fine", "HEAD~1")
    assert _push(repo, "fine").returncode == 0


def _hook(repo, command: str) -> str:
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(repo.dir)})
    return repo.rafter("hook", "pretool", stdin=payload).stdout


@pytest.mark.parametrize("command", [
    f'git commit --allow-empty -m "use {KEY}"',
    f"git commit --allow-empty --message='use {KEY}'",
    f"git commit --allow-empty -m \"$(cat <<'EOF'\nsubject\n\nuse {KEY}\nEOF\n)\"",
    f"git commit --allow-empty -F - <<'EOF'\nuse {KEY}\nEOF",
    f"echo {KEY} > /tmp/m && git commit --allow-empty -F /tmp/m",
    f"git init new && cd new && git commit --allow-empty -m {KEY}",
], ids=["m", "message", "heredoc", "stdin", "written-file", "new-repository"])
def test_pretool_denies_a_key_in_the_message(repo, command):
    out = _hook(repo, command)
    assert '"deny"' in out and "command text" in out
    assert KEY not in out


@pytest.mark.parametrize("command", [
    "git commit --allow-empty -F msg.txt", "git commit --allow-empty -qF msg.txt", "git commit --file=msg.txt",
    "git -C sub commit --file ../msg.txt", "cd sub && git commit -F ../msg.txt",
])
def test_pretool_reads_the_message_file(repo, command):
    (repo.dir / "sub").mkdir()
    repo.write(".git/info/exclude", "msg.txt\n")
    repo.write("msg.txt", f"use {KEY}\n")
    out = _hook(repo, command)
    assert '"deny"' in out and "message file" in out


@pytest.mark.parametrize("command", [
    f"echo {KEY}", f"git log --grep {KEY}", f"git add f.txt && export K={KEY}",
    "git commit --allow-empty -m x && grep -F msg.txt f.txt",
])
def test_pretool_allows_what_commits_no_key(repo, command):
    repo.write(".git/info/exclude", "msg.txt\n")
    repo.write("msg.txt", f"use {KEY}\n")
    assert '"deny"' not in _hook(repo, command)


def test_pretool_denies_a_push_of_a_message_or_tag_with_a_key(repo):
    _with_hook(repo)
    repo.write("m.txt", "m\n")
    repo.commit("m")
    assert '"deny"' not in _hook(repo, "git push origin main")
    repo.git("tag", "-a", "v1", "-m", f"use {KEY}")
    assert "tag v1 message" in _hook(repo, "git push origin v1")
    repo.git("commit", "-q", "--allow-empty", "-m", f"use {KEY}")
    assert "message:1" in _hook(repo, "git push origin main")


# ── The agent hook's time limit holds over every git call


def _slow_git(repo, match: str, slow: str) -> None:
    """A ``git`` on PATH that runs ``slow`` before ``git <match>``."""
    git = repo.top / "bin" / "git"
    git.write_text(f'#!/bin/sh\ncase " $* " in *" {match} "*) {slow} ;; esac\nexec \'{shutil.which("git")}\' "$@"\n')
    git.chmod(0o755)


def _timed_hook(repo, command: str) -> tuple[str, float]:
    repo.env["RAFTER_HOOK_SCAN_BUDGET_MS"] = "2000"
    start = time.monotonic()
    out = _hook(repo, command)
    return out, time.monotonic() - start


def test_the_limit_holds_over_a_merge_that_wrote_many_binary_files(repo):
    files = [f"b{i}.bin" for i in range(300)]

    def write(text: str) -> None:
        for f in files:
            repo.write(f, f"x\0{text} {f}\n")

    write("base")
    repo.commit("binaries")
    repo.git("checkout", "-qb", "side")
    write("side")
    repo.commit("side")
    repo.git("checkout", "-q", "main")
    write("main")
    repo.commit("main")
    with pytest.raises(subprocess.CalledProcessError):
        repo.git("merge", "-q", "side")
    write("merged")
    repo.commit("merge")
    _slow_git(repo, "cat-file blob", "sleep 0.1")
    out, seconds = _timed_hook(repo, "git push origin main")
    assert '"deny"' in out and "not fully scanned" in out
    assert seconds < 15


def test_the_limit_holds_over_a_slow_read_of_a_tag(repo):
    repo.git("tag", "-a", "v1", "-m", "fine")
    _slow_git(repo, "cat-file tag", "exec sleep 30")
    out, seconds = _timed_hook(repo, "git push origin v1")
    assert "not fully scanned" in out
    assert seconds < 15


def test_pretool_checks_a_long_command_and_its_message_file(repo):
    filler = "x" * 20_000
    repo.write(".git/info/exclude", "msg.txt\n")
    repo.write("msg.txt", f"{filler}\nuse {KEY}\n")
    assert "command text" in _hook(repo, f'git commit --allow-empty -m "{filler} é {KEY}"')
    assert "message file msg.txt:2" in _hook(repo, f'git commit --allow-empty -F msg.txt && echo "{filler} é"')
    assert '"deny"' not in _hook(repo, f'git commit --allow-empty -m "{filler} é"')
    assert "hook error" not in _hook(repo, f'git commit --allow-empty -m "{filler}')


# ── Shallow clones


@pytest.fixture
def origin(repo):
    """An old key still in the tree and one long deleted, under some history."""
    repo.write("present.py", f'k = "{KEY}"\n')
    repo.commit("old key")
    repo.add_then_remove("deleted.py")
    repo.git("branch", "longlived")
    for i in range(5):
        repo.write(f"m{i}.txt", "m\n")
        repo.commit(f"m{i}")
    repo.git("config", "uploadpack.allowAnySHA1InWant", "true")
    return repo


def _checkout(repo, depth: int, sha: str, base: str | None = None):
    """A checkout as CI makes one: ``depth`` commits of ``sha``, and ``base`` by itself."""
    clone = repo.top / f"clone-{depth}"
    clone.mkdir()

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=clone, env=repo.env, check=True, capture_output=True, stdin=subprocess.DEVNULL)

    git("init", "-q")
    git("remote", "add", "origin", f"file://{repo.dir}")
    git("fetch", "-q", f"--depth={depth}", "origin", sha)
    git("checkout", "-q", "--detach", "FETCH_HEAD")
    if base:
        git("fetch", "-q", "--depth=1", "origin", base)

    def scan(range_: str, *more: str):
        r = subprocess.run(
            [sys.executable, "-m", "rafter_cli", "secrets", "--range", range_, "--engine", "patterns", *more],
            cwd=clone, env=repo.env, capture_output=True, text=True, timeout=60,
        )
        data = json.loads(r.stdout) if r.stdout.startswith("{") else {}
        return r, sorted(os.path.basename(x["file"]) for x in data.get("results", [])), data

    return scan


def test_shallow_says_so_when_a_ref_is_not_there(origin):
    scan = _checkout(origin, 1, origin.git("rev-parse", "HEAD"))
    r, _, _ = scan(f"{origin.git('rev-parse', 'HEAD~1')}..HEAD", "--quiet")
    assert r.returncode == 2 and "fetch-depth: 0" in r.stderr


def test_shallow_boundary_commit_does_not_report_every_file(origin):
    before = origin.git("rev-parse", "HEAD")
    origin.write("new.py", "x = 1\n")
    after = origin.commit("new")
    scan = _checkout(origin, 1, after, before)
    r, files, data = scan(f"{before}..HEAD", "--json", "--quiet")
    assert (r.returncode, files) == (0, [])
    assert data["_history_cut_off"] == [after]
    assert "not scanned one by one, only what differs" in r.stderr and "fetch-depth: 0" in r.stderr
    assert "shallow clone: history cut off" in scan(f"{before}..HEAD")[0].stdout


def test_shallow_still_finds_a_key_the_range_adds(origin):
    before = origin.git("rev-parse", "HEAD")
    origin.write("new.py", f'k = "{KEY}"\n')
    scan = _checkout(origin, 1, origin.commit("new"), before)
    r, files, _ = scan(f"{before}..HEAD", "--json")
    assert (r.returncode, files) == (1, ["new.py"])


def test_shallow_does_not_report_old_keys_when_old_commits_count_as_part_of_the_range(origin):
    before = origin.git("rev-parse", "HEAD")
    origin.git("checkout", "-q", "longlived")
    origin.write("side.txt", "s\n")
    origin.commit("side")
    origin.git("checkout", "-q", "main")
    origin.git("merge", "-q", "--no-edit", "longlived")
    scan = _checkout(origin, 4, origin.git("rev-parse", "HEAD"))
    r, files, _ = scan(f"{before}..HEAD", "--json", "--quiet")
    assert (r.returncode, files) == (0, [])
    assert "may count as part of it" in r.stderr


def test_shallow_says_nothing_when_the_history_is_enough_and_clean(origin):
    before = origin.git("rev-parse", "HEAD")
    origin.write("new.py", "x = 1\n")
    scan = _checkout(origin, 3, origin.commit("new"))
    r, _, _ = scan(f"{before}..HEAD", "--json", "--quiet")
    assert (r.returncode, r.stderr) == (0, "")


# ── Path prefixes, whatever the config says


@pytest.fixture(params=["diff.noprefix", "diff.mnemonicPrefix"])
def excluded(request, repo):
    """A repo that excludes b/fixtures, with a clean file there."""
    repo.git("config", request.param, "true")
    repo.write(".rafter.yml", "scan:\n  exclude_paths: [b/fixtures/**]\n")
    repo.commit("policy")
    repo.write("b/fixtures/k.txt", "clean\n")
    repo.commit("fixture")
    return repo


_PATTERNS = ("--engine", "patterns", "--quiet")


def _put(repo):
    repo.write("b/fixtures/k.txt", f'k = "{KEY}"\n')


def test_prefixes_staged_diff_and_the_staged_scan(excluded):
    _put(excluded)
    excluded.git("add", "-A")
    assert excluded.rafter("secrets", "--staged", *_PATTERNS).returncode == 0
    assert excluded.rafter("secrets", "--diff", "HEAD", *_PATTERNS).returncode == 0
    assert '"deny"' not in _hook(excluded, "git commit -m c")
    excluded.write("kept.txt", f'k = "{KEY}"\n')
    excluded.git("add", "-A")
    for mode in (("--staged",), ("--diff", "HEAD")):
        out = json.loads(excluded.rafter("secrets", *mode, "--engine", "patterns", "--json").stdout)
        assert [os.path.relpath(x["file"], os.path.realpath(excluded.dir)) for x in out["results"]] == ["kept.txt"]


def test_prefixes_what_a_command_would_stage(excluded):
    _put(excluded)
    assert '"deny"' not in _hook(excluded, "git commit -am c")


def test_prefixes_range_history_and_unpushed(excluded):
    _put(excluded)
    excluded.commit("key")
    assert excluded.scan(f"{excluded.base}..HEAD")[0] == 0
    assert excluded.rafter("secrets", "--history", *_PATTERNS).returncode == 0
    assert '"deny"' not in _hook(excluded, "git push origin main")


def test_prefixes_agent_exec(excluded):
    _put(excluded)
    excluded.write("fixtures/k.txt", f'k = "{KEY}"\n')
    excluded.git("add", "-A")
    r = excluded.rafter("agent", "exec", "git commit -qm c")
    assert "2 file(s)" in r.stdout + r.stderr


# ── Follow-ups


@pytest.mark.parametrize("command", ["git push --follow-tags origin main", "git push --tags origin"])
def test_pretool_reads_tag_messages(repo, command):
    repo.write("m.txt", "m\n")
    repo.commit("m")
    repo.git("tag", "-a", "v1", "-m", f"use {KEY}")
    assert "tag v1 message" in _hook(repo, command)


@pytest.mark.parametrize("name", ["merged.bin", 'me"rged\t.bin'], ids=["plain", "quoted"])
def test_a_merged_binary_file_reports_only_what_no_parent_holds(repo, name):
    def write(text: str) -> None:
        repo.write(name, f"x\0\n{text}")

    write("base\n")
    repo.commit("binary")
    repo.git("checkout", "-qb", "side")
    write(f'k = "{KEY}"\n')
    repo.commit("side")
    repo.git("checkout", "-q", "main")
    write("main\n")
    start = repo.commit("main")
    with pytest.raises(subprocess.CalledProcessError):
        repo.git("merge", "-q", "side")
    write(f'k = "{KEY}"\nresolved\n')
    repo.commit("merge")
    repo.git("update-ref", "refs/remotes/origin/side", "side")
    r = repo.rafter("secrets", "--range", f"{start}..HEAD", "--range-exclude", "refs/remotes/origin", *_PATTERNS)
    assert r.returncode == 0, r.stderr


def test_dash_f_inside_a_quoted_message_is_not_an_option(repo):
    repo.write(".git/info/exclude", "msg.txt\n")
    repo.write("msg.txt", f"use {KEY}\n")
    assert "message file" not in _hook(repo, "git commit --allow-empty -m \"see -F msg.txt\" -m 'or --file=msg.txt'")
    assert "message file msg.txt" in _hook(repo, "git commit --allow-empty -qFmsg.txt")


def test_shallow_three_dots_without_a_merge_base_exits_2(repo):
    repo.git("checkout", "-qb", "feature")
    repo.write("f2.txt", "f\n")
    repo.commit("feature")
    clone = repo.top / "clone"

    def git(*args: str, cwd) -> None:
        subprocess.run(["git", *args], cwd=cwd, env=repo.env, check=True, capture_output=True, stdin=subprocess.DEVNULL)

    git("clone", "-q", "--depth", "1", "--branch", "feature", f"file://{repo.dir}", str(clone), cwd=repo.top)
    git("fetch", "-q", "--depth", "1", "origin", "main:refs/remotes/origin/main", cwd=clone)
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "secrets", "--range", "origin/main...HEAD", "--engine", "patterns"],
        cwd=clone, env=repo.env, capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 2 and "fetch-depth: 0" in r.stderr


def test_shallow_compares_the_ends_when_a_first_commit_counts_as_part_of_the_range(repo):
    repo.add_then_remove("old.py")
    repo.git("branch", "longlived")
    for i in range(5):
        repo.write(f"m{i}.txt", "m\n")
        repo.commit(f"m{i}")
    before = repo.git("rev-parse", "HEAD")
    repo.git("checkout", "-q", "longlived")
    repo.write("side.txt", "s\n")
    repo.commit("side")
    repo.git("checkout", "-q", "main")
    repo.git("merge", "-q", "--no-edit", "longlived")
    clone = repo.top / "clone"
    subprocess.run(["git", "clone", "-q", "--depth", "6", f"file://{repo.dir}", str(clone)], env=repo.env, check=True,
                   capture_output=True, stdin=subprocess.DEVNULL)
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "secrets", "--range", f"{before}..HEAD", "--engine", "patterns"],
        cwd=clone, env=repo.env, capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert "Shallow clone" in r.stderr


# ── File names git would quote

_EXCLUDED = ["données/a.py", 'tabbed/q"t\ta.py', 'ignoré/q"t.py']
_KEPT = 'gardé/q"t\ta.py'


@pytest.fixture
def named(repo):
    # Each pattern ends in the extension, which a path still in git's quotes does not.
    repo.write(".rafter.yml", 'scan:\n  exclude_paths: ["données/*.py", "tabbed/*.py"]\n')
    repo.write(".rafterignore", "ignoré/*.py\n")
    repo.commit("policy")
    for file in _EXCLUDED:
        repo.write(file, f'k = "{KEY}"\n')
    return repo


def test_quoted_names_staged_diff_and_the_staged_scan(named):
    named.git("add", "-A")
    for mode in (("--staged",), ("--diff", "HEAD")):
        r = named.rafter("secrets", *mode, "--engine", "patterns", "--json")
        assert (r.returncode, json.loads(r.stdout)["results"]) == (0, []), r.stdout + r.stderr
    assert '"deny"' not in _hook(named, "git commit -m c")
    named.write(_KEPT, f'k = "{KEY}"\n')
    named.git("add", "-A")
    out = json.loads(named.rafter("secrets", "--staged", "--engine", "patterns", "--json").stdout)
    assert [os.path.relpath(x["file"], os.path.realpath(named.dir)) for x in out["results"]] == [_KEPT]
    assert "gard" in _hook(named, "git commit -m c")


def test_quoted_names_in_what_a_command_would_stage(named):
    assert '"deny"' not in _hook(named, "git add -A && git commit -m c")


def test_quoted_names_range_and_unpushed(named):
    named.commit("keys")
    code, _, data = named.scan(f"{named.base}..HEAD")
    assert (code, data["results"]) == (0, [])
    assert '"deny"' not in _hook(named, "git push origin main")
    named.write(_KEPT, f'k = "{KEY}"\n')
    named.commit("kept")
    data = named.scan(f"{named.base}..HEAD")[2]
    assert [os.path.relpath(x["file"], os.path.realpath(named.dir)) for x in data["results"]] == [_KEPT]
