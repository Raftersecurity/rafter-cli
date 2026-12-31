"""What ``rafter secrets`` says about findings an exclusion hides (sable-z5vd, sable-pgjf)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT"
SOURCES = [".rafter.yml", ".rafterignore", "scan.exclude_paths in .rafter.yml"]


@pytest.fixture
def repo(tmp_path):
    def git(*args):
        subprocess.run(["git", "-c", "user.email=a@b.c", "-c", "user.name=x", *args], cwd=tmp_path, check=True, capture_output=True)

    git("init", "-q")
    (tmp_path / "base").write_text("x\n")
    git("add", ".")
    git("commit", "-qm", "base")
    for f in ("a.txt", "b.txt", "c.txt"):
        (tmp_path / f).write_text(f"k = {KEY}\n")
    git("add", ".")
    (tmp_path / ".rafter.yml").write_text(
        'scan:\n  exclude_paths: ["a.txt"]\nignore:\n  - paths: ["b.txt"]\n    reason: test\n')
    (tmp_path / ".rafterignore").write_text("c.txt\n")
    return tmp_path, git


def _scan(repo, *args):
    return subprocess.run([sys.executable, "-m", "rafter_cli", "secrets", "--engine", "patterns", *args],
                          cwd=repo, capture_output=True, text=True)


def _line(result):
    """stderr on one line: the warnings wrap at the terminal's width."""
    return " ".join(result.stderr.split())


def test_every_source_is_named_and_uncommitted_rules_warn_even_when_quiet(repo):
    loud, quiet = _scan(repo[0], "--staged"), _scan(repo[0], "--staged", "--quiet")
    assert loud.returncode == 0
    for source in SOURCES:
        assert f"(1 finding(s) hidden by {source})" in loud.stderr
        assert f"{source} hides 1 finding(s), and the file is not committed" in _line(quiet)


def test_committed_rules_are_silent_when_quiet_until_one_changes(repo):
    root, git = repo
    git("add", ".rafter.yml", ".rafterignore")
    assert "the file is new in this commit" in _line(_scan(root, "--staged", "--quiet"))
    git("commit", "-qm", "rules", "--", ".rafter.yml", ".rafterignore")
    quiet = _scan(root, "--staged", "--quiet")
    assert "the file is" not in quiet.stderr and quiet.stdout == ""
    assert quiet.stderr.count("(1 finding(s) hidden by") == 3
    assert "No secrets detected in staged files (3 hidden by exclusions)" in _scan(root, "--staged").stdout
    with open(root / ".rafterignore", "a") as fh:
        fh.write("# more\n")
    assert "changed since the last commit" in _line(_scan(root, "--staged", "--quiet"))


def test_json_reports_it(repo):
    out = json.loads(_scan(repo[0], "--staged", "--json").stdout)
    assert out["results"] == []
    assert sorted((Path(s["file"]).name, s["source"]) for s in out["_suppressed"]) == [
        ("a.txt", "scan.exclude_paths"), ("b.txt", ".rafter.yml"), ("c.txt", ".rafterignore")]
    assert KEY not in json.dumps(out)
    assert out["_exclude_paths"] == ["a.txt"]
    assert [r["state"] for r in out["_uncommitted_rules"]] == ["not committed"] * 3


def test_directory_scan_lists_what_it_leaves_out(repo):
    whole = _scan(repo[0], ".")
    assert "(not scanned, because scan.exclude_paths lists them: a.txt)" in whole.stderr
    assert "No secrets detected (2 hidden by exclusions, excluded paths not scanned)" in " ".join(whole.stdout.split())
    assert json.loads(_scan(repo[0], ".", "--json").stdout)["_not_scanned"] == ["a.txt"]
    # Both of these read the file.
    assert "_not_scanned" not in json.loads(_scan(repo[0], "a.txt", "--json").stdout)
    assert "_not_scanned" not in json.loads(_scan(repo[0], ".", "--history", "--json").stdout)
    said = "scan.exclude_paths in .rafter.yml leaves out paths that were not scanned, and the file is not committed"
    assert said in _line(_scan(repo[0], ".", "--quiet"))
    repo[1]("add", ".rafter.yml")
    repo[1]("commit", "-qm", "rules", "--", ".rafter.yml")
    quiet = _line(_scan(repo[0], ".", "--quiet"))
    assert "(not scanned, because scan.exclude_paths lists them: a.txt)" in quiet and "leaves out paths" not in quiet
    (repo[0] / ".rafter.yml").unlink()
    (repo[0] / ".rafterignore").unlink()
    plain = _scan(repo[0], "--staged")
    assert plain.returncode == 1
    assert not any(w in plain.stderr for w in ("hidden", "hides", "not scanned"))


def test_mcp_result_names_uncommitted_rules(repo):
    from rafter_cli.commands.mcp_server import _uncommitted_rules

    rules = _uncommitted_rules(str(repo[0]), [{"source": ".rafterignore"}, {"source": ".rafter.yml"}])
    assert [r["state"] for r in rules["_uncommitted_rules"]] == ["not committed"] * 2
    assert _uncommitted_rules(str(repo[0]), []) == {}


def test_baseline_is_counted_and_named_as_outside_the_repository(repo, tmp_path_factory):
    root, _ = repo
    home = tmp_path_factory.mktemp("home")
    (home / ".rafter").mkdir()
    for f in (".rafter.yml", ".rafterignore"):
        (root / f).unlink()
    baseline = home / ".rafter" / "baseline.json"
    baseline.write_text(json.dumps({"entries": [
        {"file": str(root / f), "pattern": "AWS Access Key ID", "line": 1} for f in ("a.txt", "b.txt", "c.txt")]}))

    def run(*args):
        return subprocess.run([sys.executable, "-m", "rafter_cli", "secrets", "--engine", "patterns", "--baseline", *args],
                              cwd=root, capture_output=True, text=True, env={**os.environ, "HOME": str(home)})

    for args in ([], ["--staged"]):
        r = run(*args)
        assert r.returncode == 0
        assert "(3 finding(s) hidden by baseline)" in r.stderr and "(3 hidden by exclusions)" in " ".join(r.stdout.split())
        assert "hides 3 finding(s), and the file is outside the repository" in _line(run(*args, "--quiet"))
    out = json.loads(run("--staged", "--json").stdout)
    assert [s["source"] for s in out["_suppressed"]] == ["baseline"] * 3
    assert out["_uncommitted_rules"] == [{"source": "baseline", "file": str(baseline), "state": "outside the repository"}]
