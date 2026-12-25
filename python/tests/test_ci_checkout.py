"""What each CI provider's environment makes a remote scan submit."""
import json
import os
import re

import pytest

from rafter_cli.utils.git import detect_repo, parse_remote

GH = {"GITHUB_REPOSITORY": "o/r", "GITHUB_SERVER_URL": "https://github.com"}
GL = {"GITLAB_CI": "true", "CI_SERVER_HOST": "gitlab.com", "CI_PROJECT_PATH": "g/sub/proj"}


@pytest.fixture(autouse=True)
def _no_ambient_ci(monkeypatch):
    for name in list(os.environ):
        if re.match(r"(GITHUB_|GITLAB_CI|CI_|CIRCLE|BITBUCKET_)", name):
            monkeypatch.delenv(name)


def _detect(monkeypatch, **env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return detect_repo()


def test_github_pull_request_scans_the_head_branch(monkeypatch):
    got = _detect(monkeypatch, **GH, GITHUB_REF_NAME="12/merge", GITHUB_HEAD_REF="feat")
    assert got == ("o/r", "feat", None, None)


def test_fork_pull_request_is_refused(monkeypatch, tmp_path):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"head": {"repo": {"full_name": "stranger/r"}}}}))
    with pytest.raises(RuntimeError, match="comes from a fork"):
        _detect(monkeypatch, **GH, GITHUB_REF_NAME="12/merge", GITHUB_HEAD_REF="main",
                GITHUB_EVENT_PATH=str(event))


CIRCLE = {"CIRCLECI": "true", "CIRCLE_BRANCH": "feat", "CIRCLE_PR_NUMBER": "7",
          "CIRCLE_PROJECT_USERNAME": "o", "CIRCLE_PROJECT_REPONAME": "r"}
CORP = {"GITLAB_CI": "true", "CI_SERVER_HOST": "git.corp.example", "CI_PROJECT_PATH": "o/r",
        "CI_COMMIT_BRANCH": "feat"}


def _pull(monkeypatch, tmp_path, head):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {
        "head": {"repo": {"full_name": head}}, "base": {"repo": {"full_name": "o/r"}}}}))
    for name, value in {**GH, "GITHUB_REF_NAME": "12/merge", "GITHUB_HEAD_REF": "feat",
                        "GITHUB_EVENT_PATH": str(event)}.items():
        monkeypatch.setenv(name, value)


@pytest.mark.parametrize("head,extra,repo,want", [
    ("o/r", {}, "x/y", "x/y"),
    ("stranger/r", {}, "x/y", "x/y"),
    ("stranger/r", {}, "stranger/r", "stranger/r"),
    ("o/r", {"GITHUB_REPOSITORY": "x/y"}, None, "x/y"),
    ("stranger/r", {"GITHUB_REPOSITORY": "x/y"}, None, "x/y"),
    ("O/R", {}, None, "o/r"),
])
def test_another_repository_is_not_stopped_as_a_fork(monkeypatch, tmp_path, head, extra, repo, want):
    _pull(monkeypatch, tmp_path, head)
    for name, value in extra.items():
        monkeypatch.setenv(name, value)
    assert detect_repo(repo)[:2] == (want, "feat")


@pytest.mark.parametrize("env,repo", [
    (CIRCLE, "x/y"),
    ({**CIRCLE, "CI_REPOSITORY": "x/y"}, None),
    (CORP, "x/y"),
    ({**CORP, "CI_REPOSITORY": "x/y"}, None),
])
def test_another_repository_is_not_stopped_by_the_job_it_runs_in(monkeypatch, env, repo):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert detect_repo(repo) == ("x/y", "feat", None, None)


@pytest.mark.parametrize("repo", [None, "O/r"])
def test_the_jobs_own_repository_is_refused_in_a_fork_build(monkeypatch, tmp_path, repo):
    _pull(monkeypatch, tmp_path, "stranger/r")
    with pytest.raises(RuntimeError, match="comes from a fork"):
        detect_repo(repo)
    for name in GH:
        monkeypatch.delenv(name)
    for name, value in CIRCLE.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError, match="comes from a fork"):
        detect_repo(repo)


def test_codeberg_actions_repo_is_not_sent_to_github(monkeypatch):
    got = _detect(monkeypatch, GITHUB_REPOSITORY="o/r", GITHUB_REF_NAME="main",
                  GITHUB_SERVER_URL="https://codeberg.org")
    assert got == ("o/r", "main", "gitea", "https://codeberg.org/o/r")


def test_self_hosted_actions_server_is_refused(monkeypatch):
    with pytest.raises(RuntimeError, match="cannot reach repositories on 'git.corp.example'"):
        _detect(monkeypatch, GITHUB_REPOSITORY="o/r", GITHUB_REF_NAME="main",
                GITHUB_SERVER_URL="https://git.corp.example")


@pytest.mark.parametrize("name,branch", [
    ("CI_COMMIT_BRANCH", "main"),
    ("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "feat"),
    ("CI_COMMIT_TAG", "v1"),
])
def test_gitlab_pipelines_keep_the_subgroup_path(monkeypatch, name, branch):
    got = _detect(monkeypatch, **GL, **{name: branch})
    assert got == ("g/sub/proj", branch, "gitlab", "https://gitlab.com/g/sub/proj")


def test_self_hosted_gitlab_is_refused(monkeypatch):
    with pytest.raises(RuntimeError, match="rafter secrets"):
        _detect(monkeypatch, **{**GL, "CI_SERVER_HOST": "git.corp.example"}, CI_COMMIT_BRANCH="main")


def test_bitbucket_tag_build(monkeypatch):
    got = _detect(monkeypatch, BITBUCKET_REPO_FULL_NAME="ws/r", BITBUCKET_TAG="v1")
    assert got == ("ws/r", "v1", "bitbucket", "https://bitbucket.org/ws/r")


def test_gitlab_subgroups_and_gitea_dot_com():
    assert parse_remote("git@gitlab.com:g/sub/proj.git") == "g/sub/proj"
    assert parse_remote("https://gitea.com/o/r.git") == "o/r"
