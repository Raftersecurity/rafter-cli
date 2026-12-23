"""Scanning a change instead of a branch: a pull request, the difference between
two branches, a list of commits, or a commit range (sable-aytn). Mirror of
node/src/commands/backend/commit-target.ts. What such a scan found is in
target_report.py.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Optional

import typer

from ..utils.api import (
    EXIT_GENERAL_ERROR,
    EXIT_INSUFFICIENT_SCOPE,
    EXIT_QUOTA_EXHAUSTED,
    EXIT_SCAN_NOT_FOUND,
)
from ..utils.git import detect_repo, infer_remote, parse_remote, remote_branch_sha

#: Request field for a two-branch comparison.
DIFF_FIELD = "diff"

# The options `rafter run`, `rafter scan` and `rafter scan remote` share.
PR_OPTION = typer.Option(None, "--pr", metavar="NUMBER|URL|auto", help="scan what a GitHub pull request changes (auto: the pull request of this GitHub Actions run)")
BASE_OPTION = typer.Option(None, "--base", metavar="BRANCH|SHA", help="scan what --head changes relative to this branch or commit")
HEAD_OPTION = typer.Option(None, "--head", metavar="BRANCH|SHA", help="with --base: the branch or commit to scan (default: current branch)")
COMMIT_OPTION = typer.Option(None, "--commit", metavar="REV", help="scan what one commit changes (repeatable)")
RANGE_OPTION = typer.Option(None, "--range", metavar="BASE..HEAD", help="scan what each commit in a range changes")
FAIL_ON_OPTION = typer.Option(None, "--fail-on", metavar="LEVEL", help="with --pr, --base, --commit or --range: exit 1 on an introduced finding at this level or above: critical | high | medium | low | never (default: never)")
ALLOW_PARTIAL_OPTION = typer.Option(False, "--allow-partial", help="with --pr, --base, --commit or --range: exit 0, not 6, when the change was compared only in part")


@dataclass
class TargetOpts:
    repo: Optional[str] = None
    branch: Optional[str] = None
    provider: Optional[str] = None
    repo_url: Optional[str] = None
    quiet: bool = False
    pr: Optional[str] = None
    base: Optional[str] = None
    head: Optional[str] = None
    commit: Optional[list] = None
    range: Optional[str] = None


class TargetError(Exception):
    """Input the CLI rejects before the API is called; exits 2."""


FULL_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", re.IGNORECASE)
_SHORT_SHA = re.compile(r"[0-9a-f]{4,64}", re.IGNORECASE)
_GITHUB_URL = r"https?://(?:[^/]*@)?(?:www\.)?github\.com/"
_REPO = re.compile(rf"(?:{_GITHUB_URL}|git@github\.com:)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/*", re.IGNORECASE)
_PR_URL = re.compile(rf"{_GITHUB_URL}([^/]+/[^/]+)/pull/([0-9]+)(?:[/?#].*)?", re.IGNORECASE)
_ONLY_GITHUB = "--pr, --base/--head, --commit and --range work with GitHub repositories only"
# What `git check-ref-format` never allows in a branch name. `*`, `?` and `[`
# would also act as patterns in `git ls-remote`.
_NOT_A_REF = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{")

SHORT = 12
_HEADS = "refs/heads/"


def _try_git(*args: str) -> Optional[str]:
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except (subprocess.CalledProcessError, OSError, ValueError):
        return None


def has_target(opts: TargetOpts) -> bool:
    """True when any flag that names a target was given."""
    return any(v is not None for v in (opts.pr, opts.base, opts.head, opts.commit, opts.range))


def single(flag: str, value: Any) -> Any:
    """The value of an option that may be given once. The option is declared as a
    list, since a repeated one would otherwise silently replace the first."""
    if not isinstance(value, (list, tuple)):
        return value
    if len(value) > 1:
        raise TargetError(f"{flag} was given more than once.")
    return value[0] if value else None


def _repo_slug(repo: str) -> Optional[str]:
    """``owner/repo`` from that form or a GitHub URL, or None when it is neither."""
    m = _REPO.fullmatch(repo)
    if not m or any(part in (".", "..") for part in m.groups()):
        return None
    return f"{m.group(1)}/{m.group(2)}"


def _same_repo(a: str, b: str) -> bool:
    return (_repo_slug(a) or a).lower() == (_repo_slug(b) or b).lower()


def _shown(value: str) -> str:
    """Input to quote in an error, without any credentials in a URL."""
    return re.sub(r"//[^/]*@", "//***@", value, count=1)


def _github_remote(url: str) -> Optional[str]:
    """The repository a remote names, or None when it is not on github.com."""
    if infer_remote(url)[0] != "github":
        return None
    try:
        return parse_remote(url)
    except RuntimeError:
        return None


def _is_checkout_of(repo: str) -> bool:
    """True when the current directory is a checkout of ``repo``. Only then do
    local branches and commits say anything about the repository being scanned."""
    if _try_git("rev-parse", "--is-inside-work-tree") != "true":
        return False
    origin = _github_remote(_try_git("remote", "get-url", "origin") or "")
    return origin is not None and _same_repo(origin, repo)


def _is_ref(ref: str) -> bool:
    return _try_git("rev-parse", "--verify", "--quiet", ref) is not None


def _check_ambiguous(rev: str) -> None:
    """Reject a name git would read as a tag while the caller may mean the branch."""
    name = re.split(r"[~^:]|@\{", rev)[0]
    if not name or name.startswith("refs/") or not _is_ref(f"refs/tags/{name}"):
        return
    if any(_is_ref(f"refs/{kind}/{name}") for kind in ("heads", "remotes", "remotes/origin")):
        raise TargetError(f'"{name}" is both a branch and a tag. Pass the full SHA, or refs/heads/{name} for the branch.')


def _check_rev(flag: str, rev: str) -> None:
    """Reject what git would read as an option, and the placeholder SHA of a new branch."""
    if not rev:
        raise TargetError(f"{flag} is empty.")
    if rev.startswith("-"):
        raise TargetError(f'"{rev}" is not a commit or branch name.')
    if re.fullmatch(r"0{40}|0{64}", rev):
        raise TargetError(
            f'"{rev}" is not a commit. GitHub sends it as the "before" commit of a push that creates a branch. '
            "Use --base <branch> to scan what the new branch changes."
        )


def _resolve_commit(rev: str, repo: str, local: bool) -> str:
    """A commit, as the SHA to send. In a checkout of the repository a commit that
    is on no remote branch is refused, since the server fetches from the remote.
    A shallow clone cannot show that, so there a full SHA goes through and the
    server checks it."""
    full = FULL_SHA.fullmatch(rev) is not None
    if not local:
        if full:
            return rev.lower()
        raise TargetError(f'"{rev}" is not a full commit SHA. Outside a checkout of {repo}, pass full 40-character SHAs.')
    if not full:
        _check_ambiguous(rev)
    shallow = _try_git("rev-parse", "--is-shallow-repository") == "true"
    sha = _try_git("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    if not sha:
        if full:
            return rev.lower()
        if shallow:
            raise TargetError(f'Cannot resolve "{rev}" in this shallow clone. Run `git fetch --unshallow`, or pass the full SHA.')
        raise TargetError(f'Cannot resolve "{rev}" to a commit in this checkout.')
    if _try_git("for-each-ref", "--count=1", "--contains", sha, "refs/remotes"):
        return sha
    if shallow:
        if full:
            return sha
        raise TargetError(
            f"Cannot tell whether commit {sha[:SHORT]} is on the remote from this shallow clone. "
            "Run `git fetch --unshallow`, or pass the full SHA."
        )
    raise TargetError(
        f"Commit {sha[:SHORT]} is not on any remote branch you have fetched. "
        "Rafter scans the remote repository: push it first (or `git fetch` if it is already pushed)."
    )


def _resolve_endpoint(flag: str, value: str, repo: str, local: bool, quiet: bool) -> str:
    """One side of --base/--head, as the server takes it: a branch, a refs/heads/
    or refs/tags/ name, or a full SHA."""
    _check_rev(flag, value)
    is_branch_ref = value.startswith(_HEADS)
    name = value[len(_HEADS):] if is_branch_ref else value
    if not name or _NOT_A_REF.search(name):
        raise TargetError(f'"{value}" is not a commit or branch name.')
    if name in ("HEAD", "@"):
        raise TargetError(f'{flag} takes a branch name or a full SHA, not "{name}".')
    if not is_branch_ref and FULL_SHA.fullmatch(name):
        return _resolve_commit(name, repo, local)
    if not local or name.startswith("refs/tags/"):
        return value

    if not is_branch_ref:
        _check_ambiguous(name)
        if name.startswith("origin/") and _is_ref(f"refs/remotes/{name}"):
            name = name[len("origin/"):]
    remote = remote_branch_sha(name)
    local_sha = _try_git("rev-parse", "--verify", "--quiet", _HEADS + name)
    if not remote:
        known = is_branch_ref or local_sha or _is_ref(f"refs/remotes/origin/{name}")
        if not known and _SHORT_SHA.fullmatch(name) and _is_ref(f"{name}^{{commit}}"):
            return _resolve_commit(name, repo, local)
        if remote is None:
            tag = f" For the tag, pass refs/tags/{name}." if _is_ref(f"refs/tags/{name}") else ""
            raise TargetError(
                f'Branch "{name}" does not exist on the remote (origin). Rafter scans the remote '
                f"repository: push the branch first, or pass {flag} with one that exists.{tag}"
            )
        return value if is_branch_ref else name
    if flag == "--head" and local_sha and local_sha != remote and not quiet:
        print(f"Note: local {name} differs from origin/{name}; the scan covers the pushed commit {remote[:7]}.", file=sys.stderr)
    return value if is_branch_ref else name


def _actions_event() -> dict:
    """The event that started this GitHub Actions run, or {} when it cannot be read."""
    try:
        with open(os.environ.get("GITHUB_EVENT_PATH", ""), encoding="utf-8") as f:
            return as_dict(json.load(f))
    except (OSError, ValueError):
        return {}


def _is_pr_number(n: Any) -> bool:
    return whole(n) is not None and 1 <= n < 2**31


def _pull_request_from_actions() -> int:
    """The pull request a GitHub Actions run is for."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise TargetError("--pr auto works only inside GitHub Actions. Pass the pull request number or URL.")
    number = as_dict(_actions_event().get("pull_request")).get("number")
    if _is_pr_number(number):
        return int(number)
    ref = re.match(r"refs/pull/([0-9]{1,20})/", os.environ.get("GITHUB_REF", ""))
    if ref and _is_pr_number(int(ref.group(1))):
        return int(ref.group(1))
    raise TargetError("--pr auto found no pull request in this GitHub Actions run. Use it on pull_request events, or pass the number.")


def _parse_pr(pr: str) -> "tuple[int, Optional[str]]":
    """The number --pr names, and the repository when it is a URL."""
    if pr == "auto":
        return _pull_request_from_actions(), None
    url = _PR_URL.fullmatch(pr)
    if re.match(r"https?://", pr, re.IGNORECASE) and not re.match(_GITHUB_URL, pr, re.IGNORECASE):
        raise TargetError(f'--pr works with GitHub pull requests only, not "{_shown(pr)}".')
    digits = url.group(2) if url else pr
    number = int(digits) if re.fullmatch(r"0*[1-9][0-9]{0,9}", digits) else 0
    repo = _repo_slug(url.group(1)) if url else None
    if not _is_pr_number(number) or (url and not repo):
        raise TargetError(f'--pr takes a pull request number, a github.com pull request URL or "auto", not "{_shown(pr)}".')
    return number, repo


def _target_repo(opts: TargetOpts, pr_repo: Optional[str]) -> str:
    """The repository to scan as owner/repo: the one named, else the environment's
    or the checkout's."""
    server = os.environ.get("GITHUB_SERVER_URL")
    if server and not re.fullmatch(r"https://github\.com/*", server, re.IGNORECASE):
        raise TargetError(f"{_ONLY_GITHUB}, and this workflow runs on another server.")
    named = pr_repo or opts.repo
    origin = None if named else _try_git("remote", "get-url", "origin")
    if origin and not _github_remote(origin):
        provider = infer_remote(origin)[0]
        what = "this checkout's origin" if provider == "github" else provider
        raise TargetError(f"{_ONLY_GITHUB}, not {what}. Pass --repo <owner/repo>.")
    try:
        repo, _, _, detected_url = detect_repo(named, repo_only=True)
    except RuntimeError:
        raise TargetError("Could not tell which GitHub repository to scan from this directory. Pass --repo <owner/repo>.")
    # A URL is inferred only when the repository came from the origin remote.
    if detected_url and not opts.quiet:
        print(f"Repo auto-detected: {repo} (note: scanning remote)", file=sys.stderr)
    url = opts.repo_url or (repo if "://" in repo else "")
    provider = opts.provider or (infer_remote(url)[0] if url else "github")
    if provider != "github":
        raise TargetError(f"{_ONLY_GITHUB}, not {provider}.")
    slug = _repo_slug(repo)
    if not slug:
        raise TargetError("The repository must be owner/repo or a github.com URL.")
    return slug


def _workflow_head(repo: str) -> Optional[str]:
    """The head branch of the workflow's pull request, which must be in the
    repository being scanned."""
    branch = os.environ.get("GITHUB_HEAD_REF")
    if not branch:
        return None
    head = as_dict(as_dict(_actions_event().get("pull_request")).get("head"))
    source = as_dict(head.get("repo")).get("full_name")
    if isinstance(source, str) and source:
        if not _same_repo(source, repo):
            raise TargetError(f'The pull request\'s branch "{branch}" is in {clean(source)}, not {repo}. Use --pr auto.')
    elif os.environ.get("GITHUB_EVENT_NAME", "").startswith("pull_request"):
        raise TargetError(f'Cannot tell which repository the pull request\'s branch "{branch}" is in. Use --pr auto.')
    return _HEADS + branch


def resolve_target(opts: TargetOpts) -> "tuple[str, dict]":
    """Turn the flags into the repository and the one request field that names the target."""
    kinds = [
        name
        for name, given in (
            ("--pr", opts.pr is not None),
            ("--base/--head", opts.base is not None or opts.head is not None),
            ("--commit", opts.commit is not None),
            ("--range", opts.range is not None),
            ("--branch", opts.branch is not None),
        )
        if given
    ]
    if len(kinds) != 1:
        raise TargetError(f"Pass only one of --pr, --base/--head, --commit, --range or --branch (got {', '.join(kinds)}).")

    number, pr_repo = (None, None) if opts.pr is None else _parse_pr(opts.pr)
    if pr_repo and opts.repo and not _same_repo(pr_repo, opts.repo):
        raise TargetError(f"--pr names {pr_repo}, but --repo names {_repo_slug(opts.repo) or 'another repository'}.")
    repo = _target_repo(opts, pr_repo)

    # The workflow's pull request and branches belong to the workflow's repository.
    workflow_repo = os.environ.get("GITHUB_REPOSITORY")
    in_workflow = not workflow_repo or _same_repo(workflow_repo, repo)
    if opts.pr == "auto" and not in_workflow:
        raise TargetError(f"--pr auto reads a pull request of {workflow_repo}, but --repo names {repo}.")
    if number is not None:
        return repo, {"pull_request": number}

    local = _is_checkout_of(repo)

    if opts.commit is not None:
        shas = []
        for rev in opts.commit:
            _check_rev("--commit", rev)
            shas.append(_resolve_commit(rev, repo, local))
        return repo, {"commits": list(dict.fromkeys(shas))}

    if opts.range is not None:
        if "..." in opts.range:
            raise TargetError(
                f'--range takes <base>..<head>, not "{opts.range}". To scan what one branch changes relative to another, use --base and --head.'
            )
        parts = opts.range.split("..")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise TargetError(f'--range takes <base>..<head>, not "{opts.range}".')
        ends = []
        for rev in parts:
            _check_rev("--range", rev)
            ends.append(_resolve_commit(rev, repo, local) if local or FULL_SHA.fullmatch(rev) else rev)
        return repo, {"range": {"base": ends[0], "head": ends[1]}}

    # A branch known from the workflow or from HEAD is looked up as refs/heads/,
    # where a tag of the same name does not matter, and sent by its plain name.
    base, head = opts.base, opts.head
    if base is None and in_workflow and os.environ.get("GITHUB_BASE_REF"):
        base = _HEADS + os.environ["GITHUB_BASE_REF"]
    if base is None:
        raise TargetError("--base is required: it names the branch or commit to compare with.")
    if head is None and in_workflow:
        head = _workflow_head(repo)
    if head is None and local:
        current = _try_git("symbolic-ref", "--quiet", "HEAD") or ""
        head = current if current.startswith(_HEADS) else None
    if head is None:
        raise TargetError(
            "Could not determine the current branch (detached HEAD). Pass --head explicitly."
            if local
            else f"Pass --head explicitly: this directory is not a checkout of {repo}."
        )
    diff = {
        "base": _resolve_endpoint("--base", base, repo, local, opts.quiet),
        "head": _resolve_endpoint("--head", head, repo, local, opts.quiet),
    }
    plain = {side: ref.removeprefix(_HEADS) for side, ref in diff.items()}
    if opts.base is None:
        diff["base"] = plain["base"]
    if opts.head is None:
        diff["head"] = plain["head"]
    if plain["base"] == plain["head"]:
        raise TargetError(f'--base and --head are both "{plain["head"]}", so there is nothing to compare.')
    return repo, {DIFF_FIELD: diff}


# ── Submitting ─────────────────────────────────────────────────────────

#: Refusals the caller can fix by asking for something else.
INPUT_CODES = {
    "TOO_MANY_COMMITS",
    "PR_NOT_FOUND",
    "COMMIT_NOT_FOUND",
    "NOTHING_TO_SCAN",
    "ORG_REQUIRED",
    "INVALID_TARGET",
    "INVALID_REF",
    "PROVIDER_UNSUPPORTED",
    "GITHUB_TOKEN_REQUIRED",
    "GITHUB_ACCESS_FAILED",
    "REPO_NOT_FOUND",
    "INVALID_SCAN_MODE",
    "CREDENTIAL_IN_REF",
    "NO_COMMON_HISTORY",
}

# Control, invisible, line-separator, text-direction and tag characters, and lone surrogates.
_UNPRINTABLE = re.compile(
    "[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ud800-\udfff\U000e0000-\U000e007f]"
)


def printable(text: str) -> str:
    """Server text that keeps its lines, safe to print to a terminal."""
    return _UNPRINTABLE.sub(lambda m: m.group() if m.group() in "\n\t" else "", text)


def whole(value: Any) -> Optional[int]:
    """A whole number (9.0 counts, as in Node), or None for anything else."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not value.is_integer():
        return None
    return int(value) if abs(value) < 2**53 else None


def clean(value: Any) -> str:
    """Server text on one line, safe to print to a terminal. Empty for anything
    but text and whole numbers."""
    if whole(value) is not None:
        return str(whole(value))
    if not isinstance(value, str):
        return ""
    return _UNPRINTABLE.sub("", re.sub(r"[\t\r\n]+", " ", value)).strip()


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _server_words(data: Any) -> str:
    """The server's own explanation, from whichever field carries it."""
    body = as_dict(data)
    raw = next(filter(None, map(clean, (body.get("error"), as_dict(body.get("error")).get("message"), body.get("message"), data))), "")
    return f"{raw[:500]}..." if len(raw) > 500 else raw


def refusal(code: str, data: Any) -> str:
    message = f"Scan refused ({code}): {_server_words(data) or 'no reason given'}"
    if code == "NOTHING_TO_SCAN":
        message += "\nNo scan ran, so this is not a clean result."
    if code == "GITHUB_TOKEN_REQUIRED":
        message += "\nPass --github-token (or set RAFTER_GITHUB_TOKEN) with read access to the repository."
    return message


def response_body(resp) -> Any:
    """The JSON body of a response, or its text when it is not JSON."""
    try:
        return resp.json(parse_constant=_not_json)
    except ValueError:
        return resp.text


def _not_json(constant: str) -> None:
    """Python reads NaN and Infinity, which are not JSON and which Node refuses."""
    raise ValueError(f"{constant} is not JSON")


def describe_submit_failure(status: int, data: Any, is_target: bool) -> "tuple[str, int]":
    """Why a submitted scan did not start, as (message, exit code)."""
    body = as_dict(data)
    words = _server_words(data)
    code = clean(body.get("code")) or clean(body.get("error_code"))
    if is_target and (code == "TARGET_SCANS_UNAVAILABLE" or (status == 400 and words == "Missing required fields.")):
        return "This server does not support pull request and commit scans yet. Nothing was scanned.", EXIT_GENERAL_ERROR
    if code in INPUT_CODES:
        return refusal(code, data), EXIT_SCAN_NOT_FOUND
    if status == 403:
        if body.get("scan_mode") or code == "QUOTA_EXCEEDED":
            return f"{words or 'Scan limit reached.'}\nUpgrade your plan or wait for your quota to reset.", EXIT_QUOTA_EXHAUSTED
        if "scope" in words:
            return (
                "This API key only has read access.\n"
                'To trigger scans, create a key with "Read & Scan" scope at https://rfrr.co/account'
            ), EXIT_INSUFFICIENT_SCOPE
        return f"Forbidden (403): {words or 'access denied'}", EXIT_INSUFFICIENT_SCOPE
    if status == 429 and (not data or body.get("scan_mode") or code == "QUOTA_EXCEEDED"):
        return "Quota exhausted", EXIT_QUOTA_EXHAUSTED
    label = f"HTTP {status}, {code}" if code else f"HTTP {status}"
    return f"Scan not started ({label}){f': {words}' if words else ''}", EXIT_GENERAL_ERROR


def target_ignored(data: Any) -> Optional[str]:
    """Why a 2xx reply to a target request is not the scan that was asked for, or
    None when it is. A server that ignores the target scans a branch, and its
    reply has no ``kind``."""
    scan_id = clean(as_dict(data).get("scan_id"))
    if not scan_id:
        return "The server's reply has no scan id, so there is no result to wait for."
    if clean(data.get("kind")) not in ("", "branch"):
        return None
    return (
        f"The server started scan {scan_id}, but not as a pull request or commit scan. "
        "It may not support them yet. That scan does not describe this change."
    )
