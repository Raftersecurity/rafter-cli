"""Scanning a change instead of a branch: a pull request, the difference between
two branches, a list of commits, or a commit range (sable-aytn). Mirror of
node/src/commands/backend/commit-target.ts.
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
    EXIT_INCOMPLETE,
    EXIT_INSUFFICIENT_SCOPE,
    EXIT_QUOTA_EXHAUSTED,
    EXIT_SCAN_NOT_FOUND,
    EXIT_SUCCESS,
    write_payload,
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
FAIL_ON_OPTION = typer.Option(None, "--fail-on", metavar="LEVEL", help="with a pull request or commit scan: exit 1 on an introduced finding at this level or above: critical | high | medium | low | never (default: never)")
ALLOW_PARTIAL_OPTION = typer.Option(False, "--allow-partial", help="with --fail-on: accept a scan that did not cover every commit completely")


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


@dataclass
class TargetGate:
    """Decides the exit code of a finished target scan."""

    fail_on: str = "never"
    allow_partial: bool = False


class TargetError(Exception):
    """Input the CLI rejects before the API is called; exits 2."""


_FULL_SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", re.IGNORECASE)
_SHORT_SHA = re.compile(r"[0-9a-f]{4,64}", re.IGNORECASE)
_PR_URL = re.compile(r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/([0-9]+)(?:[/?#].*)?", re.IGNORECASE)
_GITHUB_URL = re.compile(r"https?://(?:www\.)?github\.com/", re.IGNORECASE)
# What `git check-ref-format` never allows in a branch name. `*`, `?` and `[`
# would also act as patterns in `git ls-remote`.
_NOT_A_REF = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{")

_SHORT = 12


def _try_git(*args: str) -> Optional[str]:
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except (subprocess.CalledProcessError, OSError, ValueError):
        return None


def has_target(opts: TargetOpts) -> bool:
    """True when any flag that names a target was given."""
    return any(v is not None for v in (opts.pr, opts.base, opts.head, opts.commit, opts.range))


def _repo_key(repo: str) -> str:
    """``owner/repo`` for comparison; --repo also takes a github.com URL."""
    return re.sub(r"\.git$", "", _GITHUB_URL.sub("", repo, count=1).rstrip("/"), flags=re.IGNORECASE).lower()


def _is_checkout_of(repo: str) -> bool:
    """True when the current directory is a checkout of ``repo``. Only then do
    local branches and commits say anything about the repository being scanned."""
    if _try_git("rev-parse", "--is-inside-work-tree") != "true":
        return False
    url = _try_git("remote", "get-url", "origin")
    if not url or infer_remote(url)[0] != "github":
        return False
    try:
        return _repo_key(parse_remote(url)) == _repo_key(repo)
    except RuntimeError:
        return False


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
    full = _FULL_SHA.fullmatch(rev) is not None
    if not local:
        if full:
            return rev.lower()
        raise TargetError(f'"{rev}" is not a full commit SHA. Outside a checkout of {repo}, pass full 40-character SHAs.')
    shallow = _try_git("rev-parse", "--is-shallow-repository") == "true"
    sha = _try_git("rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    if not sha:
        if full:
            return rev.lower()
        if shallow:
            raise TargetError(f'Cannot resolve "{rev}" in this shallow clone. Run `git fetch --unshallow`, or pass the full SHA.')
        raise TargetError(f'Cannot resolve "{rev}" to a commit in this checkout.')
    if _try_git("branch", "-r", "--contains", sha):
        return sha
    if shallow:
        if full:
            return sha
        raise TargetError(
            f"Cannot tell whether commit {sha[:_SHORT]} is on the remote from this shallow clone. "
            "Run `git fetch --unshallow`, or pass the full SHA."
        )
    raise TargetError(
        f"Commit {sha[:_SHORT]} is not on any remote branch you have fetched. "
        "Rafter scans the remote repository: push it first (or `git fetch` if it is already pushed)."
    )


def _resolve_endpoint(flag: str, value: str, repo: str, local: bool, quiet: bool, hint: str = "") -> str:
    """One side of --base/--head: a branch name as typed, or a full SHA."""
    _check_rev(flag, value)
    if _NOT_A_REF.search(value):
        raise TargetError(f'"{value}" is not a commit or branch name.')
    if _FULL_SHA.fullmatch(value):
        return _resolve_commit(value, repo, local)
    if not local:
        return value

    name = value
    if name.startswith("origin/") and _try_git("rev-parse", "--verify", "--quiet", f"refs/remotes/{name}"):
        name = name[len("origin/"):]
    remote = remote_branch_sha(name)
    local_sha = _try_git("rev-parse", "--verify", "--quiet", f"refs/heads/{name}")
    if not remote:
        is_branch = local_sha or _try_git("rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{name}")
        if not is_branch and _SHORT_SHA.fullmatch(name) and _try_git("rev-parse", "--verify", "--quiet", f"{name}^{{commit}}"):
            return _resolve_commit(name, repo, local)
        if remote is None:
            raise TargetError(
                f'Branch "{name}" does not exist on the remote (origin). Rafter scans the remote '
                f"repository: push the branch first, or pass {flag} with one that exists.{hint}"
            )
        return name
    if flag == "--head" and local_sha and local_sha != remote and not quiet:
        print(f"Note: local {name} differs from origin/{name}; the scan covers the pushed commit {remote[:7]}.", file=sys.stderr)
    return name


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _pull_request_from_actions() -> int:
    """The pull request a GitHub Actions run is for."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise TargetError("--pr auto works only inside GitHub Actions. Pass the pull request number or URL.")
    try:
        with open(os.environ.get("GITHUB_EVENT_PATH", ""), encoding="utf-8") as f:
            number = json.load(f)["pull_request"]["number"]
        if _is_int(number) and number > 0:
            return number
    except (OSError, ValueError, KeyError, TypeError):
        pass  # No readable event file; the ref below may still name the pull request.
    ref = re.match(r"refs/pull/([0-9]+)/", os.environ.get("GITHUB_REF", ""))
    if ref:
        return int(ref.group(1))
    raise TargetError("--pr auto found no pull request in this GitHub Actions run. Use it on pull_request events, or pass the number.")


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

    number: Optional[int] = None
    pr_repo: Optional[str] = None
    if opts.pr == "auto":
        number = _pull_request_from_actions()
    elif opts.pr is not None:
        url = _PR_URL.fullmatch(opts.pr)
        if not url and re.match(r"https?://", opts.pr, re.IGNORECASE) and not _GITHUB_URL.match(opts.pr):
            raise TargetError(f'--pr works with GitHub pull requests only, not "{opts.pr}".')
        digits = url.group(2) if url else opts.pr
        number = int(digits) if re.fullmatch(r"[0-9]{1,20}", digits) else 0
        if not 1 <= number <= 2**31 - 1:
            raise TargetError(f'--pr takes a pull request number, a github.com pull request URL or "auto", not "{opts.pr}".')
        pr_repo = url.group(1) if url else None
        if pr_repo and opts.repo and _repo_key(pr_repo) != _repo_key(opts.repo):
            raise TargetError(f"--pr names {pr_repo}, but --repo names {opts.repo}.")

    try:
        repo, _, _, detected_url = detect_repo(pr_repo or opts.repo, repo_only=True)
    except RuntimeError:
        raise TargetError("Could not tell which GitHub repository to scan from this directory. Pass --repo <owner/repo>.")
    # A URL is inferred only when the repository came from the origin remote.
    if detected_url and not opts.quiet:
        print(f"Repo auto-detected: {repo} (note: scanning remote)", file=sys.stderr)
    remote_url = opts.repo_url or (repo if "://" in repo else detected_url)
    provider = opts.provider or (infer_remote(remote_url)[0] if remote_url else "github")
    if provider != "github":
        raise TargetError(f"--pr, --base/--head, --commit and --range work with GitHub repositories only, not {provider}.")

    # The workflow's pull request and branches belong to the workflow's repository.
    workflow_repo = os.environ.get("GITHUB_REPOSITORY")
    in_workflow = not workflow_repo or _repo_key(workflow_repo) == _repo_key(repo)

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
            ends.append(_resolve_commit(rev, repo, local) if local or _FULL_SHA.fullmatch(rev) else rev)
        return repo, {"range": {"base": ends[0], "head": ends[1]}}

    env_head = (os.environ.get("GITHUB_HEAD_REF") or None) if in_workflow else None
    env_base = (os.environ.get("GITHUB_BASE_REF") or None) if in_workflow else None
    base = opts.base if opts.base is not None else env_base
    if base is None:
        raise TargetError("--base is required: it names the branch or commit to compare with.")
    head = opts.head if opts.head is not None else env_head
    if head is None and local:
        head = _try_git("symbolic-ref", "--quiet", "--short", "HEAD")
    if head is None:
        raise TargetError(
            "Could not determine the current branch (detached HEAD). Pass --head explicitly."
            if local
            else f"Pass --head explicitly: this directory is not a checkout of {repo}."
        )
    fork = " For a pull request from a fork, use --pr." if opts.head is None and env_head else ""
    diff = {
        "base": _resolve_endpoint("--base", base, repo, local, opts.quiet),
        "head": _resolve_endpoint("--head", head, repo, local, opts.quiet, fork),
    }
    if diff["base"] == diff["head"]:
        raise TargetError(f'--base and --head are both "{diff["head"]}", so there is nothing to compare.')
    return repo, {DIFF_FIELD: diff}


# ── Submitting ─────────────────────────────────────────────────────────

#: Refusals the caller can fix by asking for something else.
_INPUT_CODES = {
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
}

# Control, line-separator and text-direction characters, and lone surrogates.
_UNPRINTABLE = re.compile("[\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


def printable(text: str) -> str:
    """Server text that keeps its lines, safe to print to a terminal."""
    return _UNPRINTABLE.sub(lambda m: m.group() if m.group() in "\n\t" else "", text)


def clean(value: Any) -> str:
    """Server text on one line, safe to print to a terminal. Empty for anything
    but text and whole numbers."""
    if _is_int(value):
        return str(value)
    if not isinstance(value, str):
        return ""
    return _UNPRINTABLE.sub("", re.sub(r"[\t\r\n]+", " ", value)).strip()


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _server_words(data: Any) -> str:
    """The server's own explanation, from whichever field carries it."""
    body = _dict(data)
    raw = next(filter(None, map(clean, (body.get("error"), _dict(body.get("error")).get("message"), body.get("message"), data))), "")
    return f"{raw[:500]}..." if len(raw) > 500 else raw


def _refusal(code: str, data: Any) -> str:
    message = f"Scan refused ({code}): {_server_words(data) or 'no reason given'}"
    if code == "NOTHING_TO_SCAN":
        message += "\nNo scan ran, so this is not a clean result."
    if code == "GITHUB_TOKEN_REQUIRED":
        message += "\nPass --github-token (or set RAFTER_GITHUB_TOKEN) with read access to the repository."
    return message


def response_body(resp) -> Any:
    """The JSON body of a response, or its text when it is not JSON."""
    try:
        return resp.json()
    except ValueError:
        return resp.text


def describe_submit_failure(status: int, data: Any, is_target: bool) -> "tuple[str, int]":
    """Why a submitted scan did not start, as (message, exit code)."""
    body = _dict(data)
    words = _server_words(data)
    code = clean(body.get("code")) or clean(body.get("error_code"))
    if is_target and (code == "TARGET_SCANS_UNAVAILABLE" or (status == 400 and words == "Missing required fields.")):
        return "This server does not support pull request and commit scans yet. Nothing was scanned.", EXIT_GENERAL_ERROR
    if code in _INPUT_CODES:
        return _refusal(code, data), EXIT_SCAN_NOT_FOUND
    if status == 403:
        if body.get("scan_mode") or code == "QUOTA_EXCEEDED":
            return f"{words or 'Scan limit reached.'}\nUpgrade your plan or wait for your quota to reset.", EXIT_QUOTA_EXHAUSTED
        if "scope" in words:
            return (
                "This API key only has read access.\n"
                'To trigger scans, create a key with "Read & Scan" scope at https://rfrr.co/account'
            ), EXIT_INSUFFICIENT_SCOPE
        return f"Forbidden (403): {words or 'access denied'}", EXIT_INSUFFICIENT_SCOPE
    if status == 429 and (not words or body.get("scan_mode") or re.search(r"quota|scan limit", f"{code} {words}", re.IGNORECASE)):
        return "Quota exhausted", EXIT_QUOTA_EXHAUSTED
    label = f"HTTP {status}, {code}" if code else f"HTTP {status}"
    return f"Scan not started ({label}){f': {words}' if words else ''}", EXIT_GENERAL_ERROR


def target_ignored(data: Any) -> Optional[str]:
    """Why a 2xx reply to a target request is not the scan that was asked for, or
    None when it is. A server that ignores the target scans a branch, and its
    reply has no ``kind``."""
    scan_id = clean(_dict(data).get("scan_id"))
    if not scan_id:
        return "The server's reply has no scan id, so there is no result to wait for."
    if is_target_scan(data):
        return None
    return (
        f"The server started scan {scan_id}, but not as a pull request or commit scan. "
        "It may not support them yet. That scan does not describe this change."
    )


# ── Results ────────────────────────────────────────────────────────────


def is_target_scan(data: Any) -> bool:
    """True for the payload of a pull request, diff, commits or range scan."""
    body = _dict(data)
    return clean(body.get("kind")) not in ("", "branch") or isinstance(body.get("comparisons"), list)


_IN_PROGRESS = ("queued", "pending", "processing")

_THRESHOLD = {"note": 1, "low": 1, "warning": 2, "medium": 2, "error": 3, "high": 3, "critical": 4}


def is_fail_on(level: str) -> bool:
    """True for a level --fail-on takes."""
    return level == "never" or level in _THRESHOLD


# `error` without a more precise label may be a critical finding.
_FINDING_RANK = {**_THRESHOLD, "error": 4, "moderate": 2}


def _severity_rank(f: dict) -> float:
    for s in (f.get("severity_label"), f.get("severity")):
        rank = _FINDING_RANK.get(clean(s).lower())
        if rank is not None:
            return rank
    return float("inf")


def _findings(data: dict, field: str) -> "list[dict]":
    return [_dict(f) for f in _list(data.get(field))]


def _count(data: dict, field: str) -> Optional[int]:
    """How many findings a result reports, or None when it does not say."""
    n = _dict(data.get("comparison_summary")).get(field)
    if _is_int(n):
        return n
    return len(data[field]) if isinstance(data.get(field), list) else None


def _counts_toward_gate(f: dict) -> bool:
    """A later commit in a range can remove what an earlier one added. A secret is
    still in the history, so it counts; other findings are gone."""
    return not clean(f.get("resolved_in")) or clean(f.get("category")).lower() in ("", "secret")


def _is_incomplete(data: dict) -> bool:
    return (
        data.get("status") != "completed"
        or data.get("partial") is True
        or data.get("warning_code") == "SCAN_PARTIAL"
        or any(u.get("status") != "completed" or u.get("partial") is True for u in _findings(data, "units"))
        or any("comparison" in c and c["comparison"] != "compared" for c in _findings(data, "comparisons"))
    )


def _compared_nothing(data: dict) -> bool:
    """True when a failed scan compared nothing in full, so it says nothing about
    the change. --allow-partial accepts gaps, not that."""
    if data.get("status") != "failed":
        return False
    if isinstance(data.get("comparisons"), list):
        return not any(c.get("comparison") == "compared" for c in _findings(data, "comparisons"))
    return not any(
        u.get("role") != "base" and u.get("status") == "completed" and u.get("partial") is not True
        for u in _findings(data, "units")
    )


def _cell(v: Any) -> str:
    return clean(v).replace("|", "\\|")


def _short(v: Any) -> str:
    return clean(v)[:_SHORT]


def _endpoint(v: Any) -> str:
    ref = clean(v if isinstance(v, str) else _dict(v).get("ref"))
    sha = _short(_dict(v).get("sha"))
    if not ref or _FULL_SHA.fullmatch(ref):
        return sha or _short(ref)
    return f"{ref} ({sha})" if sha else ref


def _describe_target(data: dict) -> str:
    base, head = _endpoint(data.get("base")), _endpoint(data.get("head"))
    ends = f"{base}{'..' if data.get('kind') == 'range' else '...'}{head}" if base and head else ""
    pr = clean(data.get("pr_number"))
    if pr:
        return f"pull request #{pr}{f', {ends}' if ends else ''}"
    return ends or clean(data.get("label")) or clean(data.get("kind")) or "commits"


def _finding_line(f: dict, note: str = "") -> str:
    line, path = clean(f.get("line_start")), clean(f.get("file_path"))
    parts = [
        f"**{clean(f.get('severity_label')) or clean(f.get('severity')) or 'unknown severity'}**",
        clean(f.get("rule_id")),
        f"{path}:{line}" if path and line else path,
    ]
    title = clean(f.get("title"))
    return f"- {' '.join(p for p in parts if p)}{f': {title}' if title else ''}{note}"


def skipped_merges(data: dict) -> str:
    """Says which merge commits were left out, or "" when none were."""
    shas = [_short(s) for s in _list(data.get("skipped_merges"))]
    if not shas:
        return ""
    return (
        f"{len(shas)} merge commit(s) were not scanned on their own: {', '.join(shas)}. "
        "Use --base and --head to cover changes made in a merge."
    )


def render_target_scan(data: dict) -> str:
    """Markdown for a target scan, for when the server sends none."""
    out = [f"# Rafter scan: {_describe_target(data)}", ""]
    if data.get("status") in _IN_PROGRESS:
        out += [f"Status: {data['status']}. There are no results yet.", ""]
        return "\n".join(out)

    incomplete = _is_incomplete(data)

    def said(field: str) -> str:
        n = _count(data, field)
        return "unknown" if n is None else str(n)

    out += [
        f"{said('introduced')} introduced, {said('resolved')} resolved, {_count(data, 'suppressed') or 0} suppressed by .rafter.yml"
        f"{' (INCOMPLETE)' if incomplete else ''}.",
        "",
        "This covers only the change. It is not a scan of the whole repository.",
        "",
    ]
    moved = _count(data, "moved") or 0
    if moved > 0:
        out += [f"{moved} finding(s) moved to another place, which is neither introduced nor resolved.", ""]
    merges = skipped_merges(data)
    if merges:
        out += [merges, ""]
    if incomplete:
        out += ["**Not all of the change was scanned completely. Findings may be missing, so do not treat this result as clean.**", ""]

    units = _findings(data, "units")
    if units:
        out += ["| Commit | Role | Status |", "|---|---|---|"]
        for u in units:
            status = "PARTIAL" if u.get("status") == "completed" and u.get("partial") is True else (_cell(u.get("status")) or "unknown").upper()
            out.append(f"| {_short(u.get('sha'))} | {_cell(u.get('role'))} | {status} |")
        out.append("")

    by_commit: dict = {}
    for f in _findings(data, "introduced"):
        by_commit.setdefault(_short(f.get("introduced_in")), []).append(f)
    for sha, findings in by_commit.items():
        out += [f"## Introduced in {sha}" if sha else "## Introduced", ""]
        for f in findings:
            later = _short(f.get("resolved_in"))
            out.append(_finding_line(f, f" (resolved later in {later})" if later else ""))
        out.append("")
    resolved = _findings(data, "resolved")
    if resolved:
        out += ["## Resolved", ""]
        for f in resolved:
            sha = _short(f.get("resolved_in"))
            out.append(_finding_line(f, f" (in {sha})" if sha else ""))
        out.append("")
    suppressed = _findings(data, "suppressed")
    if suppressed:
        out += ["## Suppressed by .rafter.yml", ""]
        for f in suppressed:
            sha = _short(f.get("suppressed_in"))
            out.append(_finding_line(f, f" (in {sha})" if sha else ""))
        out.append("")
    return "\n".join(out)


def _print_target_failure(data: dict) -> None:
    code = clean(data.get("error_code")) or clean(data.get("code"))
    words = clean(data.get("error"))
    print(f"Scan failed{f' ({code})' if code else ''}{f': {words}' if words else ''}", file=sys.stderr)
    if data.get("retryable") is True:
        print("This failure is retryable: start a new scan with `rafter run`.", file=sys.stderr)


def report_target_scan(data: dict, fmt: str, quiet: bool = False, gate: Optional[TargetGate] = None) -> int:
    """Print a target scan and return its exit code. Without --fail-on: 1 when the
    scan failed, else 0. With it: 1 when the change introduced a finding at or
    above the level, EXIT_INCOMPLETE when the result cannot rule that out."""
    failed = data.get("status") == "failed"
    empty = failed and not isinstance(data.get("units"), list) and not isinstance(data.get("introduced"), list)
    if not empty and fmt == "md":
        md = data.get("markdown")
        if isinstance(md, str) and md:
            md = printable(md)
        else:
            md = render_target_scan(data)
        sys.stdout.write(md if md.endswith("\n") else f"{md}\n")
    elif fmt != "md":
        write_payload(data, fmt, quiet)
    sys.stdout.flush()
    if data.get("status") in _IN_PROGRESS:
        return EXIT_SUCCESS

    suppressed = _count(data, "suppressed") or 0
    if suppressed > 0:
        print(f"{suppressed} finding(s) in this change are suppressed by .rafter.yml.", file=sys.stderr)
    merges = skipped_merges(data)
    if merges:
        print(merges, file=sys.stderr)

    if empty:
        code = clean(data.get("error_code")) or clean(data.get("code"))
        if code in _INPUT_CODES:
            print(_refusal(code, data), file=sys.stderr)
            return EXIT_SCAN_NOT_FOUND
        _print_target_failure(data)
        return EXIT_GENERAL_ERROR

    incomplete = _is_incomplete(data)
    if failed:
        _print_target_failure(data)
    if incomplete:
        missing = [s for s in map(clean, _list(data.get("missing_scanners"))) if s]
        print(
            "Warning: Not all of the change was scanned completely, so findings may be missing."
            + (f" Scanners that did not finish: {', '.join(missing)}." if missing else "")
            + " Do not treat this result as clean.",
            file=sys.stderr,
        )
    if gate is None or gate.fail_on == "never":
        return EXIT_GENERAL_ERROR if failed else EXIT_SUCCESS

    introduced = _findings(data, "introduced")
    failing = sum(1 for f in introduced if _counts_toward_gate(f) and _severity_rank(f) >= _THRESHOLD[gate.fail_on])
    if failing:
        print(f"{failing} introduced finding(s) at or above --fail-on {gate.fail_on}.", file=sys.stderr)
        return EXIT_GENERAL_ERROR
    if not isinstance(data.get("introduced"), list) or (_count(data, "introduced") or 0) > len(introduced):
        print("The result does not list every introduced finding, so --fail-on cannot be checked (exit 6).", file=sys.stderr)
        return EXIT_INCOMPLETE
    if _compared_nothing(data):
        print("Nothing in this change was compared completely, so --fail-on cannot be checked (exit 6).", file=sys.stderr)
        return EXIT_INCOMPLETE
    if incomplete and not gate.allow_partial:
        print("An incomplete scan cannot pass --fail-on (exit 6). Pass --allow-partial to accept it.", file=sys.stderr)
        return EXIT_INCOMPLETE
    return EXIT_SUCCESS
