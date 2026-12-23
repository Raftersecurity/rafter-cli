"""Scanning a pull request, one commit, a list of commits, or a commit range
(sable-aytn). Mirror of node/src/commands/backend/commit-target.ts.

The server contract is securable-bolt #180: POST /api/static/scan takes exactly
one of ``commit``, ``pull_request``, ``commits`` or ``range``, and rejects short
SHAs.
"""
from __future__ import annotations

import re
import subprocess
from typing import Callable, Optional

FULL_SHA = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
PR_URL = re.compile(r"^https?://github\.com/([^/]+/[^/]+)/pull/(\d+)/?$")
RANK = {"note": 1, "warning": 2, "error": 3}

Git = Callable[[list], str]


class TargetError(Exception):
    """A target the CLI can reject before the API is called; exits 2."""


def _run_git(args: list) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _try_git(g: Git, args: list) -> Optional[str]:
    try:
        return g(args)
    except (subprocess.CalledProcessError, OSError):
        return None


def has_commit_target(pr=None, commit=None, commits=None, range_=None) -> bool:
    return any(v is not None for v in (pr, commit, commits, range_))


def resolve_commit_target(
    pr: Optional[str] = None,
    commit: Optional[str] = None,
    commits: Optional[str] = None,
    range_: Optional[str] = None,
    g: Git = _run_git,
) -> tuple[dict, Optional[str]]:
    """Turn the flags into the request field.

    Inside a checkout, every SHA is expanded locally and must be reachable from a
    remote-tracking branch: the worker fetches by SHA from the remote, so an
    unpushed commit would fail there after quota was reserved. Outside a
    checkout, commits must already be full SHAs; range endpoints are sent as
    given for the server to resolve.

    Returns (target, repo), where repo is set for a PR given as a URL.
    """
    given = [n for n, v in (("pr", pr), ("commit", commit), ("commits", commits), ("range", range_)) if v is not None]
    if len(given) != 1:
        raise TargetError(
            "Pass only one of --pr, --commit, --commits, --range (got "
            + ", ".join(f"--{n}" for n in given) + ")."
        )

    if pr is not None:
        m = PR_URL.match(pr)
        raw = m.group(2) if m else pr
        if not raw.isdigit() or not 1 <= int(raw) <= 2**31 - 1:
            raise TargetError(f'--pr takes a pull request number or a github.com pull request URL, not "{pr}".')
        return {"pull_request": int(raw)}, (m.group(1) if m else None)

    in_checkout = _try_git(g, ["rev-parse", "--is-inside-work-tree"]) == "true"
    shallow = in_checkout and _try_git(g, ["rev-parse", "--is-shallow-repository"]) == "true"

    def expand(rev: str) -> str:
        if not rev:
            raise TargetError("Empty commit in the target.")
        # A rev is handed to git as an argument; one starting with "-" would be read as an option.
        if rev.startswith("-"):
            raise TargetError(f'"{rev}" is not a commit.')
        if not in_checkout:
            if FULL_SHA.match(rev):
                return rev
            raise TargetError(f'"{rev}" is not a full commit SHA. Outside a git checkout, pass full 40-character SHAs.')
        sha = _try_git(g, ["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"])
        if not sha:
            if shallow:
                raise TargetError(f'Cannot resolve "{rev}" in this shallow clone. Run `git fetch --unshallow`, or pass the full SHA.')
            raise TargetError(f'Cannot resolve "{rev}" to a commit in this checkout.')
        if not _try_git(g, ["branch", "-r", "--contains", sha]):
            raise TargetError(
                f"Commit {sha[:12]} is not on any remote branch you have fetched. "
                "Rafter scans the remote repository: push it first (or `git fetch` if it is already pushed)."
            )
        return sha

    if commit is not None:
        return {"commit": expand(commit.strip())}, None
    if commits is not None:
        items = [c.strip() for c in commits.split(",") if c.strip()]
        if not items:
            raise TargetError("--commits needs at least one commit.")
        return {"commits": [expand(c) for c in items]}, None

    parts = range_.split("..")
    if len(parts) != 2 or "..." in range_ or not parts[0] or not parts[1]:
        raise TargetError(f'--range takes <base>..<head>, not "{range_}".')
    if not in_checkout:
        return {"range": {"base": parts[0], "head": parts[1]}}, None
    return {"range": {"base": expand(parts[0]), "head": expand(parts[1])}}, None


def commit_scan_verdict(data: dict, fail_on: str) -> tuple[int, bool]:
    """(introduced findings at or above fail_on, whether the result is incomplete)."""
    minimum = float("inf") if fail_on == "never" else RANK.get(fail_on, RANK["error"])
    introduced = data.get("introduced") if isinstance(data.get("introduced"), list) else []
    failing = sum(1 for f in introduced if RANK.get((f or {}).get("severity"), RANK["error"]) >= minimum)
    units = data.get("units") if isinstance(data.get("units"), list) else []
    incomplete = (
        data.get("status") == "failed"
        or data.get("partial") is True
        or data.get("warning_code") == "SCAN_PARTIAL"
        or any((u or {}).get("status") != "completed" or (u or {}).get("partial") is True for u in units)
    )
    return failing, incomplete


def render_commit_scan_md(data: dict) -> str:
    """Markdown for a commit scan: per-commit status, then what each commit introduced."""
    units = data.get("units") if isinstance(data.get("units"), list) else []
    introduced = data.get("introduced") if isinstance(data.get("introduced"), list) else []
    resolved = data.get("resolved") if isinstance(data.get("resolved"), list) else []
    pr = f" — PR #{data['pr_number']}" if data.get("pr_number") else ""
    out = [f"# Rafter {data.get('kind') or 'commit'} scan{pr}", "", f"{len(introduced)} introduced, {len(resolved)} resolved.", ""]
    if units:
        out += ["| Commit | Role | Status |", "|---|---|---|"]
        for u in units:
            status = "PARTIAL" if u.get("status") == "completed" and u.get("partial") else str(u.get("status") or "unknown").upper()
            out.append(f"| {str(u.get('sha') or '')[:12]} | {u.get('role') or ''} | {status} |")
        out.append("")
    by_commit: dict = {}
    for f in introduced:
        by_commit.setdefault(str(f.get("introduced_in") or "unknown"), []).append(f)
    for sha, items in by_commit.items():
        out += [f"## Introduced in {sha[:12]}", ""]
        for f in items:
            loc = f"{f['file_path']}{':' + str(f['line_start']) if f.get('line_start') else ''}" if f.get("file_path") else ""
            out.append(f"- **{f.get('severity') or 'error'}** {f.get('rule_id') or ''} {loc} — {f.get('title') or ''}".rstrip())
        out.append("")
    return "\n".join(out)
