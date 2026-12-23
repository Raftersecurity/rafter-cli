"""Printing what a pull request, diff, commits or range scan found, and turning
it into an exit code (sable-aytn). Mirror of
node/src/commands/backend/target-report.ts.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Any, Optional

from ..utils.api import (
    EXIT_GENERAL_ERROR,
    EXIT_INCOMPLETE,
    EXIT_SCAN_NOT_FOUND,
    EXIT_SUCCESS,
    write_payload,
)
from .commit_target import FULL_SHA, INPUT_CODES, SHORT, as_dict, as_list, clean, printable, refusal, whole


@dataclass
class TargetGate:
    """Decides the exit code of a finished target scan."""

    fail_on: str = "never"
    allow_partial: bool = False


def is_target_scan(data: Any) -> bool:
    """True for the payload of a pull request, diff, commits or range scan."""
    body = as_dict(data)
    # SARIF has no field of its own for it.
    runs = as_list(body.get("runs"))
    kind = clean(body.get("kind")) or clean(as_dict(as_dict(runs[0] if runs else None).get("properties")).get("kind"))
    if kind:
        return kind != "branch"
    return any(isinstance(body.get(field), list) for field in ("comparisons", "introduced", "units"))


_IN_PROGRESS = ("queued", "pending", "processing")

_THRESHOLD = {"note": 1, "low": 1, "warning": 2, "medium": 2, "error": 3, "high": 3, "critical": 4}


def is_fail_on(level: str) -> bool:
    """True for a level --fail-on takes."""
    return level == "never" or level in _THRESHOLD


def is_judged_format(fmt: str) -> bool:
    """True for a format whose result decides the exit code."""
    return fmt in ("json", "md")


# `error` without a more precise label may be a critical finding.
_FINDING_RANK = {**_THRESHOLD, "error": 4, "moderate": 2, "info": 1, "informational": 1}


def _severity_rank(f: dict) -> float:
    """A severity this version does not know outranks every threshold."""
    label = f.get("severity_label")
    level = f.get("severity") if label is None or label == "" else label
    return _FINDING_RANK.get(clean(level).lower(), float("inf"))


def _is_unconfirmed(f: dict) -> bool:
    """The other side's checks did not all finish, so this may be an old finding."""
    return f.get("unconfirmed") is True


def _counts_toward_gate(f: dict, data: dict) -> bool:
    """A later commit can remove what an earlier one added. Code and dependency
    findings are then gone, but a secret is still in the history."""
    if _is_unconfirmed(f):
        return False
    gone = clean(f.get("resolved_in")) and data.get("kind") in ("range", "commits") and f.get("category") in ("code", "dependency")
    return not gone


def _entries(data: dict, field: str) -> "list[dict]":
    return [as_dict(f) for f in as_list(data.get(field))]


def _count(data: dict, field: str) -> Optional[int]:
    """How many findings a result reports, or None when it does not say."""
    said = whole(as_dict(data.get("comparison_summary")).get(field))
    listed = len(data[field]) if isinstance(data.get(field), list) else None
    return None if said is None and listed is None else max(said or 0, listed or 0)


def _introduced_unclear(data: dict) -> bool:
    """True when the introduced findings are missing or cut off. The summary counts
    one package upgrade once while the list names each of its vulnerabilities, so
    a longer list is complete."""
    introduced, vulnerabilities = data.get("introduced"), data.get("vulnerabilities")
    if not isinstance(introduced, list):
        return True
    listed = len(introduced)
    summary = as_dict(data.get("comparison_summary"))
    counted = whole(summary.get("introduced"))
    cut_off = "introduced" in summary and (counted is None or counted > listed or (counted == 0 and listed > 0))
    return cut_off or (isinstance(vulnerabilities, list) and len(vulnerabilities) != listed)


def _unconfirmed_in(data: dict, field: str) -> int:
    return sum(map(_is_unconfirmed, _entries(data, field)))


def _unconfirmed_count(data: dict) -> int:
    return _unconfirmed_in(data, "introduced") + _unconfirmed_in(data, "resolved")


def _is_partial(v: dict) -> bool:
    return v.get("partial", False) is not False


def _head_completed(data: dict) -> bool:
    return any(u.get("role") != "base" and u.get("status") == "completed" for u in _entries(data, "units"))


def _lacks_scanners(v: dict) -> bool:
    """True for any missing_scanners but an absent or empty one."""
    missing = v.get("missing_scanners")
    return len(missing) > 0 if isinstance(missing, list) else missing is not None


def _missing_scanners(data: dict) -> "list[str]":
    """The scanners that did not finish, for the scan or for any of its commits."""
    names = [clean(name) for v in (data, *_entries(data, "units")) for name in as_list(v.get("missing_scanners"))]
    return [name for name in dict.fromkeys(names) if name]


def _is_incomplete(data: dict) -> bool:
    comparisons = _entries(data, "comparisons")
    return (
        data.get("status") != "completed"
        or _is_partial(data)
        or data.get("warning_code") == "SCAN_PARTIAL"
        or _lacks_scanners(data)
        or not _head_completed(data)
        or any(u.get("status") != "completed" or _is_partial(u) or _lacks_scanners(u) for u in _entries(data, "units"))
        or not comparisons
        or any(c.get("comparison") != "compared" for c in comparisons)
        or _introduced_unclear(data)
        or _unconfirmed_count(data) > 0
    )


def _compared_nothing(data: dict) -> bool:
    """True when nothing was compared, not even in part, so the scan says nothing
    about the change."""
    return not _head_completed(data) or not any(c.get("comparison") in ("compared", "partial") for c in _entries(data, "comparisons"))


_INCOMPLETE_NOTICE = (
    "**Not all of the change was scanned completely. Findings may be missing, so do not treat this result as clean.**"
)


def _cell(v: Any) -> str:
    return clean(v).replace("|", "\\|")


def _short(v: Any) -> str:
    return clean(v)[:SHORT]


def _endpoint(v: Any) -> str:
    ref = clean(v if isinstance(v, str) else as_dict(v).get("ref"))
    sha = _short(as_dict(v).get("sha"))
    if not ref or FULL_SHA.fullmatch(ref):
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


def _moved_out_of_sight(data: dict) -> "list[dict]":
    """Findings the change moved to a file scans leave out: still there, no longer seen."""
    return [f for f in _entries(data, "moved") if f.get("no_longer_reported") is True]


def _moved_notice(data: dict) -> str:
    n = len(_moved_out_of_sight(data))
    if not n:
        return ""
    return f"{n} finding(s) in this change moved to where scans do not report them, such as a tests folder. That does not fix them."


def skipped_merges(data: dict) -> str:
    """Says which merge commits were left out, or "" when none were."""
    shas = [_short(s) for s in as_list(data.get("skipped_merges"))]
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
        n, unconfirmed = _count(data, field), _unconfirmed_in(data, field)
        return f"{'unknown' if n is None else n} {field}{f' ({unconfirmed} unconfirmed)' if unconfirmed else ''}"

    out += [
        f"{said('introduced')}, {said('resolved')}, {_count(data, 'suppressed') or 0} suppressed by .rafter.yml or a code comment"
        f"{' (INCOMPLETE)' if incomplete else ''}.",
        "",
        "This covers only the change. It is not a scan of the whole repository.",
        "",
    ]
    moved = _count(data, "moved") or 0
    if moved > 0:
        out += [f"{moved} finding(s) moved to another place, which is neither introduced nor resolved.", ""]
    unseen = _moved_notice(data)
    if unseen:
        out += [unseen, ""]
    merges = skipped_merges(data)
    if merges:
        out += [merges, ""]
    if incomplete:
        out += [_INCOMPLETE_NOTICE, ""]

    units = _entries(data, "units")
    if units:
        out += ["| Commit | Role | Status |", "|---|---|---|"]
        for u in units:
            status = "PARTIAL" if u.get("status") == "completed" and u.get("partial") is True else (_cell(u.get("status")) or "unknown").upper()
            out.append(f"| {_short(u.get('sha'))} | {_cell(u.get('role'))} | {status} |")
        out.append("")

    by_commit: dict = {}
    for f in _entries(data, "introduced"):
        by_commit.setdefault(_short(f.get("introduced_in")), []).append(f)
    for sha, findings in by_commit.items():
        out += [f"## Introduced in {sha}" if sha else "## Introduced", ""]
        for f in findings:
            later = _short(f.get("resolved_in"))
            mark = " (unconfirmed: may be an older finding)" if _is_unconfirmed(f) else ""
            out.append(_finding_line(f, f" (resolved later in {later})" if later else "") + mark)
        out.append("")
    resolved = _entries(data, "resolved")
    if resolved:
        out += ["## Resolved", ""]
        for f in resolved:
            sha = _short(f.get("resolved_in"))
            out.append(_finding_line(f, f" (in {sha})" if sha else "") + (" (unconfirmed)" if _is_unconfirmed(f) else ""))
        out.append("")
    suppressed = _entries(data, "suppressed")
    if suppressed:
        out += ["## Suppressed by .rafter.yml or a code comment", ""]
        for f in suppressed:
            sha = _short(f.get("suppressed_in"))
            out.append(_finding_line(f, f" (in {sha})" if sha else ""))
        out.append("")
    out_of_sight = _moved_out_of_sight(data)
    if out_of_sight:
        out += ["## Moved to where scans do not report them", ""]
        for f in out_of_sight:
            origin, sha = clean(f.get("moved_from")), _short(f.get("moved_in"))
            out.append(_finding_line(f, (f" (was in {origin})" if origin else "") + (f" (in {sha})" if sha else "")))
        out.append("")
    return "\n".join(out)


def _print_target_failure(data: dict) -> None:
    code = clean(data.get("error_code")) or clean(data.get("code"))
    words = clean(data.get("error"))
    print(f"Scan failed{f' ({code})' if code else ''}{f': {words}' if words else ''}", file=sys.stderr)
    if data.get("retryable") is True:
        print("This failure is retryable: start a new scan with `rafter run`.", file=sys.stderr)


def report_target_scan(data: dict, fmt: str, quiet: bool = False, gate: Optional[TargetGate] = None) -> int:
    """Print a target scan and return its exit code: 1 when the change introduced
    a finding at or above --fail-on, else EXIT_INCOMPLETE when the result is
    incomplete, else 0. --allow-partial accepts gaps, but not a scan that compared
    nothing."""
    failed = data.get("status") == "failed"
    in_progress = data.get("status") in _IN_PROGRESS
    incomplete = _is_incomplete(data)
    empty = failed and not as_list(data.get("units")) and not as_list(data.get("introduced"))
    if fmt != "md":
        write_payload(data, fmt, quiet)
    elif not empty:
        md = printable(data["markdown"]) if isinstance(data.get("markdown"), str) else ""
        if in_progress or not md.strip():
            md = render_target_scan(data)
        elif incomplete:
            md = f"{_INCOMPLETE_NOTICE}\n\n{md}"
        sys.stdout.write(md if md.endswith("\n") else f"{md}\n")
    sys.stdout.flush()
    if in_progress and gate is None:
        return EXIT_SUCCESS
    # Only `rafter get` comes here with another format, such as SARIF, which
    # cannot say how complete the scan is.
    if not failed and not is_judged_format(fmt):
        print("The exit code does not judge this result: use --format json or md for that.", file=sys.stderr)
        return EXIT_SUCCESS

    suppressed = _count(data, "suppressed") or 0
    if suppressed > 0:
        print(f"{suppressed} finding(s) in this change are suppressed by .rafter.yml or a code comment.", file=sys.stderr)
    unseen = _moved_notice(data)
    if unseen:
        print(unseen, file=sys.stderr)
    merges = skipped_merges(data)
    if merges:
        print(merges, file=sys.stderr)
    unconfirmed = _unconfirmed_count(data)
    if unconfirmed > 0:
        print(
            f"{unconfirmed} finding(s) are unconfirmed: not every check finished on both sides, "
            "so older findings may look introduced or resolved.",
            file=sys.stderr,
        )

    if empty:
        code = clean(data.get("error_code")) or clean(data.get("code"))
        if code in INPUT_CODES:
            print(refusal(code, data), file=sys.stderr)
            return EXIT_SCAN_NOT_FOUND
        _print_target_failure(data)
        return EXIT_GENERAL_ERROR

    if failed:
        _print_target_failure(data)
    if incomplete:
        missing = _missing_scanners(data)
        print(
            "Warning: Not all of the change was scanned completely, so findings may be missing."
            + (f" Scanners that did not finish: {', '.join(missing)}." if missing else "")
            + " Do not treat this result as clean.",
            file=sys.stderr,
        )

    threshold = _THRESHOLD.get(gate.fail_on) if gate else None
    if threshold is not None:
        failing = sum(1 for f in _entries(data, "introduced") if _counts_toward_gate(f, data) and _severity_rank(f) >= threshold)
        if failing:
            print(f"{failing} introduced finding(s) at or above --fail-on {gate.fail_on}.", file=sys.stderr)
            return EXIT_GENERAL_ERROR
        if _introduced_unclear(data):
            print("The result does not list every introduced finding, so --fail-on cannot be checked (exit 6).", file=sys.stderr)
            return EXIT_INCOMPLETE
    if not incomplete:
        return EXIT_SUCCESS
    if _compared_nothing(data):
        print("Nothing in this change was compared (exit 6).", file=sys.stderr)
        return EXIT_INCOMPLETE
    if gate and gate.allow_partial:
        return EXIT_SUCCESS
    accept = "Pass --allow-partial to accept it." if gate else "To accept it, scan again with --allow-partial."
    print(f"An incomplete scan is not a clean result (exit 6). {accept}", file=sys.stderr)
    return EXIT_INCOMPLETE
