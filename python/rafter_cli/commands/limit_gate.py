"""Asks the scan limits (core/scan_limits.py) before a scan request goes out."""
from __future__ import annotations

import json
import sys
from typing import Callable, NoReturn

import requests
import typer

from ..core.scan_limits import CLI_OVERRIDE_HOW, EMPTY_OVERRIDE, LimitStop, ScanClaim, ScanRequest, claim_scan, site_claim_id
from ..utils.api import EXIT_SCAN_LIMIT

OVERRIDE_LIMIT_HELP = (
    "start this scan although a scan limit is reached; only with a person's permission: say who allowed it and why"
)


def check_override_reason(reason: str | None) -> None:
    """An override without a reason is a wrong command line. Exits 2."""
    if reason is None or reason.strip():
        return
    print(f"Error: {EMPTY_OVERRIDE}", file=sys.stderr)
    raise typer.Exit(code=2)


def pass_scan_limits(
    req: ScanRequest,
    key: str,
    *,
    override_limit: str | None = None,
    approved: bool = False,
    fmt: str = "md",
) -> ScanClaim | None:
    """The claim to report to, or None when no limit is set. When a limit stops the
    scan, a person at a terminal is asked; anything else exits 7."""

    def ask(override: str | None):
        return claim_scan(req, key, how=CLI_OVERRIDE_HOW, override=override, approved=approved)

    result = ask(override_limit)
    if isinstance(result, LimitStop) and sys.stdin.isatty():
        print(f"{result.text}\n  Start this scan anyway? [y/N] ", end="", file=sys.stderr, flush=True)
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            _stop(result, fmt)
        result = ask("confirmed at a terminal")
    if not isinstance(result, LimitStop):
        return result
    print(result.message, file=sys.stderr)
    _stop(result, fmt)


def _stop(stop: LimitStop, fmt: str) -> NoReturn:
    if fmt == "json":
        print(json.dumps(stop.json, indent=2))
    raise typer.Exit(code=EXIT_SCAN_LIMIT)


def post_claimed(claim: ScanClaim | None, post: Callable[[], requests.Response]) -> requests.Response:
    """``post`` starts a site scan; tell the claim how it went."""
    try:
        resp = post()
    except requests.RequestException as e:
        if claim:
            claim.request_failed(e)
        raise
    if claim and resp.status_code == 200:
        try:
            claim.started(site_claim_id(resp.json()))
        except ValueError:
            claim.request_failed()  # a page of some proxy, not an answer of the API
    elif claim:
        claim.request_failed()
    return resp
