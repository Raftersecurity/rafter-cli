"""Limits on remote scans: ``scan.cooldown``, ``scan.monthly_cap`` and
``scan.require_approval``. All are off by default, and then nothing here reads
or writes a file.

What was started is kept in ``~/.rafter/remote-scans.json``, which both CLIs
share. A scan is entered there before its request goes out, under a lock, so
that of several scans started at once only as many pass as the limits allow.

This is a guard rail for agents, not a lock: whoever can write the config or
call the API can get past it. Mirrors node/src/core/scan-limits.ts.
"""
from __future__ import annotations

import errno
import json
import re
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

from .config_schema import get_rafter_dir
from .warn_once import escape_unsafe, warn_once

# ── values ──────────────────────────────────────────────────────────
#
# Each parser gives a number, None for "no limit", or INVALID for a value that
# means nothing. False is what YAML 1.1 makes of ``off``. Same rules as
# node/src/core/scan-limit-values.ts.

COOLDOWN_EXPECTED = 'a time such as "30m", "24h" or "7d" (at most 365d), or "off"'
MONTHLY_CAP_EXPECTED = 'a whole number of scans, or "off"'
INVALID = object()

_UNIT_SECONDS = {"m": 60, "h": 3600, "d": 86_400}
_MAX_COOLDOWN_SECONDS = 365 * 86_400
_MAX_MONTHLY_CAP = 1_000_000


def _is_off(value: Any) -> bool:
    return value is False or (isinstance(value, str) and value == "off")


def parse_cooldown(value: Any) -> Any:
    """The cooldown in seconds."""
    if _is_off(value):
        return None
    m = re.fullmatch(r"([1-9][0-9]{0,5})([mhd])", value) if isinstance(value, str) else None
    if not m:
        return INVALID
    seconds = int(m[1]) * _UNIT_SECONDS[m[2]]
    return seconds if seconds <= _MAX_COOLDOWN_SECONDS else INVALID


def parse_monthly_cap(value: Any) -> Any:
    if _is_off(value):
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        return INVALID
    return int(value) if 0 <= value <= _MAX_MONTHLY_CAP and value == int(value) else INVALID


def _stricter(parse: Callable, wins: Callable) -> Callable[[list], Any]:
    """The value that allows fewer scans. "No limit" loses to any limit."""

    def pick(values: list) -> Any:
        best = values[0]
        for v in values[1:]:
            a, b = parse(best), parse(v)
            if b is not INVALID and b is not None and (a is INVALID or a is None or wins(b, a)):
                best = v
        return best

    return pick


strictest_cooldown = _stricter(parse_cooldown, lambda a, b: a > b)
strictest_monthly_cap = _stricter(parse_monthly_cap, lambda a, b: a < b)


def tighten_scan_limits(target: Any, policy: dict) -> None:
    """Tighten the scan section ``target`` with the limits of a project policy,
    which can never loosen them."""
    if policy.get("cooldown") is not None:
        target.cooldown = strictest_cooldown([target.cooldown, policy["cooldown"]])
    if policy.get("monthly_cap") is not None:
        target.monthly_cap = strictest_monthly_cap([target.monthly_cap, policy["monthly_cap"]])
    if policy.get("require_approval") is True:
        target.require_approval = True


# ── settings ────────────────────────────────────────────────────────

_STATE_FILE = "remote-scans.json"
_STATE_SHOWN = f"~/.rafter/{_STATE_FILE}"
#: Longer than the longest cooldown.
_KEEP = timedelta(days=400)
#: A request without an answer after this time is no longer on its way.
_IN_FLIGHT = timedelta(minutes=10)
_USAGE_TIMEOUT = (10, 10)
_MAX_REASON_LENGTH = 500


@dataclass
class ScanLimits:
    cooldown: str | None = None
    cooldown_seconds: int = 0
    monthly_cap: int | None = None
    require_approval: bool = False

    def any(self) -> bool:
        return self.cooldown is not None or self.monthly_cap is not None or self.require_approval


@dataclass
class ScanRequest:
    kind: str  #: "code" or "site"
    target: str  #: What the cooldown is counted for: see ``repo_target`` and ``site_target``.
    name: str  #: The name to show.
    command: str  #: For the audit log.
    branch: str | None = None
    #: The commit the scan would cover, when known. Asked for only when a limit is set.
    commit: Callable[[], str | None] | None = None
    mode: str | None = None


def load_scan_limits() -> ScanLimits:
    """The limits in effect: the user's config, tightened by the project's policy."""
    from .config_manager import ConfigManager
    from .config_schema import ScanConfig
    from .policy_loader import load_policy

    settings = ScanConfig()

    def user() -> dict:
        scan = ConfigManager().load().agent.scan
        return {"cooldown": scan.cooldown, "monthly_cap": scan.monthly_cap, "require_approval": scan.require_approval}

    # One source that cannot be read must not switch off the other's limits.
    for source in (user, lambda: (load_policy() or {}).get("scan") or {}):
        try:
            tighten_scan_limits(settings, source())
        except Exception:
            pass  # the reader says why
    seconds, cap = parse_cooldown(settings.cooldown), parse_monthly_cap(settings.monthly_cap)
    limited = seconds is not INVALID and seconds is not None
    return ScanLimits(
        cooldown=settings.cooldown if limited else None,
        cooldown_seconds=seconds if limited else 0,
        monthly_cap=None if cap is INVALID else cap,
        require_approval=settings.require_approval is True,
    )


# ── what is scanned ─────────────────────────────────────────────────

_GITHUB_PREFIX = re.compile(
    r"^(?:git@github\.com:|(?:ssh://git@|git://|https?://(?:www\.)?)github\.com/|/+)", re.I
)


def repo_target(repo: str, provider: str | None = None) -> str:
    """One name for all the ways to write a repository that the API takes as the same one."""
    s = repo.strip()
    before = None
    while before != s:
        before = s
        s = _GITHUB_PREFIX.sub("", s)
    parts = [p for p in re.split(r"[?#]", s)[0].split("/") if p]
    host = (provider or "github").lower()
    if host == "github":
        parts = parts[:2]
    if parts:
        parts[-1] = re.sub(r"\.git$", "", parts[-1].split("@")[0], flags=re.I)
    return f"{host}:{'/'.join(parts)}".lower()


def site_target(project_id_or_url: str) -> str:
    try:
        hostname = urlsplit(project_id_or_url.strip()).hostname if "://" in project_id_or_url else None
    except ValueError:
        hostname = None
    if hostname:
        return f"site:{re.sub(r'^www[.]', '', hostname)}"
    return f"site:{project_id_or_url.strip().lower()}"


def site_claim_id(data: Any) -> str | None:
    """The project id in an answer of the Sites API, which is what ``rafter sites get`` takes."""
    if not isinstance(data, dict):
        return None
    for section, key in (("site", "id"), ("run", "project_id")):
        part = data.get(section)
        if isinstance(part, dict) and isinstance(part.get(key), str):
            return part[key]
    return None


# ── the record of started scans ─────────────────────────────────────

#: The one problem that a new record, beside a copy of the old one, puts right.
_BAD_JSON = "not valid JSON"

#: An id that is safe to show inside a command.
_SCAN_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")


def _now() -> datetime:
    now = datetime.now(timezone.utc)
    return now.replace(microsecond=now.microsecond // 1000 * 1000)


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    # datetime.fromisoformat takes at most six decimals, and the API may send fewer.
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _started(scan: dict) -> datetime:
    return _parse_time(scan["started_at"])


def _is_started_scan(s: Any) -> bool:
    return (
        isinstance(s, dict)
        and all(isinstance(s.get(k), str) for k in ("id", "kind", "target", "started_at"))
        and _parse_time(s["started_at"]) is not None
    )


def _why(e: BaseException) -> str:
    return errno.errorcode.get(getattr(e, "errno", None) or 0) or str(e)


def _with_state(change: Callable[[list, bool], Any]) -> Any:
    """Read the record, let ``change`` work on it, and write it back when that changed it."""
    from ..utils.user_file import write_user_file
    from .audit_logger import acquire_lock

    release = lambda: None  # noqa: E731
    scans: list = []
    problem = None
    before = ""
    path = None
    try:
        path = get_rafter_dir() / _STATE_FILE
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        release = acquire_lock(path, 200)
    except Exception as e:
        problem = _why(e)
    try:
        if not problem:
            try:
                before = path.read_bytes().decode("utf-8")
                parsed = json.loads(before)
                if not isinstance(parsed, dict) or not isinstance(parsed.get("scans"), list):
                    raise ValueError
                scans = [s for s in parsed["scans"] if _is_started_scan(s)]
                for s in scans:
                    if not (isinstance(s.get("scan_id"), str) and _SCAN_ID.fullmatch(s["scan_id"])):
                        s["scan_id"] = None
            except FileNotFoundError:
                pass
            except OSError as e:
                problem = _why(e)
            except (ValueError, RecursionError):
                problem = _BAD_JSON
        if problem:
            warn_once(
                f"Warning: {_STATE_SHOWN} cannot be used ({problem}): scans started on this "
                "machine are not counted, and they hold back nothing."
            )

        now = _now()
        kept = [s for s in scans if now - _started(s) < _KEEP]
        # The clock was ahead when these were written. Counting from now on, they
        # hold a scan back for one cooldown, not until that clock's time.
        for s in kept:
            if _started(s) > now:
                s["started_at"] = _iso(now)

        result = change(kept, problem is None)
        after = json.dumps({"version": 1, "scans": kept}, indent=2, ensure_ascii=False) + "\n"
        if problem in (None, _BAD_JSON) and after != before and (before or kept):
            try:
                write_user_file(path, after, copy=problem == _BAD_JSON, mode=0o600)
            except Exception as e:
                if kept:
                    warn_once(f"Warning: {_STATE_SHOWN} cannot be written ({_why(e)}): this scan is not counted for later limits.")
        return result
    finally:
        release()


def mark_scan_failed(scan_id: str) -> None:
    """The server said that this scan failed: it starts no cooldown and is not counted."""
    try:
        if not (get_rafter_dir() / _STATE_FILE).exists():
            return

        def change(scans: list, _readable: bool) -> None:
            for s in scans:
                if s["scan_id"] == scan_id:
                    s["failed"] = True

        _with_state(change)
    except Exception:
        pass  # the scan's own result matters more


def _month_start(now: datetime) -> datetime:
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def _next_month(now: datetime) -> datetime:
    return _month_start(_month_start(now) + timedelta(days=32))


def any_limit_report() -> dict | None:
    """What ``rafter usage`` adds when a limit is set."""
    limits = load_scan_limits()
    if not limits.any():
        return None
    since = _month_start(_now())
    overrides = _with_state(lambda scans, _: sum(1 for s in scans if s.get("override") and _started(s) >= since))
    return {
        "cooldown": limits.cooldown,
        "monthly_cap": limits.monthly_cap,
        "require_approval": limits.require_approval,
        "overrides_this_month": overrides,
    }


# ── the decision ────────────────────────────────────────────────────


@dataclass
class _AccountUsage:
    used: int
    resets_at: datetime
    asked_at: datetime


def _account_usage(key: str) -> _AccountUsage | None:
    """Scans the account used in its billing period, or None when the API does not say."""
    from ..utils.api import api_get, api_url

    asked_at = _now()
    try:
        resp = api_get(api_url("static/usage"), headers={"x-api-key": key}, timeout=_USAGE_TIMEOUT)
        if not 200 <= resp.status_code < 300:
            return None
        quota = resp.json()["quota"]
        used = [quota["fast"]["used"], quota["plus"]["used"]]
        resets_at = _parse_time(quota["quota_reset_date"])
        if all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in used) and resets_at and resets_at > asked_at:
            return _AccountUsage(sum(used), resets_at, asked_at)
    except Exception:
        pass  # counted on this machine instead
    return None


@dataclass
class LimitStop:
    """Why a scan was not started, for a person (``text``), an agent (``message``) and a program (``json``)."""

    limits: list[str]
    text: str
    message: str
    json: dict = field(default_factory=dict)


def _shown_time(t: datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC")


def _decide(
    limits: ScanLimits,
    req: ScanRequest,
    scans: list,
    readable: bool,
    account: _AccountUsage | None,
    approved: bool,
    how: str,
    commit: str | None,
) -> LimitStop | None:
    now = _now()
    name = escape_unsafe(req.name)
    counted = [s for s in scans if s["kind"] == req.kind and not s.get("failed")]
    of_target = sorted(
        (
            s for s in counted
            # A site is named by its URL or by its project id, which its scans are read with.
            if s["target"] == req.target
            or (s["kind"] == "site" and s["scan_id"] and site_target(s["scan_id"]) == req.target)
        ),
        key=_started,
        reverse=True,
    )
    reached: list[str] = []
    lines: list[str] = []
    free: list[datetime] = []
    never = False
    cap = None

    if limits.cooldown and of_target:
        next_ = _started(of_target[0]) + timedelta(seconds=limits.cooldown_seconds)
        if now < next_:
            reached.append("cooldown")
            free.append(next_)
            lines.append(
                f"scan.cooldown is {limits.cooldown}, and a scan of {name} was started "
                f"{_shown_time(_started(of_target[0]))}. The next one is allowed from {_shown_time(next_)}."
            )
    if limits.monthly_cap is not None:
        resets_at = account.resets_at if account else _next_month(now)
        if account:
            # Scans that started since the account was asked, or are on their way to it.
            used = account.used + sum(
                1 for s in counted
                if _started(s) >= account.asked_at or (not s["scan_id"] and now - _started(s) < _IN_FLIGHT)
            )
        else:
            used = sum(1 for s in counted if _started(s) >= _month_start(now))
        cap = {
            "limit": limits.monthly_cap,
            "used": used,
            "counted": "account" if account else "this_machine",
            "resets_at": _iso(resets_at),
        }
        if used >= limits.monthly_cap and (account or readable or limits.monthly_cap == 0):
            reached.append("monthly_cap")
            if limits.monthly_cap == 0:
                never = True
                lines.append("scan.monthly_cap is 0: no remote scan starts without a person's permission.")
            else:
                free.append(resets_at)
                if account:
                    where = "in this billing period, by your Rafter account's count"
                else:
                    where = "this month, counted on this machine" + (
                        " because your account's usage could not be read" if req.kind == "code" else ""
                    )
                what = ("site scan" if req.kind == "site" else "scan") + (" was" if used == 1 else "s were")
                lines.append(
                    f"scan.monthly_cap is {limits.monthly_cap}, and {used} {what} used {where}. "
                    f"The count starts again {_shown_time(resets_at)}."
                )
    if limits.require_approval and not approved:
        reached.append("require_approval")
        lines.append("scan.require_approval is on: every remote scan needs a person's yes.")
    if not reached:
        return None

    same = next((s for s in of_target if commit and s.get("commit") == commit), None)
    last = same or (of_target[0] if of_target else None)
    get = f"rafter {'sites ' if req.kind == 'site' else ''}get {last['scan_id']}" if last and last["scan_id"] else None
    read = f"Read its result with: {get}" if get else "Its id is not known here; look for it at https://rafter.so/dashboard"
    said = []
    if same:
        said.append(f"This commit ({commit[:7]}) was already scanned, {_shown_time(_started(same))}. {read}")
    said.append("Scan not started. " + "\n".join(lines))
    if last and not same:
        said.append(f"The last scan of {name} was started {_shown_time(_started(last))}. {read}")
    text = "\n".join(said)
    message = (
        f"{text}\nScanning anyway takes a person's permission for this one scan. "
        f"Only if a person has given it to you, {how}"
    )
    return LimitStop(
        limits=reached,
        text=text,
        message=message,
        json={
            "error": "scan_limit_reached",
            "limits": reached,
            "message": message,
            "target": req.name,
            "branch": req.branch,
            "commit": commit,
            "same_commit_scanned": same is not None,
            "last_scan": {
                "id": last["scan_id"],
                "started_at": last["started_at"],
                "branch": last.get("branch"),
                "commit": last.get("commit"),
                "get": get,
            } if last else None,
            "next_allowed_at": None if never or not free else _iso(max(free)),
            "cooldown": limits.cooldown,
            "monthly_cap": cap,
            "require_approval": limits.require_approval,
        },
    )


class ScanClaim:
    """A scan that may be started and is entered in the record."""

    def __init__(self, id_: str):
        self._id = id_

    def started(self, scan_id: str | None = None) -> None:
        """The server took it; ``scan_id`` is what reads its result, when the answer says so."""
        if not (isinstance(scan_id, str) and _SCAN_ID.fullmatch(scan_id)):
            return

        def change(scans: list, _readable: bool) -> None:
            for s in scans:
                if s["id"] == self._id:
                    s["scan_id"] = scan_id

        _with_state(change)

    def request_failed(self, error: BaseException | None = None) -> None:
        """The request failed. It still counts when the connection broke after it was
        sent: the scan may be running."""
        import requests
        import urllib3

        broke = isinstance(error, requests.ReadTimeout) or (
            isinstance(error, requests.ConnectionError)
            and bool(error.args)
            and isinstance(error.args[0], urllib3.exceptions.ProtocolError)
        )
        if broke:
            return

        def change(scans: list, _readable: bool) -> None:
            scans[:] = [s for s in scans if s["id"] != self._id]

        _with_state(change)


CLI_OVERRIDE_HOW = 'run the same command again with --override-limit "<who allowed it and why>".'
EMPTY_OVERRIDE = "--override-limit needs a text that says who allowed this scan and why."


def claim_scan(
    req: ScanRequest, key: str, how: str, override: str | None = None, approved: bool = False
) -> ScanClaim | LimitStop | None:
    """Ask the limits for one scan. A claim, None when no limit is set, or why not.
    Whoever gets a claim must report ``started`` or ``request_failed``.

    ``override`` says who allowed the scan and why, and passes every limit.
    ``approved``: a person already said yes to this scan at a terminal. ``how``
    is how an agent passes the override, as the end of a sentence that starts
    "Only if a person has given it to you,".
    """
    limits = load_scan_limits()
    if not limits.any():
        return None
    commit = req.commit() if req.commit else None
    account = _account_usage(key) if limits.monthly_cap is not None and req.kind == "code" else None

    reason = None
    if override is not None:
        from ..scanners.regex_scanner import RegexScanner

        reason = escape_unsafe(RegexScanner().redact(override.strip()))[:_MAX_REASON_LENGTH]
    id_ = str(uuid.uuid4())

    def change(scans: list, readable: bool) -> LimitStop | None:
        stop = _decide(limits, req, scans, readable, account, approved, how, commit)
        if stop and reason is None:
            return stop
        entry = {
            "id": id_, "kind": req.kind, "target": req.target, "branch": req.branch, "commit": commit,
            "mode": req.mode, "started_at": _iso(_now()), "scan_id": None,
        }
        if stop:
            entry["override"] = {"limits": stop.limits, "reason": reason}
        scans.append(entry)
        return stop

    stop = _with_state(change)
    if stop and reason is None:
        return stop
    claim = ScanClaim(id_)
    if stop:
        why = _log_override(req, stop, reason)
        if why:
            claim.request_failed()
            text = (
                f"Scan not started. The override could not be written to the audit log ({why}), "
                "and a scan past a limit is always logged."
            )
            return LimitStop(stop.limits, text, text, {**stop.json, "message": text})
    return claim


def _log_override(req: ScanRequest, stop: LimitStop, reason: str) -> str | None:
    """Why the override could not be logged, or None. The log comes first: a scan
    past a limit never starts unrecorded."""
    from .audit_logger import AuditLogger

    names = ", ".join(f"scan.{name}" for name in stop.limits)
    try:
        AuditLogger().log_required({
            "eventType": "policy_override",
            "action": {"command": req.command, "riskLevel": "high"},
            "securityCheck": {
                "passed": False,
                "reason": f"Remote scan limit overridden: {names}",
                "details": {"limits": stop.limits, "target": req.name},
            },
            "resolution": {"actionTaken": "overridden", "overrideReason": reason},
        })
    except Exception as e:
        return _why(e)
    print(
        f"Warning: scan limit overridden ({names}) for {escape_unsafe(req.name)}. Reason given: {reason}. "
        "This is in the audit log: rafter agent audit --event policy_override",
        file=sys.stderr,
    )
    return None
