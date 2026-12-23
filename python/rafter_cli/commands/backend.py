"""Backend commands: run, get, usage — extracted from original __main__.py."""
from __future__ import annotations

import json
import re
import sys
import time

import requests
import typer
from rich.markup import escape

from ..utils.api import (
    api_url,
    api_get,
    api_post,
    API_BASE,
    API_TIMEOUT,
    API_TIMEOUT_SHORT,
    EXIT_CONFIRMATION_REQUIRED,
    EXIT_GENERAL_ERROR,
    EXIT_INCOMPLETE,
    EXIT_QUOTA_EXHAUSTED,
    EXIT_SCAN_NOT_FOUND,
    EXIT_SUCCESS,
    handle_403,
    resolve_key,
    write_payload,
)
from ..utils.formatter import fmt as output_fmt, is_agent_mode, print_stderr
from ..utils.git import _run, branch_from_env, detect_repo, remote_branch_sha
from .commit_target import (
    TargetError,
    commit_scan_verdict,
    has_commit_target,
    render_commit_scan_md,
    resolve_commit_target,
)

# Server-side rejections of a commit target are bad input, like a bad flag.
_TARGET_ERROR_CODES = {"TOO_MANY_COMMITS", "PR_NOT_FOUND", "COMMIT_NOT_FOUND", "GITHUB_TOKEN_REQUIRED", "INVALID_REF"}
_FAIL_ON = ("error", "warning", "note", "never")


def _plus_approval_gate_enabled() -> bool:
    """sable-9ddf — is the Plus-scan approval gate enabled?

    OR semantics across the machine-owner's global config and the project's
    ``.rafter.yml``: if EITHER opts in, approval is required. A project policy
    can turn the gate ON but can NEVER turn it OFF — a hostile repo must not be
    able to silently re-open the credit-burn hole a user closed globally.

    Fails open (returns False) if config/policy can't be read, consistent with
    the OFF-by-default product behavior and the codebase's config-load fallback.
    """
    from ..core.config_manager import ConfigManager
    from ..core.policy_loader import load_policy

    global_flag = False
    try:
        global_flag = ConfigManager().load().agent.scan.plus_requires_approval is True
    except Exception:
        pass  # fail open
    policy_flag = False
    try:
        policy = load_policy()
        policy_flag = bool(policy and policy.get("scan", {}).get("plus_requires_approval") is True)
    except Exception:
        pass  # fail open
    return global_flag or policy_flag


def _confirm_plus_scan(mode: str, yes: bool) -> None:
    """Gate a paid Plus scan behind explicit confirmation when the switch is on.

    Returns normally if the scan may proceed; raises ``typer.Exit`` otherwise.
    No-op for non-plus modes and when the gate is disabled (the default).
    """
    import os as _os

    if (mode or "fast") != "plus":
        return
    if not _plus_approval_gate_enabled():
        return

    env_confirm = _os.environ.get("RAFTER_CONFIRM")
    if yes or env_confirm in ("1", "true"):
        return

    if sys.stdin.isatty():
        answer = input(
            "  Plus is a PAID scan tier and will consume your credits. Proceed? [y/N] "
        ).strip().lower()
        if answer in ("y", "yes"):
            return
        print("Plus scan cancelled.", file=sys.stderr)
        raise typer.Exit(code=EXIT_CONFIRMATION_REQUIRED)

    print(
        "Refusing to run a paid Plus scan: approval is required "
        "(scan.plus_requires_approval is enabled).\n"
        "Re-run with --yes (or set RAFTER_CONFIRM=1) to confirm the credit spend, "
        "or use the free --mode fast scan.",
        file=sys.stderr,
    )
    raise typer.Exit(code=EXIT_CONFIRMATION_REQUIRED)


# sable-l10k — the report a scan writes is not durable the instant the scan
# flips to completed, so a poll can legitimately hit a 5xx (commonly
# "Failed to fetch report from storage: Object not found") on an otherwise
# healthy scan. Retry those instead of failing the whole run; a scan that would
# have succeeded 10 seconds later must not die on one bad read.
MAX_TRANSIENT_POLL_FAILURES = 5

#: Total transient failures tolerated across one interactive call.
#:
#: The consecutive counter resets on every success, which is what we want — a
#: twenty-minute scan with one blip at minute 2 and another at minute 18 should
#: not die. But reset-on-success alone means a backend alternating 200/500
#: forever never exhausts the budget, and the CLI has no wall-clock deadline to
#: stop it. This is the backstop for that.
MAX_TOTAL_TRANSIENT_POLL_FAILURES = 20

BASE_BACKOFF_SECONDS = 2

# sable-96ex — a 429 during polling is ambiguous in this API: on scan SUBMIT it
# means "you are out of credits" (exit 3), and on the poll endpoint it would
# mean "you are going too fast". ``Retry-After`` is the disambiguator — a quota
# rejection does not carry one, a rate limiter does — so a 429 is retried here
# only when the server tells us how long to wait, and fails fast otherwise.
#
#: Longest Retry-After we honor. A limiter is free to answer "come back in an
#: hour"; a CI job cannot sit there for it, and the failure budget still bounds
#: the total wait either way.
MAX_RETRY_AFTER_SECONDS = 60

#: Longest single error detail we will echo back. Servers can be verbose.
MAX_ERROR_DETAIL_CHARS = 200

IN_PROGRESS = ("queued", "pending", "processing")


class PollGaveUpError(RuntimeError):
    """Polling gave up after exhausting its retry budget.

    Carries the customer-facing message so callers need not rebuild it.
    """


class PollFatalError(RuntimeError):
    """A poll failed in a way retrying cannot fix (bad key, bad request).

    Distinct from :class:`PollGaveUpError` so that "we tried five times" is
    never confused with "we did not try at all".
    """

    def __init__(self, message: str, status_code: "int | None" = None):
        super().__init__(message)
        self.status_code = status_code


def backoff_seconds(consecutive_failures: int) -> int:
    """2s, 4s, 8s, 16s — the 5th failure gives up rather than sleeping again."""
    return BASE_BACKOFF_SECONDS * 2 ** (consecutive_failures - 1)


def retry_after_seconds(resp) -> "int | None":
    """``Retry-After`` in seconds, or ``None`` when absent or unusable.

    Only the delay-seconds form is honored. The HTTP-date form is deliberately
    not parsed: the composite action has to make the same decision in bash on
    whatever ``date`` the runner ships, and a rule the three surfaces cannot
    state identically is worse than a narrow one they can. An unparseable
    header is treated as absent — which means fail fast, the conservative
    direction.
    """
    headers = getattr(resp, "headers", None)
    value = headers.get("Retry-After") if hasattr(headers, "get") else None
    # requests always yields a str; anything else (notably a test double's
    # auto-attribute) is not a header the server sent.
    if not isinstance(value, str):
        return None
    text = value.strip()
    # NOT str.isdigit(): it is Unicode-aware and int() is not, so '\xb2' — a
    # single raw byte, which http.client decodes as ISO-8859-1 into '²' — passes
    # isdigit() and then raises ValueError out of a call site whose only handler
    # is requests.RequestException. That is a server-triggered client crash, and
    # it is also a divergence: Node's /^\d+$/ and the action's `case *[!0-9]*`
    # both reject the same byte. The accept-set must match what int() parses.
    if not re.fullmatch(r"[0-9]+", text):
        return None
    return min(int(text), MAX_RETRY_AFTER_SECONDS)


def _is_transient_poll_status(
    status_code: int, scan_exists: bool, retry_after: "int | None" = None
) -> bool:
    """Transient = the server itself describes the condition as temporary.

    ``scan_exists`` gates 404: before the first successful poll a 404 means the
    scan id is wrong, and retrying it just delays a clear answer. After it, a
    missing scan is read-after-write lag.

    ``retry_after`` gates 429: without that header a 429 here is a quota
    rejection, and retrying one for half a minute before failing anyway is
    worse than failing now. See ``MAX_RETRY_AFTER_SECONDS``.
    """
    if status_code == 404:
        return scan_exists
    if status_code == 429:
        return retry_after is not None
    return status_code >= 500 or status_code == 408


def _truncate(value) -> str:
    """Coerce before truncating.

    A server is free to answer ``{"error": {"message": "..."}}``. This used to
    call ``.split()`` on a dict, raising an ``AttributeError`` that no caller
    catches — turning a retryable failure into an unhandled traceback.
    """
    if value is None:
        return ""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    flat = " ".join(text.split())
    if len(flat) > MAX_ERROR_DETAIL_CHARS:
        return flat[:MAX_ERROR_DETAIL_CHARS] + "\u2026"
    return flat


def _describe_http_error(status_code: int, body: str) -> str:
    detail = body
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            detail = parsed.get("error") or body
    except (ValueError, TypeError):
        pass
    detail = _truncate(detail)
    return f"HTTP {status_code}" + (f" \u2014 {detail}" if detail else "")


def unreadable_report_message(
    scan_id: str,
    last_error: str,
    attempts: int = MAX_TRANSIENT_POLL_FAILURES,
    reached_server: bool = True,
) -> str:
    """The message a customer actually sees when the report never becomes readable.

    Storage-layer wording ("Object not found") is kept as supporting detail, not
    as the whole explanation, and the next action is spelled out. ``attempts`` is
    the real count, which is not always ``MAX_TRANSIENT_POLL_FAILURES`` — the
    total budget can trip first.
    """
    if not reached_server:
        return (
            f"Rafter could not reach the API after {attempts} attempts.\n"
            "Check your network and that https://rafter.so is reachable from here.\n"
            f"Your scan id is {scan_id} \u2014 the scan may still be running.\n"
            f"Last error: {last_error}"
        )
    return (
        f"Rafter could not read the report for scan {scan_id} after "
        f"{attempts} attempts.\n"
        f"The scan itself may have finished \u2014 retry with: rafter get {scan_id}\n"
        f"or open the scan in your dashboard at https://rafter.so/dashboard\n"
        f"Last response from the server: {last_error}"
    )


def rate_limited_message(
    scan_id: str,
    last_error: str,
    attempts: int = MAX_TRANSIENT_POLL_FAILURES,
) -> str:
    """The give-up message when polling was throttled, not blocked on a bad read.

    Telling a customer their report could not be read, when what actually
    happened is that we were rate limited, points them at the wrong thing — and
    at a ``rafter get`` that will be throttled too.
    """
    return (
        f"Rafter was rate limited by the API while polling scan {scan_id} "
        f"({attempts} attempts).\n"
        f"The scan itself may still be running \u2014 retry with: rafter get {scan_id}\n"
        "or open the scan in your dashboard at https://rafter.so/dashboard\n"
        f"Last response from the server: {last_error}"
    )


class _FailureBudget:
    """A failure budget shared across every poll in one interactive call.

    Counting per-request would let a backend that alternates 200/500 forever
    reset the counter on each success and never exhaust it — the CLI has no
    wall-clock deadline, so that loop would never end.
    """

    def __init__(self) -> None:
        self.consecutive = 0
        self.total = 0
        self.last = ""
        #: False once any failure carried no HTTP response at all.
        self.last_reached_server = True
        #: True when the failure we gave up on was a throttled 429, not a bad read.
        self.last_rate_limited = False

    def record(
        self, detail: str, reached_server: bool = True, rate_limited: bool = False
    ) -> int:
        self.consecutive += 1
        self.total += 1
        self.last = detail
        self.last_reached_server = reached_server
        self.last_rate_limited = rate_limited
        return self.consecutive

    def reset(self) -> None:
        """A success clears the consecutive run, but never refunds the total."""
        self.consecutive = 0

    @property
    def exhausted(self) -> bool:
        return (
            self.consecutive >= MAX_TRANSIENT_POLL_FAILURES
            or self.total >= MAX_TOTAL_TRANSIENT_POLL_FAILURES
        )


def _poll_until_readable(
    scan_id: str,
    headers: dict,
    fmt: str,
    quiet: bool,
    budget: "_FailureBudget",
    scan_exists: bool,
):
    """One poll, retrying transient failures with exponential backoff.

    Returns the successful response. Raises ``PollGaveUpError`` once the retry
    budget is spent and ``PollFatalError`` for anything retrying cannot fix.
    """
    while True:
        try:
            resp = api_get(
                api_url("static/scan"),
                headers=headers,
                params={"scan_id": scan_id, "format": fmt},
                timeout=API_TIMEOUT_SHORT,
            )
            # Any 2xx is a success, matching the Node runtime's axios default.
            if 200 <= resp.status_code < 300:
                budget.reset()
                return resp
            # Non-None only for a 429 that carried a usable Retry-After — the
            # sole reason such a 429 gets past the classifier below.
            retry_after = (
                retry_after_seconds(resp) if resp.status_code == 429 else None
            )
            if not _is_transient_poll_status(
                resp.status_code, scan_exists, retry_after
            ):
                raise PollFatalError(
                    _describe_http_error(resp.status_code, resp.text),
                    status_code=resp.status_code,
                )
            detail = _describe_http_error(resp.status_code, resp.text)
            reached_server = True
        except requests.RequestException as e:
            # Transport error (DNS, reset, timeout) — as retryable as a 5xx.
            detail = _truncate(str(e))
            reached_server = False
            retry_after = None

        attempt = budget.record(detail, reached_server, retry_after is not None)
        if budget.exhausted:
            raise PollGaveUpError(
                rate_limited_message(scan_id, budget.last, attempts=budget.total)
                if budget.last_rate_limited
                else unreadable_report_message(
                    scan_id,
                    budget.last,
                    attempts=budget.total,
                    reached_server=budget.last_reached_server,
                )
            )

        # The server named the delay; obey it instead of our own schedule. It
        # still spends a failure from the budget, so an endlessly-throttling
        # API cannot keep the loop alive.
        wait = backoff_seconds(attempt) if retry_after is None else retry_after
        if not quiet:
            what = (
                f"Rate limited by the API ({budget.last})"
                if retry_after is not None
                else f"Report not readable yet ({budget.last})"
            )
            print(
                f"{what}; retrying in {wait}s "
                f"({attempt}/{MAX_TRANSIENT_POLL_FAILURES})",
                file=sys.stderr,
            )
        time.sleep(wait)


def fetch_scan_with_retry(scan_id: str, headers: dict, fmt: str, quiet: bool):
    """A single scan fetch with the same retry budget the poll loop uses.

    ``rafter get <id>`` is what the give-up message tells customers to run, so
    it must not be defeated by exactly the transient failure that produced the
    message. A 404 here is still fatal — that is a wrong id, not lag.
    """
    return _poll_until_readable(
        scan_id, headers, fmt, quiet, _FailureBudget(), scan_exists=False
    )


def _print_error(message: str) -> None:
    """Print a formatted error to stderr.

    Human mode renders Rich markup, so server-supplied text is escaped to show
    literally (an unescaped ``[/]`` would even raise). Agent mode prints plain
    text, where escaping would leave stray backslashes.
    """
    print_stderr(output_fmt.error(message if is_agent_mode() else escape(message)))


def _handle_scan_status_interactive(
    scan_id: str, headers: dict, fmt: str, quiet: bool, commit_opts: "dict | None" = None
) -> int:
    budget = _FailureBudget()

    # First poll. A 404 here really does mean "no such scan" — do not retry it.
    # Transient 5xx IS retried, so that the `rafter get <id>` this command
    # recommends on failure is not itself defeated by one bad read.
    try:
        poll = _poll_until_readable(
            scan_id, headers, fmt, quiet, budget, scan_exists=False
        )
    except PollFatalError as e:
        if e.status_code == 404:
            _print_error(f"Scan '{scan_id}' not found")
            raise typer.Exit(code=EXIT_SCAN_NOT_FOUND)
        _print_error(str(e))
        raise typer.Exit(code=EXIT_GENERAL_ERROR)
    except PollGaveUpError as e:
        _print_error(str(e))
        raise typer.Exit(code=EXIT_GENERAL_ERROR)

    data = poll.json()
    status = data.get("status")

    if status in IN_PROGRESS:
        if not quiet:
            print(
                "Waiting for scan to complete... (this could take several minutes)",
                file=sys.stderr,
            )
        while status in IN_PROGRESS:
            time.sleep(10)
            try:
                poll = _poll_until_readable(
                    scan_id, headers, fmt, quiet, budget, scan_exists=True
                )
            except (PollGaveUpError, PollFatalError) as e:
                _print_error(str(e))
                raise typer.Exit(code=EXIT_GENERAL_ERROR)
            data = poll.json()
            status = data.get("status")
            if status == "completed":
                if not quiet:
                    print("Scan completed!", file=sys.stderr)
                if commit_opts is not None:
                    _finish_commit_scan(data, fmt, quiet, commit_opts)
                _warn_if_partial(data)
                return write_payload(data, fmt, quiet)
            elif status == "failed":
                if commit_opts is not None:
                    _finish_commit_scan(data, fmt, quiet, commit_opts)
                _report_failed_scan(data, fmt)
        if not quiet:
            print(f"Scan status: {status}", file=sys.stderr)
    elif status == "completed":
        if not quiet:
            print("Scan completed!", file=sys.stderr)
        if commit_opts is not None:
            _finish_commit_scan(data, fmt, quiet, commit_opts)
        _warn_if_partial(data)
        return write_payload(data, fmt, quiet)
    elif status == "failed":
        if commit_opts is not None:
            _finish_commit_scan(data, fmt, quiet, commit_opts)
        _report_failed_scan(data, fmt)
    else:
        if not quiet:
            print(f"Scan status: {status}", file=sys.stderr)

    _warn_if_partial(data)
    return write_payload(data, fmt, quiet)


def _warn_if_partial(data: dict) -> None:
    """A completed scan the API marks partial (some scanners did not finish) is
    not a clean result. Say so on stderr, even with --quiet."""
    if data.get("partial") is not True and data.get("warning_code") != "SCAN_PARTIAL":
        return
    code = data["warning_code"] if isinstance(data.get("warning_code"), str) else "SCAN_PARTIAL"
    missing = data.get("missing_scanners")
    tail = f" Scanners that did not finish: {', '.join(map(str, missing))}." if isinstance(missing, list) and missing else ""
    print(
        f"Warning: Scan completed with gaps ({code}): some scanners did not finish, "
        f"so findings may be missing.{tail} Do not treat this result as clean.",
        file=sys.stderr,
    )


def _print_failure(data: dict) -> None:
    code = f" ({data['error_code']})" if isinstance(data.get("error_code"), str) else ""
    reason = f": {data['error']}" if isinstance(data.get("error"), str) and data["error"] else ""
    print(f"Scan failed{code}{reason}", file=sys.stderr)
    if data.get("retryable") is True:
        print("This failure is retryable: start a new scan with `rafter run`.", file=sys.stderr)


def _finish_commit_scan(data: dict, fmt: str, quiet: bool, opts: dict) -> None:
    """A finished PR/commit/range scan. A failure with no per-commit results is
    an ordinary failed scan (returns, for the caller to report); otherwise
    whatever arrived is shown and this exits: 1 when the change introduced
    findings at or above --fail-on, EXIT_INCOMPLETE when some commit was not
    scanned completely unless --allow-partial, else 0."""
    if data.get("status") == "failed" and not isinstance(data.get("units"), list):
        return
    if data.get("status") == "failed":
        _print_failure(data)
    else:
        _warn_if_partial(data)
    if fmt == "md" and not data.get("markdown"):
        sys.stdout.write(render_commit_scan_md(data))
    else:
        write_payload(data, fmt, quiet)
    failing, incomplete = commit_scan_verdict(data, opts["fail_on"])
    if failing:
        print(f"{failing} introduced finding(s) at or above --fail-on {opts['fail_on']}.", file=sys.stderr)
        raise typer.Exit(code=EXIT_GENERAL_ERROR)
    if incomplete and not opts["allow_partial"]:
        print(
            "Warning: Not every commit was scanned completely, so this is not a clean result (exit 6). "
            "Pass --allow-partial to accept it.",
            file=sys.stderr,
        )
        raise typer.Exit(code=EXIT_INCOMPLETE)
    raise typer.Exit(code=EXIT_SUCCESS)


def _report_failed_scan(data: dict, fmt: str) -> None:
    """A failed scan: say why on stderr, as the API explains it, and in JSON
    mode hand the payload to stdout so an agent can read error_code/retryable."""
    _print_failure(data)
    if fmt == "json":
        write_payload(data, fmt)
    raise typer.Exit(code=EXIT_GENERAL_ERROR)


def _do_remote_scan(
    repo: "str | None",
    branch: "str | None",
    api_key: "str | None",
    fmt: str,
    skip_interactive: bool,
    quiet: bool,
    mode: str = "fast",
    github_token: "str | None" = None,
    provider: "str | None" = None,
    repo_url: "str | None" = None,
    yes: bool = False,
    pr: "str | None" = None,
    commit: "str | None" = None,
    commits: "str | None" = None,
    range_: "str | None" = None,
    fail_on: str = "error",
    allow_partial: bool = False,
) -> None:
    """Shared implementation for remote backend scan — used by both `rafter run` and `rafter scan`."""
    import os as _os

    # sable-9ddf — gate paid Plus scans before doing any work (key resolution,
    # repo detection, or the billable API call).
    _confirm_plus_scan(mode, yes)

    key = resolve_key(api_key)
    gh_token = github_token or _os.environ.get("RAFTER_GITHUB_TOKEN")

    # sable-aytn — a PR, commit, commit list or range instead of a branch.
    commit_scan = has_commit_target(pr, commit, commits, range_)
    target: dict = {}
    if commit_scan:
        if fail_on not in _FAIL_ON:
            print(f'--fail-on takes error, warning, note or never, not "{fail_on}".', file=sys.stderr)
            raise typer.Exit(code=EXIT_SCAN_NOT_FOUND)
        try:
            target, target_repo = resolve_commit_target(pr, commit, commits, range_)
        except TargetError as e:
            print(str(e), file=sys.stderr)
            raise typer.Exit(code=EXIT_SCAN_NOT_FOUND)
        repo = target_repo or repo

    try:
        repo_slug, branch_name, detected_provider, detected_repo_url = detect_repo(repo, branch, branch_optional=commit_scan)
    except RuntimeError as e:
        _print_error(str(e))
        raise typer.Exit(code=EXIT_GENERAL_ERROR)

    if not (repo and branch) and not quiet:
        at = f" @ {branch_name}" if branch_name else ""
        print(f"Repo auto-detected: {repo_slug}{at} (note: scanning remote)", file=sys.stderr)

    # The backend clones the remote, so an auto-detected branch that was never
    # pushed can only fail there. Say so now instead of queueing that scan.
    # A repo_url is inferred only when the slug came from the origin remote.
    if detected_repo_url and not branch and not branch_from_env() and not commit_scan:
        remote_sha = remote_branch_sha(branch_name)
        if remote_sha is None:
            _print_error(
                f'Branch "{branch_name}" does not exist on the remote (origin). Rafter scans '
                "the remote repository: push the branch first, or pass --branch to scan one that exists."
            )
            raise typer.Exit(code=EXIT_GENERAL_ERROR)
        if remote_sha and not quiet:
            try:
                head = _run(["git", "rev-parse", "HEAD"])
            except Exception:
                head = None
            if head and head != remote_sha:
                print(
                    f"Note: local HEAD differs from origin/{branch_name}; "
                    f"the scan covers the pushed commit {remote_sha[:7]}.",
                    file=sys.stderr,
                )

    # Explicit flags override inferred values.
    resolved_provider = provider or detected_provider
    resolved_repo_url = repo_url or detected_repo_url

    headers = {"x-api-key": key, "Content-Type": "application/json"}

    if commit_scan and resolved_provider and resolved_provider != "github":
        print(f"--pr/--commit/--commits/--range work with GitHub repositories only, not {resolved_provider}.", file=sys.stderr)
        raise typer.Exit(code=EXIT_SCAN_NOT_FOUND)

    body: dict = {"repository_name": repo_slug, "scan_mode": mode, **target}
    if branch_name:
        body["branch_name"] = branch_name
    if gh_token:
        body["github_token"] = gh_token

    # Additive, backward-compatible: only send provider + repo_url for non-github
    # remotes. For github (or an unknown host that defaulted to github), omit both
    # so the request body is byte-identical to the legacy github-only behavior.
    if resolved_provider and resolved_provider != "github" and resolved_repo_url:
        body["provider"] = resolved_provider
        body["repo_url"] = resolved_repo_url

    resp = api_post(
        api_url("static/scan"),
        headers=headers,
        json=body,
        timeout=API_TIMEOUT,
    )

    try:
        rejected = resp.json() if resp.status_code != 200 else None
    except ValueError:
        rejected = None
    if isinstance(rejected, dict) and rejected.get("error_code") in _TARGET_ERROR_CODES:
        msg = rejected.get("error") if isinstance(rejected.get("error"), str) else rejected.get("message", rejected["error_code"])
        print(f"Scan refused ({rejected['error_code']}): {msg}", file=sys.stderr)
        if rejected["error_code"] == "GITHUB_TOKEN_REQUIRED":
            print("Pass --github-token (or set RAFTER_GITHUB_TOKEN) with read access to the repository.", file=sys.stderr)
        raise typer.Exit(code=EXIT_SCAN_NOT_FOUND)

    forbidden_code = handle_403(resp)
    if forbidden_code >= 0:
        raise typer.Exit(code=forbidden_code)
    elif resp.status_code == 429:
        _print_error("Quota exhausted")
        raise typer.Exit(code=EXIT_QUOTA_EXHAUSTED)
    elif resp.status_code != 200:
        _print_error(_describe_http_error(resp.status_code, resp.text))
        raise typer.Exit(code=EXIT_GENERAL_ERROR)

    scan_id = resp.json()["scan_id"]
    if not quiet:
        print(f"Scan ID: {scan_id}", file=sys.stderr)

    if skip_interactive:
        return

    if commit_scan:
        _handle_scan_status_interactive(scan_id, headers, fmt, quiet, {"fail_on": fail_on, "allow_partial": allow_partial})
    else:
        _handle_scan_status_interactive(scan_id, headers, fmt, quiet)


def register_backend_commands(app: typer.Typer) -> None:
    """Register run/get/usage on the root typer app."""

    @app.command()
    def run(
        repo: str = typer.Option(None, "--repo", "-r", help="org/repo (default: current)"),
        branch: str = typer.Option(None, "--branch", "-b", help="branch (default: current else main)"),
        api_key: str = typer.Option(None, "--api-key", "-k", envvar="RAFTER_API_KEY", help="API key"),
        fmt: str = typer.Option("md", "--format", "-f", help="json | md"),
        mode: str = typer.Option("fast", "--mode", "-m", help="scan mode: fast | plus"),
        github_token: str = typer.Option(None, "--github-token", envvar="RAFTER_GITHUB_TOKEN", help="GitHub PAT for private repos"),
        provider: str = typer.Option(None, "--provider", help="git provider: gitlab | gitea | bitbucket (default: auto-detected; github requires nothing)"),
        repo_url: str = typer.Option(None, "--repo-url", help="full https clone URL for non-github remotes (default: auto-detected)"),
        skip_interactive: bool = typer.Option(False, "--skip-interactive", help="do not wait for scan to complete"),
        yes: bool = typer.Option(False, "--yes", "-y", help="confirm a paid Plus scan without prompting (when scan.plus_requires_approval is on)"),
        pr: str = typer.Option(None, "--pr", help="scan what a GitHub pull request changes (number or URL)"),
        commit: str = typer.Option(None, "--commit", help="scan the tree at one commit"),
        commits: str = typer.Option(None, "--commits", help="scan what each listed commit changes (sha,sha,...)"),
        range_: str = typer.Option(None, "--range", help="scan what each commit in a range changes (base..head)"),
        fail_on: str = typer.Option("error", "--fail-on", help="with --pr/--commit/--commits/--range: exit 1 on introduced findings at this level or above: error | warning | note | never"),
        allow_partial: bool = typer.Option(False, "--allow-partial", help="with --pr/--commit/--commits/--range: exit 0 even if some commit was not scanned completely"),
        quiet: bool = typer.Option(False, "--quiet", help="suppress status messages"),
    ):
        """Trigger a security scan."""
        _do_remote_scan(repo, branch, api_key, fmt, skip_interactive, quiet, mode, github_token=github_token, provider=provider, repo_url=repo_url, yes=yes,
                        pr=pr, commit=commit, commits=commits, range_=range_, fail_on=fail_on, allow_partial=allow_partial)

    @app.command()
    def get(
        scan_id: str = typer.Argument(...),
        api_key: str = typer.Option(None, "--api-key", "-k", envvar="RAFTER_API_KEY", help="API key"),
        fmt: str = typer.Option("md", "--format", "-f", help="json | md"),
        interactive: bool = typer.Option(False, "--interactive", help="poll until done"),
        quiet: bool = typer.Option(False, "--quiet", help="suppress status messages"),
    ):
        """Retrieve scan results."""
        key = resolve_key(api_key)
        headers = {"x-api-key": key}

        if not interactive:
            # sable-l10k — retried, because this is the command the poll loop's
            # give-up message recommends. A remedy defeated by the same
            # transient failure it is recommended for is not a remedy.
            try:
                resp = fetch_scan_with_retry(scan_id, headers, fmt, quiet)
            except PollFatalError as e:
                if e.status_code == 404:
                    _print_error(f"Scan '{scan_id}' not found")
                    raise typer.Exit(code=EXIT_SCAN_NOT_FOUND)
                _print_error(str(e))
                raise typer.Exit(code=EXIT_GENERAL_ERROR)
            except PollGaveUpError as e:
                _print_error(str(e))
                raise typer.Exit(code=EXIT_GENERAL_ERROR)
            data = resp.json()
            if data.get("status") == "failed":
                _report_failed_scan(data, fmt)
            _warn_if_partial(data)
            return write_payload(data, fmt, quiet)

        _handle_scan_status_interactive(scan_id, headers, fmt, quiet)

    @app.command()
    def usage(
        api_key: str = typer.Option(None, "--api-key", "-k", envvar="RAFTER_API_KEY", help="API key"),
    ):
        """Check quota and usage."""
        key = resolve_key(api_key)
        headers = {"x-api-key": key}
        resp = api_get(
            api_url("static/usage"), headers=headers, timeout=API_TIMEOUT_SHORT
        )
        if resp.status_code != 200:
            _print_error(_describe_http_error(resp.status_code, resp.text))
            raise typer.Exit(code=EXIT_GENERAL_ERROR)
        print(json.dumps(resp.json(), indent=2))
