"""MCP server exposing Rafter security tools to any MCP-compatible client."""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import asdict
from datetime import datetime, timezone

import requests
import typer

from ..core.audit_logger import AuditLogger
from ..core.command_interceptor import CommandInterceptor
from ..core.config_manager import (
    ConfigManager,
    is_secret_config_key,
    mask_secret_value,
    redact_config_secrets,
)
from ..core.docs_loader import fetch_doc, list_docs, resolve_doc_selector
from ..scanners.betterleaks import BetterleaksScanner
from ..scanners.regex_scanner import RegexScanner, ScanResult
from ..scanners.union import union_scan_results
from ..utils.api import API_TIMEOUT, api_get, api_post, api_url, redirect_explanation, request_error_text
from .backend import (
    PollFatalError,
    PollGaveUpError,
    _plus_approval_gate_enabled,
    fetch_scan_with_retry,
)
from .commit_target import (
    TargetError,
    TargetOpts,
    describe_submit_failure,
    printable,
    resolve_target,
    response_body,
    target_ignored,
    whole,
)
from .sites import describe_sites_error, sites_api_url, resolve_mcp_api_key

mcp_app = typer.Typer(
    name="mcp",
    help="MCP server for cross-platform security tools",
    no_args_is_help=True,
)


# ── Tool handler functions (importable for testing) ────────────────────


def _format_scan_results(results: list[ScanResult]) -> list[dict]:
    return [
        {
            "file": r.file,
            "matches": [
                {
                    "pattern": m.pattern.name,
                    "severity": m.pattern.severity,
                    "line": m.line,
                    "redacted": m.redacted or m.match[:4] + "****",
                    # sable-j85 — engine attribution, set only for both-engine scans.
                    **({"engines": m.engines} if m.engines else {}),
                }
                for m in r.matches
            ],
        }
        for r in results
    ]


def handle_scan_secrets(path: str, engine: str = "auto") -> list[dict]:
    """Scan files or directories for hardcoded secrets."""
    return scan_secrets_with_suppressed(path, engine)[0]


def scan_secrets_with_suppressed(
    path: str, engine: str = "auto"
) -> tuple[list[dict], list[dict], list[dict]]:
    """Scan for secrets; return (results, suppressed metadata, unreadable files)."""
    def run_patterns() -> list[ScanResult]:
        scanner = RegexScanner()
        try:
            return scanner.scan_directory(path)
        except NotADirectoryError:
            return [scanner.scan_file(path)]

    def report(results: list[ScanResult]) -> tuple[list[dict], list[dict], list[dict]]:
        # Partition off files that could not be read (sable-ilbx), so an
        # unreadable file is not reported as a clean, empty entry.
        read_errors = [{"file": r.file, "error": r.read_error} for r in results if r.read_error]
        scan_results = [r for r in results if not r.read_error]
        # Honor the project's suppressions, as `rafter secrets` does, so a
        # finding triaged with suppress_finding is not reported again. Discover
        # and anchor the policy from the scan TARGET, not the MCP server's cwd
        # (sable-lu0j).
        import os

        from ..core.custom_patterns import apply_suppressions, load_suppressions, policy_ignore_to_suppressions
        scan_base = os.path.abspath(path)
        rafterignore_dir = scan_base if os.path.isdir(scan_base) else os.path.dirname(scan_base)
        scan_cfg = ConfigManager().load_with_policy(scan_base).agent.scan
        suppressions = (
            policy_ignore_to_suppressions(scan_cfg.ignore, scan_cfg.ignore_base_dir)
            + load_suppressions(rafterignore_dir)
        )
        # Drop only what was suppressed; a clean file keeps its empty entry.
        kept_results, suppressed = apply_suppressions(scan_results, suppressions)
        kept = {r.file: r for r in kept_results}
        formatted = _format_scan_results([kept.get(r.file, r) for r in scan_results if not r.matches or r.file in kept])
        return formatted, [asdict(f) for f in suppressed], read_errors

    if engine == "betterleaks":
        bl = BetterleaksScanner()
        if not bl.is_available():
            raise RuntimeError("Betterleaks not installed")
        return report(bl.scan_directory(path))

    if engine == "auto":
        # sable-j85 — run BOTH engines and union, so a betterleaks miss
        # (e.g. AWS access keys) is still caught by patterns. Degrades to
        # patterns-only when betterleaks is unavailable or errors.
        bl = BetterleaksScanner()
        if bl.is_available():
            try:
                bl_results = bl.scan_directory(path)
                return report(union_scan_results(bl_results, run_patterns()))
            # The scanner raises RuntimeError for a timeout or a failed run (#262).
            except (RuntimeError, subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as exc:
                print(f"rafter: betterleaks scan failed, falling back to patterns: {exc}", file=sys.stderr)
                # Fall through to patterns-only.
        return report(run_patterns())

    # patterns (and any unrecognized value — the tool schema enums this).
    return report(run_patterns())


def handle_evaluate_command(command: str) -> dict:
    """Evaluate whether a shell command is allowed by Rafter policy."""
    interceptor = CommandInterceptor()
    result = interceptor.evaluate(command)
    out: dict = {
        "allowed": result.allowed,
        "risk_level": result.risk_level,
        "requires_approval": result.requires_approval,
    }
    if result.reason:
        out["reason"] = result.reason
    return out


def handle_read_audit_log(
    limit: int = 20,
    event_type: str | None = None,
    since: str | None = None,
) -> list[dict]:
    """Read Rafter audit log entries."""
    logger = AuditLogger()
    since_dt = None
    if since:
        since_dt = datetime.fromisoformat(since)
        if since_dt.tzinfo is None:
            since_dt = since_dt.replace(tzinfo=timezone.utc)

    return logger.read(
        event_type=event_type,
        since=since_dt,
        limit=limit,
    )


def handle_get_config(key: str | None = None) -> dict:
    """Read Rafter configuration (credentials masked — never hand a key to MCP)."""
    manager = ConfigManager()
    if key:
        leaf = key.split(".")[-1]
        raw = manager.get(key)
        value = (
            mask_secret_value(raw)
            if is_secret_config_key(leaf) and isinstance(raw, str)
            else redact_config_secrets(raw)
        )
        return {"key": key, "value": value}
    return redact_config_secrets(asdict(manager.load()))


def handle_get_config_resource() -> str:
    """Return full config as JSON string (credentials masked)."""
    manager = ConfigManager()
    return json.dumps(redact_config_secrets(asdict(manager.load())), indent=2)


def handle_get_policy_resource() -> str:
    """Return merged policy as JSON string (credentials masked)."""
    manager = ConfigManager()
    return json.dumps(redact_config_secrets(asdict(manager.load_with_policy())), indent=2)


def handle_list_docs(tag: str | None = None) -> list[dict]:
    """List repo-specific security docs from .rafter.yml."""
    entries = list_docs()
    if tag:
        entries = [e for e in entries if tag in (e.tags or [])]
    return [
        {
            "id": e.id,
            "source": e.source,
            "source_kind": e.source_kind,
            "description": e.description or "",
            "tags": e.tags or [],
            "cache_status": e.cache_status,
        }
        for e in entries
    ]


def handle_get_doc(id_or_tag: str, refresh: bool = False) -> list[dict]:
    """Return content for docs matching id or tag."""
    matches = resolve_doc_selector(id_or_tag)
    if not matches:
        raise RuntimeError(f"No doc matched id or tag: {id_or_tag}")
    results = []
    for entry in matches:
        fetched = fetch_doc(entry, refresh=refresh)
        results.append({
            "id": entry["id"],
            "source": fetched.source,
            "source_kind": fetched.source_kind,
            "stale": fetched.stale,
            "content": fetched.content,
        })
    return results


def handle_get_docs_resource() -> str:
    """Return docs list metadata as JSON string."""
    return json.dumps(handle_list_docs(), indent=2)


def handle_suppress_finding(
    path: str,
    rules: list[str] | None = None,
    reason: str | None = None,
) -> dict:
    """Persist a false-positive suppression into the project's .rafter.yml."""
    from ..core.suppression_writer import write_suppression

    result = write_suppression([path], rules=rules, reason=reason)
    return {"ok": True, **result}


def _require_mcp_api_key() -> str:
    """Resolve the Sites API key for an MCP tool call, raising instead of exiting
    the process — a missing key should fail just this one tool call, not take
    down the whole MCP server (see resolve_mcp_api_key's docstring)."""
    key = resolve_mcp_api_key()
    if not key:
        raise RuntimeError(
            "No API key configured. Set RAFTER_API_KEY or run "
            "'rafter agent config set backend.apiKey <key>'."
        )
    return key


def handle_sites_create(url: str) -> dict:
    """Register a URL as a Rafter Site and kick off its first scan."""
    key = _require_mcp_api_key()
    resp = api_post(sites_api_url(), headers={"x-api-key": key}, json={"url": url}, timeout=API_TIMEOUT)
    if resp.status_code != 200:
        message, _ = describe_sites_error(resp)
        raise RuntimeError(message)
    return resp.json()


def handle_sites_scan(
    project_id: "str | None" = None,
    url: "str | None" = None,
    sections: "list[str] | None" = None,
) -> dict:
    """Trigger a re-scan of an existing Rafter Site, identified by projectId XOR url."""
    if project_id and url:
        raise RuntimeError("Provide exactly one of projectId or url, not both")
    if not project_id and not url:
        raise RuntimeError("Provide projectId or url")

    key = _require_mcp_api_key()
    body: dict = {"projectId": project_id} if project_id else {"url": url}
    if sections:
        body["sections"] = list(sections)

    resp = api_post(sites_api_url("/scan"), headers={"x-api-key": key}, json=body, timeout=API_TIMEOUT)
    if resp.status_code != 200:
        message, _ = describe_sites_error(resp)
        raise RuntimeError(message)
    return resp.json()


def handle_sites_list(
    limit: "int | None" = None,
    offset: "int | None" = None,
    include_archived: bool = False,
) -> dict:
    """List Rafter Sites registered for monitoring, paginated."""
    key = _require_mcp_api_key()
    params: dict = {}
    if limit is not None:
        params["limit"] = str(limit)
    if offset is not None:
        params["offset"] = str(offset)
    if include_archived:
        params["include_archived"] = "true"

    resp = api_get(sites_api_url(), headers={"x-api-key": key}, params=params, timeout=API_TIMEOUT)
    if resp.status_code != 200:
        message, _ = describe_sites_error(resp)
        raise RuntimeError(message)
    return resp.json()


def handle_sites_get(id: str) -> dict:
    """Get a Rafter Site's status, latest scan run, and findings summary."""
    from urllib.parse import quote

    key = _require_mcp_api_key()
    resp = api_get(sites_api_url(f"/{quote(id, safe='')}"), headers={"x-api-key": key}, timeout=API_TIMEOUT)
    if resp.status_code != 200:
        message, _ = describe_sites_error(resp)
        raise RuntimeError(message)
    return resp.json()


def _remote_scan_body(
    repository: str,
    mode: "str | None",
    branch: "str | None",
    pull_request: "int | None",
    base: "str | None",
    head: "str | None",
    commits: "list[str] | None",
    range_: "str | None",
) -> dict:
    """The scan request for the remote_scan arguments, checked as `rafter run`
    checks its flags. None means not given."""
    import os

    mode = "fast" if mode is None else mode
    if not isinstance(repository, str) or not repository.strip():
        raise TargetError('repository must be "owner/repo".')
    if mode not in ("fast", "plus"):
        raise TargetError("mode must be fast or plus.")
    for name, value in (("branch", branch), ("base", base), ("head", head), ("range", range_)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise TargetError(f"{name} must be a non-empty string.")
    if pull_request is not None and whole(pull_request) is None:
        raise TargetError("pull_request must be a number.")
    if commits is not None and not (isinstance(commits, list) and commits and all(isinstance(c, str) for c in commits)):
        raise TargetError("commits must be a non-empty list of commits.")
    given = [
        name
        for name, value in (
            ("branch", branch),
            ("pull_request", pull_request),
            ("base+head", base if base is not None else head),
            ("commits", commits),
            ("range", range_),
        )
        if value is not None
    ]
    if len(given) != 1:
        raise TargetError(
            f"Pass exactly one of branch, pull_request, base+head, commits or range (got {', '.join(given) or 'none'})."
        )
    if given[0] == "base+head" and (base is None or head is None):
        raise TargetError("Pass both base and head.")

    if branch is not None:
        target: dict = {"branch_name": branch}
    else:
        pr = None if pull_request is None else str(whole(pull_request))
        repository, target = resolve_target(
            TargetOpts(repo=repository, quiet=True, pr=pr, base=base, head=head, commit=commits, range=range_)
        )
    if mode == "plus" and _plus_approval_gate_enabled():
        raise TargetError(
            "Refusing to start a paid Plus scan: approval is required (scan.plus_requires_approval is enabled), "
            "and this tool cannot ask for it. Ask the user to run `rafter run --mode plus`, or use mode fast."
        )
    body = {"repository_name": repository, "scan_mode": mode, **target}
    if os.environ.get("RAFTER_GITHUB_TOKEN"):
        body["github_token"] = os.environ["RAFTER_GITHUB_TOKEN"]
    return body


def handle_remote_scan(
    repository: str,
    mode: str = "fast",
    branch: "str | None" = None,
    pull_request: "int | None" = None,
    base: "str | None" = None,
    head: "str | None" = None,
    commits: "list[str] | None" = None,
    range: "str | None" = None,
) -> dict:
    """Start a remote scan and return the server's reply without waiting."""
    key = _require_mcp_api_key()
    body = _remote_scan_body(repository, mode, branch, pull_request, base, head, commits, range)
    try:
        resp = api_post(api_url("static/scan"), headers={"x-api-key": key}, json=body, timeout=API_TIMEOUT)
    except requests.RequestException as e:
        raise RuntimeError(f"Could not reach the Rafter API: {printable(request_error_text(e))}")
    data = response_body(resp)
    if 300 <= resp.status_code < 400:
        raise RuntimeError(redirect_explanation(resp))
    if not 200 <= resp.status_code < 300:
        raise RuntimeError(describe_submit_failure(resp.status_code, data, branch is None)[0])
    if not isinstance(data, dict):
        raise RuntimeError("The server's answer is not JSON.")
    ignored = target_ignored(data) if branch is None else None
    if ignored:
        raise RuntimeError(ignored)
    return data


def handle_remote_scan_get(scan_id: str) -> dict:
    """Read a remote scan's status and findings."""
    if not isinstance(scan_id, str) or not scan_id.strip():
        raise RuntimeError("scan_id must be a non-empty string.")
    key = _require_mcp_api_key()
    try:
        return fetch_scan_with_retry(scan_id, {"x-api-key": key}, "json", True).json()
    except PollFatalError as e:
        raise RuntimeError(f"Scan '{scan_id}' not found" if e.status_code == 404 else printable(str(e)))
    except PollGaveUpError as e:
        raise RuntimeError(printable(str(e)))


# ── MCP server factory ────────────────────────────────────────────────


def create_mcp_server():
    """Build and return the FastMCP server instance."""
    from typing import Annotated

    from mcp.server.fastmcp import FastMCP
    from pydantic import PlainValidator, WithJsonSchema

    def raw(schema: dict):
        """An argument passed on as the client sent it. FastMCP would turn "5" into
        5, true into 1 and a branch named "null" into None, and Node does not."""
        return Annotated[str, PlainValidator(lambda value: value), WithJsonSchema(schema)]

    string = raw({"type": "string"})

    mcp = FastMCP("rafter")

    @mcp.tool()
    def scan_secrets(path: str, engine: str = "auto") -> list[str]:
        """Scan files or directories for hardcoded secrets and credentials.

        Findings hidden by the project's .rafter.yml ignore rules or
        .rafterignore are dropped from the results; when any were, a second
        content block lists them as {suppressed_count, _suppressed: [{file,
        line, column, rule, severity, reason, source}]} (no secret text), so a
        blanket ignore rule cannot silently empty a scan.

        Args:
            path: File or directory path to scan.
            engine: Scan engine — auto (default), betterleaks, or patterns.
        """
        results, suppressed, unreadable = scan_secrets_with_suppressed(path, engine)
        out = [json.dumps(results)]
        # Say what was dropped (metadata only, no secret text), as
        # `rafter secrets --json` does under `_suppressed`.
        if suppressed:
            out.append(json.dumps({"suppressed_count": len(suppressed), "_suppressed": suppressed}))
        # Say what could not be read (metadata only, no secret text), so a
        # caller can tell an empty result from an incomplete scan (sable-ilbx).
        if unreadable:
            out.append(json.dumps({"unreadable_count": len(unreadable), "unreadable": unreadable}))
        return out

    @mcp.tool()
    def evaluate_command(command: str) -> str:
        """Evaluate whether a shell command is allowed by Rafter security policy.

        Args:
            command: Shell command to evaluate.
        """
        return json.dumps(handle_evaluate_command(command))

    @mcp.tool()
    def read_audit_log(
        limit: int = 20,
        event_type: str | None = None,
        since: str | None = None,
    ) -> str:
        """Read Rafter audit log entries with optional filtering.

        Args:
            limit: Maximum entries to return (default 20).
            event_type: Filter by event type (e.g. command_intercepted, secret_detected).
            since: ISO 8601 timestamp — only return entries after this time.
        """
        return json.dumps(handle_read_audit_log(limit, event_type, since))

    @mcp.tool()
    def get_config(key: str | None = None) -> str:
        """Read Rafter configuration (full config or a specific key).

        Args:
            key: Dot-path config key (e.g. agent.command_policy). Omit for full config.
        """
        return json.dumps(handle_get_config(key))

    @mcp.tool()
    def list_docs(tag: str | None = None) -> str:
        """List repo-specific security docs declared in .rafter.yml.

        Call this early in any security-relevant task to discover project-specific
        rules, threat models, or compliance policies the user expects agents to follow.

        Args:
            tag: Filter to docs whose tags include this value.
        """
        return json.dumps(handle_list_docs(tag))

    @mcp.tool()
    def get_doc(id_or_tag: str, refresh: bool = False) -> str:
        """Return the content of a repo-specific security doc by id or tag.

        Args:
            id_or_tag: Doc id or tag selector.
            refresh: Force re-fetch for URL-backed docs (bypass cache).
        """
        return json.dumps(handle_get_doc(id_or_tag, refresh))

    @mcp.tool()
    def suppress_finding(
        path: str,
        rules: list[str] | None = None,
        reason: str | None = None,
    ) -> str:
        """Triage a false positive by persisting a suppression rule into .rafter.yml.

        Use when a scan_secrets finding (or a remote scan finding) is a confirmed
        false positive — e.g. a test fixture or sample credential. scan_secrets
        stops reporting suppressed findings; `rafter secrets --json` lists them
        under '_suppressed', so the decision is reviewable and version-controlled.
        Always include a reason.

        Args:
            path: File path or glob to suppress findings in (e.g. 'test/fixtures/**').
            rules: Specific rules to suppress, matched case-insensitively against a
                finding's rule name OR rule id — e.g. 'AWS Access Key' (local pattern
                name) or 'R-6D5E2' (the hashed id the hosted report shows; the native
                rule id works too). Omit to suppress all rules for the path. Honored by
                both local scans and remote `rafter run`. With a reason, the hosted
                scanner will hide even a must-fix or secret-scanner finding and lists
                it prominently in suppressed.json under `protected_suppressions`.
            reason: Why this is a false positive — persisted with the rule. Required
                for the hosted scanner to hide a must-fix or secret-scanner finding
                (a rule without one is held at the floor for those), so always give one.
        """
        return json.dumps(handle_suppress_finding(path, rules, reason))

    @mcp.tool()
    def sites_create(url: str) -> str:
        """Register a URL as a Rafter Site for live-application security monitoring
        (exposed backends, DNS misconfig, SEO, accessibility) and kick off its
        first scan. Use when asked to start monitoring a domain/site.

        Args:
            url: URL of the site to monitor.
        """
        return json.dumps(handle_sites_create(url))

    @mcp.tool()
    def sites_scan(
        projectId: str | None = None,
        url: str | None = None,
        sections: list[str] | None = None,
    ) -> str:
        """Trigger a re-scan of an existing Rafter Site. Identify the site by
        projectId OR url (exactly one required). Use when asked to re-scan or
        refresh a site's findings.

        Args:
            projectId: The site's project id (use this or url, not both).
            url: The site's URL (use this or projectId, not both).
            sections: Subset of scan sections to run (flight, security, dns). Omit to run all.
        """
        return json.dumps(handle_sites_scan(projectId, url, sections))

    @mcp.tool()
    def sites_list(
        limit: int | None = None,
        offset: int | None = None,
        include_archived: bool = False,
    ) -> str:
        """List Rafter Sites registered for monitoring, paginated. Use when asked
        'what sites are being monitored?' or to browse before calling sites_get.

        Args:
            limit: Results per page, 1-100 (default: 25).
            offset: Pagination offset (default: 0).
            include_archived: Include archived sites (default: false).
        """
        return json.dumps(handle_sites_list(limit, offset, include_archived))

    @mcp.tool()
    def sites_get(id: str) -> str:
        """Get a Rafter Site's status, latest scan run, and findings summary by
        its project id. Use after sites_list or sites_create to check a
        specific site's results.

        Args:
            id: The site's project id.
        """
        return json.dumps(handle_sites_get(id))

    def remote_scan(
        repository, mode="fast", branch=None, pull_request=None, base=None, head=None, commits=None, range=None
    ):
        """Start a remote Rafter code analysis scan (SAST, SCA and secrets) of a
        repository and return at once with its scan_id; read the result with
        remote_scan_get. Pass exactly one of branch (the whole branch),
        pull_request, base+head, commits or range (only what that change
        introduces and resolves, GitHub only). Uses the account's scan quota.
        Mode plus is paid, and is refused when the user requires approval for it.

        Args:
            repository: Repository to scan, as owner/repo.
            mode: Scan mode: fast (default) or plus.
            branch: Scan this whole branch.
            pull_request: Scan what this pull request changes.
            base: With head: the branch or full commit SHA to compare with.
            head: With base: the branch or full commit SHA whose changes to scan.
            commits: Scan what each of these commits changes (full SHAs).
            range: Scan what each commit in <base>..<head> changes.
        """
        return json.dumps(handle_remote_scan(repository, mode, branch, pull_request, base, head, commits, range))

    remote_scan.__annotations__ = {
        "repository": string,
        "mode": raw({"type": "string", "enum": ["fast", "plus"]}),
        "branch": string,
        "pull_request": raw({"type": "integer"}),
        "base": string,
        "head": string,
        "commits": raw({"type": "array", "items": {"type": "string"}}),
        "range": string,
        "return": str,
    }
    mcp.tool()(remote_scan)

    def remote_scan_get(scan_id):
        """Get the status and findings of a remote scan by scan_id. While status
        is queued, pending or processing, wait and call it again. For a pull
        request or commit scan, introduced[] is what the change adds; a result
        that is failed, or has partial true, is not a clean result.

        Args:
            scan_id: The scan_id remote_scan returned.
        """
        return json.dumps(handle_remote_scan_get(scan_id))

    remote_scan_get.__annotations__ = {"scan_id": string, "return": str}
    mcp.tool()(remote_scan_get)

    @mcp.resource("rafter://config")
    def config_resource() -> str:
        """Current Rafter configuration."""
        return handle_get_config_resource()

    @mcp.resource("rafter://policy")
    def policy_resource() -> str:
        """Active security policy (merged .rafter.yml + config)."""
        return handle_get_policy_resource()

    @mcp.resource("rafter://docs")
    def docs_resource() -> str:
        """Repo-specific security docs declared in .rafter.yml (metadata only)."""
        return handle_get_docs_resource()

    return mcp


# ── Typer command ──────────────────────────────────────────────────────


@mcp_app.command("serve")
def serve(
    transport: str = typer.Option("stdio", help="Transport type (currently only stdio)"),
) -> None:
    """Start MCP server over stdio transport."""
    mcp = create_mcp_server()
    mcp.run(transport=transport)
