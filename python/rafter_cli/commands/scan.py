"""Top-level rafter scan command group.

Default (no subcommand): remote scan (same as `rafter run`)
rafter scan remote:       explicit alias for remote scan
rafter scan local [path]: hidden back-compat alias for `rafter secrets`
                          (was `rafter agent scan` before 0.7.4).
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from typing import List, Optional

import typer

from ..utils.formatter import fmt
from rich import print as rprint

from ..core.usage_counters import count_scan

scan_app = typer.Typer(
    name="scan",
    help="Trigger a remote security scan (requires RAFTER_API_KEY).",
    invoke_without_command=True,
    no_args_is_help=False,
)

local_app = typer.Typer(
    name="local",
    help="(deprecated alias for 'rafter secrets')",
    context_settings={"allow_interspersed_args": True},
    hidden=True,
)
scan_app.add_typer(local_app)

remote_app = typer.Typer(
    name="remote",
    help="Trigger a remote backend security scan (explicit alias for 'rafter run')",
)
scan_app.add_typer(remote_app)


# ── default: remote scan ─────────────────────────────────────

@scan_app.callback()
def scan_default(
    ctx: typer.Context,
    repo: Optional[str] = typer.Option(None, "--repo", "-r", help="org/repo (default: current)"),
    branch: Optional[str] = typer.Option(None, "--branch", "-b", help="branch (default: current else main)"),
    api_key: Optional[str] = typer.Option(None, "--api-key", "-k", envvar="RAFTER_API_KEY", help="API key"),
    fmt_: str = typer.Option("md", "--format", "-f", help="json | md"),
    mode: str = typer.Option("fast", "--mode", "-m", help="scan mode: fast | plus"),
    github_token: Optional[str] = typer.Option(None, "--github-token", envvar="RAFTER_GITHUB_TOKEN", help="GitHub PAT for private repos"),
    provider: Optional[str] = typer.Option(None, "--provider", help="git provider: gitlab | gitea | bitbucket (default: auto-detected; github requires nothing)"),
    repo_url: Optional[str] = typer.Option(None, "--repo-url", help="full https clone URL for non-github remotes (default: auto-detected)"),
    skip_interactive: bool = typer.Option(False, "--skip-interactive", help="do not wait for scan to complete"),
    yes: bool = typer.Option(False, "--yes", "-y", help="confirm a paid Plus scan without prompting (when scan.plus_requires_approval is on)"),
    pr: Optional[str] = typer.Option(None, "--pr", help="scan what a GitHub pull request changes (number or URL)"),
    commit: Optional[str] = typer.Option(None, "--commit", help="scan the tree at one commit"),
    commits: Optional[str] = typer.Option(None, "--commits", help="scan what each listed commit changes (sha,sha,...)"),
    range_: Optional[str] = typer.Option(None, "--range", help="scan what each commit in a range changes (base..head)"),
    fail_on: str = typer.Option("error", "--fail-on", help="with --pr/--commit/--commits/--range: exit 1 on introduced findings at this level or above: error | warning | note | never"),
    allow_partial: bool = typer.Option(False, "--allow-partial", help="with --pr/--commit/--commits/--range: exit 0 even if some commit was not scanned completely"),
    quiet: bool = typer.Option(False, "--quiet", help="suppress status messages"),
):
    """Scan for security issues. Defaults to remote scan."""
    if ctx.invoked_subcommand is None:
        # No subcommand — run remote scan
        _run_remote_scan(repo, branch, api_key, fmt_, skip_interactive, quiet, mode, github_token, provider, repo_url, yes, pr=pr, commit=commit, commits=commits, range_=range_, fail_on=fail_on, allow_partial=allow_partial)


# ── rafter scan remote ────────────────────────────────────────────────

@remote_app.callback(invoke_without_command=True)
def scan_remote(
    repo: Optional[str] = typer.Option(None, "--repo", "-r", help="org/repo (default: current)"),
    branch: Optional[str] = typer.Option(None, "--branch", "-b", help="branch (default: current else main)"),
    api_key: Optional[str] = typer.Option(None, "--api-key", "-k", envvar="RAFTER_API_KEY", help="API key"),
    fmt_: str = typer.Option("md", "--format", "-f", help="json | md"),
    mode: str = typer.Option("fast", "--mode", "-m", help="scan mode: fast | plus"),
    github_token: Optional[str] = typer.Option(None, "--github-token", envvar="RAFTER_GITHUB_TOKEN", help="GitHub PAT for private repos"),
    provider: Optional[str] = typer.Option(None, "--provider", help="git provider: gitlab | gitea | bitbucket (default: auto-detected; github requires nothing)"),
    repo_url: Optional[str] = typer.Option(None, "--repo-url", help="full https clone URL for non-github remotes (default: auto-detected)"),
    skip_interactive: bool = typer.Option(False, "--skip-interactive", help="do not wait for scan to complete"),
    yes: bool = typer.Option(False, "--yes", "-y", help="confirm a paid Plus scan without prompting (when scan.plus_requires_approval is on)"),
    pr: Optional[str] = typer.Option(None, "--pr", help="scan what a GitHub pull request changes (number or URL)"),
    commit: Optional[str] = typer.Option(None, "--commit", help="scan the tree at one commit"),
    commits: Optional[str] = typer.Option(None, "--commits", help="scan what each listed commit changes (sha,sha,...)"),
    range_: Optional[str] = typer.Option(None, "--range", help="scan what each commit in a range changes (base..head)"),
    fail_on: str = typer.Option("error", "--fail-on", help="with --pr/--commit/--commits/--range: exit 1 on introduced findings at this level or above: error | warning | note | never"),
    allow_partial: bool = typer.Option(False, "--allow-partial", help="with --pr/--commit/--commits/--range: exit 0 even if some commit was not scanned completely"),
    quiet: bool = typer.Option(False, "--quiet", help="suppress status messages"),
):
    """Trigger a remote backend security scan (explicit alias for 'rafter run')."""
    _run_remote_scan(repo, branch, api_key, fmt_, skip_interactive, quiet, mode, github_token, provider, repo_url, yes, pr=pr, commit=commit, commits=commits, range_=range_, fail_on=fail_on, allow_partial=allow_partial)


def _run_remote_scan(repo, branch, api_key, fmt_, skip_interactive, quiet, mode="fast", github_token=None, provider=None, repo_url=None, yes=False, **commit_target):
    """Shared handler: invoke remote scan (same logic as `rafter run`)."""
    from ..commands.backend import _do_remote_scan
    _do_remote_scan(repo, branch, api_key, fmt_, skip_interactive, quiet, mode, github_token=github_token, provider=provider, repo_url=repo_url, yes=yes, **commit_target)


# ── rafter scan local ─────────────────────────────────────────────────

@local_app.callback(invoke_without_command=True)
def scan_local(
    paths: List[str] = typer.Argument(["."], help="File(s) or directory(ies) to scan"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only output if secrets found"),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON"),
    format: str = typer.Option("text", "--format", help="Output format: text, json, sarif"),
    out: Optional[str] = typer.Option(None, "--out", help="Write the --json/--format output to this file instead of stdout (status lines still go to stderr)"),
    staged: bool = typer.Option(False, "--staged", help="Scan only git staged files"),
    diff: Optional[str] = typer.Option(None, "--diff", help="Scan files changed since a git ref"),
    range_: Optional[str] = typer.Option(None, "--range", help="Scan only files changed in a git commit range, e.g. main..HEAD"),
    engine: str = typer.Option("auto", "--engine", help="betterleaks or patterns"),
    baseline: bool = typer.Option(False, "--baseline", help="Filter findings present in the saved baseline"),
    watch: bool = typer.Option(False, "--watch", help="Watch for file changes and re-scan on change"),
    history: bool = typer.Option(False, "--history", help="Scan every commit on every ref instead of the working tree"),
    gitignore: bool = typer.Option(True, "--gitignore/--no-gitignore", help="Respect .gitignore when walking the scan target (default: on)"),
    auto_update: bool = typer.Option(True, "--auto-update/--no-auto-update", help="Auto-update a stale managed betterleaks binary; --no-auto-update falls back to the patterns engine instead (default: on)"),
):
    """(deprecated alias for 'rafter secrets')."""
    from .agent import (
        _select_engine,
        _engine_label,
        _build_engine_report,
        _scan_file,
        _scan_directory,
        _output_scan_results,
        _output_sarif,
        _watch_and_scan,
        _apply_baseline,
        _apply_exclude_paths,
        _load_baseline_entries,
        _run_git_added_line_scan,
        _reject_option_like_ref,
    )
    from ..core.config_manager import ConfigManager
    from ..core.custom_patterns import load_suppressions, policy_ignore_to_suppressions

    # Multiple paths (`rafter secrets app/a.py app/b.py infra/c.tf`): scan each
    # and merge into one report below. --diff/--range/--staged/--watch scope to
    # the repo (or a single watch root), not a file list, so they use the first
    # path only — the same thing they did before this command could take more
    # than one path at all.
    path = paths[0]

    # Discover and anchor the policy from the scan TARGET, not the process cwd
    # (sable-lu0j), so an ambient `.rafter.yml` in cwd cannot suppress real
    # secrets in a scan of a different tree. For `--staged`/`--diff` the default
    # target is "." (cwd), which is the repo the command runs in.
    scan_base = os.path.abspath(path)
    rafterignore_dir = scan_base if os.path.isdir(scan_base) else os.path.dirname(scan_base)
    manager = ConfigManager()
    cfg = manager.load_with_policy(scan_base)
    scan_cfg = cfg.agent.scan

    custom_patterns = (
        [{"name": p.name, "regex": p.regex, "severity": p.severity} for p in scan_cfg.custom_patterns]
        if scan_cfg.custom_patterns else None
    )

    # sable-o4k — stale-binary auto-update is on unless the CLI flag or the
    # scan.auto_update_betterleaks config key opts out. Either disables it.
    auto_update_enabled = auto_update and scan_cfg.auto_update_betterleaks

    # Combine policy-derived ignore rules with .rafterignore. Policy first so
    # an explicit reason wins over a bare .rafterignore line.
    suppressions = (
        policy_ignore_to_suppressions(scan_cfg.ignore, scan_cfg.ignore_base_dir)
        + load_suppressions(rafterignore_dir)
    )

    baseline_entries = _load_baseline_entries() if baseline else []

    # Resolve scan path for git-aware modes (--diff, --staged)
    resolved_scan_path = os.path.abspath(path)
    git_cwd = resolved_scan_path if os.path.isdir(resolved_scan_path) else None

    # --diff
    if diff:
        _reject_option_like_ref(diff)
        _run_git_added_line_scan(
            ["--diff-filter=ACM", diff],
            git_cwd,
            custom_patterns,
            scan_cfg,
            baseline_entries,
            suppressions,
            f"files changed since {diff}",
            f"No files changed since {diff}",
            json_output=json_output,
            quiet=quiet,
            format=format,
            engine_pref=engine,
            out=out,
        )
        return

    # --range (a commit range a..b; reuses the diff plumbing so a user can scope
    # the scan to the changed files on a huge repo)
    if range_:
        _reject_option_like_ref(range_)
        _run_git_added_line_scan(
            ["--diff-filter=ACM", range_],
            git_cwd,
            custom_patterns,
            scan_cfg,
            baseline_entries,
            suppressions,
            f"files changed in {range_}",
            f"No files changed in {range_}",
            json_output=json_output,
            quiet=quiet,
            format=format,
            engine_pref=engine,
            out=out,
        )
        return

    # --staged
    if staged:
        _run_git_added_line_scan(
            ["--cached", "--diff-filter=ACM"],
            git_cwd,
            custom_patterns,
            scan_cfg,
            baseline_entries,
            suppressions,
            "staged files",
            "No files staged for commit",
            json_output=json_output,
            quiet=quiet,
            format=format,
            not_repo_message="Error: Not in a git repository",
            engine_pref=engine,
            out=out,
        )
        return

    # Default: scan every requested path and merge into one report.
    resolved_paths = [os.path.abspath(p) for p in paths]
    for p in resolved_paths:
        if not os.path.exists(p):
            print(f"Error: Path not found: {p}", file=sys.stderr)
            raise typer.Exit(code=2)

    # --watch (first path only — see the note above)
    if watch:
        _watch_and_scan(resolved_paths[0], engine, quiet, json_output, format, custom_patterns, scan_cfg, suppressions, auto_update_enabled)
        return

    scan_start = time.monotonic()
    eng, select_reason = _select_engine(engine, quiet, auto_update_enabled)
    report = _build_engine_report(engine, eng, select_reason)

    all_results = []
    for p in resolved_paths:
        if os.path.isdir(p):
            if not quiet:
                print(f"Scanning directory: {p} ({_engine_label(eng)})", file=sys.stderr)
            all_results.extend(_scan_directory(p, eng, scan_cfg, history=history, respect_gitignore=gitignore, report=report))
        else:
            if not quiet:
                print(f"Scanning file: {p} ({_engine_label(eng)})", file=sys.stderr)
            all_results.extend(_scan_file(p, eng, custom_patterns, report=report))

    count_scan(report, time.monotonic() - scan_start)
    filtered = _apply_baseline(all_results, baseline_entries)
    _output_scan_results(filtered, json_output, quiet, format=format, suppressions=suppressions, report=report, out=out)


# ── rafter secrets — top-level alias for local secret scanning ────────

secrets_app = typer.Typer(
    name="secrets",
    help=(
        "Secrets only — scan files/directories for hardcoded secrets "
        "(regex + betterleaks). Not a code analysis. For full SAST/SCA, use 'rafter run'."
    ),
    invoke_without_command=True,
    no_args_is_help=False,
    context_settings={"allow_interspersed_args": True},
)


@secrets_app.callback(invoke_without_command=True)
def secrets(
    paths: List[str] = typer.Argument(["."], help="File(s) or directory(ies) to scan"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only output if secrets found"),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON"),
    format: str = typer.Option("text", "--format", help="Output format: text, json, sarif"),
    out: Optional[str] = typer.Option(None, "--out", help="Write the --json/--format output to this file instead of stdout (status lines still go to stderr)"),
    staged: bool = typer.Option(False, "--staged", help="Scan only git staged files"),
    diff: Optional[str] = typer.Option(None, "--diff", help="Scan files changed since a git ref"),
    range_: Optional[str] = typer.Option(None, "--range", help="Scan only files changed in a git commit range, e.g. main..HEAD"),
    engine: str = typer.Option("auto", "--engine", help="betterleaks or patterns"),
    baseline: bool = typer.Option(False, "--baseline", help="Filter findings present in the saved baseline"),
    watch: bool = typer.Option(False, "--watch", help="Watch for file changes and re-scan on change"),
    history: bool = typer.Option(False, "--history", help="Scan every commit on every ref instead of the working tree"),
    gitignore: bool = typer.Option(True, "--gitignore/--no-gitignore", help="Respect .gitignore when walking the scan target (default: on)"),
    auto_update: bool = typer.Option(True, "--auto-update/--no-auto-update", help="Auto-update a stale managed betterleaks binary; --no-auto-update falls back to the patterns engine instead (default: on)"),
):
    """Scan files/directories for hardcoded secrets."""
    return scan_local(
        paths=paths,
        quiet=quiet,
        json_output=json_output,
        format=format,
        out=out,
        staged=staged,
        diff=diff,
        range_=range_,
        engine=engine,
        baseline=baseline,
        watch=watch,
        history=history,
        gitignore=gitignore,
        auto_update=auto_update,
    )
