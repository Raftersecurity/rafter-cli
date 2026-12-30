"""Agent security commands: init, scan, audit, exec, config, install-hook, verify, audit-skill."""
from __future__ import annotations

import hashlib
import importlib.resources
import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time

import yaml
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import typer
from rich import get_console
from rich import print as rprint

from .. import __version__
from ..core.audit_logger import AuditLogger
from ..core.command_interceptor import CommandInterceptor
from ..core.usage_counters import count_scan
from ..core.config_keys import canonical_config_key, canonical_config_value, config_set_error, is_string_config_key
from ..core.config_schema import get_config_path
from ..core.config_manager import (
    ConfigFileError,
    ConfigManager,
    is_secret_config_key,
    mask_secret_value,
    redact_config_secrets,
)
from ..core.pattern_engine import PatternEngine
from ..scanners.betterleaks import BetterleaksScanner
from ..scanners.git_history_scan import git_repo_root, scan_git_history
from ..scanners.regex_scanner import RegexScanner, ScanResult
from ..scanners.secret_patterns import DEFAULT_SECRET_PATTERNS
from ..scanners.union import union_scan_results
from ..utils.config_file import load_config, read_config_text, unusable, write_json, write_yaml
from ..utils.user_file import LeftAlone, keep_copy, note, set_quiet, write_user_file
from ..utils.yaml_edit import load_yaml
from ..core.config_schema import get_config_path
from ..utils.formatter import fmt, is_agent_mode, print_stderr, print_formatted
from ..utils.skill_manager import SkillManager
from ..utils.binary_manager import BinaryManager, BETTERLEAKS_VERSION
from .skill import KNOWN_SKILL_NAMES
from .install_files import (
    FileArtifact,
    InstallOutput,
    InstallSession,
    claude_agent_artifacts,
    cleanup_legacy_openclaw,
    cleanup_retired_rules,
    cleanup_retired_skills,
    cursor_agent_artifacts,
    openclaw_skill_artifacts,
    openclaw_skill_path,
    FORCE_HINT,
    report_kept_summary,
    report_unchanged_summary,
    unchanged_line,
    rule_artifacts,
    skill_artifacts,
)

agent_app = typer.Typer(name="agent", help="Agent security features", no_args_is_help=True)

# ── config sub-app ───────────────────────────────────────────────────
config_app = typer.Typer(name="config", help="Manage agent configuration", no_args_is_help=True)


@config_app.command("show")
def config_show():
    """Show current configuration."""
    from dataclasses import asdict

    manager = ConfigManager()
    print(json.dumps(redact_config_secrets(asdict(manager.load())), indent=2))


@config_app.command("get")
def config_get(key: str = typer.Argument(..., help="Config key (e.g. agent.risk_level)")):
    """Get a configuration value."""
    manager = ConfigManager()
    value = manager.get(canonical_config_key(key))
    if value is None:
        value = manager.get(key)
    if value is None:
        print(f"Key not found: {key}", file=sys.stderr)
        raise typer.Exit(code=1)
    leaf = key.split(".")[-1]
    if isinstance(value, dict):
        print(json.dumps(redact_config_secrets(value), indent=2))
    elif is_secret_config_key(leaf) and isinstance(value, str):
        print(mask_secret_value(value))
    else:
        print(value)


@config_app.command("set")
def config_set(
    key: str = typer.Argument(..., help="Config key (e.g. agent.risk_level)"),
    value: str = typer.Argument(..., help="Value to set"),
):
    """Set a configuration value."""
    manager = ConfigManager()
    stored_key = canonical_config_key(key)
    try:
        parsed = json.loads(value)
        if not isinstance(parsed, str) and is_string_config_key(stored_key):
            parsed = value
    except (json.JSONDecodeError, ValueError):
        parsed = value
    parsed = canonical_config_value(stored_key, parsed)

    error = config_set_error(stored_key, parsed)
    if error is None:
        try:
            manager.set(stored_key, parsed)
        except ConfigFileError as exc:
            error = str(exc)
    if error is not None:
        rprint(fmt.error(error), file=sys.stderr)
        raise typer.Exit(code=2)
    manager.load()  # warns about what else in the file is not used

    leaf = key.split(".")[-1]
    echo = (
        json.dumps(mask_secret_value(parsed))
        if is_secret_config_key(leaf) and isinstance(parsed, str)
        else json.dumps(parsed)
    )
    rprint(fmt.success(f"Set {key} = {echo}"))


agent_app.add_typer(config_app)

# ── init helpers ─────────────────────────────────────────────────────


def _init_print(quiet: bool, *objects: Any) -> None:
    """Print informational/progress/success output for `agent init` unless --quiet."""
    if not quiet:
        rprint(*objects)


def _init_alert(quiet: bool, *objects: Any) -> None:
    """Print a warning or error for `agent init`.

    Never suppressed. Under --quiet it goes to stderr so stdout stays empty;
    otherwise it keeps its existing stdout destination.
    """
    for message in objects:
        print_formatted(message, file=sys.stderr if quiet else sys.stdout)


def _resolve_rafter_path() -> str:
    """Find the absolute path to the rafter binary for reliable hook invocation.

    Claude Code hooks run in a minimal shell environment that may not include
    the user's PATH additions (e.g. ~/.local/bin, ~/go/bin). Using the full
    path ensures hooks work regardless of the shell environment.
    """
    import shutil

    rafter_bin = shutil.which("rafter")
    if rafter_bin:
        return str(Path(rafter_bin).resolve())

    # Common installation locations as fallback
    home = Path.home()
    candidates = [
        home / ".local" / "bin" / "rafter",
        home / "go" / "bin" / "rafter",
        Path("/usr/local/bin/rafter"),
        Path("/opt/homebrew/bin/rafter"),
    ]
    for candidate in candidates:
        if candidate.exists() and candidate.is_file():
            return str(candidate)

    # Last resort: bare command name (may fail in restricted PATH environments)
    return "rafter"


_SAFE_HOOK_PATH = re.compile(r"^[A-Za-z0-9_@+=:,./-]+$")


def _quote_hook_path(p: str, plat: str | None = None) -> str:
    """Quote a path for the ``sh -c`` that runs a hook command.

    An unquoted path with a space (``C:\\Program Files``, ``C:\\Users\\First Last``)
    splits under sh, and sh eats its backslashes (GH #389). On Windows, forward
    slashes in double quotes parse the same in Git Bash's sh and in cmd.exe,
    where single quotes are not quotes.
    """
    if (plat or sys.platform) == "win32":
        p = p.replace("\\", "/")
        if _SAFE_HOOK_PATH.match(p):
            return p
        if not re.search(r'[$`"]', p):
            return f'"{p}"'
    if _SAFE_HOOK_PATH.match(p):
        return p
    return "'" + p.replace("'", "'\\''") + "'"


def _hook_bin() -> str:
    """The rafter executable as it goes into a hook command."""
    return _quote_hook_path(_resolve_rafter_path())


def _own_session(root: Path, quiet: bool, session: InstallSession | None) -> tuple[InstallSession, bool]:
    """The caller's session, or a fresh one the caller must save (direct calls from tests)."""
    if session is not None:
        return session, False
    return InstallSession(root=root, out=InstallOutput(quiet)), True


def _install_claude_code_hooks(root: Path, quiet: bool = False) -> None:
    """Install Rafter PreToolUse hooks into <root>/.claude/settings.json."""
    claude_dir = root / ".claude"
    settings_path = claude_dir / "settings.json"

    claude_dir.mkdir(parents=True, exist_ok=True)

    # Read existing settings or start fresh
    settings = load_config(settings_path)

    # Merge hooks — don't overwrite existing non-Rafter hooks
    if "hooks" not in settings:
        settings["hooks"] = {}
    if "PreToolUse" not in settings["hooks"]:
        settings["hooks"]["PreToolUse"] = []

    rafter_bin = _hook_bin()
    pre_command = f"{rafter_bin} hook pretool"
    post_command = f"{rafter_bin} hook posttool"

    # Also match old bare "rafter" commands for dedup cleanup
    _old_pre = "rafter hook pretool"
    _old_post = "rafter hook posttool"

    if "PostToolUse" not in settings["hooks"]:
        settings["hooks"]["PostToolUse"] = []

    # Remove any existing Rafter hooks (old or new format) to avoid duplicates
    settings["hooks"]["PreToolUse"] = [
        entry for entry in settings["hooks"]["PreToolUse"]
        if not any(
            h.get("command", "") in (pre_command, _old_pre)
            or "hook pretool" in h.get("command", "")
            for h in (entry.get("hooks") or [])
        )
    ]
    settings["hooks"]["PostToolUse"] = [
        entry for entry in settings["hooks"]["PostToolUse"]
        if not any(
            h.get("command", "") in (post_command, _old_post)
            or "hook posttool" in h.get("command", "")
            for h in (entry.get("hooks") or [])
        )
    ]
    # Strip legacy SessionStart entry from <=0.7.4 installs.
    if isinstance(settings["hooks"].get("SessionStart"), list):
        settings["hooks"]["SessionStart"] = [
            entry for entry in settings["hooks"]["SessionStart"]
            if not any(
                "rafter hook session-start" in h.get("command", "")
                for h in (entry.get("hooks") or [])
            )
        ]
        if not settings["hooks"]["SessionStart"]:
            del settings["hooks"]["SessionStart"]

    # Add Rafter hooks
    pre_hook = {"type": "command", "command": pre_command}
    post_hook = {"type": "command", "command": post_command}
    settings["hooks"]["PreToolUse"].extend([
        {"matcher": "Bash", "hooks": [pre_hook]},
        {"matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [pre_hook]},
        {"matcher": "mcp__.*", "hooks": [pre_hook]},
    ])
    # Narrow to tools that produce scannable output (shell output + file
    # writes). Firing posttool on every tool — including Read and MCP calls —
    # added latency to operations that never produce secrets to redact.
    settings["hooks"]["PostToolUse"].extend([
        {"matcher": "Bash|Write|Edit|MultiEdit", "hooks": [post_hook]},
    ])

    write_json(settings_path, settings)
    _init_print(quiet, fmt.success(f"Installed PreToolUse hooks to {settings_path}"))
    _init_print(quiet, fmt.success(f"Installed PostToolUse hooks to {settings_path}"))
    if rafter_bin != "rafter":
        _init_print(quiet, fmt.info(f"Using resolved path: {rafter_bin}"))


# ── init ─────────────────────────────────────────────────────────────


def _print_dry_run_plan(
    *,
    root: Path,
    scope: str,
    want_openclaw: bool,
    want_claude_code: bool,
    want_codex: bool,
    want_gemini: bool,
    want_cursor: bool,
    want_windsurf: bool,
    want_continue: bool,
    want_aider: bool,
    want_hermes: bool,
    want_opencode: bool,
    want_betterleaks: bool,
    want_skill_scanner: bool,
    risk_level: str,
    betterleaks_existing: Path | None = None,
    betterleaks_supported: bool = True,
    claude_code_mcp_disabled: bool = False,
    session: InstallSession | None = None,
) -> None:
    """Print every file path the install would touch — without writing anything (rf-hrtd).

    Lists are derived from the resolved want_* booleans (which already account
    for --all, --with-*, detection, and --local scope), so the printed plan
    mirrors what the install path would actually do.
    """
    home = Path.home()
    write_count = 0
    download_count = 0

    def W(p: Path, note: str = "") -> None:
        nonlocal write_count
        write_count += 1
        suffix = f"   ({note})" if note else ""
        print(f"  WRITE     {p}{suffix}")

    def D(p: Path, note: str = "") -> None:
        nonlocal download_count
        download_count += 1
        suffix = f"   ({note})" if note else ""
        print(f"  DOWNLOAD  {p}{suffix}")

    def R(p: Path, note: str = "") -> None:
        suffix = f"   ({note})" if note else ""
        print(f"  REMOVE    {p}{suffix}")

    def S(p: Path, note: str) -> None:
        print(f"  SKIP      {p}   ({note})")

    if session is None:
        session = InstallSession(root=root, dry_run=True)

    # Whole-file artifacts: the predicted outcome per file, from the same
    # policy the real run applies (install_files.py).
    def F(artifacts: list[FileArtifact]) -> None:
        for a in artifacts:
            outcome = session.apply(a)
            if outcome == "unchanged":
                continue  # summed into one line below
            if outcome == "kept":
                W(Path(f"{a.dest}.rafter-new"), f"{a.dest} kept: modified")
            elif outcome == "replaced":
                W(a.dest, f"replaced; backup at {a.dest}.bak")
            elif outcome == "reconciled":
                S(a.dest, "modified, reconciled with this version; recorded")
            else:
                W(a.dest, outcome)

    def retired(r) -> None:
        for p in r.removed:
            R(p, "retired")
        for p in r.kept:
            S(p, "retired, but modified; kept")

    def skills(d: Path, platform: str, component: str) -> None:
        F(skill_artifacts(d, platform, component))
        retired(cleanup_retired_skills(session, d))

    def rules(kind: str) -> None:
        F(rule_artifacts(kind, root))
        retired(cleanup_retired_rules(session, kind))

    rprint()
    rprint(fmt.info("DRY RUN — no files will be created or modified."))
    scope_note = f" (cwd: {root})" if scope == "project" else ""
    rprint(fmt.info(f"Scope: {scope}{scope_note}"))
    rprint()
    rprint(fmt.divider())
    print("Always:")
    W(home / ".rafter" / "config.json", f"riskLevel: {risk_level}")
    W(home / ".rafter" / "bin/", "directory")
    W(home / ".rafter" / "patterns/", "directory")

    if want_betterleaks:
        print()
        print("Betterleaks (--with-betterleaks / --all):")
        if betterleaks_existing:
            S(betterleaks_existing, "betterleaks already present; no download")
        elif not betterleaks_supported:
            S(home / ".rafter" / "bin" / "betterleaks", "no betterleaks build for this platform; pattern-based scanning")
        else:
            D(home / ".rafter" / "bin" / "betterleaks", "binary, ~12MB from GitHub releases")

    if want_skill_scanner:
        print()
        print("skill-scanner deep engine (--with-skill-scanner):")
        D(Path("skill-scanner"), "heavy PyPI package, isolated install via uv tool / pip --user")

    # Same order as the real run, which installs OpenClaw before the others.
    if want_openclaw:
        print()
        print("OpenClaw (--with-openclaw):")
        F(openclaw_skill_artifacts(home))
        legacy = cleanup_legacy_openclaw(session)
        for p in legacy.removed:
            R(p, "legacy file from rafter ≤ 0.7.7")
        for p in legacy.kept:
            S(p, "legacy file from rafter ≤ 0.7.7, but modified; kept")

    if want_claude_code:
        print()
        print("Claude Code (--with-claude-code):")
        W(root / ".claude" / "settings.json", "PreToolUse + PostToolUse hooks merged")
        skills(root / ".claude" / "skills", "claude-code", "claude-code.skills")
        F(claude_agent_artifacts(root))
        W(root / ".claude" / "CLAUDE.md", "rafter:start/end marker block")
        # .mcp.json is a project-scope file; the user-scope install never writes it.
        if scope == "project":
            if claude_code_mcp_disabled:
                S(root / ".mcp.json", "claude-code.mcp disabled")
            else:
                W(root / ".mcp.json", "project-scope MCP config")

    if want_codex:
        print()
        print("Codex CLI (--with-codex):")
        W(root / ".codex" / "hooks.json", "PreToolUse: Bash|apply_patch, PostToolUse: Bash|apply_patch")
        skills(root / ".agents" / "skills", "codex", "codex.skills")
        agents_md = root / ".codex" / "AGENTS.md" if scope == "user" else root / "AGENTS.md"
        W(agents_md, "shared with Windsurf when --with-windsurf")

    if want_gemini:
        print()
        print("Gemini CLI (--with-gemini):")
        W(root / ".gemini" / "settings.json", "MCP + BeforeTool/AfterTool hooks")
        skills(root / ".agents" / "skills", "gemini", "gemini.skills")
        gemini_md = root / ".gemini" / "GEMINI.md" if scope == "user" else root / "GEMINI.md"
        W(gemini_md)
        if scope == "user":
            print(f"  EXEC      gemini skills link {root / '.agents' / 'skills' / 'rafter'}   (per-skill, runtime registration)")

    if want_cursor:
        print()
        print("Cursor (--with-cursor):")
        W(root / ".cursor" / "hooks.json", "preToolUse + postToolUse + beforeShellExecution")
        rules("cursor")
        F(cursor_agent_artifacts(root))
        W(root / ".cursor" / "mcp.json")

    if want_windsurf:
        print()
        print("Windsurf (--with-windsurf):")
        if scope == "user":
            W(home / ".codeium" / "windsurf" / "mcp_config.json", "user-scope MCP only")
        rules("windsurf")
        W(root / "AGENTS.md", "shared with Codex; idempotent if already written")

    if want_continue:
        print()
        print("Continue.dev (--with-continue):")
        if scope == "user":
            W(home / ".continue" / "config.json", "MCP entry; preserves existing keys")
        rules("continue")

    if want_aider:
        print()
        print("Aider (--with-aider):")
        W(root / "RAFTER.md", "rafter:start/end marker block")
        W(root / ".aider.conf.yml", "appends RAFTER.md to read: list; strips legacy mcp-server-command line")

    if want_hermes:
        print()
        print("Hermes (--with-hermes):")
        W(root / ".hermes" / "config.yaml", "mcp_servers.rafter entry merged into existing YAML")

    if want_opencode:
        print()
        print("OpenCode (--with-opencode):")
        W(root / ".config" / "opencode" / "opencode.json", "mcp.rafter local/stdio entry merged into existing JSON")

    unchanged = session.count("unchanged")
    if unchanged:
        print()
        print(f"  SKIP      {unchanged_line(unchanged)}")

    rprint()
    rprint(fmt.divider())
    rprint(fmt.info(f"Plan: {write_count} write{'s' if write_count != 1 else ''}, {download_count} download{'s' if download_count != 1 else ''}."))
    rprint(fmt.info("Re-run without --dry-run to apply."))
    rprint()


def _install_skills_to(
    skills_dir: Path,
    quiet: bool = False,
    *,
    session: InstallSession | None = None,
    platform: str = "claude-code",
    component: str = "claude-code.skills",
) -> None:
    """Install every file of every shipped skill (SKILL.md and docs/) under the
    write policy in install_files.py, then retire renamed skills."""
    s, owned = _own_session(skills_dir.parent.parent, quiet, session)
    skills_dir.mkdir(parents=True, exist_ok=True)
    s.apply_all(skill_artifacts(skills_dir, platform, component, s.out))
    cleanup_retired_skills(s, skills_dir)
    if owned:
        s.save()


def _install_claude_code_skills(root: Path, quiet: bool = False, session: InstallSession | None = None) -> None:
    """Install all Rafter skills into <root>/.claude/skills/."""
    _install_skills_to(root / ".claude" / "skills", quiet=quiet, session=session)


# Sub-agents shipped by `rafter agent init --with-claude-code` land in
# <root>/.claude/agents/<name>.md and become first-class delegation targets
# (Agent(subagent_type='<name>')) — distinct from skills, which only surface in
# the activation prompt. The list lives in install_files.py.
def _install_claude_code_subagents(root: Path, quiet: bool = False, session: InstallSession | None = None) -> None:
    """Install sub-agent definitions into <root>/.claude/agents/<name>.md."""
    s, owned = _own_session(root, quiet, session)
    s.apply_all(claude_agent_artifacts(root, s.out))
    if owned:
        s.save()


def _install_global_instructions(
    claude_code: bool,
    codex: bool,
    gemini: bool,
    cursor: bool,
    root: Path,
    scope: str,
    windsurf: bool = False,
    quiet: bool = False,
) -> None:
    """Install Rafter instruction files for platforms that support them.

    Path layout:
        Claude Code — user: ~/.claude/CLAUDE.md     project: <cwd>/.claude/CLAUDE.md
        Codex CLI   — user: ~/.codex/AGENTS.md      project: <cwd>/AGENTS.md
        Gemini CLI  — user: ~/.gemini/GEMINI.md     project: <cwd>/GEMINI.md
        Cursor      — user: ~/.cursor/rules/*.mdc   project: <cwd>/.cursor/rules/*.mdc
        Windsurf    — <cwd>/AGENTS.md (read natively, workspace scope)

    AGENTS.md is the cross-platform instruction file: Codex (project scope) and
    Windsurf (any scope) both read it. When either is enabled we write it once
    at the project root; only Codex at user scope gets its own ~/.codex/AGENTS.md.
    """
    if claude_code:
        try:
            file_path = root / ".claude" / "CLAUDE.md"
            _inject_instruction_file(file_path)
            _init_print(quiet, fmt.success(f"Installed Rafter instructions to {file_path}"))
        except Exception as e:
            _init_alert(quiet, fmt.warning(f"Failed to write Claude Code instructions: {e}"))
            _note_left(e)

    if codex or windsurf:
        try:
            codex_user = scope == "user" and codex and not windsurf
            file_path = (
                root / ".codex" / "AGENTS.md" if codex_user else root / "AGENTS.md"
            )
            _inject_instruction_file(file_path)
            readers = " + ".join(
                name for name, on in [("Codex", codex), ("Windsurf", windsurf)] if on
            )
            _init_print(quiet, fmt.success(f"Installed Rafter instructions for {readers} to {file_path}"))
        except Exception as e:
            _init_alert(quiet, fmt.warning(f"Failed to write AGENTS.md: {e}"))
            _note_left(e)

    if gemini:
        try:
            file_path = root / ".gemini" / "GEMINI.md" if scope == "user" else root / "GEMINI.md"
            _inject_instruction_file(file_path)
            _init_print(quiet, fmt.success(f"Installed Rafter instructions to {file_path}"))
        except Exception as e:
            _init_alert(quiet, fmt.warning(f"Failed to write Gemini instructions: {e}"))
            _note_left(e)

    # Cursor uses per-skill rules at <root>/.cursor/rules/<skill>.mdc plus
    # the rafter sub-agent at <root>/.cursor/agents/rafter.md. Both are
    # installed in the Cursor branch of init() — see _install_cursor_rules
    # and _install_cursor_subagents (rf-svn3). The legacy consolidated
    # rafter-security.mdc was retired.
    _ = cursor  # parameter kept for call-site compatibility


def _install_codex_skills(root: Path, quiet: bool = False, session: InstallSession | None = None) -> tuple[bool, str]:
    """Install all Rafter skills to <root>/.agents/skills/ for Codex CLI."""
    try:
        _install_skills_to(root / ".agents" / "skills", quiet=quiet, session=session, platform="codex", component="codex.skills")
        return True, ""
    except Exception as e:
        return False, str(e)


def _install_gemini_skills(root: Path, quiet: bool = False, session: InstallSession | None = None) -> tuple[bool, str]:
    """Install all Rafter skills to <root>/.agents/skills/ for Gemini CLI.

    Gemini shares the same skills dir as Codex; after Codex wrote it, every
    file reports "unchanged".
    """
    try:
        _install_skills_to(root / ".agents" / "skills", quiet=quiet, session=session, platform="gemini", component="gemini.skills")
        return True, ""
    except Exception as e:
        return False, str(e)


def _register_gemini_skills(skills_dir: Path, quiet: bool = False) -> None:
    """Register installed skills with Gemini CLI via `gemini skills link <abs>`.

    Requires gemini CLI >= 0.35. Missing CLI / subcommand / per-skill failures
    are non-fatal: warn and continue so the on-disk install still succeeds.
    """
    gemini = shutil.which("gemini")
    if not gemini:
        _init_alert(quiet, fmt.warning(
            "gemini CLI not found on PATH — skipping skill registration. "
            "Skills are installed to disk; re-run after installing gemini ≥ 0.35."
        ))
        return

    # Probe `gemini skills` subcommand (added in 0.35).
    try:
        subprocess.run(
            [gemini, "skills", "--help"],
            check=True,
            capture_output=True,
            timeout=5,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        _init_alert(quiet, fmt.warning(
            "gemini CLI does not support `skills` subcommand (needs ≥ 0.35). "
            "Skipping registration — skills are still installed to disk."
        ))
        return

    for name in KNOWN_SKILL_NAMES:
        abs_path = (skills_dir / name).resolve()
        if not abs_path.exists():
            continue
        try:
            subprocess.run(
                [gemini, "skills", "link", str(abs_path)],
                check=True,
                capture_output=True,
                timeout=10,
            )
            _init_print(quiet, fmt.success(f"Registered {name} with Gemini CLI"))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as e:
            first_line = ""
            stderr = getattr(e, "stderr", None)
            if stderr:
                try:
                    first_line = stderr.decode("utf-8", errors="replace").strip().split("\n", 1)[0]
                except Exception:
                    first_line = ""
            _init_alert(quiet, fmt.warning(
                f"Failed to register {name} with Gemini CLI: {first_line or 'unknown error'}"
            ))


# ── MCP server entry (shared across MCP-native clients) ──────────────

_RAFTER_MCP_ENTRY = {
    "command": "rafter",
    "args": ["mcp", "serve"],
}

# OpenCode's schema differs: the block is `mcp` (not `mcpServers`), each local
# server carries type: "local", and command + args are a single `command`
# array. Verified against https://opencode.ai/docs/mcp-servers/ (sable-l8e5).
_RAFTER_OPENCODE_MCP_ENTRY = {
    "type": "local",
    "command": [_RAFTER_MCP_ENTRY["command"], *_RAFTER_MCP_ENTRY["args"]],
    "enabled": True,
}


def _install_claude_code_mcp(root: Path, quiet: bool = False) -> bool:
    """Install MCP server config for Claude Code (<root>/.mcp.json).

    Project-scope MCP config that Claude Code auto-loads on startup.
    """
    mcp_path = root / ".mcp.json"

    config = load_config(mcp_path)

    if "mcpServers" not in config:
        config["mcpServers"] = {}
    config["mcpServers"]["rafter"] = {**_RAFTER_MCP_ENTRY}

    write_json(mcp_path, config)
    _init_print(quiet, fmt.success(f"Installed Rafter MCP server to {mcp_path}"))
    return True


def _install_gemini_mcp(root: Path, quiet: bool = False) -> bool:
    """Install MCP server config for Gemini CLI (<root>/.gemini/settings.json)."""
    gemini_dir = root / ".gemini"
    settings_path = gemini_dir / "settings.json"

    gemini_dir.mkdir(parents=True, exist_ok=True)

    settings = load_config(settings_path)

    if "mcpServers" not in settings:
        settings["mcpServers"] = {}
    settings["mcpServers"]["rafter"] = {**_RAFTER_MCP_ENTRY}

    write_json(settings_path, settings)
    _init_print(quiet, fmt.success(f"Installed Rafter MCP server to {settings_path}"))
    return True


# Cursor hook events covered by rafter (rf-svn3).
_CURSOR_HOOK_EVENTS: tuple[tuple[str, str], ...] = (
    ("preToolUse", "hook pretool --format cursor"),
    ("postToolUse", "hook posttool --format cursor"),
    ("beforeShellExecution", "hook pretool --format cursor"),
)

def _install_codex_hooks(root: Path, quiet: bool = False) -> None:
    """Install Rafter PreToolUse/PostToolUse hooks into <root>/.codex/hooks.json.

    Mirrors Node's installCodexHooks: Codex uses the Claude Code hook protocol,
    and Bash + apply_patch are the tools Codex documents hook support for.
    """
    codex_dir = root / ".codex"
    codex_dir.mkdir(parents=True, exist_ok=True)
    hooks_path = codex_dir / "hooks.json"

    config = load_config(hooks_path)

    hooks = config.setdefault("hooks", {})
    rafter_bin = _hook_bin()
    for event, sub in (("PreToolUse", "pretool"), ("PostToolUse", "posttool")):
        entries = hooks.get(event) or []
        entries = [
            e for e in entries
            if not any(f"hook {sub}" in h.get("command", "") for h in (e.get("hooks") or []))
        ]
        entries.append({
            "matcher": "Bash|apply_patch",
            "hooks": [{"type": "command", "command": f"{rafter_bin} hook {sub}"}],
        })
        hooks[event] = entries

    write_json(hooks_path, config, final_newline=False)
    _init_print(quiet, fmt.success(f"Installed PreToolUse hooks to {hooks_path}"))
    _init_print(quiet, fmt.success(f"Installed PostToolUse hooks to {hooks_path}"))


def _install_gemini_hooks(root: Path, quiet: bool = False) -> None:
    """Install Rafter BeforeTool/AfterTool hooks into <root>/.gemini/settings.json.

    Mirrors Node's installGeminiHooks. Gemini matchers are regexes against its
    built-in tool names; the mutating ones are matched explicitly.
    """
    gemini_dir = root / ".gemini"
    gemini_dir.mkdir(parents=True, exist_ok=True)
    settings_path = gemini_dir / "settings.json"

    settings = load_config(settings_path)

    hooks = settings.setdefault("hooks", {})
    rafter_bin = _hook_bin()
    for event, sub, matcher in (
        ("BeforeTool", "pretool", "run_shell_command|write_file|replace"),
        ("AfterTool", "posttool", ".*"),
    ):
        entries = hooks.get(event) or []
        entries = [
            e for e in entries
            if not any(f"hook {sub}" in str(h.get("command", "")) for h in (e.get("hooks") or []))
        ]
        entries.append({
            "matcher": matcher,
            "hooks": [{"type": "command", "command": f"{rafter_bin} hook {sub} --format gemini", "timeout": 5000}],
        })
        hooks[event] = entries

    write_json(settings_path, settings, final_newline=False)
    _init_print(quiet, fmt.success(f"Installed hooks to {settings_path}"))


def _install_cursor_hooks(root: Path, quiet: bool = False) -> None:
    """Install Cursor hooks at <root>/.cursor/hooks.json.

    Covers preToolUse + postToolUse + beforeShellExecution. Idempotent —
    repeated installs do not duplicate rafter entries. Non-rafter hook
    entries are preserved.
    """
    cursor_dir = root / ".cursor"
    cursor_dir.mkdir(parents=True, exist_ok=True)
    hooks_path = cursor_dir / "hooks.json"

    config = load_config(hooks_path)

    config.setdefault("version", 1)
    config.setdefault("hooks", {})

    # The resolved path, as for the Claude Code and Codex hooks: Cursor runs
    # hooks without the user's shell PATH, where a bare `rafter` may not resolve.
    rafter_bin = _hook_bin()
    for event, args in _CURSOR_HOOK_EVENTS:
        command = f"{rafter_bin} {args}"
        entries = config["hooks"].get(event)
        if not isinstance(entries, list):
            entries = []
        entries = [
            e for e in entries
            if not any(m in (e or {}).get("command", "") for m in ("hook pretool", "hook posttool"))
        ]
        entries.append({"command": command, "type": "command", "timeout": 5000})
        config["hooks"][event] = entries

    write_json(hooks_path, config)
    _init_print(quiet, fmt.success(f"Installed hooks to {hooks_path}"))


def _install_cursor_rules(root: Path, quiet: bool = False, session: InstallSession | None = None) -> None:
    """Install per-skill Cursor rule files at <root>/.cursor/rules/<skill>.mdc.

    Replaces the legacy consolidated `.cursor/rules/rafter-security.mdc`.
    Each rule is a static template shipped under
    `rafter_cli/resources/cursor-rules/`.
    """
    rules_dir = root / ".cursor" / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    s, owned = _own_session(root, quiet, session)
    s.apply_all(rule_artifacts("cursor", root, s.out))
    cleanup_retired_rules(s, "cursor")
    if owned:
        s.save()

    # Take rafter's block out of the legacy consolidated rule, so reinstall on
    # top of an old layout migrates cleanly. Anything else in it is the user's.
    legacy = rules_dir / "rafter-security.mdc"
    try:
        done = _retire_instruction_file(legacy)
    except OSError:
        done = None
    if done == "removed":
        _init_print(quiet, fmt.info(f"Removed legacy {legacy} (superseded by per-skill rules)"))
    elif done == "stripped":
        _init_print(quiet, fmt.info(f"Removed rafter's block from legacy {legacy}; kept the rest"))


def _install_cursor_subagents(root: Path, quiet: bool = False, session: InstallSession | None = None) -> None:
    """Install the Cursor sub-agent at <root>/.cursor/agents/rafter.md.

    Reuses the rf-q7j Claude-Code sub-agent body, with Cursor-shape
    frontmatter (no `tools:` field — tools inherit from parent agent).
    """
    s, owned = _own_session(root, quiet, session)
    s.apply_all(cursor_agent_artifacts(root, s.out))
    if owned:
        s.save()


def _install_cursor_mcp(root: Path, quiet: bool = False) -> bool:
    """Install MCP server config for Cursor (<root>/.cursor/mcp.json)."""
    cursor_dir = root / ".cursor"
    mcp_path = cursor_dir / "mcp.json"

    cursor_dir.mkdir(parents=True, exist_ok=True)

    config = load_config(mcp_path)

    if "mcpServers" not in config:
        config["mcpServers"] = {}
    config["mcpServers"]["rafter"] = {**_RAFTER_MCP_ENTRY}

    write_json(mcp_path, config)
    _init_print(quiet, fmt.success(f"Installed Rafter MCP server to {mcp_path}"))
    return True


def _install_windsurf_mcp(root: Path, quiet: bool = False) -> bool:
    """Install MCP server config for Windsurf (<root>/.codeium/windsurf/mcp_config.json)."""
    windsurf_dir = root / ".codeium" / "windsurf"
    mcp_path = windsurf_dir / "mcp_config.json"

    windsurf_dir.mkdir(parents=True, exist_ok=True)

    config = load_config(mcp_path)

    if "mcpServers" not in config:
        config["mcpServers"] = {}
    config["mcpServers"]["rafter"] = {**_RAFTER_MCP_ENTRY}

    write_json(mcp_path, config)
    _init_print(quiet, fmt.success(f"Installed Rafter MCP server to {mcp_path}"))
    return True


def _install_windsurf_rules(root: Path, quiet: bool = False, session: InstallSession | None = None) -> None:
    """Install per-skill Windsurf rules at <root>/.windsurf/rules/<skill>.md.

    Workspace-scope rules consumed by Windsurf's rules system (.windsurf/rules/*.md,
    12KB cap per file per docs). Each rule uses Windsurf's YAML frontmatter
    (`trigger: model_decision` + `description:`) so the agent fetches the rule
    when the description matches the task.

    Replaces the prior `~/.windsurf/hooks.json` install — Windsurf has no
    documented hook surface (rf-0vr3 prune; same pattern as Continue.dev hooks
    prune in rf-cia phase b).
    """
    s, owned = _own_session(root, quiet, session)
    s.apply_all(rule_artifacts("windsurf", root, s.out))
    cleanup_retired_rules(s, "windsurf")
    if owned:
        s.save()


def _install_continue_dev_rules(root: Path, quiet: bool = False, session: InstallSession | None = None) -> None:
    """Install per-skill Continue.dev rules at <root>/.continue/rules/<skill>.md.

    Continue.dev reads workspace rules from .continue/rules/*.md (per-rule
    files, lexicographic load order). YAML frontmatter: `name`, `description`,
    `alwaysApply`. Each rule body mirrors the Cursor / Windsurf pointer-rule
    pattern.
    """
    s, owned = _own_session(root, quiet, session)
    s.apply_all(rule_artifacts("continue", root, s.out))
    cleanup_retired_rules(s, "continue")
    if owned:
        s.save()


def _install_continue_dev_mcp(root: Path, quiet: bool = False) -> bool:
    """Install MCP server config for Continue.dev (<root>/.continue/config.json)."""
    continue_dir = root / ".continue"
    config_path = continue_dir / "config.json"

    continue_dir.mkdir(parents=True, exist_ok=True)

    config = load_config(config_path, server_list=True)

    if "mcpServers" not in config:
        config["mcpServers"] = []

    # Array format (older Continue.dev) vs object format (newer)
    if isinstance(config["mcpServers"], list):
        config["mcpServers"] = [s for s in config["mcpServers"] if s.get("name") != "rafter"]
        config["mcpServers"].append({
            "name": "rafter",
            "command": _RAFTER_MCP_ENTRY["command"],
            "args": _RAFTER_MCP_ENTRY["args"],
        })
    else:
        config["mcpServers"]["rafter"] = {**_RAFTER_MCP_ENTRY}

    write_json(config_path, config)
    _init_print(quiet, fmt.success(f"Installed Rafter MCP server to {config_path}"))
    return True


_AIDER_LEGACY_MCP_BLOCK_RE = re.compile(
    r"\n?#\s*Rafter security MCP server\s*\nmcp-server-command:\s*rafter\s+mcp\s+serve\s*\n?",
)
_AIDER_LEGACY_MCP_LINE_RE = re.compile(
    r"^mcp-server-command:\s*rafter\s+mcp\s+serve\s*\n?",
    flags=re.MULTILINE,
)
_AIDER_READ_ENTRY = "RAFTER.md"


def _install_aider_read(root: Path, quiet: bool = False) -> bool:
    """Install Rafter context for Aider (rf-du2o).

    Aider has no native MCP support and no plugin/hook surface. Its only
    intercept-friendly persistent-context primitive is the `read:` flag in
    `.aider.conf.yml`, which injects read-only files into every session.

    Behavior:
      1. Write `<root>/RAFTER.md` with the rafter instruction block.
      2. Update `<root>/.aider.conf.yml` so `read:` includes `RAFTER.md`
         (preserves any pre-existing `read:` entries; preserves other YAML keys).
      3. Strip the legacy `mcp-server-command: rafter mcp serve` line(s) if
         present — silent no-op in earlier versions (Aider has no MCP).
    """
    rafter_md_path = root / "RAFTER.md"
    config_path = root / ".aider.conf.yml"

    # 1. Write RAFTER.md (idempotent — marker block replaced in place).
    _inject_instruction_file(rafter_md_path)
    # 1a. Aider has no skill-loading mechanism — add the note explaining that
    # the skill names in the block above aren't separate files here.
    _inject_aider_note(rafter_md_path)

    # 2. Update .aider.conf.yml read: list.
    raw = read_config_text(config_path) if config_path.exists() else ""

    # 2a. Strip legacy mcp-server-command silent-no-op (rf-du2o migration).
    raw = _AIDER_LEGACY_MCP_BLOCK_RE.sub("\n", raw)
    raw = _AIDER_LEGACY_MCP_LINE_RE.sub("", raw)

    parsed: dict[str, Any] = {}
    if raw.strip():
        try:
            loaded = load_yaml(raw)
            if isinstance(loaded, dict):
                parsed = loaded
            elif loaded is not None:
                raise unusable(config_path, "its YAML is not a mapping of keys to values")
            if not isinstance(parsed.get("read"), (str, list, type(None))):
                raise unusable(config_path, '"read" is not what rafter expects there')
        except yaml.YAMLError as e:
            why = " ".join(str(e).split())
            raise unusable(config_path, f"it is not valid YAML ({why}); it needs {_AIDER_READ_ENTRY} under read:") from None

    # Normalize read: to a list of strings.
    reads: list[str] = []
    raw_read = parsed.get("read")
    if isinstance(raw_read, list):
        reads = [str(p) for p in raw_read]
    elif isinstance(raw_read, str):
        reads = [raw_read]

    if _AIDER_READ_ENTRY not in reads:
        reads.append(_AIDER_READ_ENTRY)
    parsed["read"] = reads

    # The text with the legacy lines taken out is what gets edited.
    write_yaml(config_path, parsed, raw)
    _init_print(quiet, fmt.success(
        f"Installed Rafter read-only context to {rafter_md_path} + {config_path}"
    ))
    return True


def _install_hermes_mcp(root: Path, quiet: bool = False) -> bool:
    """Install MCP server config for Hermes (<root>/.hermes/config.yaml).

    Hermes uses a YAML config with an ``mcp_servers:`` block (snake_case,
    unlike Cursor/Windsurf/Claude Code which use ``mcpServers`` camelCase).
    Schema per server is ``{command, args, env}``. We use PyYAML (already
    imported) to merge in the rafter entry while preserving any existing
    servers.

    Hooks (preToolUse/postToolUse equivalents) deferred to a follow-on bead
    pending confirmation Hermes exposes a hook surface — landing MCP-only as
    v0 mirrors how Gemini and Continue.dev were initially shipped (sable-gyw).
    """
    hermes_dir = root / ".hermes"
    config_path = hermes_dir / "config.yaml"

    hermes_dir.mkdir(parents=True, exist_ok=True)

    config = load_config(config_path, "YAML")

    mcp_servers = config.get("mcp_servers")
    if not isinstance(mcp_servers, dict):
        mcp_servers = {}
        config["mcp_servers"] = mcp_servers
    mcp_servers["rafter"] = {**_RAFTER_MCP_ENTRY}

    write_yaml(config_path, config)
    _init_print(quiet, fmt.success(f"Installed Rafter MCP server to {config_path}"))
    return True


def _install_opencode_mcp(root: Path, quiet: bool = False) -> bool:
    """Install MCP server config for OpenCode (<root>/.config/opencode/opencode.json).

    OpenCode reads a global config at ~/.config/opencode/opencode.json and a
    project-level opencode.json (project takes precedence). We register the
    local stdio server ``rafter mcp serve`` under the ``mcp`` block. OpenCode's
    schema differs from Cursor/Windsurf: the block is ``mcp`` (not
    ``mcpServers``), each local server carries ``type: "local"``, and the
    command + arguments are a single ``command`` array. A ``$schema`` pointer is
    seeded on first write. Any existing keys / other MCP servers are preserved.
    Verified against https://opencode.ai/docs/mcp-servers/ (sable-l8e5).
    """
    opencode_dir = root / ".config" / "opencode"
    config_path = opencode_dir / "opencode.json"

    opencode_dir.mkdir(parents=True, exist_ok=True)

    config = load_config(config_path)

    if "$schema" not in config:
        config["$schema"] = "https://opencode.ai/config.json"
    mcp = config.get("mcp")
    if not isinstance(mcp, dict):
        mcp = {}
        config["mcp"] = mcp
    mcp["rafter"] = {**_RAFTER_OPENCODE_MCP_ENTRY}

    write_json(config_path, config)
    _init_print(quiet, fmt.success(f"Installed Rafter MCP server to {config_path}"))
    return True


#: The files this `agent init` run left alone, so what they hold is not installed.
_left: list[str] = []


def _note_left(e: BaseException) -> None:
    named = re.match(r"Left (.+?) (?:unchanged|in place)", str(e)) if isinstance(e, LeftAlone) else None
    if named and named[1] not in _left:
        _left.append(named[1])


def _config_step(quiet: bool, install, root: Path) -> bool:
    """Run one step that adds to another tool's config file. A file that cannot
    be read is left alone and reported; the other steps still run."""
    try:
        install(root, quiet=quiet)
        return True
    except LeftAlone as e:
        _init_alert(quiet, fmt.error(str(e)))
        _note_left(e)
        return False


@agent_app.command()
def init(
    risk_level: str = typer.Option("moderate", "--risk-level", help="minimal, moderate, or aggressive"),
    with_betterleaks: bool = typer.Option(False, "--with-betterleaks", help="Download and install Betterleaks binary"),
    with_skill_scanner: bool = typer.Option(False, "--with-skill-scanner", help="Install the optional skill-scanner deep engine (heavy; skill review --deep)"),
    with_openclaw: bool = typer.Option(False, "--with-openclaw", help="Install OpenClaw integration"),
    with_claude_code: bool = typer.Option(False, "--with-claude-code", help="Install Claude Code integration"),
    with_codex: bool = typer.Option(False, "--with-codex", help="Install Codex CLI integration"),
    with_gemini: bool = typer.Option(False, "--with-gemini", help="Install Gemini CLI integration"),
    with_aider: bool = typer.Option(False, "--with-aider", help="Install Aider integration"),
    with_cursor: bool = typer.Option(False, "--with-cursor", help="Install Cursor integration"),
    with_windsurf: bool = typer.Option(False, "--with-windsurf", help="Install Windsurf integration"),
    with_continue: bool = typer.Option(False, "--with-continue", help="Install Continue.dev integration"),
    with_hermes: bool = typer.Option(False, "--with-hermes", help="Install Hermes integration"),
    with_opencode: bool = typer.Option(False, "--with-opencode", help="Install OpenCode integration"),
    all_integrations: bool = typer.Option(False, "--all", help="Install all detected integrations and download Betterleaks"),
    update: bool = typer.Option(False, "--update", help="Re-download betterleaks and reinstall integrations without resetting config"),
    local: bool = typer.Option(
        False,
        "--local",
        help=(
            "Install integration configs project-locally (in CWD) instead of user-globally. "
            "Supported for Claude Code, Codex, Gemini, Cursor. Other platforms are skipped in local mode."
        ),
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Print every file path that would be created, modified, or downloaded — without making any changes (rf-hrtd).",
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Replace installed skill, rule and sub-agent files even if you modified them (the old file is saved as <file>.bak)",
    ),
    quiet: bool = typer.Option(False, "--quiet", help="Suppress informational and success output (warnings and errors still go to stderr)"),
):
    """Initialize agent security system."""
    _run_agent_init(
        risk_level=risk_level,
        with_betterleaks=with_betterleaks,
        with_skill_scanner=with_skill_scanner,
        with_openclaw=with_openclaw,
        with_claude_code=with_claude_code,
        with_codex=with_codex,
        with_gemini=with_gemini,
        with_aider=with_aider,
        with_cursor=with_cursor,
        with_windsurf=with_windsurf,
        with_continue=with_continue,
        with_hermes=with_hermes,
        with_opencode=with_opencode,
        all_integrations=all_integrations,
        update=update,
        local=local,
        dry_run=dry_run,
        force=force,
        quiet=quiet,
    )


_UPDATE_INIT_FLAG = {
    "claude-code": "with_claude_code",
    "codex": "with_codex",
    "gemini": "with_gemini",
    "cursor": "with_cursor",
    "windsurf": "with_windsurf",
    "continue": "with_continue",
    "aider": "with_aider",
    "hermes": "with_hermes",
    "opencode": "with_opencode",
    "openclaw": "with_openclaw",
}


@agent_app.command("update")
def update_installed(
    local: bool = typer.Option(False, "--local", help="Update the project-local install in the current directory instead of the user-global one"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print what would change, per file, without writing anything"),
    force: bool = typer.Option(
        False,
        "--force",
        help="Replace installed skill, rule and sub-agent files even if you modified them (the old file is saved as <file>.bak)",
    ),
    quiet: bool = typer.Option(False, "--quiet", help="Suppress informational and success output (warnings and errors still go to stderr)"),
):
    """Re-apply every installed rafter integration (skills, rules, instructions, hooks, MCP) with this version."""
    from .agent_update import detect_installed_platforms

    root = Path.cwd() if local else Path.home()
    platforms = detect_installed_platforms(root, "project" if local else "user")
    if not platforms:
        _init_print(quiet, fmt.info(f"No rafter integrations found under {root}; nothing to update."))
        _init_print(quiet, fmt.info(f"To install, run: rafter agent init{' --local' if local else ''} --with-<platform>"))
        return
    flags = {_UPDATE_INIT_FLAG[p]: True for p in platforms}
    _run_agent_init(risk_level=None, local=local, dry_run=dry_run, force=force, quiet=quiet, mode="update", **flags)


def _run_agent_init(
    *,
    risk_level: str | None = "moderate",
    with_betterleaks: bool = False,
    with_skill_scanner: bool = False,
    with_openclaw: bool = False,
    with_claude_code: bool = False,
    with_codex: bool = False,
    with_gemini: bool = False,
    with_aider: bool = False,
    with_cursor: bool = False,
    with_windsurf: bool = False,
    with_continue: bool = False,
    with_hermes: bool = False,
    with_opencode: bool = False,
    all_integrations: bool = False,
    update: bool = False,
    local: bool = False,
    dry_run: bool = False,
    force: bool = False,
    quiet: bool = False,
    mode: str = "init",
) -> None:
    """The body of `rafter agent init`.

    `rafter agent update` calls it with the with_<platform> flags of the
    platforms already installed, so both commands refresh skills, rules,
    marker blocks, hooks and MCP entries through one code path. `mode="update"`
    changes the header; `risk_level=None` leaves the configured level alone.
    """
    set_quiet(quiet)
    _left.clear()
    _init_print(quiet, fmt.header("Rafter Agent Update" if mode == "update" else "Rafter Agent Security Setup"))
    _init_print(quiet, fmt.divider())
    _init_print(quiet)

    manager = ConfigManager()
    root = Path.cwd() if local else Path.home()
    scope = "project" if local else "user"
    # Every skill / rule / sub-agent file goes through this session's write
    # policy and is recorded in <root>/.rafter/installed.json.
    session = InstallSession(root=root, out=InstallOutput(quiet), force=force, dry_run=dry_run)
    if local:
        _init_print(quiet, fmt.info(f"Project-local install — writing configs under {root}"))

    # Detect environments. In local scope, don't probe user-global paths —
    # the user must opt in explicitly via --with-<platform>.
    home = Path.home()
    has_openclaw = scope == "user" and (home / ".openclaw").exists()
    has_claude_code = scope == "user" and (home / ".claude").exists()
    has_codex = scope == "user" and (home / ".codex").exists()
    has_gemini = scope == "user" and (home / ".gemini").exists()
    has_cursor = scope == "user" and (home / ".cursor").exists()
    has_windsurf = scope == "user" and (home / ".codeium" / "windsurf").exists()
    has_continue_dev = scope == "user" and (home / ".continue").exists()
    has_aider = scope == "user" and (home / ".aider.conf.yml").exists()
    has_hermes = scope == "user" and (home / ".hermes").exists()
    has_opencode = scope == "user" and (home / ".config" / "opencode").exists()

    # Resolve opt-in flags. In --local scope, --all is restricted to platforms with
    # a project-local config story (claudeCode, codex, gemini, cursor).
    # OpenClaw returns to --all in rf-zgwj — the integration was rebuilt to
    # ship a ClawHub-shaped skill at the canonical workspace path
    # (~/.openclaw/workspace/skills/rafter-security/SKILL.md), so OpenClaw
    # actually auto-discovers it now. (User-scope only.)
    want_openclaw = with_openclaw or (all_integrations and not local)
    want_claude_code = with_claude_code or all_integrations
    want_codex = with_codex or all_integrations
    want_gemini = with_gemini or all_integrations
    want_cursor = with_cursor or all_integrations
    # Windsurf can install at --local scope (project rules + AGENTS.md) since
    # rf-0vr3. User scope still also installs the MCP entry.
    want_windsurf = with_windsurf or all_integrations
    # Continue.dev can install at --local scope (project rules) since rf-acz0.
    want_continue = with_continue or all_integrations
    # Aider can install at --local scope (writes RAFTER.md + .aider.conf.yml
    # in cwd) since rf-du2o.
    want_aider = with_aider or all_integrations
    # Hermes: MCP-only v0 (no hooks confirmed yet). User scope only — Hermes
    # reads ~/.hermes/config.yaml; project-local install story isn't
    # established. Excluded from --all in --local for the same reason (sable-gyw).
    want_hermes = with_hermes or (all_integrations and not local)
    # OpenCode: MCP-based, user scope only. OpenCode reads a global config at
    # ~/.config/opencode/opencode.json; a project-local install story via
    # --local isn't wired here, so (like Hermes) it's excluded from --all in
    # --local scope. It supports MCP local/stdio servers and AGENTS.md natively
    # (https://opencode.ai/docs/mcp-servers/, sable-l8e5).
    want_opencode = with_opencode or (all_integrations and not local)
    want_betterleaks = with_betterleaks or (all_integrations and not local)
    # skill-scanner is heavy and opt-in only — deliberately NOT folded into --all.
    want_skill_scanner = with_skill_scanner

    # Show detected environments
    detected = []
    if has_openclaw:
        detected.append("OpenClaw")
    if has_claude_code:
        detected.append("Claude Code")
    if has_codex:
        detected.append("Codex CLI")
    if has_gemini:
        detected.append("Gemini CLI")
    if has_cursor:
        detected.append("Cursor")
    if has_windsurf:
        detected.append("Windsurf")
    if has_continue_dev:
        detected.append("Continue.dev")
    if has_aider:
        detected.append("Aider")
    if has_hermes:
        detected.append("Hermes")
    if has_opencode:
        detected.append("OpenCode")

    if detected:
        _init_print(quiet, fmt.info(f"Detected environments: {', '.join(detected)}"))
    else:
        _init_print(quiet, fmt.info("No agent environments detected"))

    # Warn about requested but undetected environments (user scope only —
    # in --local scope we create the directories in CWD as needed).
    # Gated on the EXPLICIT --with-<platform> flag, not the resolved want_*
    # (which --all also sets): --all means "install all DETECTED
    # integrations" per its own --help text, so an undetected platform
    # under --all is normal and shouldn't warn individually — 9 such
    # warnings buried the ones that actually matter (rafter-cli#231).
    if scope == "user":
        if with_openclaw and not has_openclaw:
            _init_alert(quiet, fmt.warning("OpenClaw requested but not detected (~/.openclaw not found)"))
        if with_claude_code and not has_claude_code:
            _init_alert(quiet, fmt.warning("Claude Code requested but not detected (~/.claude not found)"))
        if with_codex and not has_codex:
            _init_alert(quiet, fmt.warning("Codex CLI requested but not detected (~/.codex not found)"))
        if with_gemini and not has_gemini:
            _init_alert(quiet, fmt.warning("Gemini CLI requested but not detected (~/.gemini not found)"))
        if with_cursor and not has_cursor:
            _init_alert(quiet, fmt.warning("Cursor requested but not detected (~/.cursor not found)"))
        if with_windsurf and not has_windsurf:
            _init_alert(quiet, fmt.warning("Windsurf requested but not detected (~/.codeium/windsurf not found)"))
        if with_continue and not has_continue_dev:
            _init_alert(quiet, fmt.warning("Continue.dev requested but not detected (~/.continue not found)"))
        if with_aider and not has_aider:
            _init_alert(quiet, fmt.warning("Aider requested but not detected (~/.aider.conf.yml not found)"))
        if with_hermes and not has_hermes:
            _init_alert(quiet, fmt.warning("Hermes requested but not detected (~/.hermes not found)"))
        if with_opencode and not has_opencode:
            _init_alert(quiet, fmt.warning("OpenCode requested but not detected (~/.config/opencode not found)"))

    # --dry-run: print every file path the command would touch, then exit
    # before any filesystem write happens (rf-hrtd). Built from the same
    # resolved want_* / has_* booleans the install path uses.
    if dry_run:
        _bl_existing: Path | None = None
        if want_betterleaks and not update:
            _bl_which = shutil.which("betterleaks")
            _bl_local = Path.home() / ".rafter" / "bin" / ("betterleaks.exe" if sys.platform == "win32" else "betterleaks")
            _bl_existing = Path(_bl_which) if _bl_which else (_bl_local if _bl_local.exists() else None)
        _components = manager.get("agent.components") or {}
        _print_dry_run_plan(
            root=root,
            scope=scope,
            want_openclaw=want_openclaw and has_openclaw,
            want_claude_code=want_claude_code and (has_claude_code or with_claude_code or local),
            want_codex=want_codex and (has_codex or local),
            want_gemini=want_gemini and (has_gemini or local),
            want_cursor=want_cursor and (has_cursor or local),
            want_windsurf=want_windsurf and (has_windsurf or local),
            want_continue=want_continue and (has_continue_dev or local),
            want_aider=want_aider and (has_aider or local),
            want_hermes=want_hermes and has_hermes,
            want_opencode=want_opencode and has_opencode,
            want_betterleaks=want_betterleaks,
            want_skill_scanner=want_skill_scanner,
            risk_level=risk_level if risk_level is not None else "unchanged",
            betterleaks_existing=_bl_existing,
            betterleaks_supported=BinaryManager().is_platform_supported(),
            claude_code_mcp_disabled=_components.get("claude-code.mcp", {}).get("enabled") is False,
            session=session,
        )
        return

    # Initialize
    manager.initialize()
    _init_print(quiet, fmt.success("Created config at ~/.rafter/config.json"))

    # Validate + set risk level (update leaves it as configured)
    if risk_level is not None:
        valid = ("minimal", "moderate", "aggressive")
        if risk_level not in valid:
            _init_alert(quiet, fmt.error(f"Invalid risk level: {risk_level}"))
            print(f"Valid options: {', '.join(valid)}", file=sys.stderr)
            raise typer.Exit(code=1)

        manager.record("agent.risk_level", risk_level)
        _init_print(quiet, fmt.success(f"Set risk level: {risk_level}"))

    # Betterleaks check (opt-in via --with-betterleaks or --all)
    if want_betterleaks:
        _bl_on_path = None if update else shutil.which("betterleaks")
        _bin_name = "betterleaks.exe" if sys.platform == "win32" else "betterleaks"
        _rafter_bin = Path.home() / ".rafter" / "bin" / _bin_name
        if _bl_on_path:
            _init_print(quiet, fmt.success(f"Betterleaks available on PATH ({_bl_on_path})"))
        elif not update and _rafter_bin.exists():
            _init_print(quiet, fmt.success(f"Betterleaks available at {_rafter_bin}"))
        else:
            if update:
                _init_print(quiet, fmt.info("Updating betterleaks binary..."))
            else:
                _init_print(quiet, fmt.info("Betterleaks not found — attempting auto-download..."))
            _bm = BinaryManager()
            if _bm.is_platform_supported():
                try:
                    _bm.download_betterleaks(on_progress=None if quiet else typer.echo)
                    _init_print(quiet, fmt.success("Betterleaks downloaded and verified."))
                except Exception as _dl_err:
                    _init_alert(quiet, fmt.warning(f"Auto-download failed: {_dl_err}"))
                    _init_alert(quiet, fmt.info(
                        "To fix: install betterleaks manually "
                        "(https://github.com/betterleaks/betterleaks/releases) "
                        "and ensure it is on PATH, then re-run 'rafter agent init'."
                    ))
            else:
                _init_alert(quiet, fmt.warning(
                    "Betterleaks not available for this platform — "
                    "pattern-based scanning will be used instead."
                ))
                _init_alert(quiet, fmt.info(
                    "To fix: install betterleaks (https://github.com/betterleaks/betterleaks/releases) "
                    "and ensure it is on PATH, then re-run 'rafter agent init'."
                ))

    if want_skill_scanner:
        _ss_on_path = None if update else shutil.which("skill-scanner")
        if _ss_on_path:
            _init_print(quiet, fmt.success(f"skill-scanner available on PATH ({_ss_on_path})"))
        else:
            from ..scanners.skill_scanner import SkillScannerInstaller

            _init_print(quiet, fmt.info(
                "Installing optional skill-scanner deep engine (heavy "
                "third-party package; isolated install)..."
            ))
            _result = SkillScannerInstaller().install(on_progress=None if quiet else typer.echo)
            if _result.ok:
                _init_print(quiet, fmt.success(
                    f"skill-scanner installed (via {_result.via}): {_result.message}"
                ))
            else:
                _init_alert(quiet, fmt.warning(f"skill-scanner install failed: {_result.message}"))
                _init_alert(quiet, fmt.info(
                    "To fix: run 'rafter agent update-skill-scanner' or install "
                    "manually with 'uv tool install cisco-ai-skill-scanner'."
                ))

    # Install OpenClaw skill if opted in (user scope only, so session.root is home)
    openclaw_ok = False
    if has_openclaw and want_openclaw:
        try:
            artifacts = openclaw_skill_artifacts(root, session.out)
            session.apply_all(artifacts)
            cleanup_legacy_openclaw(session)
            openclaw_ok = bool(artifacts)
            if openclaw_ok:
                manager.record("agent.environments.openclaw.enabled", True)
        except OSError as e:
            _init_alert(quiet, fmt.error(f"Failed to install Rafter Security skill to {openclaw_skill_path(root)}: {e}"))
            _note_left(e)

    def _local_unsupported(label: str) -> None:
        _init_alert(quiet, fmt.warning(
            f"{label} is not supported in --local mode yet. Skipping. "
            "Re-run without --local to install for this platform user-globally."
        ))

    # Install Claude Code skills + hooks if opted in
    # When --with-claude-code is explicitly passed (or --local), install even if <root>/.claude doesn't exist yet
    claude_code_ok = False
    if (has_claude_code or with_claude_code or (local and want_claude_code)) and want_claude_code:
        try:
            _install_claude_code_skills(root, quiet=quiet, session=session)
            _install_claude_code_subagents(root, quiet=quiet, session=session)
            hooks_ok = _config_step(quiet, _install_claude_code_hooks, root)
            if scope == "project":
                components = manager.get("agent.components") or {}
                if components.get("claude-code.mcp", {}).get("enabled") is False:
                    _init_print(quiet, fmt.info("Skipped .mcp.json (claude-code.mcp disabled; re-enable with 'rafter agent enable claude-code.mcp')"))
                elif _config_step(quiet, _install_claude_code_mcp, root):
                    from datetime import datetime, timezone
                    manager.record(["agent", "components", "claude-code.mcp"], {
                        "enabled": True,
                        "updatedAt": datetime.now(timezone.utc).isoformat(),
                    })
            if hooks_ok and scope == "user":
                manager.record("agent.environments.claude_code.enabled", True)
            claude_code_ok = hooks_ok
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install Claude Code integration: {e}"))
            _note_left(e)

    # Install Codex CLI skills + hooks if opted in
    codex_ok = False
    if (has_codex or (local and want_codex)) and want_codex:
        try:
            ok, error = _install_codex_skills(root, quiet=quiet, session=session)
            hooks_ok = _config_step(quiet, _install_codex_hooks, root)
            codex_ok = ok and hooks_ok
            if codex_ok and scope == "user":
                manager.record("agent.environments.codex.enabled", True)
            elif not ok:
                _init_alert(quiet, fmt.error(f"Failed to install Codex CLI skills: {error}"))
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install Codex CLI integration: {e}"))
            _note_left(e)

    # Install Gemini CLI MCP + skills if opted in
    gemini_ok = False
    if (has_gemini or (local and want_gemini)) and want_gemini:
        try:
            gemini_ok = _config_step(quiet, _install_gemini_mcp, root)
            skills_ok, skills_error = _install_gemini_skills(root, quiet=quiet, session=session)
            if not skills_ok:
                _init_alert(quiet, fmt.error(f"Failed to install Gemini CLI skills: {skills_error}"))
            else:
                _register_gemini_skills(root / ".agents" / "skills", quiet=quiet)
            if gemini_ok:
                gemini_ok = _config_step(quiet, _install_gemini_hooks, root)
            if gemini_ok and scope == "user":
                manager.record("agent.environments.gemini.enabled", True)
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install Gemini CLI integration: {e}"))
            _note_left(e)

    # Install Cursor MCP + hooks + per-skill rules + sub-agent if opted in
    cursor_ok = False
    if (has_cursor or (local and want_cursor)) and want_cursor:
        try:
            mcp_ok = _config_step(quiet, _install_cursor_mcp, root)
            cursor_ok = _config_step(quiet, _install_cursor_hooks, root) and mcp_ok
            _install_cursor_rules(root, quiet=quiet, session=session)
            _install_cursor_subagents(root, quiet=quiet, session=session)
            if cursor_ok and scope == "user":
                manager.record("agent.environments.cursor.enabled", True)
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install Cursor integration: {e}"))
            _note_left(e)

    # Install Windsurf integration if opted in (rf-0vr3).
    # - User scope: MCP entry under ~/.codeium/windsurf/ + per-skill workspace
    #   rules at .windsurf/rules/ + AGENTS.md (written below by
    #   _install_global_instructions).
    # - Project scope (--local): rules + AGENTS.md only.
    # The previous ~/.windsurf/hooks.json install was pruned: Windsurf has no
    # documented hook surface.
    windsurf_ok = False
    if want_windsurf and (has_windsurf or local):
        try:
            if has_windsurf:
                windsurf_ok = _config_step(quiet, _install_windsurf_mcp, root)
                if windsurf_ok:
                    manager.record("agent.environments.windsurf.enabled", True)
            _install_windsurf_rules(root, quiet=quiet, session=session)
            if not has_windsurf:
                # Project-scope success: rules + AGENTS.md (written below).
                windsurf_ok = True
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install Windsurf integration: {e}"))
            _note_left(e)

    # Install Continue.dev integration if opted in (rf-acz0).
    # - User scope: per-skill rules (.continue/rules/) + MCP entry under
    #   ~/.continue/config.json.
    # - Project scope (--local): rules only.
    continue_ok = False
    if want_continue and (has_continue_dev or local):
        try:
            if has_continue_dev:
                continue_ok = _config_step(quiet, _install_continue_dev_mcp, root)
                if continue_ok:
                    manager.record("agent.environments.continue_dev.enabled", True)
            _install_continue_dev_rules(root, quiet=quiet, session=session)
            if not has_continue_dev:
                continue_ok = True
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install Continue.dev integration: {e}"))
            _note_left(e)

    # Install Aider integration if opted in (rf-du2o).
    # Aider has no MCP and no hook surface — its only intercept is the
    # `read:` flag in .aider.conf.yml. We write RAFTER.md and ensure the
    # `read:` list includes it. Legacy mcp-server-command line is stripped.
    aider_ok = False
    if want_aider and (has_aider or local):
        try:
            aider_ok = _config_step(quiet, _install_aider_read, root)
            if aider_ok and has_aider:
                manager.record("agent.environments.aider.enabled", True)
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install Aider integration: {e}"))
            _note_left(e)

    # Install Hermes integration if opted in (sable-gyw).
    # User scope only — Hermes reads ~/.hermes/config.yaml. MCP-only v0;
    # hooks deferred pending confirmation Hermes exposes a hook surface.
    hermes_ok = False
    if want_hermes and has_hermes:
        try:
            hermes_ok = _config_step(quiet, _install_hermes_mcp, root)
            if hermes_ok:
                manager.record("agent.environments.hermes.enabled", True)
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install Hermes integration: {e}"))
            _note_left(e)

    # Install OpenCode integration if opted in (sable-l8e5).
    # User scope only — OpenCode reads a global config at
    # ~/.config/opencode/opencode.json. MCP-based: we register the local stdio
    # server `rafter mcp serve` under the `mcp` block.
    opencode_ok = False
    if want_opencode and has_opencode:
        try:
            opencode_ok = _config_step(quiet, _install_opencode_mcp, root)
            if opencode_ok:
                manager.record("agent.environments.opencode.enabled", True)
        except Exception as e:
            _init_alert(quiet, fmt.error(f"Failed to install OpenCode integration: {e}"))
            _note_left(e)

    # Install global instruction files for platforms that support them
    _install_global_instructions(
        claude_code=claude_code_ok,
        codex=codex_ok,
        gemini=gemini_ok,
        cursor=cursor_ok,
        windsurf=windsurf_ok,
        root=root,
        scope=scope,
        quiet=quiet,
    )

    session.save()
    report_unchanged_summary(session)
    report_kept_summary(session, FORCE_HINT, "rafter agent update --local" if local else "rafter agent update")

    if manager.wrong_shape:
        _left.append(str(get_config_path()))
    _init_print(quiet)
    if manager.unrecorded:
        _init_alert(quiet, fmt.warning(f"Agent security initialized WITH WARNINGS — not everything could be recorded in {get_config_path()} (see above)."))
    elif not _left:
        _init_print(quiet, fmt.success("Agent security initialized!"))
    _init_print(quiet)

    any_integration = openclaw_ok or claude_code_ok or codex_ok or gemini_ok or cursor_ok or windsurf_ok or continue_ok or aider_ok or hermes_ok or opencode_ok

    if any_integration:
        _init_print(quiet, "Next steps:")
        if openclaw_ok:
            _init_print(quiet, "  - Restart OpenClaw to load skill")
        if claude_code_ok:
            _init_print(quiet, "  - Restart Claude Code to load hooks")
        if codex_ok:
            _init_print(quiet, "  - Restart Codex CLI to load skills")
        if gemini_ok:
            _init_print(quiet, "  - Restart Gemini CLI to load MCP server")
        if cursor_ok:
            _init_print(quiet, "  - Restart Cursor to load MCP server")
        if windsurf_ok:
            _init_print(quiet, "  - Restart Windsurf to load MCP server")
        if continue_ok:
            _init_print(quiet, "  - Restart Continue.dev to load MCP server")
        if aider_ok:
            _init_print(quiet, "  - Restart Aider to load RAFTER.md from .aider.conf.yml read:")
        if hermes_ok:
            _init_print(quiet, "  - Restart Hermes to load MCP server")
        if opencode_ok:
            _init_print(quiet, "  - Restart OpenCode to load MCP server")
    elif scope == "project":
        _init_print(quiet, "No integrations were installed. In --local mode, pass one or more opt-in flags:")
        _init_print(quiet, "  rafter agent init --local --with-claude-code")
        _init_print(quiet, "  rafter agent init --local --with-codex")
        _init_print(quiet, "  rafter agent init --local --with-gemini")
        _init_print(quiet, "  rafter agent init --local --with-cursor")
    elif detected:
        _init_print(quiet, "No integrations were installed. To install, re-run with opt-in flags:")
        _init_print(quiet, "  rafter agent init --all                  # Install all detected")
        if has_claude_code:
            _init_print(quiet, "  rafter agent init --with-claude-code     # Claude Code only")
        if has_openclaw:
            _init_print(quiet, "  rafter agent init --with-openclaw        # OpenClaw only")
        if has_codex:
            _init_print(quiet, "  rafter agent init --with-codex           # Codex CLI only")
        if has_gemini:
            _init_print(quiet, "  rafter agent init --with-gemini          # Gemini CLI only")
        if has_cursor:
            _init_print(quiet, "  rafter agent init --with-cursor          # Cursor only")
        if has_windsurf:
            _init_print(quiet, "  rafter agent init --with-windsurf        # Windsurf only")
        if has_continue_dev:
            _init_print(quiet, "  rafter agent init --with-continue        # Continue.dev only")
        if has_aider:
            _init_print(quiet, "  rafter agent init --with-aider           # Aider only")
        if has_hermes:
            _init_print(quiet, "  rafter agent init --with-hermes          # Hermes only")
        if has_opencode:
            _init_print(quiet, "  rafter agent init --with-opencode        # OpenCode only")
    else:
        _init_print(quiet, "No agent environments detected. Install an agent tool and re-run with --with-<tool>.")

    _init_print(quiet)
    _init_print(quiet, "  - Run: rafter secrets . (test secret scanning)")
    _init_print(quiet, "  - Configure: rafter agent config show")
    _init_print(quiet)
    if _left:
        _init_alert(quiet, fmt.warning(f"Not installed, because these files were left as they are: {', '.join(_left)}"))
        raise typer.Exit(code=1)


# ── scan ─────────────────────────────────────────────────────────────


def _select_engine(preference: str, quiet: bool, auto_update: bool = True) -> tuple[str, str | None]:
    """Return ``(engine, reason)`` where engine is 'betterleaks', 'patterns', or
    'both' and reason explains a degradation from a wanted betterleaks to patterns.

    ``auto`` (the default) resolves to ``both`` whenever betterleaks is
    available and usable — rafter then runs both engines and unions their
    findings (sable-j85), so a miss in one (betterleaks 1.1.x does not detect
    AWS access keys — sable-h2y) is still caught by the other. It degrades to
    ``patterns``-only when betterleaks is absent or a stale binary can't be
    refreshed. Explicit ``--engine betterleaks`` / ``--engine patterns`` stay
    single-engine.

    ``auto_update`` (default True) controls sable-o4k behavior: when the
    resolved engine is betterleaks but the managed binary is stale, auto-update
    it before scanning. The caller resolves this from ``--no-auto-update`` and
    the ``scan.auto_update_betterleaks`` config key.
    """
    valid_engines = ("auto", "betterleaks", "patterns")
    if preference not in valid_engines:
        print(f"Invalid engine: {preference}. Valid values: {', '.join(valid_engines)}", file=sys.stderr)
        raise typer.Exit(code=2)

    if preference == "patterns":
        return "patterns", None

    scanner = BetterleaksScanner()
    available = scanner.is_available()

    if preference == "betterleaks":
        if not available:
            if not quiet:
                print_stderr(fmt.warning("Betterleaks requested but not available, using patterns"))
            return "patterns", "betterleaks requested but not available"
        return _ensure_betterleaks_usable(quiet, auto_update)

    # auto — run BOTH engines when betterleaks is usable; otherwise patterns.
    if not available:
        return "patterns", "betterleaks not available"
    engine, reason = _ensure_betterleaks_usable(quiet, auto_update)
    return ("both", None) if engine == "betterleaks" else ("patterns", reason)


def _engine_label(engine: str) -> str:
    """Self-explanatory display label for a resolved engine — "both" alone
    doesn't say which two engines ran (issue #231 item 6)."""
    return "both: betterleaks + patterns" if engine == "both" else engine


@dataclass
class EngineReport:
    """What engine the user asked for, what actually ran, and whether that was a
    downgrade (sable-jiqb). Threaded through the scan so both the text and the
    JSON output can report it: betterleaks timing out or being unavailable used
    to drop the scan silently to the patterns engine with nothing in the JSON to
    say so. Mirrors EngineReport in node/src/commands/agent/scan.ts.
    """
    requested: str          # "auto" | "betterleaks" | "patterns"
    used: str               # the engine whose findings are in this result
    degraded: bool          # betterleaks was wanted but did not contribute
    reason: str | None = None
    # What scan.exclude_paths holds and hid, and the files the rules came from.
    excluded: list = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)
    exclude_paths_file: str | None = None  # None when the global config sets them
    ignore_file: str | None = None
    # A shallow clone: the commits of the range whose changes were not scanned.
    history_cut_off: list[str] | None = None
    # Commits of the range left out as already on a remote's default branch.
    on_default_branch: dict | None = None

    def with_exclusions(self, scan_cfg) -> "EngineReport":
        if scan_cfg is not None:
            self.exclude_paths = list(scan_cfg.exclude_paths or [])
            self.exclude_paths_file = scan_cfg.exclude_paths_file
            self.ignore_file = scan_cfg.ignore_file
        return self


_EXCLUDE_PATHS = "scan.exclude_paths"
_BASELINE = "baseline"


def _hidden_by_source(suppressed: list, suppressions: list, report: EngineReport | None) -> list[dict]:
    """For every source that hid something: how many findings, its file, and that file's state in git."""
    from ..core.rule_files import rule_file_state

    counts: dict[str, int] = {}
    for s in suppressed:
        counts[s.source] = counts.get(s.source, 0) + 1
    out = []
    for source, count in counts.items():
        if source == _BASELINE:
            # Never committed, so nobody else can see what it hides.
            out.append({"source": source, "count": count, "file": str(_BASELINE_PATH), "state": "outside the repository"})
            continue
        if source == _EXCLUDE_PATHS:
            file = report.exclude_paths_file if report else None
        elif source == ".rafterignore":
            base = next((s.base_dir for s in suppressions if s.source == source), None)
            file = os.path.join(base, source) if base else None
        else:
            file = report.ignore_file if report else None
        out.append({"source": source, "count": count, "file": file, "state": rule_file_state(file) if file else None})
    return out


def _uncounted_exclusion(report: EngineReport | None, context: str | None, hidden: list[dict]) -> dict | None:
    """The ``scan.exclude_paths`` file when it is not committed and what it hides could not be counted."""
    from ..core.rule_files import rule_file_state

    file = report.exclude_paths_file if report else None
    if not file or context or report.used != "patterns" or any(h["source"] == _EXCLUDE_PATHS for h in hidden):
        return None
    state = rule_file_state(file)
    return {"source": _EXCLUDE_PATHS, "file": file, "state": state} if state else None


def _build_engine_report(requested: str, resolved: str, select_reason: str | None = None) -> EngineReport:
    """Initial report from the requested engine and the resolved engine. A
    resolution to ``patterns`` when betterleaks was wanted (explicit or via
    ``auto``) is a degradation; scan-time failures mutate this further below.
    """
    wanted_betterleaks = requested in ("auto", "betterleaks")
    degraded = wanted_betterleaks and resolved == "patterns"
    return EngineReport(
        requested=requested,
        used=resolved,
        degraded=degraded,
        reason=(select_reason or "betterleaks unavailable; used the patterns engine") if degraded else None,
    )


def _mark_degraded(report: EngineReport | None, reason: str) -> None:
    """Record a scan-time fall-back to the patterns engine on the report."""
    if report is None:
        return
    report.used = "patterns"
    report.degraded = True
    report.reason = reason


def _diff_mode_report(engine_pref: str) -> EngineReport:
    """Report for the git-diff modes (``--diff`` / ``--range`` / ``--staged``),
    which scan added lines with the patterns engine by design. Only an explicit
    ``--engine betterleaks`` is a degradation; ``auto`` is satisfied by patterns.
    """
    degraded = engine_pref == "betterleaks"
    return EngineReport(
        requested=engine_pref or "auto",
        used="patterns",
        degraded=degraded,
        reason="diff/range/staged modes scan changed lines with the patterns engine" if degraded else None,
    )


def _ensure_betterleaks_usable(quiet: bool, auto_update: bool) -> tuple[str, str | None]:
    """sable-o4k — guard against a stale rafter-managed betterleaks binary
    silently returning zero findings (a leftover binary from an older rafter
    parses fine with ``version`` but emits a JSON shape the current parser
    rejects).

    When the managed binary is stale we auto-update it to the pinned version
    (default on; opt out with ``--no-auto-update`` or
    ``scan.auto_update_betterleaks: false``). In an interactive TTY we confirm
    first. If the update is disabled, declined, or fails, we degrade to the
    patterns engine and print a CTA rather than scanning with a binary that
    yields nothing.
    """
    bm = BinaryManager()
    if not bm.is_managed_betterleaks_stale():
        return "betterleaks", None

    current = bm.get_betterleaks_version()
    cta = "Fix manually with: rafter agent update-betterleaks"
    stale = f"Stale betterleaks binary ({current}; expected v{BETTERLEAKS_VERSION})"

    if not auto_update:
        if not quiet:
            print_stderr(fmt.warning(f"{stale}. Auto-update is off — using the patterns engine for this scan. {cta}"))
        return "patterns", f"{stale}; auto-update off"

    # Only prompt when there's a human at a TTY; otherwise auto-update proceeds
    # (default on) so non-interactive runs aren't left with a broken engine.
    if sys.stdin.isatty() and not quiet:
        answer = input(f"  {stale}. Update it now? [Y/n] ").strip().lower()
        if answer not in ("", "y", "yes"):
            print_stderr(fmt.warning(f"Skipped — using the patterns engine for this scan. {cta}"))
            return "patterns", f"{stale}; update declined"

    if not quiet:
        print_stderr(fmt.info(f"Updating betterleaks to v{BETTERLEAKS_VERSION}..."))
    try:
        bm.download_betterleaks(
            (lambda m: print_stderr(f"   {m}")) if not quiet else None,
            BETTERLEAKS_VERSION,
        )
        if not quiet:
            print_stderr(fmt.success(f"Betterleaks updated to v{BETTERLEAKS_VERSION}."))
        return "betterleaks", None
    except Exception as exc:  # noqa: BLE001 — degrade to patterns on any failure
        if not quiet:
            print_stderr(fmt.warning(f"Betterleaks update failed ({exc}) — using the patterns engine for this scan. {cta}"))
        return "patterns", f"betterleaks update failed ({exc})"


def _scan_file(file_path: str, engine: str, custom_patterns=None, report: EngineReport | None = None) -> list[ScanResult]:
    def run_patterns() -> list[ScanResult]:
        scanner = RegexScanner(custom_patterns)
        r = scanner.scan_file(file_path)
        # Keep the result when it has findings OR could not be read
        # (sable-ilbx), so a permission-denied file is not reported as clean.
        return [r] if (r.matches or r.read_error) else []

    if engine == "both":
        # sable-j85 — run both engines and union. A betterleaks failure
        # degrades to patterns-only rather than losing the scan.
        bl_results: list[ScanResult] = []
        try:
            bl = BetterleaksScanner()
            result = bl.scan_file(file_path)
            if result.matches:
                bl_results = [ScanResult(file=result.file, matches=result.matches)]
        except Exception as exc:  # noqa: BLE001
            print_stderr(fmt.warning("Betterleaks scan failed, using patterns only for this run"))
            _mark_degraded(report, str(exc))
        return union_scan_results(bl_results, run_patterns())

    if engine == "betterleaks":
        try:
            bl = BetterleaksScanner()
            result = bl.scan_file(file_path)
            return [ScanResult(file=result.file, matches=result.matches)] if result.matches else []
        except Exception as exc:  # noqa: BLE001
            _mark_degraded(report, str(exc))
            return run_patterns()

    return run_patterns()


def _output_empty_diff_scan(
    empty_message: str,
    json_output: bool,
    quiet: bool,
    context_label: str,
    format: str,
    suppressions,
    report: EngineReport | None = None,
    out: str | None = None,
) -> None:
    """Emit the result of a diff scan that had no files to scan.

    ``empty_message`` ("No files changed since <ref>") is a *status* line, so it
    goes to stderr — stdout has to stay parseable as JSON under ``--json``, and
    ``_output_scan_results`` owns the single stdout success line. Mirrors the
    empty branches of ``runGitAddedLineScan`` in
    node/src/commands/agent/scan.ts — keep the two in sync.
    """
    if not quiet:
        # rprint, not print — fmt.success returns rich markup that plain print
        # would emit literally as "[green]...[/green]".
        rprint(fmt.success(empty_message), file=sys.stderr)
    _output_scan_results(
        [], json_output, quiet, context_label, format=format, suppressions=suppressions, report=report, out=out
    )


def _reject_option_like_ref(ref: str) -> None:
    """git would parse a leading "-" as one of its own options, not a ref."""
    if ref.startswith("-"):
        print(f'Error: invalid ref "{ref}" (a git ref cannot start with "-")', file=sys.stderr)
        raise typer.Exit(code=2)


def _run_git_added_line_scan(
    diff_args: list[str],
    git_cwd: str | None,
    custom_patterns,
    scan_cfg,
    baseline_entries: list,
    suppressions,
    context_label: str,
    empty_message: str,
    *,
    json_output: bool,
    quiet: bool,
    format: str,
    not_repo_message: str = "Error: Not in a git repository or invalid ref",
    engine_pref: str = "auto",
    out: str | None = None,
) -> None:
    """Parse a unified diff for + lines and scan with the patterns engine.
    ``diff_args`` follow ``git diff``. A repo's diff.external or textconv
    driver would replace the patch the scan reads (and run a command), so
    neither runs.
    """
    from ..utils.git_diff import DIFF_PREFIXES, decode_patch, parse_unified_diff_added_lines
    from ..scanners.git_diff_scan import scan_added_diff_lines

    report = _diff_mode_report(engine_pref).with_exclusions(scan_cfg)

    try:
        patch = decode_patch(subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", *DIFF_PREFIXES,
             *diff_args],
            capture_output=True,
            check=True,
            cwd=git_cwd,
        ).stdout, "replace")
    except subprocess.CalledProcessError:
        print(not_repo_message, file=sys.stderr)
        raise typer.Exit(code=2)

    if not patch.strip():
        _output_empty_diff_scan(
            empty_message, json_output, quiet, context_label, format, suppressions, report, out=out
        )
        raise typer.Exit(code=0)

    added = parse_unified_diff_added_lines(patch)
    if not added:
        _output_empty_diff_scan(
            empty_message, json_output, quiet, context_label, format, suppressions, report, out=out
        )
        raise typer.Exit(code=0)

    try:
        def rev_parse(arg: str) -> str:
            return subprocess.run(
                ["git", "rev-parse", arg], capture_output=True, text=True, encoding=sys.getfilesystemencoding(), errors="surrogateescape", check=True, cwd=git_cwd,
            ).stdout.strip()

        # A bare repository has commits to scan but no top level.
        bare = rev_parse("--is-bare-repository") == "true"
        repo_root = str(git_cwd or os.getcwd()) if bare else rev_parse("--show-toplevel")
    except subprocess.CalledProcessError:
        print(not_repo_message, file=sys.stderr)
        raise typer.Exit(code=2)

    file_count = len({line.file for line in added})
    if not quiet:
        print(
            f"Scanning {len(added)} added line(s) in {file_count} file(s) ({context_label})...",
            file=sys.stderr,
        )

    all_results = scan_added_diff_lines(added, repo_root, custom_patterns)
    exclude = scan_cfg.exclude_paths if scan_cfg else None
    all_results = _apply_exclude_paths(all_results, exclude, repo_root, report.excluded)
    filtered = _apply_baseline(all_results, baseline_entries, report.excluded)
    _output_scan_results(
        filtered, json_output, quiet, context_label, format=format, suppressions=suppressions, report=report, out=out
    )


_FETCH_ALL = "Fetch the full history (actions/checkout: fetch-depth: 0) to scan every commit."


def _shallow_hint(git_cwd: str | None) -> str:
    """Why a ref may not resolve here, when the clone is shallow."""
    try:
        r = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=git_cwd)
    except OSError:
        return ""
    return f". This is a shallow clone. {_FETCH_ALL}" if r.stdout.strip() == "true" else ""


def _run_git_range_scan(
    range_: str,
    excludes: list[str] | None,
    git_cwd: str | None,
    custom_patterns,
    scan_cfg,
    baseline_entries: list,
    suppressions,
    *,
    json_output: bool,
    quiet: bool,
    format: str,
    engine_pref: str = "auto",
    out: str | None = None,
) -> None:
    """Scan what the commits of a range carry: the lines each one adds, their
    messages, and the message of an annotated tag at the end. Patterns engine;
    git line scope is incompatible with betterleaks' whole-file ``dir`` scan.
    """
    from ..scanners.git_range_scan import BadRange, CutOffRange, NewRefRange, parse_range, scan_git_range

    # git would parse a leading "-" as one of its own options, not a revision range.
    for value in [range_, *(excludes or [])]:
        if value.startswith("-"):
            print(f'Error: invalid range "{value}" (a git range cannot start with "-")', file=sys.stderr)
            raise typer.Exit(code=2)
    report = _diff_mode_report(engine_pref).with_exclusions(scan_cfg)
    context = f"commits in {range_}"
    try:
        def rev_parse(arg: str) -> str:
            return subprocess.run(
                ["git", "rev-parse", arg], capture_output=True, text=True, encoding=sys.getfilesystemencoding(), errors="surrogateescape", check=True, cwd=git_cwd,
            ).stdout.strip()

        # A bare repository has commits to scan but no top level.
        bare = rev_parse("--is-bare-repository") == "true"
        repo_root = str(git_cwd or os.getcwd()) if bare else rev_parse("--show-toplevel")
        found = scan_git_range(repo_root, git_cwd, parse_range(git_cwd, range_, excludes), custom_patterns)
    except NewRefRange:
        print(
            "Error: the start of the range is all zeros, which is what a new branch or tag has before it. "
            "Use --range origin/<default>..HEAD, with your default branch for <default>.",
            file=sys.stderr,
        )
        raise typer.Exit(code=2)
    except CutOffRange as exc:
        print(f"Error: shallow clone: {exc}. {_FETCH_ALL}", file=sys.stderr)
        raise typer.Exit(code=2)
    except (BadRange, subprocess.CalledProcessError):
        print("Error: Not in a git repository or invalid ref" + _shallow_hint(git_cwd), file=sys.stderr)
        raise typer.Exit(code=2)
    except (OSError, RuntimeError) as exc:
        print(f"Error: secret scan could not run ({exc}); no scan was performed", file=sys.stderr)
        raise typer.Exit(code=2)

    if found.on_default:
        count, refs = found.on_default
        report.on_default_branch = {"commits": count, "refs": refs}
        if not quiet:
            print(f"{count} commit(s) already on {', '.join(refs)} left out", file=sys.stderr)
    if not quiet:
        if found.commits == 0 and found.added_lines == 0:
            rprint(fmt.success(f"No commits in {range_}"), file=sys.stderr)
        else:
            print(
                f"Scanning {found.added_lines} added line(s) and {found.commits} commit message(s) ({context})...",
                file=sys.stderr,
            )
    if found.cut_off:
        # Under --quiet too: without this a result here reads as exact.
        not_scanned, compared_ends = found.cut_off
        report.history_cut_off = not_scanned
        left_out = ""
        if not_scanned:
            ends = ", only what differs between the two ends" if compared_ends else ""
            left_out = f"The changes of {len(not_scanned)} commit(s) were not scanned one by one{ends}. "
        print_stderr(fmt.warning(
            f"Shallow clone: history is cut off, so this scan of {range_} is not exact. {left_out}"
            f"Commits older than the range may count as part of it. {_FETCH_ALL}"
        ), soft_wrap=True)
    exclude = scan_cfg.exclude_paths if scan_cfg else None
    files = _apply_exclude_paths(found.files, exclude, repo_root, report.excluded)
    results = _apply_baseline([*files, *found.messages], baseline_entries, report.excluded)
    _output_scan_results(
        results, json_output, quiet, context, format=format, suppressions=suppressions, report=report, out=out
    )


def _path_matches_exclude_pattern(rel_path: str, pattern: str) -> bool:
    """Mirror of Node ``pathMatchesExcludePattern`` (sable-yz0).

    Rules (any one matches → exclude):
      1. Exact match: ``rel_path == pattern``.
      2. Directory-prefix: ``rel_path`` starts with ``pattern + "/"``.
         Trailing ``/`` on the pattern is ignored.
      3. Dir-name anywhere: any segment of ``rel_path`` equals ``pattern``.
         Preserves the RegexScanner walker's existing dir-name behavior.
      4. Glob: if pattern has ``* ? [``, use fnmatch with auto-anchor
         (try ``pattern`` and ``**/pattern``) — mirrors Node ``matchGlob``.
    """
    import fnmatch as _fnmatch
    rel = rel_path.replace("\\", "/")
    p = pattern.replace("\\", "/").rstrip("/")
    if not p:
        return False
    if rel == p:
        return True
    if rel.startswith(p + "/"):
        return True
    if p in rel.split("/"):
        return True
    if any(c in p for c in "*?["):
        if _fnmatch.fnmatch(rel, p):
            return True
        if not p.startswith("/") and not p.startswith("**"):
            if _fnmatch.fnmatch(rel, "**/" + p) or _fnmatch.fnmatch(rel, "*/" + p):
                return True
    return False


def _apply_exclude_paths(
    results: list[ScanResult],
    exclude_paths: list[str] | None,
    scan_root: str,
    hidden: list | None = None,
) -> list[ScanResult]:
    """Strip findings whose path matches any ``scan.exclude_paths`` entry.

    Chokepoint that fixes sable-yz0 across both scan engines AND the staged
    / diff modes. See the Node ``applyExcludePaths`` docstring for the full
    rationale — both engines previously bypassed the policy on the
    happy-path, and the existing walker-level filter only matched
    directory NAMES, missing every multi-segment path users wrote.

    What it hides is added to ``hidden``, so an empty result never looks clean
    without saying why (sable-z5vd).
    """
    from ..core.custom_patterns import SuppressedFinding

    if not exclude_paths:
        return results
    root = os.path.abspath(scan_root).replace("\\", "/")
    kept: list[ScanResult] = []
    for r in results:
        abs_p = os.path.abspath(r.file).replace("\\", "/")
        if abs_p == root:
            rel = ""
        elif abs_p.startswith(root + "/"):
            rel = abs_p[len(root) + 1 :]
        else:
            rel = abs_p
        if not any(_path_matches_exclude_pattern(rel, pat) for pat in exclude_paths):
            kept.append(r)
        elif hidden is not None:
            hidden.extend(
                SuppressedFinding(r.file, m.line, m.column, m.pattern.name, m.pattern.severity, None, _EXCLUDE_PATHS)
                for m in r.matches
            )
    return kept


def _scan_directory(
    dir_path: str,
    engine: str,
    scan_cfg=None,
    *,
    history: bool = False,
    respect_gitignore: bool = True,
    report: EngineReport | None = None,
) -> list[ScanResult]:
    custom = None
    exclude = None
    if scan_cfg:
        custom = [{"name": p.name, "regex": p.regex, "severity": p.severity} for p in scan_cfg.custom_patterns] if scan_cfg.custom_patterns else None
        exclude = scan_cfg.exclude_paths or None

    # sable-28lv — with --history BOTH engines read the commit history. The
    # patterns engine used to scan the working tree instead, so without
    # betterleaks `--history` reported a clean history it had never read.
    repo_root: str | None = None
    if history:
        try:
            repo_root = git_repo_root(dir_path)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            raise typer.Exit(code=2)

    def run_patterns() -> list[ScanResult]:
        if not history:
            scanner = RegexScanner(custom)
            return scanner.scan_directory(dir_path, exclude_paths=exclude, respect_gitignore=respect_gitignore)
        try:
            return scan_git_history(dir_path, custom)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            raise typer.Exit(code=2)

    def run_betterleaks() -> list[ScanResult]:
        # `betterleaks git` reports paths relative to the repo root; make them
        # absolute like every other scan, so the union merges the two engines.
        found = BetterleaksScanner().scan_directory(dir_path, use_git=history, respect_gitignore=respect_gitignore)
        return [
            ScanResult(file=os.path.join(repo_root, r.file) if repo_root else r.file, matches=r.matches)
            for r in found
        ]

    if engine == "both":
        # sable-j85 — run both engines and union; the exclude-paths post-filter
        # below applies to the merged set.
        bl_results: list[ScanResult] = []
        try:
            bl_results = run_betterleaks()
        except Exception as exc:
            print_stderr(fmt.warning(f"{exc}; using patterns only for this run"))
            _mark_degraded(report, str(exc))
        results = union_scan_results(bl_results, run_patterns())
    elif engine == "betterleaks":
        try:
            results = run_betterleaks()
        except Exception as exc:
            print_stderr(fmt.warning(f"{exc}; falling back to patterns"))
            _mark_degraded(report, str(exc))
            results = run_patterns()
    else:
        results = run_patterns()
    # sable-yz0 — post-filter chokepoint. See _apply_exclude_paths docstring.
    return _apply_exclude_paths(results, exclude, dir_path, report.excluded if report else None)


def _write_json_output(text: str, out_path: str | None, quiet: bool) -> bool:
    """Write a JSON/SARIF payload to ``--out <file>`` instead of stdout, so an
    agent in a sandbox without shell redirects can still get the result onto
    disk. Status lines keep going to stderr regardless. Returns True when it
    wrote the file (the caller then skips its normal stdout print).
    """
    if not out_path:
        return False
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(text if text.endswith("\n") else text + "\n")
    if not quiet:
        print_stderr(fmt.info(f"Results written to {out_path}"))
    return True


def _output_scan_results(
    results: list[ScanResult],
    json_output: bool,
    quiet: bool,
    context: str | None = None,
    format: str = "text",
    exit_on_findings: bool = True,
    suppressions: list | None = None,
    report: EngineReport | None = None,
    out: str | None = None,
) -> None:
    from ..core.custom_patterns import apply_suppressions
    suppressions = suppressions or []

    # Partition off files that could not be read (sable-ilbx). A read failure is
    # not a finding and not a clean pass — surface it so "no secrets detected"
    # cannot stand in for "could not open". Warn on stderr (so stdout stays
    # parseable), report it in the JSON/text body, and let it set the exit code.
    read_errors = [{"file": r.file, "error": r.read_error} for r in results if r.read_error]
    scan_results = [r for r in results if not r.read_error]
    if read_errors and not quiet:
        print_stderr(fmt.warning(f"Could not read {len(read_errors)} file(s); results may be incomplete."))

    kept_results, suppressed = apply_suppressions(scan_results, suppressions)
    suppressed = [*suppressed, *(report.excluded if report else [])]
    hidden = _hidden_by_source(suppressed, suppressions, report)
    # On stderr in every format, and under --quiet too: the git hooks use it, and
    # a rule nobody else can see is hiding something.
    for h in hidden:
        if h["state"]:
            name = os.path.basename(h["file"])
            where = name if h["source"] == name else f"{h['source']} in {name}"
            print_stderr(fmt.warning(f"{where} hides {h['count']} finding(s), and the file is {h['state']}"))
    # The patterns engine does not open excluded directories, so a directory scan
    # with it alone cannot tell whether an uncommitted entry hides something.
    not_scanned = report.exclude_paths if report and report.used == "patterns" and not context else []
    uncounted = _uncounted_exclusion(report, context, hidden)
    if uncounted:
        print_stderr(fmt.warning(
            f"{_EXCLUDE_PATHS} in {os.path.basename(uncounted['file'])} leaves out paths that were not scanned, "
            f"and the file is {uncounted['state']}"
        ))

    # Exit code: findings dominate (1); otherwise an unreadable file is a scan
    # that could not complete cleanly (2); a clean, complete scan is 0.
    scan_exit_code = 1 if kept_results else (2 if read_errors else 0)

    # Before the format branches, so --json and SARIF runs are recorded too. A
    # clean scan is recorded as well: "we looked on this date and found nothing"
    # is what a postmortem needs.
    _log_scan_to_audit(kept_results, context)

    # No silent downgrade (sable-jiqb): when betterleaks was requested/auto but
    # patterns ran instead, say so on stderr (visible in every format without
    # corrupting a JSON/SARIF stdout payload). The JSON body also carries it.
    if report is not None and report.degraded and not quiet:
        reason = f" ({report.reason})" if report.reason else ""
        print_stderr(fmt.warning(
            f"Engine: requested {report.requested}, used {_engine_label(report.used)}{reason}"
        ))

    if format == "sarif":
        _output_sarif(kept_results, scan_exit_code, out=out, quiet=quiet)
        return

    if json_output or format == "json":
        files_out = [
            {"file": r.file, "matches": [
                {"pattern": {"name": m.pattern.name, "severity": m.pattern.severity, "description": m.pattern.description or ""},
                 "line": m.line, "column": m.column, "redacted": m.redacted,
                 # sable-j85 — present only for auto-mode (both-engine) scans.
                 **({"engines": m.engines} if m.engines else {}),
                 **({"commit": m.commit} if m.commit else {})}
                for m in r.matches
            ]}
            for r in kept_results
        ]
        payload: dict = {
            "_note": (
                "Local-only scan: pattern-based detection without agentic-intelligence triage. "
                "Findings have not been evaluated for context (public exposure, key validity, "
                "deployment environment). Investigate each before acting; do not dismiss. "
                "Run 'rafter run' for backend agentic analysis."
            ),
            "scan_mode": "local",
            "triage_applied": False,
            "results": files_out,
        }
        # sable-jiqb — report the engine actually used and any fall-back, so a
        # json/MCP/CI consumer is never left thinking betterleaks ran when it did not.
        if report is not None:
            payload["engine_requested"] = report.requested
            payload["engine_used"] = report.used
            payload["degraded"] = report.degraded
            if report.degraded and report.reason:
                payload["degraded_reason"] = report.reason
        if suppressed:
            from dataclasses import asdict
            payload["_suppressed"] = [asdict(s) for s in suppressed]
        uncommitted = [{k: h[k] for k in ("source", "file", "state")} for h in hidden if h["state"]]
        if uncounted:
            uncommitted.append(uncounted)
        if uncommitted:
            payload["_uncommitted_rules"] = uncommitted
        if report is not None and report.exclude_paths:
            payload["_exclude_paths"] = report.exclude_paths
        if not_scanned:
            payload["_not_scanned"] = not_scanned
        if report is not None and report.history_cut_off is not None:
            payload["_history_cut_off"] = report.history_cut_off
        if report is not None and report.on_default_branch is not None:
            payload["_on_default_branch"] = report.on_default_branch
        # Files that could not be read (sable-ilbx) — a reader can tell an empty
        # `results` from an incomplete scan.
        if read_errors:
            payload["unreadable"] = read_errors
        json_text = json.dumps(payload, indent=2)
        if not _write_json_output(json_text, out, quiet):
            print(json_text)
        if exit_on_findings:
            raise typer.Exit(code=scan_exit_code)
        return

    # Under --quiet too: a result with something hidden is not a plain all-clear.
    for h in hidden:
        where = h["source"]
        if where == _EXCLUDE_PATHS:
            where += f" in {os.path.basename(h['file']) if h['file'] else 'the global config'}"
        print(f"({h['count']} finding(s) hidden by {where})", file=sys.stderr)
    if not_scanned:
        shown = ", ".join(not_scanned[:5])
        more = f" and {len(not_scanned) - 5} more" if len(not_scanned) > 5 else ""
        print(f"(not scanned, because {_EXCLUDE_PATHS} lists them: {shown}{more})", file=sys.stderr)
    caveats = [f"{len(suppressed)} hidden by exclusions"] if suppressed else []
    if not_scanned:
        caveats.append("excluded paths not scanned")
    if report and report.history_cut_off is not None:
        caveats.append("shallow clone: history cut off")
    if report and report.on_default_branch:
        left = report.on_default_branch
        caveats.append(f"{left['commits']} commit(s) on {', '.join(left['refs'])} left out")
    caveat = f" ({', '.join(caveats)})" if caveats else ""

    if not kept_results:
        if read_errors:
            # Not a clean pass — the scan could not read some files (sable-ilbx).
            if not quiet:
                rprint(f"\n{fmt.warning(f'{len(read_errors)} file(s) could not be read:')}")
                for re in read_errors:
                    rprint(f"  {re['file']} ({re['error']})")
                rprint()
        elif not quiet:
            msg = f"No secrets detected{f' in {context}' if context else ''}{caveat}"
            # One line, as in Node, also when stdout is no terminal and Rich would wrap.
            get_console().print(f"\n{fmt.success(msg)}", soft_wrap=True)
            rprint("This covers secrets only — it is not a code security review.\n")
        if exit_on_findings:
            raise typer.Exit(code=scan_exit_code)
        return

    places = "place(s)" if any(r.not_a_file for r in kept_results) else "file(s)"
    rprint(f"\n{fmt.warning(f'Found secrets in {len(kept_results)} {places}:')}\n")

    total = 0
    for r in kept_results:
        rprint(f"\n{fmt.info(r.file)}")
        for m in r.matches:
            total += 1
            loc = f"Line {m.line}" if m.line else "Unknown location"
            if m.commit and not r.not_a_file:
                loc += f" (added by commit {m.commit[:12]})"
            rprint(f"  {fmt.severity(m.pattern.severity)} {m.pattern.name}")
            rprint(f"     Location: {loc}")
            rprint(f"     Pattern: {m.pattern.description or m.pattern.regex}")
            rprint(f"     Redacted: {m.redacted}")
            rprint()

    rprint(f"\n{fmt.warning(f'Total: {total} secret(s) detected in {len(kept_results)} {places}')}\n")

    if read_errors and not quiet:
        rprint(f"{fmt.warning(f'{len(read_errors)} file(s) could not be read:')}")
        for re in read_errors:
            rprint(f"  {re['file']} ({re['error']})")
        rprint()

    if context == "staged files":
        rprint(f"{fmt.error('Commit blocked. Remove secrets before committing.')}\n")
    elif exit_on_findings:
        rprint("Run 'rafter agent audit' to see the security log.\n")

    if exit_on_findings:
        raise typer.Exit(code=scan_exit_code)


def _log_scan_to_audit(results: list[ScanResult], context: str | None = None) -> None:
    """Record that a scan ran, so ``rafter agent audit`` has something in it.

    ``rafter secrets`` told the user "Run 'rafter agent audit' to see the
    security log" and the log was always empty, because only command
    interception ever wrote to it — three of seven beta users followed that
    hint and hit a dead end, one of them immediately after a correct and useful
    scan result. The first thing a careful person does with a security finding
    is look for the record of it.

    Counts and pattern NAMES only — never a matched value, not even redacted.
    The audit log is a postmortem artifact that outlives the terminal, so it
    must not become a second place secrets live.
    """
    try:
        total_matches = sum(len(r.matches) for r in results)
        patterns = sorted({m.pattern.name for r in results for m in r.matches})
        details = {
            "filesWithFindings": len(results),
            "totalMatches": total_matches,
            "patterns": patterns,
        }
        if context:
            details["context"] = context
        AuditLogger().log({
            "eventType": "scan_executed",
            "securityCheck": {
                "passed": total_matches == 0,
                "reason": (
                    "Secret scan completed with no findings"
                    if total_matches == 0
                    else f"Secret scan found {total_matches} secret(s) in {len(results)} file(s)"
                ),
                "details": details,
            },
            "resolution": {"actionTaken": "allowed" if total_matches == 0 else "blocked"},
        })
    except Exception:
        # Never let audit logging break a scan — the scan result is the product.
        pass


def _watch_and_scan(
    watch_path: str,
    engine: str,
    quiet: bool,
    json_output: bool,
    format: str,
    custom_patterns,
    scan_cfg,
    suppressions: list | None = None,
    auto_update: bool = True,
) -> None:
    """Watch a path for changes and re-scan on each change. Ctrl+C exits."""
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler, FileModifiedEvent, FileCreatedEvent
    except ImportError:
        print("Error: watchdog package required for --watch mode. Install with: pip install watchdog", file=sys.stderr)
        raise typer.Exit(code=2)

    logger = AuditLogger()
    eng, _ = _select_engine(engine, quiet, auto_update)

    if not quiet:
        print_stderr(fmt.info(f"Watching {watch_path} for changes ({_engine_label(eng)}). Press Ctrl+C to exit."))

    # Initial scan
    if os.path.isdir(watch_path):
        initial_results = _scan_directory(watch_path, eng, scan_cfg)
    else:
        initial_results = _scan_file(watch_path, eng, custom_patterns)

    if initial_results:
        rprint(fmt.warning("\n[Initial scan] Found secrets:"))
        _output_scan_results(initial_results, json_output, False, format=format, exit_on_findings=False, suppressions=suppressions)
        _log_watch_findings(logger, initial_results)
    elif not quiet:
        rprint(fmt.success("[Initial scan] No secrets detected"))

    import re as _re
    _IGNORE_PATTERN = _re.compile(r'(^|[/\\])(\.git|node_modules|\.hg|__pycache__|\.tox|\.venv)([/\\]|$)')

    class _Handler(FileSystemEventHandler):
        def _should_ignore(self, file_path: str) -> bool:
            return bool(_IGNORE_PATTERN.search(file_path))

        def _handle(self, file_path: str) -> None:
            if not os.path.isfile(file_path):
                return
            if self._should_ignore(file_path):
                return
            from datetime import datetime as _dt
            ts = _dt.now().strftime("%H:%M:%S")
            if not quiet:
                print(f"\n[{ts}] Changed: {file_path}", file=sys.stderr)
            results = _scan_file(file_path, eng, custom_patterns)
            if results:
                _output_scan_results(results, json_output, False, format=format, exit_on_findings=False, suppressions=suppressions)
                _log_watch_findings(logger, results)
            elif not quiet:
                rprint(fmt.success("  No secrets detected"))

        def on_modified(self, event):
            if not event.is_directory:
                self._handle(event.src_path)

        def on_created(self, event):
            if not event.is_directory:
                self._handle(event.src_path)

    event_handler = _Handler()
    observer = Observer()
    observer.schedule(event_handler, watch_path, recursive=True)
    observer.start()

    try:
        import time
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        observer.stop()
        if not quiet:
            rprint(fmt.info("\nWatch mode stopped."))
    observer.join()


def _log_watch_findings(logger: AuditLogger, results: list[ScanResult]) -> None:
    for result in results:
        for match in result.matches:
            logger.log_secret_detected(
                location=result.file,
                secret_type=match.pattern.name,
                action_taken="allowed",
            )


def _output_sarif(
    results: list[ScanResult],
    empty_exit_code: int = 0,
    out: str | None = None,
    quiet: bool = False,
) -> None:
    """Emit SARIF 2.1.0 JSON for GitHub/GitLab security tab integration."""
    rules: dict[str, dict] = {}
    sarif_results = []
    for r in results:
        for m in r.matches:
            rule_id = re.sub(r"\s+", "-", m.pattern.name.lower())
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": m.pattern.name,
                    "shortDescription": {"text": m.pattern.description or m.pattern.name},
                }
            level = "error" if m.pattern.severity in ("critical", "high") else "warning"
            location: dict[str, Any] = {
                # Code scanning needs a URI, so a message gets one made from its name.
                "artifactLocation": {
                    "uri": re.sub(r"[^\w.-]+", "-", r.file, flags=re.ASCII) if r.not_a_file else r.file.replace("\\", "/"),
                    "uriBaseId": "%SRCROOT%",
                },
            }
            if m.line:
                location["region"] = {"startLine": m.line, "startColumn": m.column or 1}
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{m.pattern.name} detected" + (
                    f" in {r.file}" if r.not_a_file else f" (added by commit {m.commit[:12]})" if m.commit else "")},
                "locations": [{"physicalLocation": location}],
            })
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "rafter",
                    "informationUri": "https://rafter.so",
                    "rules": list(rules.values()),
                }
            },
            "results": sarif_results,
        }],
    }
    sarif_text = json.dumps(sarif, indent=2)
    if not _write_json_output(sarif_text, out, quiet):
        print(sarif_text)
    # A read error (sable-ilbx) makes an otherwise-empty scan non-clean; the
    # caller passes that exit code in.
    raise typer.Exit(code=1 if results else empty_exit_code)


@agent_app.command()
def scan(
    path: str = typer.Argument(".", help="File or directory to scan"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only output if secrets found"),
    json_output: bool = typer.Option(False, "--json", help="Output as JSON"),
    format: str = typer.Option("text", "--format", help="Output format: text, json, sarif"),
    staged: bool = typer.Option(False, "--staged", help="Scan only git staged files"),
    diff: str = typer.Option(None, "--diff", help="Scan files changed since a git ref"),
    range_: str = typer.Option(None, "--range", help="Scan what the commits of a git range add, and their messages, e.g. main..HEAD"),
    range_exclude: list[str] = typer.Option(None, "--range-exclude", help="With --range: leave out commits reachable from a revision or refs/ prefix (repeatable)"),
    engine: str = typer.Option("auto", "--engine", help="betterleaks or patterns"),
    baseline: bool = typer.Option(False, "--baseline", help="Filter findings present in the saved baseline"),
    watch: bool = typer.Option(False, "--watch", help="Watch for file changes and re-scan on change"),
    history: bool = typer.Option(False, "--history", help="Scan every commit on every ref instead of the working tree"),
    gitignore: bool = typer.Option(True, "--gitignore/--no-gitignore", help="Respect .gitignore when walking the scan target (default: on)"),
    auto_update: bool = typer.Option(True, "--auto-update/--no-auto-update", help="Auto-update a stale managed betterleaks binary; --no-auto-update falls back to the patterns engine instead (default: on)"),
):
    """Scan files or directories for secrets. \\[deprecated: use 'rafter secrets' instead]"""
    print(
        "Warning: rafter agent scan is deprecated and will be removed in a future major version. "
        "Use rafter secrets instead.",
        file=sys.stderr,
    )
    manager = ConfigManager()
    cfg = manager.load_with_policy()
    scan_cfg = cfg.agent.scan

    custom_patterns = (
        [{"name": p.name, "regex": p.regex, "severity": p.severity} for p in scan_cfg.custom_patterns]
        if scan_cfg.custom_patterns else None
    )

    # sable-o4k — stale-binary auto-update is on unless the CLI flag or the
    # scan.auto_update_betterleaks config key opts out. Either disables it.
    auto_update_enabled = auto_update and scan_cfg.auto_update_betterleaks

    from ..core.custom_patterns import load_suppressions, policy_ignore_to_suppressions
    suppressions = policy_ignore_to_suppressions(scan_cfg.ignore) + load_suppressions()

    baseline_entries = _load_baseline_entries() if baseline else []

    resolved_scan_path = os.path.abspath(path)
    git_cwd = resolved_scan_path if os.path.isdir(resolved_scan_path) else None

    if range_exclude and not range_:
        print("Error: --range-exclude needs --range", file=sys.stderr)
        raise typer.Exit(code=2)

    # --diff
    if diff:
        _reject_option_like_ref(diff)
        _run_git_added_line_scan(
            ["--diff-filter=ACMRT", diff],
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
        )
        return

    # --range (what the commits of a range a..b carry)
    if range_:
        _run_git_range_scan(
            range_,
            range_exclude,
            git_cwd,
            custom_patterns,
            scan_cfg,
            baseline_entries,
            suppressions,
            json_output=json_output,
            quiet=quiet,
            format=format,
            engine_pref=engine,
        )
        return

    # --staged
    if staged:
        _run_git_added_line_scan(
            ["--cached", "--diff-filter=ACMRT"],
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
        )
        return

    # Default: scan path
    resolved_path = os.path.abspath(path)
    if not os.path.exists(resolved_path):
        print(f"Error: Path not found: {resolved_path}", file=sys.stderr)
        raise typer.Exit(code=2)

    # --watch
    if watch:
        _watch_and_scan(resolved_path, engine, quiet, json_output, format, custom_patterns, scan_cfg, suppressions, auto_update_enabled)
        return

    scan_start = time.monotonic()
    eng, select_reason = _select_engine(engine, quiet, auto_update_enabled)
    report = _build_engine_report(engine, eng, select_reason).with_exclusions(scan_cfg)

    if os.path.isdir(resolved_path):
        if not quiet:
            print(f"Scanning directory: {resolved_path} ({_engine_label(eng)})", file=sys.stderr)
        results = _scan_directory(resolved_path, eng, scan_cfg, history=history, respect_gitignore=gitignore, report=report)
    else:
        if not quiet:
            print(f"Scanning file: {resolved_path} ({_engine_label(eng)})", file=sys.stderr)
        results = _scan_file(resolved_path, eng, custom_patterns, report=report)

    count_scan(report, time.monotonic() - scan_start)
    filtered = _apply_baseline(results, baseline_entries, report.excluded)
    _output_scan_results(filtered, json_output, quiet, format=format, suppressions=suppressions, report=report)


# ── audit ────────────────────────────────────────────────────────────

_EVENT_INDICATORS_AGENT = {
    "command_intercepted": "[INTERCEPT]",
    "secret_detected": "[SECRET]",
    "content_sanitized": "[SANITIZE]",
    "policy_override": "[OVERRIDE]",
    "scan_executed": "[SCAN]",
    "config_changed": "[CONFIG]",
}

_EVENT_INDICATORS_HUMAN = {
    "command_intercepted": "\U0001f6e1\ufe0f",
    "secret_detected": "\U0001f511",
    "content_sanitized": "\U0001f9f9",
    "policy_override": "\u26a0\ufe0f",
    "scan_executed": "\U0001f50d",
    "config_changed": "\u2699\ufe0f",
}


@agent_app.command()
def audit(
    last: int = typer.Option(10, "--last", help="Show last N entries"),
    event: str = typer.Option(None, "--event", help="Filter by event type"),
    agent_type: str = typer.Option(None, "--agent", help="Filter by agent type"),
    since: str = typer.Option(None, "--since", help="Show entries since date (YYYY-MM-DD)"),
    repo: str = typer.Option(None, "--repo", help="Filter by git repo path (substring match)"),
    cwd: str = typer.Option(None, "--cwd", help="Filter by working directory (substring match)"),
    share: bool = typer.Option(False, "--share", help="Generate a redacted excerpt for issue reports"),
    verify: bool = typer.Option(False, "--verify", help="Verify the audit log hash chain and report tampering"),
):
    """View audit log entries."""
    if share:
        _audit_share()
        return

    logger = AuditLogger()

    if verify:
        breaks = logger.verify()
        if not breaks:
            print("\u2713 Audit log hash chain intact")
            return
        plural = "" if len(breaks) == 1 else "s"
        print(f"\u2717 Audit log hash chain broken ({len(breaks)} break{plural}):", file=sys.stderr)
        for b in breaks:
            print(f"  line {b['line']}: {b['reason']}", file=sys.stderr)
        raise typer.Exit(code=1)

    since_dt = None
    if since:
        try:
            since_dt = datetime.fromisoformat(since)
        except ValueError:
            print(f"Invalid date: {since}", file=sys.stderr)
            raise typer.Exit(code=1)

    entries = logger.read(
        event_type=event,
        agent_type=agent_type,
        since=since_dt,
        limit=last,
        cwd=cwd,
        git_repo=repo,
    )

    if not entries:
        print("No audit log entries found")
        return

    print(f"\nShowing {len(entries)} audit log entries:\n")

    indicators = _EVENT_INDICATORS_AGENT if is_agent_mode() else _EVENT_INDICATORS_HUMAN

    for e in entries:
        ts = e.get("timestamp", "")
        try:
            ts = datetime.fromisoformat(ts).strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
        et = e.get("eventType", e.get("event_type", "unknown"))
        ind = indicators.get(et, "[EVENT]" if is_agent_mode() else "\U0001f4dd")
        print(f"{ind} [{ts}] {et}")
        if e.get("agentType") or e.get("agent_type"):
            print(f"   Agent: {e.get('agentType') or e['agent_type']}")
        if e.get("gitRepo"):
            print(f"   Repo: {e['gitRepo']}")
        elif e.get("cwd"):
            print(f"   Cwd: {e['cwd']}")
        action = e.get("action") or {}
        if action.get("command"):
            print(f"   Command: {action['command']}")
        if action.get("riskLevel") or action.get("risk_level"):
            print(f"   Risk: {action.get('riskLevel') or action['risk_level']}")
        sc = e.get("securityCheck") or e.get("security_check") or {}
        print(f"   Check: {'PASSED' if sc.get('passed') else 'FAILED'}")
        if sc.get("reason"):
            print(f"   Reason: {sc['reason']}")
        res = e.get("resolution") or {}
        print(f"   Action: {res.get('actionTaken', res.get('action_taken', 'unknown'))}")
        if res.get("overrideReason") or res.get("override_reason"):
            print(f"   Override: {res.get('overrideReason') or res['override_reason']}")
        print()


# ── audit share helpers ───────────────────────────────────────────────


def _truncate_command(cmd: str, max_len: int = 60) -> str:
    if len(cmd) <= max_len:
        return cmd
    return cmd[:max_len] + "..."


def _format_share_detail(entry: dict) -> str:
    res = entry.get("resolution") or {}
    action = res.get("actionTaken", res.get("action_taken", "unknown"))
    suffix = f"[{action}]"
    event_type = entry.get("eventType", entry.get("event_type", ""))
    sc = entry.get("securityCheck") or entry.get("security_check") or {}
    action_block = entry.get("action") or {}

    if event_type == "secret_detected":
        reason = sc.get("reason", "")
        return f"{reason} {suffix}"

    if action_block.get("command"):
        return f"{_truncate_command(action_block['command'])} {suffix}"

    if sc.get("reason"):
        return f"{sc['reason']} {suffix}"

    return suffix


def _audit_share() -> None:
    version = __version__
    os_info = f"{platform.system().lower()}/{platform.machine()}"
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    manager = ConfigManager()
    cfg = manager.load_with_policy()
    patterns = cfg.agent.command_policy.require_approval if cfg.agent and cfg.agent.command_policy else []
    risk_level = cfg.agent.risk_level if cfg.agent else "moderate"

    payload = json.dumps(sorted(patterns))
    policy_hash = hashlib.sha256(payload.encode()).hexdigest()[:16]

    logger = AuditLogger()
    entries = logger.read(limit=5)

    lines = [
        "Rafter Audit Excerpt",
        f"Generated: {timestamp}",
        "",
        "Environment:",
        f"  CLI:    {version}",
        f"  OS:     {os_info}",
        f"  Policy: sha256:{policy_hash} ({risk_level})",
        "",
        "Recent events (last 5):",
    ]

    if not entries:
        lines.append("  (no entries)")
    else:
        for e in entries:
            ts = e.get("timestamp", "")
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00")).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            except Exception:
                pass
            event_type = e.get("eventType", e.get("event_type", "unknown"))
            event_pad = event_type.ljust(20)
            risk_raw = (e.get("action") or {}).get("riskLevel", (e.get("action") or {}).get("risk_level", "low"))
            risk_pad = risk_raw.upper().ljust(8)
            detail = _format_share_detail(e)
            lines.append(f"  {ts}  {event_pad}  {risk_pad} {detail}")

    lines.append("")
    lines.append("Share this excerpt when reporting issues at https://github.com/Raftersecurity/rafter-cli/issues")

    print("\n".join(lines))


# ── exec ─────────────────────────────────────────────────────────────


# Approval model (rf-ss67): the only party who can approve a command that the
# policy says needs approval is a person at an interactive terminal. No flag,
# env var or stdin trick stands in for that, because every one of those can be
# produced by the agent whose command is being gated:
#   * `--force` used to skip the prompt. Combined with the PreToolUse hook
#     treating a quoted argument as prose, `rafter agent exec --force "<cmd>"`
#     ran any HIGH-tier command unprompted with the hook blind. The flag is
#     kept only so old invocations parse; it changes nothing.
#   * A piped "yes" is not a person. Approval is offered only when stdin is a
#     TTY; otherwise the command is denied and says why.
# The machine owner widens policy in ~/.rafter/config.json, not per call.

_DRY_RUN_EXIT = {"allowed": 0, "blocked": 1, "approval": 2}


def _join_command_parts(parts: list[str]) -> str:
    """One quoted argument is the command verbatim; several (the `-- rm -rf x`
    form the docs show) are re-joined with shell quoting so the classifier sees
    what will run — `-- echo "a b"` becomes `echo 'a b'`, not `echo a b`."""
    import shlex

    if len(parts) == 1:
        return parts[0]
    return shlex.join(parts)


@agent_app.command("exec")
def exec_cmd(
    command: list[str] = typer.Argument(..., help="Command to execute (quote it, or pass it after --)"),
    skip_scan: bool = typer.Option(False, "--skip-scan", help="Skip pre-execution file scanning"),
    dry_run: bool = typer.Option(
        False, "--dry-run",
        help="Classify the command and exit without running it (exit 0 allowed, 1 blocked, 2 needs approval)",
    ),
    force: bool = typer.Option(False, "--force", hidden=True, help="Deprecated: no longer skips approval (rf-ss67)"),
):
    """Execute command with security validation."""
    command = _join_command_parts(command)
    interceptor = CommandInterceptor()
    evaluation = interceptor.evaluate(command)

    # --dry-run reports the classification and stops. Nothing runs, nothing is
    # scanned, nothing is logged as executed.
    if dry_run:
        blocked = not evaluation.allowed and not evaluation.requires_approval
        verdict = "BLOCKED" if blocked else ("REQUIRES APPROVAL" if evaluation.requires_approval else "ALLOWED")
        print(f"Dry run: {verdict}")
        print(f"Risk Level: {evaluation.risk_level.upper()}")
        print(f"Requires approval: {'yes' if evaluation.requires_approval else 'no'}")
        if evaluation.reason:
            print(f"Reason: {evaluation.reason}")
        print(f"Command: {command}")
        print("Not executed (--dry-run).")
        raise typer.Exit(
            code=_DRY_RUN_EXIT["blocked"] if blocked
            else _DRY_RUN_EXIT["approval"] if evaluation.requires_approval
            else _DRY_RUN_EXIT["allowed"]
        )

    # Blocked
    if not evaluation.allowed and not evaluation.requires_approval:
        rprint(f"\n{fmt.error('Command BLOCKED')}\n")
        print(f"Risk Level: {evaluation.risk_level.upper()}", file=sys.stderr)
        print(f"Reason: {evaluation.reason}", file=sys.stderr)
        print(f"Command: {command}\n", file=sys.stderr)
        interceptor.log_evaluation(evaluation, "blocked")
        raise typer.Exit(code=1)

    # Pre-exec scan for git commands (+ lines in staged diff only)
    if not skip_scan and command.strip().startswith(("git commit", "git push")):
        try:
            rev = subprocess.run(
                ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, encoding=sys.getfilesystemencoding(), errors="surrogateescape",
            )
        except FileNotFoundError:
            rev = None
        # Outside a git repo there is nothing staged to scan.
        if rev is not None and rev.returncode == 0:
            from ..utils.git_diff import DIFF_PREFIXES, decode_patch, parse_unified_diff_added_lines
            from ..scanners.git_diff_scan import scan_added_diff_lines

            diff = subprocess.run(
                ["git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text", *DIFF_PREFIXES,
                 "--cached", "--diff-filter=ACMRT"],
                capture_output=True,
            )
            if diff.returncode != 0:
                # A scan that could not run is a scan error (exit 2), never a pass.
                detail = decode_patch(diff.stderr, "replace").strip() or f"git diff exited {diff.returncode}"
                print(f"Error: secret scan could not run ({detail}); command blocked", file=sys.stderr)
                interceptor.log_evaluation(evaluation, "blocked")
                raise typer.Exit(code=2)
            if diff.stdout.strip():
                added = parse_unified_diff_added_lines(decode_patch(diff.stdout))
                results = scan_added_diff_lines(added, rev.stdout.strip())
                total = sum(len(r.matches) for r in results)
                if results:
                    rprint(f"\n{fmt.warning('Secrets detected in staged files!')}\n")
                    print(f"Found {total} secret(s) in {len(results)} file(s)", file=sys.stderr)
                    rprint(f"\nRun 'rafter secrets' for details.\n")
                    interceptor.log_evaluation(evaluation, "blocked")
                    raise typer.Exit(code=1)

    # Requires approval — only a person at a terminal can give it.
    if evaluation.requires_approval:
        if force:
            rprint(f"\n{fmt.warning('--force no longer skips approval (rf-ss67); approval needs a person at an interactive terminal')}\n")
        rprint(f"\n{fmt.warning('Command requires approval')}\n")
        print(f"Risk Level: {evaluation.risk_level.upper()}")
        print(f"Command: {command}")
        if evaluation.reason:
            print(f"Reason: {evaluation.reason}")
        print()

        if not sys.stdin.isatty():
            rprint(fmt.error("Command denied: approval needs an interactive terminal, and stdin is not one"))
            print(
                "Run the command yourself at a terminal, or have the machine owner adjust "
                "commandPolicy in ~/.rafter/config.json.\n"
            )
            interceptor.log_evaluation(evaluation, "blocked")
            raise typer.Exit(code=1)

        try:
            answer = input("Approve this command? (yes/no): ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("yes", "y"):
            rprint(f"\n{fmt.error('Command cancelled')}\n")
            interceptor.log_evaluation(evaluation, "blocked")
            raise typer.Exit(code=1)

        rprint(f"\n{fmt.success('Command approved by user')}\n")
        interceptor.log_evaluation(evaluation, "overridden")
    else:
        interceptor.log_evaluation(evaluation, "allowed")

    # Execute
    try:
        import shlex
        subprocess.run(shlex.split(command), check=True)
        rprint(f"\n{fmt.success('Command executed successfully')}\n")
    except subprocess.CalledProcessError as e:
        rprint(f"\n{fmt.error(f'Command failed with exit code {e.returncode}')}\n")
        raise typer.Exit(code=e.returncode or 1)


# ── install-hook ──────────────────────────────────────────────────────


def _get_hook_template(hook_name: str = "pre-commit") -> str:
    """Read the bundled hook shell template."""
    filename = f"{hook_name}-hook.sh"
    ref = importlib.resources.files("rafter_cli.resources").joinpath(filename)
    return ref.read_text(encoding="utf-8")


@agent_app.command("install-hook")
def install_hook(
    global_: bool = typer.Option(False, "--global", help="Install globally for all repos (via git config)"),
    push: bool = typer.Option(False, "--push", help="Install pre-push hook instead of pre-commit"),
    quiet: bool = typer.Option(False, "--quiet", help="Suppress informational and success output (errors still go to stderr)"),
):
    """Install git hook to scan for secrets."""
    hook_name = "pre-push" if push else "pre-commit"
    set_quiet(quiet)
    try:
        if global_:
            _install_global_hook(hook_name, quiet=quiet)
        else:
            _install_local_hook(hook_name, quiet=quiet)
    except LeftAlone as e:
        print_formatted(fmt.error(str(e)), file=sys.stderr)
        raise typer.Exit(code=1)


def _shell_quote(p: str, plat: str | None = None) -> str:
    """Single-quoted for the hook's bash, with forward slashes on Windows (Git Bash reads ``C:/...``)."""
    # A line of the hook cannot hold a newline; without the path, the hook uses PATH.
    if not p or re.search(r"[\r\n]", p):
        return ""
    value = p.replace("\\", "/") if (plat or sys.platform) == "win32" else p
    return "'" + value.replace("'", "'\\''") + "'"


def _stored_paths() -> dict[str, str]:
    """How the hook starts this rafter without PATH.

    git runs hooks from editors, GUIs and cron with a short PATH. The console
    script is run with this interpreter, never ``-m rafter_cli``: that would
    import from the repository being committed to. On Windows the script is an
    .exe and runs by itself.
    """
    import sysconfig

    name = "rafter.exe" if sys.platform == "win32" else "rafter"
    candidates = [Path(sys.executable).parent / name, Path(sysconfig.get_path("scripts")) / name]
    if Path(sys.argv[0]).name == name:
        candidates.insert(0, Path(os.path.abspath(sys.argv[0])))
    entry = next((str(c) for c in candidates if c.is_file()), "")
    if not entry:
        return {"RAFTER_RUNTIME": "", "RAFTER_RUNTIME_2": "", "RAFTER_ENTRY": ""}
    if sys.platform == "win32":
        return {"RAFTER_RUNTIME": entry, "RAFTER_RUNTIME_2": "", "RAFTER_ENTRY": ""}
    return {"RAFTER_RUNTIME": sys.executable, "RAFTER_RUNTIME_2": "", "RAFTER_ENTRY": entry}


_STORED_PATH = re.compile(r"^(RAFTER_RUNTIME|RAFTER_RUNTIME_2|RAFTER_ENTRY)=.*$", re.MULTILINE)


def _untrusted_stored_paths(
    paths: dict[str, str], plat: str | None = None, uid: int | None = None,
) -> list[tuple[str, str]]:
    """The stored paths the installed hook will refuse to run, and why. A hook
    runs a stored file only when you or root own it and nobody else can change
    it (trusted() in the hook templates), so it needs one usable runtime and the
    entry. A missing file is left to the hook, which reports it when it runs."""
    if (plat or sys.platform) == "win32" or not hasattr(os, "getuid"):
        return []
    me = os.getuid() if uid is None else uid

    def why(file: str) -> str | None:
        try:
            link, target = os.lstat(file), os.stat(file)
        except OSError:
            return None
        if link.st_uid not in (0, me) or target.st_uid not in (0, me):
            return "it is not yours or root's"
        return "others can change it" if target.st_mode & 0o002 else None

    runtimes = [(f, why(f)) for f in (paths["RAFTER_RUNTIME"], paths["RAFTER_RUNTIME_2"]) if f]
    refused = runtimes if all(r for _, r in runtimes) else []
    entry = why(paths["RAFTER_ENTRY"]) if paths["RAFTER_ENTRY"] else None
    out = [(f, r) for f, r in refused if r]
    return out + ([(paths["RAFTER_ENTRY"], entry)] if entry else [])


def _warn_if_runtime_untrusted(hook_name: str, paths: dict[str, str]) -> None:
    """Say now, not at the first unscanned commit, when the hook will not run the stored rafter."""
    for file, reason in _untrusted_stored_paths(paths):
        rprint(
            fmt.warning(
                f"When rafter is not on PATH, the {hook_name} hook will not run {file}, "
                f"because {reason}, and lets the change through unscanned"
            ),
            file=sys.stderr,
        )
        fix = f"chmod o-w {_shell_quote(file)}" if reason == "others can change it" else "install rafter with a Python that you or root own"
        print(f"   Fix: {fix}", file=sys.stderr)


def _render_hook(template: str, paths: dict[str, str], plat: str | None = None) -> str:
    return _STORED_PATH.sub(lambda m: f"{m[1]}={_shell_quote(paths[m[1]], plat)}", template)


def _write_hook(hook_path: Path, content: str) -> None:
    # Bytes, so Windows does not write CRLF: bash cannot run "#!/bin/bash\r".
    write_user_file(hook_path, content)
    hook_path.chmod(hook_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _is_unmodified_hook(existing: str, template: str, hook_name: str) -> bool:
    """Is this one of our hooks with nothing changed but the stored paths?"""
    from .install_files import is_shipped

    blank = _STORED_PATH.sub(r"\1=", existing.replace("\r\n", "\n"))
    return blank == template or is_shipped(f"{hook_name}-hook.sh", blank.encode("utf-8"))


def _git_path(*args: str) -> Path:
    out = subprocess.run(["git", "rev-parse", *args], capture_output=True, text=True, encoding=sys.getfilesystemencoding(), errors="surrogateescape", check=True).stdout
    return Path(os.path.abspath(out.strip()))


def _warn_if_hooks_path_elsewhere(hooks_dir: Path, hook_name: str) -> None:
    """core.hooksPath (husky sets it, and ``install-hook --global``) makes git ignore .git/hooks."""
    try:
        active = _git_path("--git-path", "hooks")
    except subprocess.CalledProcessError:
        return
    if active.resolve() == hooks_dir.resolve():
        return
    if active.resolve() == (Path.home() / ".rafter" / "git-hooks").resolve() and (active / hook_name).exists():
        return
    where = f".husky/{hook_name}" if ".husky" in active.parts else active / hook_name
    # Runs the hook just installed, so it works without rafter on PATH, and does
    # nothing for people who share the file but have not installed the hook.
    command = f'h="$(git rev-parse --git-common-dir)/hooks/{hook_name}"; [ ! -x "$h" ] || "$h" "$@"'
    print_formatted(
        fmt.warning(f"git runs this repository's hooks from {active} (core.hooksPath), so this hook will not run"),
        file=sys.stderr,
    )
    print(f"   Add this line to {where}: {command}", file=sys.stderr)


def _place_hook(hook_path: Path, hook_name: str, paths: dict[str, str], quiet: bool) -> bool:
    """Put rafter's hook at ``hook_path``. False when a rafter hook was there:
    one nobody edited is brought up to date, an edited one is kept and said."""
    template = _get_hook_template(hook_name)
    hook_content = _render_hook(template, paths)

    if not hook_path.exists():
        _write_hook(hook_path, hook_content)
        return True

    existing = hook_path.read_bytes().decode("utf-8", errors="replace")
    marker = f"Rafter Security Pre-{'Push' if hook_name == 'pre-push' else 'Commit'} Hook"
    if marker not in existing:
        import time
        backup_path = hook_path.with_name(f"{hook_name}.backup-{int(time.time() * 1000)}")
        hook_path.rename(backup_path)
        if not quiet:
            rprint(fmt.info(f"Backed up existing hook to: {backup_path.name}"))
        try:
            _write_hook(hook_path, hook_content)
        except (LeftAlone, OSError):
            backup_path.rename(hook_path)
            raise
        return True

    unmodified = _is_unmodified_hook(existing, template, hook_name)
    if unmodified and existing != hook_content:
        import time

        # The stored paths may have been set by hand, so they are not lost.
        def stored(text: str) -> list[str]:
            return [m[0] for m in _STORED_PATH.finditer(text.replace("\r\n", "\n")) if not m[0].endswith("=")]

        backup = None
        if stored(existing) and stored(existing) != stored(hook_content):
            backup = hook_path.with_name(f"{hook_name}.backup-{int(time.time() * 1000)}")
            backup.write_bytes(hook_path.read_bytes())
        _write_hook(hook_path, hook_content)
        if not quiet:
            rprint(fmt.success(f"Updated Rafter {hook_name} hook"))
            if backup:
                print(f"   Its stored paths changed. The previous hook is saved as {backup.name}")
    elif not quiet:
        rprint(fmt.success(f"Rafter {hook_name} hook already installed"))
        if not unmodified:
            print(
                "   It was changed by hand, so it was not updated. For the current version, "
                f"delete {hook_path} and run this again."
            )
    return False


def _install_local_hook(hook_name: str = "pre-commit", quiet: bool = False) -> None:
    """Install hook for the current repository."""
    try:
        # Linked worktrees share the main repository's hooks.
        hooks_dir = _git_path("--git-common-dir") / "hooks"
    except subprocess.CalledProcessError:
        rprint(fmt.error("Not in a git repository"), file=sys.stderr)
        print("   Run this command from inside a git repository", file=sys.stderr)
        raise typer.Exit(code=1)

    hook_path = hooks_dir / hook_name

    hooks_dir.mkdir(parents=True, exist_ok=True)

    paths = _stored_paths()
    placed = _place_hook(hook_path, hook_name, paths, quiet)
    _warn_if_hooks_path_elsewhere(hooks_dir, hook_name)
    _warn_if_runtime_untrusted(hook_name, paths)

    if not placed or quiet:
        return

    rprint(fmt.success(f"Installed Rafter {hook_name} hook"))
    rprint(f"  Location: {hook_path}")
    rprint()
    rprint("The hook will:")
    if hook_name == "pre-push":
        rprint("  - Scan commits being pushed for secrets")
        rprint("  - Block pushes if secrets are detected")
        rprint("  - Can be bypassed with: git push --no-verify (not recommended)")
    else:
        rprint("  - Scan staged files for secrets before each commit")
        rprint("  - Block commits if secrets are detected")
        rprint("  - Can be bypassed with: git commit --no-verify (not recommended)")
    rprint()


def _keep_git_setting(name: str, value: str) -> None:
    """Before writing a global git setting: copy the file, and say the old value if there is one."""
    r = subprocess.run(
        ["git", "config", "--global", "--get", name], capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    old = r.stdout.strip() if r.returncode == 0 else None
    if old == value:
        return
    # The file `git config --global` writes to.
    config = Path(os.environ.get("GIT_CONFIG_GLOBAL") or Path.home() / ".gitconfig")
    xdg = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "git" / "config"
    if not os.environ.get("GIT_CONFIG_GLOBAL") and not config.exists() and xdg.exists():
        config = xdg
    if config.is_file():
        if not config.stat().st_mode & 0o222:
            raise LeftAlone(f"Left {config} unchanged: it is read-only.")
        saved = keep_copy(config, config.read_bytes())
        if old is None:
            note(f"Changing {config}; the previous copy is {saved}")
    if old is not None:
        note(f"git's global {name} was {old}. To go back: git config --global {name} {shlex.quote(old)}")


def _install_global_hook(hook_name: str = "pre-commit", quiet: bool = False) -> None:
    """Install hook globally for all repositories."""
    home = Path.home()
    global_hooks_dir = home / ".rafter" / "git-hooks"
    hook_path = global_hooks_dir / hook_name

    _keep_git_setting("core.hooksPath", str(global_hooks_dir))  # first: it may refuse
    global_hooks_dir.mkdir(parents=True, exist_ok=True)

    paths = _stored_paths()
    placed = _place_hook(hook_path, hook_name, paths, quiet)
    _warn_if_runtime_untrusted(hook_name, paths)

    try:
        subprocess.run(
            ["git", "config", "--global", "core.hooksPath", str(global_hooks_dir)],
            check=True, capture_output=True,
        )
    except subprocess.CalledProcessError:
        rprint(fmt.error("Failed to configure global git hooks"), file=sys.stderr)
        print(f"   Manually run: git config --global core.hooksPath {global_hooks_dir}", file=sys.stderr)
        raise typer.Exit(code=1)

    if quiet:
        return
    if not placed:
        rprint(f"  Git config: core.hooksPath = {global_hooks_dir}")
        return

    rprint(fmt.success(f"Installed Rafter {hook_name} hook globally"))
    rprint(f"  Location: {hook_path}")
    rprint(f"  Git config: core.hooksPath = {global_hooks_dir}")
    rprint()
    rprint("The hook will apply to ALL git repositories on this machine.")
    rprint()
    rprint("To disable globally:")
    rprint("  git config --global --unset core.hooksPath")
    rprint()
    rprint("To install per-repository instead:")
    push_flag = " --push" if hook_name == "pre-push" else ""
    rprint(f"  cd <repo> && rafter agent install-hook{push_flag}")
    rprint()


# ── verify ──────────────────────────────────────────────────────────


@dataclass
class _CheckResult:
    name: str
    passed: bool
    detail: str
    optional: bool = False  # optional checks warn but don't fail exit code
    # True only for an optional check whose platform/integration isn't present
    # on this machine at all (e.g. ~/.cursor doesn't exist). Distinguishes "not
    # applicable here" from "present but misconfigured" so the summary line
    # doesn't count every uninstalled editor as a "core check" (rafter-cli#231).
    not_detected: bool = False


def _check_betterleaks() -> _CheckResult:
    """Check if betterleaks is available and executable. Checks PATH first, then ~/.rafter/bin."""
    name = "Betterleaks"
    bm = BinaryManager()
    # Check PATH first (e.g. Homebrew), then fall back to rafter-managed binary
    bl_path = shutil.which("betterleaks")
    if not bl_path:
        rafter_bin = bm.get_betterleaks_path()
        if rafter_bin.exists():
            bl_path = str(rafter_bin)
    if not bl_path:
        # Soft-degrade if a legacy gitleaks install is still present.
        legacy = bm.find_legacy_gitleaks()
        if legacy:
            return _CheckResult(
                name,
                False,
                f"Not installed; found legacy gitleaks at {legacy}. Run: rafter agent update-betterleaks",
                optional=True,
            )
        return _CheckResult(name, False, f"Not found on PATH or at {bm.get_betterleaks_path()}")

    # Verify the found binary actually works
    result = bm.verify_betterleaks_verbose(binary_path=Path(bl_path))
    if result["ok"]:
        return _CheckResult(name, True, result["stdout"] or bl_path)

    detail = f"Found at {bl_path} but failed to execute"
    if result["stdout"]:
        detail += f"\n   stdout: {result['stdout']}"
    if result["stderr"]:
        detail += f"\n   stderr: {result['stderr']}"
    diag = bm.collect_binary_diagnostics(binary_path=Path(bl_path))
    if diag:
        detail += f"\n{diag}"
    return _CheckResult(name, False, detail)


def _check_config() -> _CheckResult:
    """Check if ~/.rafter/config.json exists and is valid."""
    name = "Config"
    config_path = Path.home() / ".rafter" / "config.json"

    if not config_path.exists():
        return _CheckResult(name, False, f"Not found: {config_path}")

    try:
        json.loads(config_path.read_text(encoding="utf-8-sig", errors="replace"))
        return _CheckResult(name, True, str(config_path))
    except (json.JSONDecodeError, OSError) as e:
        return _CheckResult(name, False, f"Invalid: {config_path} — {e}")


def _check_claude_code() -> _CheckResult:
    """Check if Claude Code integration is healthy."""
    name = "Claude Code"
    home = Path.home()
    claude_dir = home / ".claude"

    if not claude_dir.exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-claude-code' to enable", optional=True, not_detected=True)

    settings_path = claude_dir / "settings.json"
    if not settings_path.exists():
        return _CheckResult(name, False, f"Settings file not found: {settings_path}", optional=True)

    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8-sig", errors="replace"))
    except (json.JSONDecodeError, OSError) as e:
        return _CheckResult(name, False, f"Cannot read settings: {e}", optional=True)

    # Python writes `<rafter path> hook pretool` and Node writes
    # `<node> <entrypoint> hook pretool`, either path possibly quoted.
    hooks = settings.get("hooks", {}).get("PreToolUse", [])
    has_rafter = any(
        any("hook pretool" in str(h.get("command", "")) for h in (entry.get("hooks") or []))
        for entry in hooks
    )
    if not has_rafter:
        return _CheckResult(name, False, "Rafter hooks not installed — run 'rafter agent init --with-claude-code'", optional=True)
    return _CheckResult(name, True, "Hooks installed")


def _check_openclaw() -> _CheckResult:
    """Check if OpenClaw integration is healthy.

    rf-zgwj: ClawHub auto-discovers skills from
    ~/.openclaw/workspace/skills/<name>/SKILL.md. Detect platform via
    ~/.openclaw, then verify the skill at the canonical path.
    """
    name = "OpenClaw"
    home = Path.home()
    openclaw_root = home / ".openclaw"

    if not openclaw_root.exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-openclaw' to enable", optional=True, not_detected=True)

    skill_path = openclaw_root / "workspace" / "skills" / "rafter-security" / "SKILL.md"
    if not skill_path.exists():
        legacy = openclaw_root / "skills" / "rafter-security.md"
        if legacy.exists():
            return _CheckResult(
                name,
                False,
                f"Legacy skill at {legacy} (not loaded by OpenClaw) — re-run 'rafter agent init --with-openclaw' to migrate to {skill_path}",
                optional=True,
            )
        return _CheckResult(name, False, "Rafter skill not installed — run 'rafter agent init --with-openclaw'", optional=True)

    version = ""
    try:
        content = skill_path.read_text(encoding="utf-8")
        match = re.search(r"^version:\s*(.+)$", content, re.MULTILINE)
        if match:
            version = match.group(1).strip()
    except OSError:
        pass

    detail = f"Rafter skill installed{f' (v{version})' if version else ''}"
    return _CheckResult(name, True, detail)


def _check_codex() -> _CheckResult:
    """Check if Codex CLI integration is healthy."""
    name = "Codex CLI"
    home = Path.home()

    if not (home / ".codex").exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-codex' to enable", optional=True, not_detected=True)

    skill_path = home / ".agents" / "skills" / "rafter" / "SKILL.md"
    if not skill_path.exists():
        return _CheckResult(name, False, "Rafter skills not installed — run 'rafter agent init --with-codex'", optional=True)

    return _CheckResult(name, True, f"Skills installed ({home / '.agents' / 'skills'})")


def _check_gemini() -> _CheckResult:
    """Check if Gemini CLI integration is healthy (rf-65zg Python parity)."""
    name = "Gemini CLI"
    home = Path.home()
    gemini_dir = home / ".gemini"

    if not gemini_dir.exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-gemini' to enable", optional=True, not_detected=True)

    settings_path = gemini_dir / "settings.json"
    if not settings_path.exists():
        return _CheckResult(name, False, f"Settings file not found: {settings_path} — run 'rafter agent init --with-gemini'", optional=True)

    try:
        settings = json.loads(settings_path.read_text(encoding="utf-8-sig", errors="replace"))
    except (json.JSONDecodeError, OSError) as e:
        return _CheckResult(name, False, f"Cannot read settings: {e}", optional=True)

    if not settings.get("mcpServers", {}).get("rafter"):
        return _CheckResult(name, False, "Rafter MCP server not configured — run 'rafter agent init --with-gemini'", optional=True)
    return _CheckResult(name, True, "MCP server configured")


def _check_cursor() -> _CheckResult:
    """Check if Cursor integration is healthy (rf-65zg Python parity)."""
    name = "Cursor"
    home = Path.home()
    cursor_dir = home / ".cursor"

    if not cursor_dir.exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-cursor' to enable", optional=True, not_detected=True)

    mcp_path = cursor_dir / "mcp.json"
    if not mcp_path.exists():
        return _CheckResult(name, False, f"MCP config not found: {mcp_path} — run 'rafter agent init --with-cursor'", optional=True)

    try:
        cfg = json.loads(mcp_path.read_text(encoding="utf-8-sig", errors="replace"))
    except (json.JSONDecodeError, OSError) as e:
        return _CheckResult(name, False, f"Cannot read config: {e}", optional=True)

    if not cfg.get("mcpServers", {}).get("rafter"):
        return _CheckResult(name, False, "Rafter MCP server not configured — run 'rafter agent init --with-cursor'", optional=True)
    return _CheckResult(name, True, "MCP server configured")


def _check_windsurf() -> _CheckResult:
    """Check if Windsurf integration is healthy (rf-65zg Python parity)."""
    name = "Windsurf"
    home = Path.home()
    windsurf_dir = home / ".codeium" / "windsurf"

    if not windsurf_dir.exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-windsurf' to enable", optional=True, not_detected=True)

    mcp_path = windsurf_dir / "mcp_config.json"
    if not mcp_path.exists():
        return _CheckResult(name, False, f"MCP config not found: {mcp_path} — run 'rafter agent init --with-windsurf'", optional=True)

    try:
        cfg = json.loads(mcp_path.read_text(encoding="utf-8-sig", errors="replace"))
    except (json.JSONDecodeError, OSError) as e:
        return _CheckResult(name, False, f"Cannot read config: {e}", optional=True)

    if not cfg.get("mcpServers", {}).get("rafter"):
        return _CheckResult(name, False, "Rafter MCP server not configured — run 'rafter agent init --with-windsurf'", optional=True)
    return _CheckResult(name, True, "MCP server configured")


def _check_continue_dev() -> _CheckResult:
    """Check if Continue.dev integration is healthy (rf-65zg)."""
    name = "Continue.dev"
    home = Path.home()
    continue_dir = home / ".continue"

    if not continue_dir.exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-continue' to enable", optional=True, not_detected=True)

    config_path = continue_dir / "config.json"
    if not config_path.exists():
        return _CheckResult(name, False, f"MCP config not found: {config_path} — run 'rafter agent init --with-continue'", optional=True)

    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8-sig", errors="replace"))
    except (json.JSONDecodeError, OSError) as e:
        return _CheckResult(name, False, f"Cannot read config: {e}", optional=True)

    servers = cfg.get("mcpServers")
    has_rafter = False
    if isinstance(servers, list):
        has_rafter = any(s.get("name") == "rafter" for s in servers if isinstance(s, dict))
    elif isinstance(servers, dict):
        has_rafter = "rafter" in servers
    if not has_rafter:
        return _CheckResult(name, False, "Rafter MCP server not configured — run 'rafter agent init --with-continue'", optional=True)
    return _CheckResult(name, True, "MCP server configured")


def _check_aider() -> _CheckResult:
    """Check if Aider integration is healthy (rf-65zg).

    Aider has no platform dir; presence of .aider.conf.yml is the signal. We
    prefer a project-local config (rf-du2o ships at --local scope too); fall
    back to ~/.aider.conf.yml.
    """
    name = "Aider"
    home = Path.home()
    user_conf = home / ".aider.conf.yml"
    project_conf = Path.cwd() / ".aider.conf.yml"

    conf = project_conf if project_conf.exists() else user_conf if user_conf.exists() else None
    if conf is None:
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-aider' to enable", optional=True, not_detected=True)

    try:
        raw = conf.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as e:
        return _CheckResult(name, False, f"Cannot read config: {e}", optional=True)

    try:
        parsed = yaml.safe_load(raw) or {}
    except yaml.YAMLError:
        if "RAFTER.md" not in raw:
            return _CheckResult(name, False, "RAFTER.md not in read: list — run 'rafter agent init --with-aider'", optional=True)
        return _CheckResult(name, True, "RAFTER.md in read: list (config not strict-YAML)")

    reads = parsed.get("read") if isinstance(parsed, dict) else None
    read_list: list[str] = []
    if isinstance(reads, list):
        read_list = [str(p) for p in reads]
    elif isinstance(reads, str):
        read_list = [reads]
    if "RAFTER.md" not in read_list:
        return _CheckResult(name, False, f"RAFTER.md not in read: list ({conf}) — run 'rafter agent init --with-aider'", optional=True)

    rafter_md = (project_conf.parent / "RAFTER.md") if conf == project_conf else (user_conf.parent / "RAFTER.md")
    if not rafter_md.exists():
        return _CheckResult(name, False, f"RAFTER.md missing at {rafter_md} — run 'rafter agent init --with-aider'", optional=True)

    return _CheckResult(name, True, f"RAFTER.md + read: entry in {conf}")


def _check_hermes() -> _CheckResult:
    """Check if Hermes integration is healthy (sable-gyw).

    Hermes uses ~/.hermes/config.yaml with a snake_case ``mcp_servers:`` block
    (MCP-only v0 — no hook surface confirmed yet).
    """
    name = "Hermes"
    home = Path.home()
    hermes_dir = home / ".hermes"

    if not hermes_dir.exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-hermes' to enable", optional=True, not_detected=True)

    config_path = hermes_dir / "config.yaml"
    if not config_path.exists():
        return _CheckResult(name, False, f"Config not found: {config_path} — run 'rafter agent init --with-hermes'", optional=True)

    try:
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8-sig", errors="replace")) or {}
    except (OSError, yaml.YAMLError) as e:
        return _CheckResult(name, False, f"Cannot read config: {e}", optional=True)

    servers = loaded.get("mcp_servers") if isinstance(loaded, dict) else None
    if not (isinstance(servers, dict) and servers.get("rafter")):
        return _CheckResult(name, False, "Rafter MCP server not configured — run 'rafter agent init --with-hermes'", optional=True)
    return _CheckResult(name, True, "MCP server configured")


def _check_opencode() -> _CheckResult:
    """Check if OpenCode integration is healthy (sable-l8e5).

    OpenCode uses ~/.config/opencode/opencode.json with an ``mcp`` block
    (local/stdio servers carry type: "local").
    """
    name = "OpenCode"
    home = Path.home()
    opencode_dir = home / ".config" / "opencode"

    if not opencode_dir.exists():
        return _CheckResult(name, False, "Not detected — run 'rafter agent init --with-opencode' to enable", optional=True, not_detected=True)

    config_path = opencode_dir / "opencode.json"
    if not config_path.exists():
        return _CheckResult(name, False, f"Config not found: {config_path} — run 'rafter agent init --with-opencode'", optional=True)

    try:
        loaded = json.loads(config_path.read_text(encoding="utf-8-sig", errors="replace")) or {}
    except (OSError, json.JSONDecodeError, ValueError) as e:
        return _CheckResult(name, False, f"Cannot read config: {e}", optional=True)

    servers = loaded.get("mcp") if isinstance(loaded, dict) else None
    if not (isinstance(servers, dict) and servers.get("rafter")):
        return _CheckResult(name, False, "Rafter MCP server not configured — run 'rafter agent init --with-opencode'", optional=True)
    return _CheckResult(name, True, "MCP server configured")


def _probe_claude_code() -> _CheckResult:
    """Runtime probe of the Claude Code hook integration (rf-65zg).

    Synthesizes a Claude PreToolUse stdin payload, invokes `rafter hook
    pretool`, and asserts ~/.rafter/audit.jsonl received a
    `command_intercepted` entry for the unique sentinel command. Catches
    the rf-luk-style "wrote file but the command never fires" failure
    without driving Claude Code itself.
    """
    name = "Claude Code (probe)"
    home = Path.home()
    settings_path = home / ".claude" / "settings.json"
    if not settings_path.exists():
        return _CheckResult(name, False, "Not installed — skip", optional=True)

    sentinel = f"rafter-probe-{os.getpid()}-{int(time.time() * 1000)}"
    probe_command = f"rm -rf /tmp/{sentinel}"
    payload = json.dumps({
        "session_id": sentinel,
        "transcript_path": "",
        "cwd": str(Path.cwd()),
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": probe_command},
    })

    audit_path = home / ".rafter" / "audit.jsonl"
    size_before = audit_path.stat().st_size if audit_path.exists() else 0

    try:
        result = subprocess.run(
            [sys.executable, "-m", "rafter_cli", "hook", "pretool"],
            input=payload,
            capture_output=True,
            text=True, encoding="utf-8", errors="replace",
            timeout=10,
        )
    except (subprocess.TimeoutExpired, OSError) as e:
        return _CheckResult(name, False, f"rafter hook pretool failed to spawn: {e}")

    if not audit_path.exists():
        return _CheckResult(name, False, f"Hook ran but {audit_path} was not created (exit={result.returncode})")

    new_content = audit_path.read_bytes()[size_before:].decode("utf-8", "replace")
    hit = False
    for line in new_content.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        # Audit logger nests the command under entry.action.command; older
        # writers may flatten — accept either shape.
        cmd = str((entry.get("action") or {}).get("command") or entry.get("command") or "")
        if entry.get("eventType") == "command_intercepted" and sentinel in cmd:
            hit = True
            break

    if not hit:
        return _CheckResult(
            name,
            False,
            f'Probe ran (exit={result.returncode}) but no command_intercepted entry for sentinel "{sentinel}" landed in {audit_path}',
        )

    return _CheckResult(name, True, f"Probe fired → command_intercepted recorded in {audit_path}")


@agent_app.command()
def verify(
    json_output: bool = typer.Option(False, "--json", help="Emit results as JSON (one object per check + summary)"),
    probe: bool = typer.Option(
        False,
        "--probe",
        help=(
            "Runtime probe: invoke rafter hook commands with synthetic platform-format "
            "payloads and assert ~/.rafter/audit.jsonl recorded the interception. "
            "Catches the 'wrote file but never fires' failure mode (rf-65zg)."
        ),
    ),
):
    """Check agent security integration status."""
    if not json_output:
        rprint(fmt.header("Rafter Agent Verify"))
        rprint(fmt.divider())
        rprint()

    results = [
        _check_config(),
        _check_betterleaks(),
        _check_claude_code(),
        _check_openclaw(),
        _check_codex(),
        _check_gemini(),
        _check_cursor(),
        _check_windsurf(),
        _check_continue_dev(),
        _check_aider(),
        _check_hermes(),
        _check_opencode(),
    ]

    if probe:
        # Only Claude Code has a probe today (rf-65zg). Codex/Cursor/Gemini
        # hook payloads can be added in follow-ups.
        results.append(_probe_claude_code())

    # Informational only: an out-of-date install never fails verify.
    from .agent_update import install_staleness, reconcile_lines, staleness_line
    staleness = install_staleness(Path.home(), "user")

    hard_failed = [r for r in results if not r.passed and not r.optional]
    warned = [r for r in results if not r.passed and r.optional]
    passed = [r for r in results if r.passed]

    if json_output:
        payload = {
            "checks": [
                {
                    "name": r.name,
                    "status": "pass" if r.passed else "warn" if r.optional else "fail",
                    "detail": r.detail,
                }
                for r in results
            ],
            "summary": {
                "passed": len(passed),
                "warned": len(warned),
                "failed": len(hard_failed),
                "total": len(results),
                "probe": probe,
            },
            "stale": staleness.stale,
            "installed_version": staleness.installed_version,
            "needs_reconcile": [str(p) for p in staleness.needs_reconcile],
        }
        sys.stdout.write(json.dumps(payload) + "\n")
    else:
        for r in results:
            if r.passed:
                rprint(fmt.success(f"{r.name}: {r.detail}"))
            elif r.optional:
                rprint(fmt.warning(f"{r.name}: {r.detail}"))
            else:
                rprint(fmt.error(f"{r.name}: FAIL — {r.detail}"))

        rprint()
        # "Core checks" excludes optional integrations that simply aren't
        # present on this machine — those were never candidates to pass, so
        # counting them in the denominator (and calling them "core" in the
        # same breath as "optional") misrepresents a healthy install as a
        # mostly-failing one (rafter-cli#231). An optional check that IS
        # applicable here but still failed (e.g. hooks installed but
        # disabled) still counts as core: it's a real, actionable warning.
        not_applicable = [r for r in results if not r.passed and r.optional and r.not_detected]
        core_results = [r for r in results if not (r.optional and r.not_detected)]
        core_warned = [r for r in core_results if not r.passed and r.optional]
        if not hard_failed:
            notes = []
            if core_warned:
                notes.append(f"{len(core_warned)} optional check{'s' if len(core_warned) != 1 else ''} not configured")
            if not_applicable:
                notes.append(f"{len(not_applicable)} optional integration{'s' if len(not_applicable) != 1 else ''} not detected")
            warn_note = f" ({', '.join(notes)})" if notes else ""
            rprint(fmt.success(f"{len(passed)}/{len(core_results)} core checks passed{warn_note}"))
        else:
            rprint(fmt.error(f"{len(hard_failed)} check{'s' if len(hard_failed) != 1 else ''} failed"))
        if staleness.stale:
            InstallOutput().warn(fmt.warning(staleness_line(staleness)))
        reconcile = reconcile_lines(staleness)
        if reconcile:
            InstallOutput().warn(fmt.warning("\n".join(reconcile)))
        rprint()

    if hard_failed:
        raise typer.Exit(code=1)


# ── audit-skill ──────────────────────────────────────────────────────

# High-risk command patterns for skill auditing
_HIGH_RISK_PATTERNS: list[dict[str, str]] = [
    {"pattern": r"rm\s+-rf\s+/(?!\w)", "name": "rm -rf /"},
    {"pattern": r"sudo\s+rm", "name": "sudo rm"},
    {"pattern": r"curl[^|]*\|\s*(?:ba)?sh", "name": "curl | sh"},
    {"pattern": r"wget[^|]*\|\s*(?:ba)?sh", "name": "wget | sh"},
    {"pattern": r"eval\s*\(", "name": "eval()"},
    {"pattern": r"exec\s*\(", "name": "exec()"},
    {"pattern": r"chmod\s+777", "name": "chmod 777"},
    {"pattern": r":\(\)\{\s*:\|:&\s*\};:", "name": "fork bomb"},
    {"pattern": r"dd\s+if=/dev/(?:zero|random)\s+of=/dev", "name": "dd to device"},
    {"pattern": r"mkfs", "name": "mkfs (format)"},
    {"pattern": r"base64\s+-d[^|]*\|\s*(?:ba)?sh", "name": "base64 decode | sh"},
]


@dataclass
class QuickScanResults:
    secrets: int
    urls: list[str]
    high_risk_commands: list[dict[str, Any]]


def _run_quick_scan(content: str) -> QuickScanResults:
    """Run deterministic security analysis on skill content."""
    # 1. Scan for secrets
    engine = PatternEngine(DEFAULT_SECRET_PATTERNS)
    secret_matches = engine.scan(content)

    # 2. Extract URLs
    url_regex = re.compile(r"https?://[^\s<>\"]+", re.IGNORECASE)
    urls = list(dict.fromkeys(url_regex.findall(content)))  # deduplicate, preserve order

    # 3. Detect high-risk commands
    commands: list[dict[str, Any]] = []
    for hp in _HIGH_RISK_PATTERNS:
        compiled = re.compile(hp["pattern"], re.IGNORECASE)
        for m in compiled.finditer(content):
            line_number = content[:m.start()].count("\n") + 1
            commands.append({"command": hp["name"], "line": line_number})

    return QuickScanResults(
        secrets=len(secret_matches),
        urls=urls,
        high_risk_commands=commands,
    )


def _display_quick_scan(scan: QuickScanResults, skill_name: str) -> None:
    """Render human-readable quick scan results."""
    print("\n\U0001f4ca Quick Scan Results")
    print("\u2550" * 60)

    # Secrets
    if scan.secrets == 0:
        print("\u2713 Secrets: None detected")
    else:
        print(f"\u26a0\ufe0f  Secrets: {scan.secrets} found")
        print("   \u2192 API keys, tokens, or credentials detected")
        print("   \u2192 Run: rafter secrets <path> for details")

    # URLs
    if not scan.urls:
        print("\u2713 External URLs: None")
    else:
        print(f"\u26a0\ufe0f  External URLs: {len(scan.urls)} found")
        for url in scan.urls[:5]:
            print(f"   \u2022 {url}")
        if len(scan.urls) > 5:
            print(f"   ... and {len(scan.urls) - 5} more")

    # High-risk commands
    if not scan.high_risk_commands:
        print("\u2713 High-risk commands: None detected")
    else:
        print(f"\u26a0\ufe0f  High-risk commands: {len(scan.high_risk_commands)} found")
        for cmd in scan.high_risk_commands[:5]:
            print(f"   \u2022 {cmd['command']} (line {cmd['line']})")
        if len(scan.high_risk_commands) > 5:
            print(f"   ... and {len(scan.high_risk_commands) - 5} more")

    print()


def _generate_manual_review_prompt(
    skill_name: str,
    skill_path: str,
    scan: QuickScanResults,
    content: str,
) -> str:
    """Construct a security assessment prompt for external AI review."""
    urls_detail = ""
    if scan.urls:
        urls_detail = "\n  " + "\n  ".join(scan.urls)

    commands_detail = ""
    if scan.high_risk_commands:
        commands_detail = "\n  " + "\n  ".join(
            f"{c['command']} (line {c['line']})" for c in scan.high_risk_commands
        )

    return f"""You are reviewing a Claude Code skill for security issues. Analyze the skill below and provide:

1. **Security Assessment**: Evaluate trustworthiness, identify risks
2. **External Dependencies**: Review URLs, APIs, network calls - are they trustworthy?
3. **Command Safety**: Analyze shell commands - any dangerous patterns?
4. **Bundled Resources**: Check for suspicious scripts, images, binaries
5. **Prompt Injection Risks**: Could malicious input exploit this skill?
6. **Data Exfiltration**: Does it send sensitive data externally?
7. **Credential Handling**: How are API keys/secrets managed?
8. **Input Validation**: Is user input properly sanitized?
9. **File System Access**: What files does it read/write?
10. **Scope Alignment**: Does behavior match stated purpose?
11. **Recommendations**: Should I install this? What precautions?

**Skill**: {skill_name}
**Path**: {skill_path}

**Quick Scan Findings**:
- Secrets detected: {scan.secrets}
- External URLs: {len(scan.urls)}{urls_detail}
- High-risk commands: {len(scan.high_risk_commands)}{commands_detail}

**Skill Content**:
```markdown
{content}
```

Provide a clear risk rating (LOW/MEDIUM/HIGH/CRITICAL) and actionable recommendations."""


def _display_deep_scan(deep, skill_name: str) -> None:
    """Render human-readable skill-scanner (deep engine) results."""
    print("\n\U0001f50e Deep Scan Results (skill-scanner)")
    print("═" * 60)
    if not deep.available:
        print("⚠️  skill-scanner not available")
        return
    if deep.error:
        print(f"⚠️  Deep scan error: {deep.error}")
        return
    actionable = [f for f in deep.findings if f.severity in ("critical", "high", "medium")]
    if not actionable:
        print("✓ No critical/high/medium findings")
    else:
        print(f"⚠️  {len(actionable)} finding(s) (max severity: {deep.max_severity})")
        for f in actionable[:10]:
            loc = f" (line {f.line})" if f.line else ""
            print(f"   • [{f.severity.upper()}] {f.category}: {f.title}{loc}")
        if len(actionable) > 10:
            print(f"   ... and {len(actionable) - 10} more")
    if deep.analyzers_used:
        print(f"   analyzers: {', '.join(deep.analyzers_used)} (offline only)")
    print()


@agent_app.command("audit-skill")
def audit_skill(
    skill_path: str = typer.Argument(..., help="Path to skill file to audit"),
    skip_openclaw: bool = typer.Option(False, "--skip-openclaw", help="Skip OpenClaw integration, show manual review prompt"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    deep: bool = typer.Option(
        False,
        "--deep",
        help=(
            "Run the optional DEEP engine (Cisco AI Defense skill-scanner) in "
            "addition to the quick scan. Offline analyzers only — no LLM/cloud/"
            "network. Requires `cisco-ai-skill-scanner` to be installed."
        ),
    ),
    engine: str = typer.Option(
        None,
        "--engine",
        help="Deep engine selector. 'skill-scanner' is equivalent to --deep.",
    ),
) -> None:
    """\\[deprecated] Security audit of a Claude Code skill file — use `rafter skill review` instead."""
    if not json_output:
        print(
            "[deprecated] `rafter agent audit-skill` is deprecated; use `rafter skill review <path-or-url>` instead.",
            file=sys.stderr,
        )
    # Validate target exists. Accept either a skill *file* (.md) or a skill
    # *directory*. The deep engine (--deep) is most thorough on a directory,
    # where it can also see bundled scripts / .pyc; the quick scan reads the
    # directory's SKILL.md (or the file itself).
    resolved = Path(skill_path).resolve()
    if not resolved.exists():
        print(f"Error: Skill path not found: {skill_path}", file=sys.stderr)
        raise typer.Exit(code=2)

    if resolved.is_dir():
        skill_md = resolved / "SKILL.md"
        if skill_md.is_file():
            skill_content = skill_md.read_text(encoding="utf-8", errors="replace")
        else:
            # No SKILL.md to quick-scan; the deep engine can still scan the
            # directory's contents. Quick scan simply finds nothing.
            skill_content = ""
        skill_name = resolved.name
    else:
        skill_content = resolved.read_text(encoding="utf-8", errors="replace")
        skill_name = resolved.name

    # Run deterministic analysis
    if not json_output:
        print(f"\n\U0001f50d Auditing skill: {skill_name}\n")
        print("\u2550" * 60)
        print("Running quick security scan...\n")

    quick_scan = _run_quick_scan(skill_content)

    # Display quick scan results
    if not json_output:
        _display_quick_scan(quick_scan, skill_name)

    # Optional DEEP engine (skill-scanner) — opt-in via --deep or
    # --engine skill-scanner. Offline analyzers only; preserves our
    # no-telemetry default (sable-7g7).
    want_deep = deep or (engine == "skill-scanner")
    if engine is not None and engine != "skill-scanner":
        print(
            f"Error: unknown --engine '{engine}' (supported: skill-scanner)",
            file=sys.stderr,
        )
        raise typer.Exit(code=2)

    deep_result = None
    if want_deep:
        from ..scanners.skill_scanner import SkillScanner

        scanner = SkillScanner()
        if not scanner.is_available():
            # --deep requested but tool missing: clear hint, non-zero exit,
            # don't crash.
            from ..scanners.skill_scanner import INSTALL_HINT

            print(INSTALL_HINT, file=sys.stderr)
            raise typer.Exit(code=2)
        deep_result = scanner.scan_path(str(resolved))
        if deep_result.error:
            print(f"Error: deep scan failed: {deep_result.error}", file=sys.stderr)
            raise typer.Exit(code=2)
        if not json_output:
            _display_deep_scan(deep_result, skill_name)

    # Check OpenClaw availability
    skill_manager = SkillManager()
    openclaw_available = skill_manager.is_openclaw_installed()
    rafter_skill_installed = skill_manager.is_rafter_skill_installed()

    quick_has_findings = quick_scan.secrets > 0 or len(quick_scan.high_risk_commands) > 0
    deep_has_findings = deep_result.has_findings if deep_result else False

    if json_output:
        result = {
            "skill": skill_name,
            "path": str(resolved),
            "quickScan": {
                "secrets": quick_scan.secrets,
                "urls": quick_scan.urls,
                "highRiskCommands": quick_scan.high_risk_commands,
            },
            "openClawAvailable": openclaw_available,
            "rafterSkillInstalled": rafter_skill_installed,
        }
        if deep_result is not None:
            result["deepScan"] = {
                "engine": "skill-scanner",
                "maxSeverity": deep_result.max_severity,
                "analyzersUsed": deep_result.analyzers_used,
                "findings": [f.to_dict() for f in deep_result.findings],
            }
        has_findings = quick_has_findings or deep_has_findings
        print(json.dumps(result, indent=2))
        raise typer.Exit(code=1 if has_findings else 0)

    # Check if we can use OpenClaw
    if openclaw_available and not skip_openclaw:
        if not rafter_skill_installed:
            print("\n\u26a0\ufe0f  Rafter Security skill not installed in OpenClaw.")
            print("   Run: rafter agent init\n")
        else:
            print("\n\U0001f916 For comprehensive security review:\n")
            print("   1. Open OpenClaw")
            print(f"   2. Run: /rafter-audit-skill {resolved}")
            print("\n   The auditor will analyze:")
            print("   \u2022 Trust & attribution")
            print("   \u2022 Network security")
            print("   \u2022 Command execution risks")
            print("   \u2022 File system access")
            print("   \u2022 Credential handling")
            print("   \u2022 Input validation & injection risks")
            print("   \u2022 Data exfiltration patterns")
            print("   \u2022 Obfuscation techniques")
            print("   \u2022 Scope & intent alignment")
            print("   \u2022 Error handling & info disclosure")
            print("   \u2022 Dependencies & supply chain")
            print("   \u2022 Environment manipulation\n")
    else:
        # OpenClaw not available or skipped — show manual review prompt
        print("\n\U0001f4cb Manual Security Review Prompt\n")
        print("\u2550" * 60)
        print("\nCopy the following to your AI assistant for review:\n")
        print("\u2500" * 60)
        print(_generate_manual_review_prompt(skill_name, str(resolved), quick_scan, skill_content))
        print("\u2500" * 60)

    print()

    if quick_has_findings or deep_has_findings:
        raise typer.Exit(code=1)


# ── update-betterleaks ───────────────────────────────────────────────────


@agent_app.command("update-betterleaks")
def update_betterleaks(
    version: str = typer.Option(
        None,
        "--version",
        help="Betterleaks version to install (default: bundled version)",
    ),
):
    """Update (or reinstall) the managed betterleaks binary."""
    from ..utils.binary_manager import BETTERLEAKS_VERSION

    target_version = version or BETTERLEAKS_VERSION
    bm = BinaryManager()

    if not bm.is_platform_supported():
        rprint(fmt.error(
            f"Betterleaks not available for {bm._sys_platform()}/{bm._machine()}"
        ))
        raise typer.Exit(code=1)

    rafter_bin = bm.get_betterleaks_path()
    if rafter_bin.exists():
        result = bm.verify_betterleaks_verbose()
        if result["ok"]:
            rprint(fmt.info(f"Current: {result['stdout']}"))
        else:
            rprint(fmt.warning(f"Current binary at {rafter_bin} is not working"))
    else:
        rprint(fmt.info("Betterleaks not currently installed (managed binary)"))

    rprint(fmt.info(f"Installing betterleaks v{target_version}..."))
    rprint()

    try:
        bm.download_betterleaks(on_progress=typer.echo, version=target_version)
        rprint()
        result = bm.verify_betterleaks_verbose()
        rprint(fmt.success(f"Betterleaks updated: {result['stdout']}"))
        rprint(fmt.info(f"  Binary: {rafter_bin}"))
    except Exception as err:
        rprint()
        rprint(fmt.error(f"Update failed: {err}"))
        rprint(fmt.info(
            "To fix: install betterleaks manually "
            "(https://github.com/betterleaks/betterleaks/releases) "
            "and ensure it is on PATH."
        ))
        raise typer.Exit(code=1)


@agent_app.command("update-skill-scanner")
def update_skill_scanner(
    version: str = typer.Option(
        None,
        "--version",
        help="skill-scanner version to install (default: pinned version)",
    ),
):
    """Install or update the optional `skill-scanner` deep engine (skill review --deep).

    Installs Cisco AI Defense's skill-scanner in an isolated environment (uv tool,
    or pip --user fallback). This is a heavy third-party package and its
    transitive dependencies; it is NOT bundled with Rafter and is only used when
    you pass --deep. The deep engine still runs OFFLINE analyzers only.
    """
    from ..scanners.skill_scanner import (
        SkillScannerInstaller,
        SKILL_SCANNER_VERSION,
    )

    target_version = version or SKILL_SCANNER_VERSION
    installer = SkillScannerInstaller()

    existing = shutil.which("skill-scanner")
    if existing:
        rprint(fmt.info(f"Current skill-scanner: {existing}"))
    else:
        rprint(fmt.info("skill-scanner not currently on PATH"))

    rprint(fmt.warning(
        "skill-scanner is a heavy third-party package (pulls litellm, fastapi, "
        "yara-x, …). Installing it in an isolated environment."
    ))
    rprint(fmt.info(f"Installing skill-scanner v{target_version}..."))
    rprint()

    result = installer.install(version=target_version, on_progress=typer.echo)
    rprint()
    if not result.ok:
        rprint(fmt.error(f"Install failed: {result.message}"))
        rprint(fmt.info(
            "To fix: install manually with `uv tool install "
            "cisco-ai-skill-scanner` (or `pip install --user "
            "cisco-ai-skill-scanner`) and ensure `skill-scanner` is on PATH."
        ))
        raise typer.Exit(code=1)

    rprint(fmt.success(f"skill-scanner installed (via {result.via}): {result.message}"))
    rprint(fmt.info("Run `rafter skill review <path> --deep` to use it."))


@agent_app.command("remove-skill-scanner")
def remove_skill_scanner():
    """Uninstall the optional `skill-scanner` deep engine (inverse of update-skill-scanner).

    Removes the managed install (uv tool, or pip fallback). Safe to run when it
    isn't installed. Your skills and Rafter's own dependencies are untouched.
    """
    from ..scanners.skill_scanner import SkillScannerInstaller

    result = SkillScannerInstaller().uninstall(on_progress=typer.echo)
    rprint()
    if not result.ok:
        rprint(fmt.error(f"Uninstall failed: {result.message}"))
        raise typer.Exit(code=1)
    rprint(fmt.success(f"skill-scanner removed: {result.message}"))


# ── agent status ─────────────────────────────────────────────────────────

@agent_app.command("status")
def status(
    json_output: bool = typer.Option(False, "--json", help="Output status as JSON"),
):
    """Show agent security status dashboard."""
    from ..core.config_schema import get_audit_log_path, get_rafter_dir

    rafter_dir = get_rafter_dir()
    audit_path = get_audit_log_path()
    config_path = rafter_dir / "config.json"

    if json_output:
        print(json.dumps(_agent_status_json(config_path, audit_path), indent=2))
        return

    print("Rafter Agent Status")
    print("=" * 50)

    from .agent_update import install_staleness, reconcile_lines, staleness_line
    staleness = install_staleness(Path.home(), "user")
    if staleness.stale:
        print(f"\n{staleness_line(staleness)}")
    reconcile = reconcile_lines(staleness)
    if reconcile:
        print("\n" + "\n".join(reconcile))

    # --- Config ---
    if config_path.exists():
        try:
            cfg = ConfigManager().load()
            print(f"\nConfig:       {config_path}")
            print(f"Risk level:   {cfg.agent.risk_level}")
        except Exception:
            print(f"\nConfig:       {config_path} (parse error)")
    else:
        print(f"\nConfig:       not found — run: rafter agent init")

    # --- Hook off-switch (trusted-source only: env / global config) ---
    from ..core.hook_control import resolve_hook_control

    c = resolve_hook_control()

    def _describe(on: bool, src: str) -> str:
        if on:
            return "active"
        via = "RAFTER_DISABLE_* env" if src == "env" else "global config"
        return f"DISABLED (via {via})"

    if not c.hook_enabled:
        print(f"Hooks:        {_describe(False, c.source_hook)}")
    elif not c.secret_scan_enabled or not c.command_policy_enabled:
        print("Hooks:        active (partial)")
        print(f"  secret scan:    {_describe(c.secret_scan_enabled, c.source_secret_scan)}")
        print(f"  command policy: {_describe(c.command_policy_enabled, c.source_command_policy)}")
    else:
        print("Hooks:        active")

    # --- Betterleaks ---
    bm = BinaryManager()
    bl_local = bm.get_betterleaks_path()
    if shutil.which("betterleaks"):
        try:
            ver = subprocess.run(["betterleaks", "version"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5)
            print(f"Betterleaks:  {ver.stdout.strip()} (PATH)")
        except Exception:
            print("Betterleaks:  on PATH (version check failed)")
    elif bl_local.exists():
        print(f"Betterleaks:  {bl_local} (local)")
    else:
        legacy = bm.find_legacy_gitleaks()
        if legacy:
            print(f"Betterleaks:  not found — legacy gitleaks at {legacy}; run: rafter agent update-betterleaks")
        else:
            print("Betterleaks:  not found — run: rafter agent init --with-betterleaks")

    # --- Claude Code hooks ---
    claude_dir = Path.home() / ".claude"
    settings_path = claude_dir / "settings.json"
    pretool_ok = posttool_ok = False
    if settings_path.exists():
        try:
            settings = json.loads(settings_path.read_text(encoding="utf-8-sig", errors="replace"))
            hooks = settings.get("hooks", {})
            for hook_entry in hooks.get("PreToolUse", []):
                for h in hook_entry.get("hooks", []):
                    if "hook pretool" in h.get("command", ""):
                        pretool_ok = True
            for hook_entry in hooks.get("PostToolUse", []):
                for h in hook_entry.get("hooks", []):
                    if "hook posttool" in h.get("command", ""):
                        posttool_ok = True
        except Exception:
            pass
    pretool_status = "installed" if pretool_ok else "not installed — run: rafter agent init --with-claude-code"
    posttool_status = "installed" if posttool_ok else "not installed — run: rafter agent init --with-claude-code"
    print(f"PreToolUse:   {pretool_status}")
    print(f"PostToolUse:  {posttool_status}")

    # --- OpenClaw skill ---
    # rf-zgwj moved the skill to the canonical ClawHub workspace path
    # (~/.openclaw/workspace/skills/rafter-security/SKILL.md) and strips the
    # legacy flat file. Detect via SkillManager so this matches `agent verify`
    # and the installer — checking the legacy path here is a false negative.
    skill_manager = SkillManager()
    if skill_manager.is_rafter_skill_installed():
        print(f"OpenClaw:     skill installed ({skill_manager.get_rafter_skill_path()})")
    elif skill_manager.is_openclaw_installed():
        if skill_manager.has_legacy_rafter_skill():
            print(f"OpenClaw:     legacy skill at {skill_manager.get_legacy_rafter_skill_path()} (not loaded) — run: rafter agent init --with-openclaw to migrate")
        else:
            print("OpenClaw:     detected but skill missing — run: rafter agent init --with-openclaw")
    else:
        print("OpenClaw:     not detected (optional)")

    # --- Codex CLI skills ---
    codex_dir = Path.home() / ".codex"
    codex_skill_path = Path.home() / ".agents" / "skills" / "rafter" / "SKILL.md"
    if codex_skill_path.exists():
        print(f"Codex CLI:    skills installed ({Path.home() / '.agents' / 'skills'})")
    elif codex_dir.exists():
        print("Codex CLI:    detected but skills missing — run: rafter agent init --with-codex")
    else:
        print("Codex CLI:    not detected (optional)")

    # --- MCP-native AI engine integrations ---
    home = Path.home()
    mcp_agents = [
        {"name": "Gemini CLI", "flag": "--with-gemini", "config_dir": home / ".gemini", "config_file": home / ".gemini" / "settings.json", "needle": "rafter"},
        {"name": "Cursor", "flag": "--with-cursor", "config_dir": home / ".cursor", "config_file": home / ".cursor" / "mcp.json", "needle": "rafter"},
        {"name": "Windsurf", "flag": "--with-windsurf", "config_dir": home / ".codeium" / "windsurf", "config_file": home / ".codeium" / "windsurf" / "mcp_config.json", "needle": "rafter"},
        {"name": "Continue.dev", "flag": "--with-continue", "config_dir": home / ".continue", "config_file": home / ".continue" / "config.json", "needle": "rafter"},
        {"name": "Hermes", "flag": "--with-hermes", "config_dir": home / ".hermes", "config_file": home / ".hermes" / "config.yaml", "needle": "rafter"},
        {"name": "OpenCode", "flag": "--with-opencode", "config_dir": home / ".config" / "opencode", "config_file": home / ".config" / "opencode" / "opencode.json", "needle": "rafter"},
    ]

    for agent in mcp_agents:
        label = f"{agent['name']}:".ljust(14)
        config_file = agent["config_file"]
        config_dir = agent["config_dir"]
        if config_file.exists():
            try:
                content = config_file.read_text(encoding="utf-8", errors="replace")
                if agent["needle"] in content:
                    print(f"{label}MCP installed ({config_file})")
                else:
                    print(f"{label}detected but MCP missing — run: rafter agent init {agent['flag']}")
            except OSError:
                print(f"{label}config unreadable ({config_file})")
        elif config_dir.exists():
            print(f"{label}detected but MCP missing — run: rafter agent init {agent['flag']}")
        else:
            print(f"{label}not detected (optional)")

    # --- Aider ---
    aider_config = home / ".aider.conf.yml"
    if aider_config.exists():
        try:
            content = aider_config.read_text(encoding="utf-8", errors="replace")
            if "rafter mcp serve" in content:
                print(f"Aider:        MCP installed ({aider_config})")
            else:
                print("Aider:        detected but MCP missing — run: rafter agent init --with-aider")
        except OSError:
            print(f"Aider:        config unreadable ({aider_config})")
    else:
        print("Aider:        not detected (optional)")

    # --- Audit log summary ---
    print(f"\nAudit log:    {audit_path}")
    if audit_path.exists():
        logger = AuditLogger()
        all_entries = logger.read()
        total = len(all_entries)
        secrets = sum(1 for e in all_entries if e.get("eventType", e.get("event_type")) == "secret_detected")
        blocked = sum(1 for e in all_entries if e.get("eventType", e.get("event_type")) == "command_intercepted"
                      and (e.get("resolution") or {}).get("actionTaken", (e.get("resolution") or {}).get("action_taken")) == "blocked")
        print(f"Total events: {total}  |  Secrets detected: {secrets}  |  Commands blocked: {blocked}")

        recent = logger.read(limit=5)
        if recent:
            print("\nRecent events:")
            for e in reversed(recent):
                ts = e.get("timestamp", "")[:19].replace("T", " ")
                evt = e.get("eventType", e.get("event_type", "unknown"))
                action = (e.get("resolution") or {}).get("actionTaken", (e.get("resolution") or {}).get("action_taken", ""))
                print(f"  {ts}  {evt}  [{action}]")
    else:
        print("No events logged yet.")

    print()


def _staleness_json() -> dict[str, Any]:
    from .agent_update import install_staleness

    st = install_staleness(Path.home(), "user")
    return {
        "stale": st.stale,
        "installed_version": st.installed_version,
        "needs_reconcile": [str(p) for p in st.needs_reconcile],
    }


def _agent_status_json(config_path: Path, audit_path: Path) -> dict[str, Any]:
    from ..core.hook_control import resolve_hook_control

    c = resolve_hook_control()
    return {
        "installed": config_path.exists(),
        "version": __version__,
        **_staleness_json(),
        "agents_detected": _detect_agent_platforms(),
        "hooks_installed": _detect_git_hooks(),
        "betterleaks_available": _betterleaks_available(),
        "config_path": _format_home_path(config_path),
        "audit_log_path": _format_home_path(audit_path),
        "hook_control": {
            "hook_enabled": c.hook_enabled,
            "secret_scan_enabled": c.secret_scan_enabled,
            "command_policy_enabled": c.command_policy_enabled,
            "source": {
                "hook": c.source_hook,
                "secret_scan": c.source_secret_scan,
                "command_policy": c.source_command_policy,
            },
        },
    }


def _detect_agent_platforms() -> list[str]:
    home = Path.home()
    candidates = [
        ("claude-code", home / ".claude"),
        ("openclaw", home / ".openclaw"),
        ("codex", home / ".codex"),
        ("gemini", home / ".gemini"),
        ("cursor", home / ".cursor"),
        ("windsurf", home / ".codeium" / "windsurf"),
        ("continue", home / ".continue"),
        ("aider", home / ".aider.conf.yml"),
        ("hermes", home / ".hermes"),
        ("opencode", home / ".config" / "opencode"),
    ]
    return [name for name, path in candidates if path.exists()]


def _detect_git_hooks() -> list[str]:
    hooks: set[str] = set()
    specs = [
        ("pre-commit", "Rafter Security Pre-Commit Hook"),
        ("pre-push", "Rafter Security Pre-Push Hook"),
    ]
    home = Path.home()

    for hook_name, marker in specs:
        if _file_contains(home / ".rafter" / "git-hooks" / hook_name, marker):
            hooks.add(hook_name)

    try:
        git_dir = subprocess.run(
            ["git", "rev-parse", "--git-dir"],
            capture_output=True,
            text=True, encoding=sys.getfilesystemencoding(), errors="surrogateescape",
            timeout=5,
            check=True,
        ).stdout.strip()
        hooks_dir = Path(git_dir).resolve() / "hooks"
        for hook_name, marker in specs:
            if _file_contains(hooks_dir / hook_name, marker):
                hooks.add(hook_name)
    except Exception:
        pass

    return sorted(hooks)


def _betterleaks_available() -> bool:
    bm = BinaryManager()
    if shutil.which("betterleaks"):
        try:
            result = subprocess.run(
                ["betterleaks", "version"],
                capture_output=True,
                text=True, encoding="utf-8", errors="replace",
                timeout=5,
            )
            if result.returncode == 0:
                return True
        except Exception:
            pass
    return bm.get_betterleaks_path().exists() or bool(bm.find_legacy_gitleaks())


def _file_contains(path: Path, needle: str) -> bool:
    try:
        return needle in path.read_text(encoding="utf-8")
    except Exception:
        return False


def _format_home_path(path: Path) -> str:
    home = Path.home()
    try:
        return f"~/{path.relative_to(home).as_posix()}"
    except ValueError:
        return str(path)


# ── baseline ─────────────────────────────────────────────────────────

_BASELINE_PATH = Path.home() / ".rafter" / "baseline.json"

baseline_app = typer.Typer(name="baseline", help="Manage the findings baseline (allowlist for known findings)", no_args_is_help=True)
agent_app.add_typer(baseline_app)


def _load_baseline() -> dict:
    if not _BASELINE_PATH.exists():
        return {"version": 1, "created": "", "updated": "", "entries": []}
    try:
        return json.loads(_BASELINE_PATH.read_text(encoding="utf-8-sig", errors="replace"))
    except Exception:
        return {"version": 1, "created": "", "updated": "", "entries": []}


def _save_baseline(data: dict) -> None:
    _BASELINE_PATH.parent.mkdir(parents=True, exist_ok=True)
    load_config(_BASELINE_PATH)
    write_user_file(_BASELINE_PATH, json.dumps(data, indent=2), copy=False)


def _load_baseline_entries() -> list[dict]:
    return _load_baseline().get("entries", [])


def _apply_baseline(results: list[ScanResult], entries: list[dict], hidden: list | None = None) -> list[ScanResult]:
    from ..core.custom_patterns import SuppressedFinding

    if not entries:
        return results
    filtered = []
    for r in results:
        kept = []
        for m in r.matches:
            if not any(
                e["file"] == r.file
                and e["pattern"] == m.pattern.name
                and (e.get("line") is None or e.get("line") == m.line)
                for e in entries
            ):
                kept.append(m)
            elif hidden is not None:
                hidden.append(SuppressedFinding(r.file, m.line, m.column, m.pattern.name, m.pattern.severity, None, _BASELINE))
        if kept:
            filtered.append(ScanResult(file=r.file, matches=kept))
        elif r.read_error:
            # Keep an unreadable file across a baseline filter (sable-ilbx).
            filtered.append(ScanResult(file=r.file, matches=[], read_error=r.read_error))
    return filtered


@baseline_app.command("create")
def baseline_create(
    path: str = typer.Argument(".", help="Path to scan"),
    engine: str = typer.Option("auto", "--engine", help="betterleaks or patterns"),
):
    """Scan and save all current findings as the baseline."""
    import datetime
    resolved = os.path.abspath(path)
    if not os.path.exists(resolved):
        print(f"Error: Path not found: {resolved}", file=sys.stderr)
        raise typer.Exit(code=2)

    manager = ConfigManager()
    cfg = manager.load_with_policy()
    scan_cfg = cfg.agent.scan

    print(f"Scanning {resolved} to build baseline...", file=sys.stderr)

    eng, _ = _select_engine(engine, quiet=False, auto_update=scan_cfg.auto_update_betterleaks)
    if os.path.isdir(resolved):
        results = _scan_directory(resolved, eng, scan_cfg)
    else:
        custom_patterns = (
            [{"name": p.name, "regex": p.regex, "severity": p.severity} for p in scan_cfg.custom_patterns]
            if scan_cfg.custom_patterns else None
        )
        results = _scan_file(resolved, eng, custom_patterns)

    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    entries = []
    for r in results:
        for m in r.matches:
            entries.append({"file": r.file, "line": m.line, "pattern": m.pattern.name, "addedAt": now})

    existing = _load_baseline()
    data = {
        "version": 1,
        "created": existing.get("created") or now,
        "updated": now,
        "entries": entries,
    }
    _save_baseline(data)

    if not entries:
        rprint(fmt.success("No findings — baseline is empty (all clean)"))
    else:
        rprint(fmt.success(f"Baseline saved: {len(entries)} finding(s) recorded"))
        rprint(f"  Location: {_BASELINE_PATH}")
        rprint()
        rprint("Future scans with --baseline will suppress these findings.")


@baseline_app.command("show")
def baseline_show(
    json_out: bool = typer.Option(False, "--json", help="Output as JSON"),
):
    """Show current baseline entries."""
    data = _load_baseline()

    if json_out:
        print(json.dumps(data, indent=2))
        return

    entries = data.get("entries", [])
    if not entries:
        print("Baseline is empty. Run: rafter agent baseline create")
        return

    print(f"Baseline: {len(entries)} entries")
    if data.get("updated"):
        print(f"Updated: {data['updated']}")
    print()

    by_file: dict[str, list] = {}
    for e in entries:
        by_file.setdefault(e["file"], []).append(e)

    for file, file_entries in by_file.items():
        rprint(fmt.info(file))
        for e in file_entries:
            loc = f"line {e['line']}" if e.get("line") is not None else "unknown location"
            print(f"  {e['pattern']} ({loc})")
        print()


@baseline_app.command("clear")
def baseline_clear():
    """Remove all baseline entries."""
    if not _BASELINE_PATH.exists():
        print("No baseline file found — nothing to clear.")
        return
    _BASELINE_PATH.unlink()
    rprint(fmt.success("Baseline cleared"))


@baseline_app.command("add")
def baseline_add(
    file: str = typer.Option(..., "--file", help="File path"),
    pattern: str = typer.Option(..., "--pattern", help="Pattern name (e.g. 'AWS Access Key')"),
    line: int = typer.Option(None, "--line", help="Line number"),
):
    """Manually add a finding to the baseline."""
    import datetime
    data = _load_baseline()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    entry = {
        "file": os.path.abspath(file),
        "line": line,
        "pattern": pattern,
        "addedAt": now,
    }
    data.setdefault("entries", []).append(entry)
    data["updated"] = now
    if not data.get("created"):
        data["created"] = now
    _save_baseline(data)

    rprint(fmt.success(f"Added to baseline: {pattern} in {file}"))


# ── components: list / enable / disable ──────────────────────────────

from .agent_components import (  # noqa: E402
    _inject_aider_note,
    _inject_instruction_file,
    _retire_instruction_file,
    get_registry as _components_get_registry,
    record_component_state as _components_record_state,
    resolve_component as _components_resolve,
    snapshot_components as _components_snapshot,
)


@agent_app.command("list")
def components_list(
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON"),
    installed_only: bool = typer.Option(False, "--installed", help="Only show installed components"),
    detected_only: bool = typer.Option(False, "--detected", help="Only show components whose platform is detected"),
):
    """List agent integration components and their state."""
    rows = _components_snapshot()
    if installed_only:
        rows = [r for r in rows if r["installed"]]
    if detected_only:
        rows = [r for r in rows if r["detected"]]

    if json_output:
        print(json.dumps({"components": rows}, indent=2))
        return

    by_platform: dict[str, list[dict]] = {}
    for r in rows:
        by_platform.setdefault(r["platform"], []).append(r)

    rprint(fmt.header("Rafter agent components"))
    rprint(fmt.divider())
    for platform, items in by_platform.items():
        detected = items[0]["detected"] if items else False
        suffix = "" if detected else " (not detected)"
        rprint(f"\n{platform}{suffix}")
        for r in items:
            label = r["id"].ljust(28)
            if r["state"] == "installed":
                marker = "● installed"
            elif r["state"] == "not-installed":
                marker = "○ not installed"
            else:
                marker = "· platform not detected"
            rprint(f"  {label} {marker}")
    rprint()
    rprint(fmt.info(
        "Use `rafter agent enable <id>` or `rafter agent disable <id>` "
        "to toggle individual components.",
    ))


def _known_component_ids_hint() -> str:
    return ", ".join(spec.id for spec in _components_get_registry())


@agent_app.command("enable")
def components_enable(
    components: list[str] = typer.Argument(..., help="Component IDs (e.g. claude-code.mcp, cursor.hooks)"),
    force: bool = typer.Option(False, "--force", help="Install even if platform is not detected"),
):
    """Install a specific agent component."""
    exit_code = 0
    # Skill / rule files keep local edits, as in `agent init`.
    session = InstallSession(root=Path.home(), out=InstallOutput())
    seen: set[str] = set()
    for raw in components:
        if raw in seen:
            continue
        seen.add(raw)

        spec = _components_resolve(raw)
        if spec is None:
            rprint(fmt.error(f"Unknown component: {raw}"), file=sys.stderr)
            rprint(fmt.info(f"Run 'rafter agent list' to see available components. Known IDs: {_known_component_ids_hint()}"), file=sys.stderr)
            exit_code = 1
            continue

        if not spec.detect_dir.exists() and not force:
            rprint(fmt.warning(
                f"{spec.id}: platform not detected ({spec.detect_dir}). "
                f"Re-run with --force to install anyway."
            ), file=sys.stderr)
            exit_code = exit_code or 2
            continue

        try:
            spec.install_with(session)
            _components_record_state(spec.id, True)
            rprint(fmt.success(f"Enabled {spec.id} → {spec.path}"))
        except Exception as err:
            print_formatted(fmt.error(f"Failed to enable {spec.id}: {err}"), file=sys.stderr)
            exit_code = 1

    session.save()
    report_unchanged_summary(session)
    report_kept_summary(session, "remove the file and re-run 'rafter agent enable' to replace it")

    if exit_code:
        raise typer.Exit(code=exit_code)


@agent_app.command("disable")
def components_disable(
    components: list[str] = typer.Argument(..., help="Component IDs to uninstall"),
):
    """Uninstall a specific agent component."""
    exit_code = 0
    seen: set[str] = set()
    for raw in components:
        if raw in seen:
            continue
        seen.add(raw)

        spec = _components_resolve(raw)
        if spec is None:
            rprint(fmt.error(f"Unknown component: {raw}"), file=sys.stderr)
            rprint(fmt.info(f"Run 'rafter agent list' to see available components. Known IDs: {_known_component_ids_hint()}"), file=sys.stderr)
            exit_code = 1
            continue

        try:
            was_installed = spec.is_installed()
            spec.uninstall()
            if not _components_record_state(spec.id, False):
                rprint(fmt.error(f"{spec.id} is removed, but could not be recorded as disabled: 'rafter agent init' may install it again"), file=sys.stderr)
                exit_code = 1
            elif was_installed:
                rprint(fmt.success(f"Disabled {spec.id} (removed from {spec.path})"))
            else:
                rprint(fmt.info(f"{spec.id} was not installed — no changes"))
        except Exception as err:
            print_formatted(fmt.error(f"Failed to disable {spec.id}: {err}"), file=sys.stderr)
            exit_code = 1

    if exit_code:
        raise typer.Exit(code=exit_code)
