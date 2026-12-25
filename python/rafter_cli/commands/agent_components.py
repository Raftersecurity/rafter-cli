"""Per-component install/uninstall/detect logic for `rafter agent list/enable/disable`.

Each Rafter integration with an AI platform breaks into up to four slots:
  * hooks         — the platform's PreTool/PostTool wiring
  * mcp           — an MCP server entry
  * instructions  — a Rafter instruction block in the platform's global prose file
  * skills        — Rafter SKILL.md files

A component is one (platform, slot) pair. Users can install/uninstall components
individually via `rafter agent enable/disable <id>`; `rafter agent list` reports
install state across all registered components.
"""
from __future__ import annotations

import inspect
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import yaml

from ..core.config_manager import ConfigManager
from .skill import KNOWN_SKILL_NAMES
from ..utils.config_file import load_config, read_config_text, unusable, write_yaml
from ..utils.user_file import LeftAlone, remove_user_file, write_user_file
from ..utils.yaml_edit import edit_yaml
from .install_files import (
    is_rafters,
    RULE_SKILLS,
    InstallOutput,
    InstallSession,
    cleanup_legacy_openclaw,
    cleanup_retired_rules,
    cleanup_retired_skills,
    cursor_agent_artifacts,
    openclaw_skill_artifacts,
    openclaw_skill_path,
    rule_artifacts,
    skill_artifacts,
)


# ── instruction block (mirrors node/src/commands/agent/instruction-block.ts) ──

RAFTER_MARKER_START = "<!-- rafter:start -->"
RAFTER_MARKER_END = "<!-- rafter:end -->"

RAFTER_INSTRUCTION_BLOCK = f"""{RAFTER_MARKER_START}
## Security: Rafter

Security-relevant code is not done until you have reviewed it yourself. Rafter
gives you the map and the questions; the review is yours. Code is
security-relevant when it decides who may do what, or touches untrusted input,
queries, shell, file paths, parsing or (de)serialization, crypto or TLS,
credentials or tokens, outbound requests, data deletion, or dependencies.
Analysis scripts, plots and pure computation over trusted local data need only
a quick look for those.

- Designing such a feature → **`rafter-secure-design`**, before writing code.
- Reviewing a diff or auditing code → **`rafter-code-review`**. Start with
  `rafter gates <path>`: it lists the functions that make security decisions.
- Installing a third-party skill, MCP server or agent config →
  **`rafter-skill-review`**, before copying it anywhere.
- `rafter secrets <paths>` finds hardcoded credentials only. A clean result is
  not a code review.
- `rafter run` adds remote SAST + SCA on the pushed commit (needs
  `RAFTER_API_KEY`). `--mode plus` is paid: ask the user first.
{RAFTER_MARKER_END}"""


# Aider has no skill-loading mechanism — `rafter-secure-design`,
# `rafter-code-review`, and `rafter-skill-review` above are names, not files
# it can load, unlike Claude Code / Codex / Gemini where each one is a real
# skill directory. This note tells an Aider session what's actually runnable
# instead of leaving those names as dead pointers.
AIDER_NOTE_MARKER_START = "<!-- rafter:aider-note:start -->"
AIDER_NOTE_MARKER_END = "<!-- rafter:aider-note:end -->"

AIDER_SKILL_NOTE = f"""{AIDER_NOTE_MARKER_START}
**Note for Aider**: the skill names above (`rafter`, `rafter-secure-design`,
`rafter-code-review`, `rafter-skill-review`) are not separate files here —
Aider has no skill-loading mechanism, only this one file. For the fuller
walkthroughs those skills provide on other platforms, run these in a terminal:
`rafter brief shift-left` (design & review routing), `rafter brief scanning`
(full CLI + guardrails), or `rafter skill review <path>` (the real pre-install
check).
{AIDER_NOTE_MARKER_END}"""


def _read_keeping(path: Path) -> str:
    """A file that is the user's: line endings, byte order mark and any bytes
    that are not UTF-8 all come back as they were through ``_write_keeping``."""
    return path.read_bytes().decode("utf-8", "surrogateescape")


def _write_keeping(path: Path, text: str) -> None:
    write_user_file(path, text)


def _inject_marked_block(file_path: Path, block: str, start_marker: str, end_marker: str) -> None:
    """Shared idempotent marker-block injector: replace the block between the
    given markers if present, otherwise append it."""
    existing = _read_keeping(file_path) if file_path.exists() else ""
    start = existing.find(start_marker)
    end = existing.find(end_marker)
    if (start == -1) != (end == -1) or end < start:
        raise unusable(file_path, f"it holds only one of {start_marker} and {end_marker}, or in the wrong order")
    if start != -1 and end != -1:
        next_content = existing[:start] + block + existing[end + len(end_marker):]
    else:
        if existing and not existing.endswith("\n\n"):
            existing = existing + ("\n" if existing.endswith("\n") else "\n\n")
        next_content = existing + block + "\n"
    _write_keeping(file_path, next_content)


def _inject_instruction_file(file_path: Path) -> None:
    _inject_marked_block(file_path, RAFTER_INSTRUCTION_BLOCK, RAFTER_MARKER_START, RAFTER_MARKER_END)


def _inject_aider_note(file_path: Path) -> None:
    """Append (or idempotently update) the Aider-specific skill note. Separate
    marker pair from the main block, so this can live alongside it in the same
    file (RAFTER.md) without disturbing the shared instruction block."""
    _inject_marked_block(file_path, AIDER_SKILL_NOTE, AIDER_NOTE_MARKER_START, AIDER_NOTE_MARKER_END)


def _has_marker_block(file_path: Path) -> bool:
    if not file_path.exists():
        return False
    content = _read_keeping(file_path)
    return RAFTER_MARKER_START in content and RAFTER_MARKER_END in content


def _strip_marker_block(
    file_path: Path,
    start_marker: str = RAFTER_MARKER_START,
    end_marker: str = RAFTER_MARKER_END,
) -> bool:
    if not file_path.exists():
        return False
    content = _read_keeping(file_path)
    start = content.find(start_marker)
    end = content.find(end_marker)
    if start == -1 or end < start:
        return False
    before = content[:start].rstrip()
    if before == "\ufeff":
        before = ""
    after = re.sub(r"^\s*\n+", "", content[end + len(end_marker):])
    next_content = (before + "\n" if before else "") + after
    _write_keeping(file_path, next_content)
    return True


def _retire_instruction_file(file_path: Path) -> str | None:
    """Take rafter's block out of an instruction file rafter no longer writes
    (e.g. the consolidated .cursor/rules/rafter-security.mdc). The file is
    deleted only when nothing else is left in it; a file without the block is
    not rafter's and is left alone. Returns "removed", "stripped" or None.
    """
    if not _strip_marker_block(file_path):
        return None
    if _read_keeping(file_path).strip():
        return "stripped"
    remove_user_file(file_path)
    return "removed"


# ── JSON helpers ──────────────────────────────────────────────────────

def _remove_installed(path: Path) -> None:
    """Delete a file rafter installed; one that was edited is copied first."""
    remove_user_file(path, copy=not is_rafters(path))


def _read_json(path: Path) -> dict[str, Any]:
    """For status checks only. Before writing a file back, use ``load_config``."""
    try:
        return load_config(path)
    except (LeftAlone, OSError):
        return {}


def _write_json(path: Path, data: Any) -> None:
    write_user_file(path, json.dumps(data, indent=2))


def _hook_entry_has_rafter(entry: Any, prefix: str) -> bool:
    hooks = entry.get("hooks") if isinstance(entry, dict) else None
    if not isinstance(hooks, list):
        return False
    return any(str(h.get("command", "")).startswith(prefix) for h in hooks if isinstance(h, dict))


def _filter_hooks(arr: list[Any] | None, predicate: Callable[[Any], bool]) -> list[Any]:
    if not isinstance(arr, list):
        return []
    return [e for e in arr if not predicate(e)]


RAFTER_MCP_ENTRY: dict[str, Any] = {"command": "rafter", "args": ["mcp", "serve"]}

# OpenCode's schema differs: the block is `mcp` (not `mcpServers`), each local
# server carries type: "local", and command + args are a single `command`
# array. Verified against https://opencode.ai/docs/mcp-servers/ (sable-l8e5).
RAFTER_OPENCODE_MCP_ENTRY: dict[str, Any] = {
    "type": "local",
    "command": [RAFTER_MCP_ENTRY["command"], *RAFTER_MCP_ENTRY["args"]],
    "enabled": True,
}


def _with_session(session: InstallSession | None, fn: Callable[[InstallSession], None]) -> None:
    """Run `fn` with the caller's session, or a fresh one that is saved afterwards."""
    s = session or InstallSession(root=Path.home(), out=InstallOutput())
    fn(s)
    if session is None:
        s.save()


# ── Component spec dataclass ─────────────────────────────────────────

@dataclass
class ComponentSpec:
    id: str
    platform: str
    kind: str
    description: str
    detect_dir: Path
    path: Path
    is_installed: Callable[[], bool]
    # Skill and rule files go through the session's write policy
    # (install_files.py), so a locally edited file is kept, not overwritten.
    # Called with no session, the component uses its own rooted at home.
    install: Callable[..., None]
    uninstall: Callable[[], None]

    def install_with(self, session: InstallSession) -> None:
        """Install, passing `session` to components that write whole files."""
        if "session" in inspect.signature(self.install).parameters:
            self.install(session=session)
        else:
            self.install()


# ── Per-component builders ────────────────────────────────────────────

def _claude_code_hooks() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".claude"
    settings_path = detect_dir / "settings.json"

    def is_installed() -> bool:
        if not settings_path.exists():
            return False
        s = _read_json(settings_path)
        for entry in s.get("hooks", {}).get("PreToolUse", []) or []:
            if _hook_entry_has_rafter(entry, "rafter hook pretool"):
                return True
        return False

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        s = load_config(settings_path)
        s.setdefault("hooks", {})
        hooks = s["hooks"]
        hooks.setdefault("PreToolUse", [])
        hooks.setdefault("PostToolUse", [])
        pre = {"type": "command", "command": "rafter hook pretool"}
        post = {"type": "command", "command": "rafter hook posttool"}
        hooks["PreToolUse"] = _filter_hooks(hooks["PreToolUse"], lambda e: _hook_entry_has_rafter(e, "rafter hook pretool"))
        hooks["PostToolUse"] = _filter_hooks(hooks["PostToolUse"], lambda e: _hook_entry_has_rafter(e, "rafter hook posttool"))
        # Strip legacy SessionStart entry from <=0.7.4 installs.
        if isinstance(hooks.get("SessionStart"), list):
            hooks["SessionStart"] = _filter_hooks(hooks["SessionStart"], lambda e: _hook_entry_has_rafter(e, "rafter hook session-start"))
            if not hooks["SessionStart"]:
                del hooks["SessionStart"]
        hooks["PreToolUse"].extend([
            {"matcher": "Bash", "hooks": [pre]},
            {"matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [pre]},
            {"matcher": "mcp__.*", "hooks": [pre]},
        ])
        # Narrow to tools that produce scannable output (shell output + file
        # writes); avoids firing posttool on every Read/MCP call (latency).
        hooks["PostToolUse"].append({"matcher": "Bash|Write|Edit|MultiEdit", "hooks": [post]})
        _write_json(settings_path, s)

    def uninstall() -> None:
        if not settings_path.exists():
            return
        s = load_config(settings_path)
        hooks = s.get("hooks") or {}
        if "PreToolUse" in hooks:
            hooks["PreToolUse"] = _filter_hooks(hooks["PreToolUse"], lambda e: _hook_entry_has_rafter(e, "rafter hook pretool"))
        if "PostToolUse" in hooks:
            hooks["PostToolUse"] = _filter_hooks(hooks["PostToolUse"], lambda e: _hook_entry_has_rafter(e, "rafter hook posttool"))
        if isinstance(hooks.get("SessionStart"), list):
            hooks["SessionStart"] = _filter_hooks(hooks["SessionStart"], lambda e: _hook_entry_has_rafter(e, "rafter hook session-start"))
            if not hooks["SessionStart"]:
                del hooks["SessionStart"]
        _write_json(settings_path, s)

    return ComponentSpec(
        id="claude-code.hooks",
        platform="claude-code",
        kind="hooks",
        description="Claude Code PreToolUse + PostToolUse hooks",
        detect_dir=detect_dir,
        path=settings_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _claude_code_instructions() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".claude"
    file_path = detect_dir / "CLAUDE.md"
    return ComponentSpec(
        id="claude-code.instructions",
        platform="claude-code",
        kind="instructions",
        description="Claude Code global instruction block (~/.claude/CLAUDE.md)",
        detect_dir=detect_dir,
        path=file_path,
        is_installed=lambda: _has_marker_block(file_path),
        install=lambda: _inject_instruction_file(file_path),
        uninstall=lambda: _strip_marker_block(file_path),
    )


# Canonical rafter-authored skills installed by a per-platform "skills"
# component — the single `KNOWN_SKILL_NAMES` list in `.skill`, so this and
# `agent init` (install_files.py) can't drift apart.
_COMPONENT_SKILL_NAMES: tuple[str, ...] = KNOWN_SKILL_NAMES


def _skills_component(
    *,
    cid: str,
    platform: str,
    description: str,
    detect_dir: Path,
    skills_base_dir: Path,
) -> ComponentSpec:
    dest_paths: list[Path] = [
        skills_base_dir / name / "SKILL.md" for name in _COMPONENT_SKILL_NAMES
    ]

    def is_installed() -> bool:
        return any(p.exists() for p in dest_paths)

    def install(session: InstallSession | None = None) -> None:
        def run(s: InstallSession) -> None:
            # SKILL.md only, matching what uninstall removes (init also installs docs/).
            s.apply_all([a for a in skill_artifacts(skills_base_dir, platform, cid) if a.dest.name == "SKILL.md"])
            # Clean up any rafter skill directory left over from a rename —
            # never a user's own or a modified one (publisher tag or hash proof).
            cleanup_retired_skills(s, skills_base_dir)

        _with_session(session, run)

    def uninstall() -> None:
        for p in dest_paths:
            if p.exists():
                _remove_installed(p)
                try:
                    if p.parent.exists() and not any(p.parent.iterdir()):
                        p.parent.rmdir()
                except OSError:
                    pass

    return ComponentSpec(
        id=cid,
        platform=platform,
        kind="skills",
        description=description,
        detect_dir=detect_dir,
        path=skills_base_dir,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _claude_code_skills() -> ComponentSpec:
    home = Path.home()
    return _skills_component(
        cid="claude-code.skills",
        platform="claude-code",
        description="Claude Code skills (rafter + rafter-secure-design + rafter-code-review + rafter-skill-review)",
        detect_dir=home / ".claude",
        skills_base_dir=home / ".claude" / "skills",
    )


def _codex_skills() -> ComponentSpec:
    home = Path.home()
    return _skills_component(
        cid="codex.skills",
        platform="codex",
        description="Codex CLI skills (~/.agents/skills/rafter*)",
        detect_dir=home / ".codex",
        skills_base_dir=home / ".agents" / "skills",
    )


def _codex_hooks() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".codex"
    hooks_path = detect_dir / "hooks.json"

    def is_installed() -> bool:
        if not hooks_path.exists():
            return False
        cfg = _read_json(hooks_path)
        for entry in cfg.get("hooks", {}).get("PreToolUse", []) or []:
            if _hook_entry_has_rafter(entry, "rafter hook pretool"):
                return True
        return False

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        cfg = load_config(hooks_path)
        cfg.setdefault("hooks", {})
        h = cfg["hooks"]
        h.setdefault("PreToolUse", [])
        h.setdefault("PostToolUse", [])
        pre = {"type": "command", "command": "rafter hook pretool"}
        post = {"type": "command", "command": "rafter hook posttool"}
        h["PreToolUse"] = _filter_hooks(h["PreToolUse"], lambda e: _hook_entry_has_rafter(e, "rafter hook pretool"))
        h["PostToolUse"] = _filter_hooks(h["PostToolUse"], lambda e: _hook_entry_has_rafter(e, "rafter hook posttool"))
        # Bash + apply_patch per Codex hook docs (rf-ovql verification). PostToolUse
        # mirrors that write/exec surface (narrowed from ".*" to skip Read/MCP log
        # noise), matching claude-code posttool scoping (sable-h0ah).
        h["PreToolUse"].append({"matcher": "Bash|apply_patch", "hooks": [pre]})
        h["PostToolUse"].append({"matcher": "Bash|apply_patch", "hooks": [post]})
        _write_json(hooks_path, cfg)

    def uninstall() -> None:
        if not hooks_path.exists():
            return
        cfg = load_config(hooks_path)
        h = cfg.get("hooks") or {}
        if "PreToolUse" in h:
            h["PreToolUse"] = _filter_hooks(h["PreToolUse"], lambda e: _hook_entry_has_rafter(e, "rafter hook pretool"))
        if "PostToolUse" in h:
            h["PostToolUse"] = _filter_hooks(h["PostToolUse"], lambda e: _hook_entry_has_rafter(e, "rafter hook posttool"))
        _write_json(hooks_path, cfg)

    return ComponentSpec(
        id="codex.hooks",
        platform="codex",
        kind="hooks",
        description="Codex CLI hooks (~/.codex/hooks.json)",
        detect_dir=detect_dir,
        path=hooks_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _claude_code_mcp() -> ComponentSpec:
    """Project-scope Claude Code MCP config (<cwd>/.mcp.json).

    Unlike other claude-code components which touch ~/.claude, this writes
    at the project root — Claude Code auto-loads it on startup and exposes
    ``mcp__rafter__*`` tools to the agent.
    """
    home = Path.home()
    detect_dir = home / ".claude"
    mcp_path = Path.cwd() / ".mcp.json"

    def is_installed() -> bool:
        if not mcp_path.exists():
            return False
        return bool(_read_json(mcp_path).get("mcpServers", {}).get("rafter"))

    def install() -> None:
        cfg = load_config(mcp_path)
        cfg.setdefault("mcpServers", {})
        cfg["mcpServers"]["rafter"] = dict(RAFTER_MCP_ENTRY)
        _write_json(mcp_path, cfg)

    def uninstall() -> None:
        if not mcp_path.exists():
            return
        cfg = load_config(mcp_path)
        servers = cfg.get("mcpServers")
        if not (isinstance(servers, dict) and "rafter" in servers):
            return
        del servers["rafter"]
        if not servers:
            cfg.pop("mcpServers", None)
        if not cfg:
            remove_user_file(mcp_path)
        else:
            _write_json(mcp_path, cfg)

    return ComponentSpec(
        id="claude-code.mcp",
        platform="claude-code",
        kind="mcp",
        description="Claude Code project-scope MCP server (<project>/.mcp.json)",
        detect_dir=detect_dir,
        path=mcp_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _cursor_hooks() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".cursor"
    hooks_path = detect_dir / "hooks.json"

    def is_installed() -> bool:
        if not hooks_path.exists():
            return False
        cfg = _read_json(hooks_path)
        for entry in cfg.get("hooks", {}).get("beforeShellExecution", []) or []:
            if "rafter hook pretool" in str(entry.get("command", "") if isinstance(entry, dict) else ""):
                return True
        return False

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        cfg = load_config(hooks_path)
        cfg.setdefault("version", 1)
        cfg.setdefault("hooks", {})
        h = cfg["hooks"]
        h.setdefault("beforeShellExecution", [])
        h["beforeShellExecution"] = [
            e for e in h["beforeShellExecution"]
            if "rafter hook pretool" not in str(e.get("command", "") if isinstance(e, dict) else "")
        ]
        h["beforeShellExecution"].append({
            "command": "rafter hook pretool --format cursor",
            "type": "command",
            "timeout": 5000,
        })
        _write_json(hooks_path, cfg)

    def uninstall() -> None:
        if not hooks_path.exists():
            return
        cfg = load_config(hooks_path)
        h = cfg.get("hooks") or {}
        if "beforeShellExecution" in h:
            h["beforeShellExecution"] = [
                e for e in h["beforeShellExecution"]
                if "rafter hook pretool" not in str(e.get("command", "") if isinstance(e, dict) else "")
            ]
        _write_json(hooks_path, cfg)

    return ComponentSpec(
        id="cursor.hooks",
        platform="cursor",
        kind="hooks",
        description="Cursor hooks (~/.cursor/hooks.json)",
        detect_dir=detect_dir,
        path=hooks_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _cursor_instructions() -> ComponentSpec:
    home = Path.home()
    rules_dir = home / ".cursor" / "rules"
    agent_path = home / ".cursor" / "agents" / "rafter.md"
    legacy_path = rules_dir / "rafter-security.mdc"

    def is_installed() -> bool:
        return all((rules_dir / f"{n}.mdc").exists() for n in RULE_SKILLS) and agent_path.exists()

    def install(session: InstallSession | None = None) -> None:
        def run(s: InstallSession) -> None:
            s.apply_all(rule_artifacts("cursor", home))
            cleanup_retired_rules(s, "cursor")
            _retire_instruction_file(legacy_path)
            s.apply_all(cursor_agent_artifacts(home))
        _with_session(session, run)

    def uninstall() -> None:
        for name in RULE_SKILLS:
            p = rules_dir / f"{name}.mdc"
            if p.exists():
                _remove_installed(p)
        _retire_instruction_file(legacy_path)
        if agent_path.exists():
            _remove_installed(agent_path)

    return ComponentSpec(
        id="cursor.instructions",
        platform="cursor",
        kind="instructions",
        description="Cursor per-skill rules + rafter sub-agent (~/.cursor/rules/, ~/.cursor/agents/rafter.md)",
        detect_dir=home / ".cursor",
        path=rules_dir,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _cursor_mcp() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".cursor"
    mcp_path = detect_dir / "mcp.json"

    def is_installed() -> bool:
        return bool(_read_json(mcp_path).get("mcpServers", {}).get("rafter"))

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        cfg = load_config(mcp_path)
        cfg.setdefault("mcpServers", {})
        cfg["mcpServers"]["rafter"] = dict(RAFTER_MCP_ENTRY)
        _write_json(mcp_path, cfg)

    def uninstall() -> None:
        if not mcp_path.exists():
            return
        cfg = load_config(mcp_path)
        servers = cfg.get("mcpServers")
        if isinstance(servers, dict) and "rafter" in servers:
            del servers["rafter"]
            _write_json(mcp_path, cfg)

    return ComponentSpec(
        id="cursor.mcp",
        platform="cursor",
        kind="mcp",
        description="Cursor MCP server entry (~/.cursor/mcp.json)",
        detect_dir=detect_dir,
        path=mcp_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _gemini_hooks() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".gemini"
    settings_path = detect_dir / "settings.json"

    def is_installed() -> bool:
        if not settings_path.exists():
            return False
        s = _read_json(settings_path)
        for entry in s.get("hooks", {}).get("BeforeTool", []) or []:
            if _hook_entry_has_rafter(entry, "rafter hook pretool"):
                return True
        return False

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        s = load_config(settings_path)
        s.setdefault("hooks", {})
        h = s["hooks"]
        h.setdefault("BeforeTool", [])
        h.setdefault("AfterTool", [])
        h["BeforeTool"] = _filter_hooks(h["BeforeTool"], lambda e: _hook_entry_has_rafter(e, "rafter hook pretool"))
        h["AfterTool"] = _filter_hooks(h["AfterTool"], lambda e: _hook_entry_has_rafter(e, "rafter hook posttool"))
        # Explicit Gemini built-in tool names per geminicli.com/docs/hooks/reference
        # (rf-044o verification).
        #  No tool is named `edit`: Gemini's edit tool is `replace`.
        h["BeforeTool"].append({
            "matcher": "run_shell_command|write_file|replace",
            "hooks": [{"type": "command", "command": "rafter hook pretool --format gemini", "timeout": 5000}],
        })
        h["AfterTool"].append({
            "matcher": ".*",
            "hooks": [{"type": "command", "command": "rafter hook posttool --format gemini", "timeout": 5000}],
        })
        _write_json(settings_path, s)

    def uninstall() -> None:
        if not settings_path.exists():
            return
        s = load_config(settings_path)
        h = s.get("hooks") or {}
        if "BeforeTool" in h:
            h["BeforeTool"] = _filter_hooks(h["BeforeTool"], lambda e: _hook_entry_has_rafter(e, "rafter hook pretool"))
        if "AfterTool" in h:
            h["AfterTool"] = _filter_hooks(h["AfterTool"], lambda e: _hook_entry_has_rafter(e, "rafter hook posttool"))
        _write_json(settings_path, s)

    return ComponentSpec(
        id="gemini.hooks",
        platform="gemini",
        kind="hooks",
        description="Gemini CLI BeforeTool + AfterTool hooks",
        detect_dir=detect_dir,
        path=settings_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _gemini_mcp() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".gemini"
    settings_path = detect_dir / "settings.json"

    def is_installed() -> bool:
        return bool(_read_json(settings_path).get("mcpServers", {}).get("rafter"))

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        s = load_config(settings_path)
        s.setdefault("mcpServers", {})
        s["mcpServers"]["rafter"] = dict(RAFTER_MCP_ENTRY)
        _write_json(settings_path, s)

    def uninstall() -> None:
        if not settings_path.exists():
            return
        s = load_config(settings_path)
        servers = s.get("mcpServers")
        if isinstance(servers, dict) and "rafter" in servers:
            del servers["rafter"]
            _write_json(settings_path, s)

    return ComponentSpec(
        id="gemini.mcp",
        platform="gemini",
        kind="mcp",
        description="Gemini CLI MCP server entry (~/.gemini/settings.json)",
        detect_dir=detect_dir,
        path=settings_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


# Skills shipped as Windsurf rules at .windsurf/rules/<skill>.md (rf-0vr3).
_WINDSURF_RULE_SKILLS: tuple[str, ...] = RULE_SKILLS


def _windsurf_rules() -> ComponentSpec:
    """Windsurf per-skill workspace rules at .windsurf/rules/<skill>.md.

    Replaces the prior `windsurf.hooks` component (pruned in rf-0vr3 — Windsurf
    has no documented hook surface). Workspace-scope by design; the rules dir
    is resolved against the cwd at registry-build time.
    """
    home = Path.home()
    detect_dir = home / ".codeium" / "windsurf"
    rules_dir = Path.cwd() / ".windsurf" / "rules"

    def is_installed() -> bool:
        return all((rules_dir / f"{n}.md").exists() for n in _WINDSURF_RULE_SKILLS)

    def install(session: InstallSession | None = None) -> None:
        _with_session(session, lambda s: s.apply_all(rule_artifacts("windsurf", Path.cwd())))

    def uninstall() -> None:
        for name in _WINDSURF_RULE_SKILLS:
            p = rules_dir / f"{name}.md"
            if p.exists():
                _remove_installed(p)

    return ComponentSpec(
        id="windsurf.rules",
        platform="windsurf",
        kind="instructions",
        description="Windsurf per-skill rules (.windsurf/rules/*.md, workspace-scope)",
        detect_dir=detect_dir,
        path=rules_dir,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _windsurf_mcp() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".codeium" / "windsurf"
    mcp_path = detect_dir / "mcp_config.json"

    def is_installed() -> bool:
        return bool(_read_json(mcp_path).get("mcpServers", {}).get("rafter"))

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        cfg = load_config(mcp_path)
        cfg.setdefault("mcpServers", {})
        cfg["mcpServers"]["rafter"] = dict(RAFTER_MCP_ENTRY)
        _write_json(mcp_path, cfg)

    def uninstall() -> None:
        if not mcp_path.exists():
            return
        cfg = load_config(mcp_path)
        servers = cfg.get("mcpServers")
        if isinstance(servers, dict) and "rafter" in servers:
            del servers["rafter"]
            _write_json(mcp_path, cfg)

    return ComponentSpec(
        id="windsurf.mcp",
        platform="windsurf",
        kind="mcp",
        description="Windsurf MCP server entry",
        detect_dir=detect_dir,
        path=mcp_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


# Skills shipped as Continue.dev rules at .continue/rules/<skill>.md (rf-acz0).
_CONTINUE_RULE_SKILLS: tuple[str, ...] = RULE_SKILLS


def _continue_rules() -> ComponentSpec:
    """Continue.dev per-skill workspace rules at .continue/rules/<skill>.md.

    Workspace-scope (cwd at registry-build time). Replaces the shape gap
    flagged by rf-acz0 / the rf-cia gap reports — Continue.dev shipped
    MCP-only support before this; rules + MCP are the only intercepts
    (Continue has no documented hook surface; the prior hooks install was
    pruned in rf-cia phase b).
    """
    home = Path.home()
    detect_dir = home / ".continue"
    rules_dir = Path.cwd() / ".continue" / "rules"

    def is_installed() -> bool:
        return all((rules_dir / f"{n}.md").exists() for n in _CONTINUE_RULE_SKILLS)

    def install(session: InstallSession | None = None) -> None:
        _with_session(session, lambda s: s.apply_all(rule_artifacts("continue", Path.cwd())))

    def uninstall() -> None:
        for name in _CONTINUE_RULE_SKILLS:
            p = rules_dir / f"{name}.md"
            if p.exists():
                _remove_installed(p)

    return ComponentSpec(
        id="continue.rules",
        platform="continue",
        kind="instructions",
        description="Continue.dev per-skill rules (.continue/rules/*.md, workspace-scope)",
        detect_dir=detect_dir,
        path=rules_dir,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _continue_mcp() -> ComponentSpec:
    home = Path.home()
    detect_dir = home / ".continue"
    config_path = detect_dir / "config.json"

    def is_installed() -> bool:
        cfg = _read_json(config_path)
        servers = cfg.get("mcpServers")
        if isinstance(servers, list):
            return any(isinstance(s, dict) and s.get("name") == "rafter" for s in servers)
        if isinstance(servers, dict):
            return bool(servers.get("rafter"))
        return False

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        cfg = load_config(config_path, server_list=True)
        servers = cfg.get("mcpServers")
        if isinstance(servers, list):
            servers = [s for s in servers if not (isinstance(s, dict) and s.get("name") == "rafter")]
            servers.append({"name": "rafter", **RAFTER_MCP_ENTRY})
            cfg["mcpServers"] = servers
        else:
            cfg.setdefault("mcpServers", {})
            cfg["mcpServers"]["rafter"] = dict(RAFTER_MCP_ENTRY)
        _write_json(config_path, cfg)

    def uninstall() -> None:
        if not config_path.exists():
            return
        cfg = load_config(config_path, server_list=True)
        servers = cfg.get("mcpServers")
        changed = False
        if isinstance(servers, list):
            new = [s for s in servers if not (isinstance(s, dict) and s.get("name") == "rafter")]
            if len(new) != len(servers):
                cfg["mcpServers"] = new
                changed = True
        elif isinstance(servers, dict) and "rafter" in servers:
            del servers["rafter"]
            changed = True
        if changed:
            _write_json(config_path, cfg)

    return ComponentSpec(
        id="continue.mcp",
        platform="continue",
        kind="mcp",
        description="Continue.dev MCP server entry (~/.continue/config.json)",
        detect_dir=detect_dir,
        path=config_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _hermes_mcp() -> ComponentSpec:
    """Hermes MCP server entry (~/.hermes/config.yaml).

    Hermes uses a YAML config with a snake_case ``mcp_servers:`` block (unlike
    the camelCase ``mcpServers`` of Cursor/Windsurf/Claude Code). MCP-only v0 —
    hooks deferred pending confirmation Hermes exposes a hook surface (sable-gyw).
    """
    home = Path.home()
    detect_dir = home / ".hermes"
    config_path = detect_dir / "config.yaml"

    def read_yaml() -> dict[str, Any]:
        if not config_path.exists():
            return {}
        try:
            loaded = yaml.safe_load(config_path.read_text(encoding="utf-8-sig", errors="replace"))
        except (OSError, yaml.YAMLError):
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def is_installed() -> bool:
        servers = read_yaml().get("mcp_servers")
        return isinstance(servers, dict) and bool(servers.get("rafter"))

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        cfg = load_config(config_path, "YAML")
        servers = cfg.get("mcp_servers")
        if not isinstance(servers, dict):
            servers = {}
            cfg["mcp_servers"] = servers
        servers["rafter"] = dict(RAFTER_MCP_ENTRY)
        write_yaml(config_path, cfg)

    def uninstall() -> None:
        if not config_path.exists():
            return
        cfg = load_config(config_path, "YAML")
        servers = cfg.get("mcp_servers")
        if isinstance(servers, dict) and "rafter" in servers:
            del servers["rafter"]
            write_yaml(config_path, cfg)

    return ComponentSpec(
        id="hermes.mcp",
        platform="hermes",
        kind="mcp",
        description="Hermes MCP server entry (~/.hermes/config.yaml)",
        detect_dir=detect_dir,
        path=config_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _opencode_mcp() -> ComponentSpec:
    """OpenCode MCP server entry (~/.config/opencode/opencode.json).

    OpenCode's schema differs from Cursor/Windsurf: the block is ``mcp`` (not
    ``mcpServers``), each local server carries ``type: "local"``, and command +
    args are a single ``command`` array. A ``$schema`` pointer is seeded on
    first write. Verified against https://opencode.ai/docs/mcp-servers/
    (sable-l8e5).
    """
    home = Path.home()
    detect_dir = home / ".config" / "opencode"
    config_path = detect_dir / "opencode.json"

    def is_installed() -> bool:
        cfg = _read_json(config_path)
        mcp = cfg.get("mcp") if isinstance(cfg, dict) else None
        return isinstance(mcp, dict) and bool(mcp.get("rafter"))

    def install() -> None:
        detect_dir.mkdir(parents=True, exist_ok=True)
        cfg = load_config(config_path)
        if "$schema" not in cfg:
            cfg["$schema"] = "https://opencode.ai/config.json"
        mcp = cfg.get("mcp")
        if not isinstance(mcp, dict):
            mcp = {}
            cfg["mcp"] = mcp
        mcp["rafter"] = dict(RAFTER_OPENCODE_MCP_ENTRY)
        _write_json(config_path, cfg)

    def uninstall() -> None:
        if not config_path.exists():
            return
        cfg = load_config(config_path)
        mcp = cfg.get("mcp") if isinstance(cfg, dict) else None
        if isinstance(mcp, dict) and "rafter" in mcp:
            del mcp["rafter"]
            _write_json(config_path, cfg)

    return ComponentSpec(
        id="opencode.mcp",
        platform="opencode",
        kind="mcp",
        description="OpenCode MCP server entry (~/.config/opencode/opencode.json)",
        detect_dir=detect_dir,
        path=config_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


_AIDER_LEGACY_MCP_BLOCK_RE = re.compile(
    r"\n?#\s*Rafter security MCP server\s*\nmcp-server-command:\s*rafter\s+mcp\s+serve\s*\n?",
)
_AIDER_LEGACY_MCP_LINE_RE = re.compile(
    r"^mcp-server-command:\s*rafter\s+mcp\s+serve\s*\n?",
    flags=re.MULTILINE,
)
_AIDER_READ_ENTRY = "RAFTER.md"


def _aider_read() -> ComponentSpec:
    """Aider read-only context: writes RAFTER.md and adds it to .aider.conf.yml `read:`.

    Replaces the prior `aider.mcp` component, pruned in rf-du2o because Aider
    has no native MCP support — the legacy `mcp-server-command: rafter mcp serve`
    line was a silent no-op (Aider ignores unknown YAML keys per its docs).

    Project-scope by design — RAFTER.md and the read entry land in cwd.
    """
    home = Path.home()
    cwd = Path.cwd()
    config_path = cwd / ".aider.conf.yml"
    rafter_md_path = cwd / "RAFTER.md"

    def is_installed() -> bool:
        if not rafter_md_path.exists() or not config_path.exists():
            return False
        try:
            parsed = yaml.safe_load(config_path.read_text(encoding="utf-8-sig", errors="replace")) or {}
        except yaml.YAMLError:
            return _AIDER_READ_ENTRY in config_path.read_text(encoding="utf-8-sig", errors="replace")
        reads = parsed.get("read")
        if isinstance(reads, list):
            return _AIDER_READ_ENTRY in [str(p) for p in reads]
        if isinstance(reads, str):
            return reads == _AIDER_READ_ENTRY
        return False

    def install() -> None:
        _inject_instruction_file(rafter_md_path)
        _inject_aider_note(rafter_md_path)
        raw = read_config_text(config_path) if config_path.exists() else ""
        # Strip legacy mcp-server-command silent-no-op (rf-du2o migration).
        raw = _AIDER_LEGACY_MCP_BLOCK_RE.sub("\n", raw)
        raw = _AIDER_LEGACY_MCP_LINE_RE.sub("", raw)

        parsed: dict[str, Any] = {}
        if raw.strip():
            try:
                loaded = yaml.safe_load(raw)
                if isinstance(loaded, dict):
                    parsed = loaded
                elif loaded is not None:
                    raise unusable(config_path, "its YAML is not a mapping of keys to values")
                if not isinstance(parsed.get("read"), (str, list, type(None))):
                    raise unusable(config_path, '"read" is not what rafter expects there')
            except yaml.YAMLError:
                if _AIDER_READ_ENTRY not in raw:
                    sep = "" if not raw or raw.endswith("\n") else "\n"
                    write_user_file(config_path, f"{raw}{sep}read:\n  - {_AIDER_READ_ENTRY}\n")
                else:
                    write_user_file(config_path, raw)
                return

        reads: list[str] = []
        raw_read = parsed.get("read")
        if isinstance(raw_read, list):
            reads = [str(p) for p in raw_read]
        elif isinstance(raw_read, str):
            reads = [raw_read]
        if _AIDER_READ_ENTRY not in reads:
            reads.append(_AIDER_READ_ENTRY)
        parsed["read"] = reads
        text = edit_yaml(raw, parsed)
        if text is None:
            raise unusable(config_path, f"it has comments that rewriting it would drop; add {_AIDER_READ_ENTRY} to read: by hand")
        write_user_file(config_path, text)

    def uninstall() -> None:
        # Excise only the managed block; any user content in RAFTER.md survives.
        # If the file was ours alone (nothing but the block), remove it.
        # A RAFTER.md with no markers is user-authored — leave it untouched.
        # Both managed blocks go: the main one and the Aider note that refers
        # to "the skill names above" — left alone it would be an orphan.
        stripped_main = _strip_marker_block(rafter_md_path)
        stripped_note = _strip_marker_block(
            rafter_md_path, AIDER_NOTE_MARKER_START, AIDER_NOTE_MARKER_END
        )
        if rafter_md_path.exists() and (stripped_main or stripped_note):
            try:
                if not _read_keeping(rafter_md_path).strip():
                    remove_user_file(rafter_md_path)
            except OSError:
                pass
        if not config_path.exists():
            return
        try:
            parsed = yaml.safe_load(config_path.read_text(encoding="utf-8-sig", errors="replace")) or {}
        except yaml.YAMLError:
            return
        if not isinstance(parsed, dict):
            return
        reads = parsed.get("read")
        if isinstance(reads, list):
            parsed["read"] = [str(p) for p in reads if str(p) != _AIDER_READ_ENTRY]
            if not parsed["read"]:
                del parsed["read"]
        elif isinstance(reads, str) and reads == _AIDER_READ_ENTRY:
            del parsed["read"]
        write_yaml(config_path, parsed)

    return ComponentSpec(
        id="aider.read",
        platform="aider",
        kind="instructions",
        description="Aider read-only context (RAFTER.md + .aider.conf.yml read:)",
        detect_dir=home,
        path=rafter_md_path,
        is_installed=is_installed,
        install=install,
        uninstall=uninstall,
    )


def _openclaw_skill() -> ComponentSpec:
    home = Path.home()
    skill_path = openclaw_skill_path(home)

    def install(session: InstallSession | None = None) -> None:
        def run(s: InstallSession) -> None:
            s.apply_all(openclaw_skill_artifacts(home))
            cleanup_legacy_openclaw(s)
        _with_session(session, run)

    def uninstall() -> None:
        if skill_path.exists():
            _remove_installed(skill_path)

    return ComponentSpec(
        id="openclaw.skills",
        platform="openclaw",
        kind="skills",
        description="OpenClaw rafter-security skill (~/.openclaw/workspace/skills/rafter-security/SKILL.md)",
        detect_dir=home / ".openclaw",
        path=skill_path,
        is_installed=lambda: skill_path.exists(),
        install=install,
        uninstall=uninstall,
    )


# ── Registry ─────────────────────────────────────────────────────────

_REGISTRY: list[ComponentSpec] | None = None


def get_registry() -> list[ComponentSpec]:
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = [
            _claude_code_hooks(),
            _claude_code_instructions(),
            _claude_code_skills(),
            _claude_code_mcp(),
            _codex_hooks(),
            _codex_skills(),
            _cursor_hooks(),
            _cursor_instructions(),
            _cursor_mcp(),
            _gemini_hooks(),
            _gemini_mcp(),
            _windsurf_rules(),
            _windsurf_mcp(),
            _continue_rules(),
            _continue_mcp(),
            _aider_read(),
            _hermes_mcp(),
            _opencode_mcp(),
            _openclaw_skill(),
        ]
    return _REGISTRY


def reset_registry_cache() -> None:
    """Clear cached registry — tests mutate HOME between runs."""
    global _REGISTRY
    _REGISTRY = None


def resolve_component(raw: str) -> ComponentSpec | None:
    normalized = raw.strip().lower()
    # Allow short aliases: "claude.*" -> "claude-code.*", "continuedev.*" -> "continue.*"
    if normalized.startswith("claude."):
        normalized = "claude-code." + normalized[len("claude."):]
    elif normalized.startswith("continuedev."):
        normalized = "continue." + normalized[len("continuedev."):]
    for spec in get_registry():
        if spec.id == normalized:
            return spec
    return None


def snapshot_components() -> list[dict[str, Any]]:
    cm = ConfigManager()
    try:
        cfg_dict = cm._to_dict(cm.load())  # type: ignore[attr-defined]
    except Exception:
        cfg_dict = {}
    components_cfg = (cfg_dict.get("agent") or {}).get("components") or {}
    out: list[dict[str, Any]] = []
    for spec in get_registry():
        detected = spec.detect_dir.exists()
        installed = spec.is_installed()
        config_entry = components_cfg.get(spec.id)
        config_enabled = config_entry.get("enabled") if isinstance(config_entry, dict) else installed
        if installed:
            state = "installed"
        elif detected:
            state = "not-installed"
        else:
            state = "not-detected"
        out.append({
            "id": spec.id,
            "platform": spec.platform,
            "kind": spec.kind,
            "description": spec.description,
            "path": str(spec.path),
            "state": state,
            "installed": installed,
            "detected": detected,
            "configEnabled": bool(config_enabled) if config_enabled is not None else installed,
        })
    return out


def record_component_state(component_id: str, enabled: bool) -> None:
    """Record install/uninstall state for a single component.

    Writes the whole ``agent.components`` dict in one ``set`` call; if we used
    dot-notation ``set("agent.components.<id>", ...)`` the dot-path setter would
    split the component ID (e.g. ``claude-code.hooks``) into nested keys.
    """
    cm = ConfigManager()
    existing = cm.get("agent.components") or {}
    if not isinstance(existing, dict):
        existing = {}
    existing[component_id] = {
        "enabled": enabled,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
    }
    cm.set("agent.components", existing)
