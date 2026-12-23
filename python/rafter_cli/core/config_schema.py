"""Configuration schema and defaults."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal


# Type aliases
RiskLevel = Literal["minimal", "moderate", "aggressive"]
CommandPolicyMode = Literal["allow-all", "approve-dangerous", "deny-list"]
LogLevel = Literal["debug", "info", "warn", "error"]

CONFIG_VERSION = "1.0.0"


def _default_blocked_patterns() -> list[str]:
    from .risk_rules import DEFAULT_BLOCKED_PATTERNS
    return DEFAULT_BLOCKED_PATTERNS


def _default_require_approval() -> list[str]:
    from .risk_rules import DEFAULT_REQUIRE_APPROVAL
    return DEFAULT_REQUIRE_APPROVAL


@dataclass
class ScanCustomPattern:
    name: str
    regex: str
    severity: Literal["low", "medium", "high", "critical"] = "high"


@dataclass
class ScanIgnoreRule:
    paths: list[str] = field(default_factory=list)
    rules: list[str] | None = None
    reason: str | None = None


@dataclass
class CommandPolicyConfig:
    mode: CommandPolicyMode = "approve-dangerous"
    blocked_patterns: list[str] = field(
        default_factory=lambda: list(_default_blocked_patterns())
    )
    require_approval: list[str] = field(
        default_factory=lambda: list(_default_require_approval())
    )
    #: Opt out of the project-policy floor (sable-nz4y).
    #:
    #: Read ONLY from the machine owner's global config — never from a project
    #: ``.rafter.yml``, or a repo could grant itself the permission and the floor
    #: would be no floor at all. Default (absent/False) keeps the floor: a
    #: project policy may tighten command policy, never loosen it.
    allow_project_override: bool = False
    #: Positive allowlist: unanchored regexes that force a command to ``low``
    #: and skip the approval prompt. For the known-safe command that would
    #: otherwise trip a broad risk tier — the motivating case being
    #: ``git push --force-with-lease`` to a feature branch on a repo whose main
    #: is protected server-side.
    #:
    #: Three properties make this safe to put on a guard rail, and all three are
    #: enforced in CommandInterceptor, not here:
    #:   1. blocked_patterns always wins. An allowlist never re-opens what a
    #:      deny rule closed.
    #:   2. A ``critical`` command is never allowlistable.
    #:   3. A match does not apply when the command contains a chain operator,
    #:      so ``^git push`` cannot wave through ``rm -rf / && git push``.
    allowed_patterns: list[str] = field(default_factory=list)
    #: Require approval for a command whose program is not written out: a
    #: variable, substitution or glob in command position (core/strict_mode.py).
    #: A project may turn it on, never off.
    strict: bool = False


@dataclass
class AuditConfig:
    log_all_actions: bool = True
    retention_days: int = 30
    log_level: LogLevel = "info"
    log_path: str | None = None


@dataclass
class NotificationsConfig:
    webhook: str | None = None
    min_risk_level: Literal["high", "critical"] = "high"


@dataclass
class ScanConfig:
    exclude_paths: list[str] = field(default_factory=list)
    custom_patterns: list[ScanCustomPattern] = field(default_factory=list)
    ignore: list[ScanIgnoreRule] = field(default_factory=list)
    # sable-o4k — auto-update a stale rafter-managed betterleaks binary at scan
    # time. Default True. Set False (YAML: ``scan.auto_update_betterleaks``) to
    # opt out, e.g. in CI that provisions its own binary.
    auto_update_betterleaks: bool = True
    # sable-9ddf — require explicit confirmation before a paid Plus scan
    # (``rafter run --mode plus``). Default False — existing behavior is
    # unchanged unless opted in. When True, a Plus scan refuses in a
    # non-interactive/agent context unless ``--yes`` or ``RAFTER_CONFIRM=1`` is
    # present, and prompts when a TTY is attached.
    #
    # SECURITY: honored additively (OR) across global config and project
    # ``.rafter.yml`` — a project policy can turn this ON but can NEVER turn OFF
    # a gate the machine owner enabled globally. YAML key:
    # ``scan.plus_requires_approval``.
    plus_requires_approval: bool = False
    # Absolute directory the policy's ``ignore`` globs are relative to — the
    # directory holding the ``.rafter.yml`` they came from (sable-lu0j). A
    # runtime field set by ``load_with_policy``, never read from YAML. Ignore
    # globs anchor to this so a rule cannot match files outside the policy's
    # own tree.
    ignore_base_dir: str | None = None


@dataclass
class OutputFilteringConfig:
    redact_secrets: bool = True
    block_patterns: bool = True


@dataclass
class EnvironmentConfig:
    enabled: bool = False
    path: str = ""


@dataclass
class SkillsConfig:
    auto_update: bool = True
    install_on_init: bool = True
    backup_before_update: bool = True
    installed_version: str | None = None
    last_checked: str | None = None


@dataclass
class EnvironmentsConfig:
    openclaw: EnvironmentConfig = field(default_factory=lambda: EnvironmentConfig(
        path=os.path.join(os.path.expanduser("~"), ".openclaw", "skills", "rafter-security.md"),
    ))
    claude_code: EnvironmentConfig = field(default_factory=lambda: EnvironmentConfig(
        path=os.path.join(os.path.expanduser("~"), ".claude", "mcp", "rafter-security.json"),
    ))
    codex: EnvironmentConfig = field(default_factory=lambda: EnvironmentConfig(
        path=os.path.join(os.path.expanduser("~"), ".agents", "skills"),
    ))
    gemini: EnvironmentConfig = field(default_factory=lambda: EnvironmentConfig(
        path=os.path.join(os.path.expanduser("~"), ".gemini", "settings.json"),
    ))
    aider: EnvironmentConfig = field(default_factory=lambda: EnvironmentConfig(
        path=os.path.join(os.path.expanduser("~"), ".aider.conf.yml"),
    ))
    cursor: EnvironmentConfig = field(default_factory=lambda: EnvironmentConfig(
        path=os.path.join(os.path.expanduser("~"), ".cursor", "mcp.json"),
    ))
    windsurf: EnvironmentConfig = field(default_factory=lambda: EnvironmentConfig(
        path=os.path.join(os.path.expanduser("~"), ".codeium", "windsurf", "mcp_config.json"),
    ))
    continue_dev: EnvironmentConfig = field(default_factory=lambda: EnvironmentConfig(
        path=os.path.join(os.path.expanduser("~"), ".continue", "config.json"),
    ))


@dataclass
class HooksConfig:
    """Runtime enable/disable for the PreToolUse hook. Distinct from
    ``components["<platform>.hooks"]`` (install state) — this gates whether an
    installed hook actually acts. ``None`` = unset (defaults to enabled).

    SECURITY: honored ONLY from the global ``~/.rafter/config.json`` + the
    ``RAFTER_DISABLE_*`` env vars, NEVER from project-local ``.rafter.yml`` — so a
    hostile repo can't ship a config that disables a victim's hook. That is why
    this lives on RafterConfig/AgentConfig but is absent from the policy schema.
    """
    enabled: bool | None = None
    secret_scan: bool | None = None
    command_policy: bool | None = None


@dataclass
class UsageConfig:
    """Local usage counters (core/usage_counters.py). Honored ONLY from the
    global ``~/.rafter/config.json``, never from a project ``.rafter.yml``.
    ``None`` = unset (counting on)."""
    enabled: bool | None = None


@dataclass
class AgentConfig:
    risk_level: RiskLevel = "moderate"
    environments: EnvironmentsConfig = field(default_factory=EnvironmentsConfig)
    skills: SkillsConfig = field(default_factory=SkillsConfig)
    command_policy: CommandPolicyConfig = field(default_factory=CommandPolicyConfig)
    output_filtering: OutputFilteringConfig = field(default_factory=OutputFilteringConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    notifications: NotificationsConfig = field(default_factory=NotificationsConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)
    hooks: HooksConfig = field(default_factory=HooksConfig)
    usage: UsageConfig = field(default_factory=UsageConfig)
    # Fine-grained per-component install state (set by `rafter agent enable/disable`).
    # Keys are component IDs like "claude-code.hooks"; values are `{enabled, updatedAt}`.
    components: dict = field(default_factory=dict)


@dataclass
class BackendConfig:
    api_key: str | None = None
    endpoint: str = "https://rafter.so/api/"


@dataclass
class RafterConfig:
    version: str = CONFIG_VERSION
    initialized: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    backend: BackendConfig = field(default_factory=BackendConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)


def reads_as_off(value: object) -> bool:
    """Whether a non-boolean value for a switch was plainly meant as off. Any
    other malformed value of a protective switch turns it on: a typo in
    ``strict`` must not leave its owner unprotected."""
    if value is None or (isinstance(value, (int, float)) and value == 0):
        return True
    return isinstance(value, str) and value.strip().lower() in ("", "false", "off", "no", "0")


def yaml_boolean(value: object) -> object:
    """yes, no, on and off are booleans to PyYAML and strings to js-yaml: read
    them the same way in both."""
    word = value.strip().lower() if isinstance(value, str) else None
    if word in ("true", "yes", "on"):
        return True
    return False if word in ("false", "no", "off") else value


def get_default_config() -> RafterConfig:
    return RafterConfig()


def get_rafter_dir() -> Path:
    return Path.home() / ".rafter"


def get_config_path() -> Path:
    return get_rafter_dir() / "config.json"


def get_audit_log_path() -> Path:
    return get_rafter_dir() / "audit.jsonl"
