"""Configuration manager: load, save, merge, policy overlay."""
from __future__ import annotations

import json
import re as _re
import sys
from dataclasses import asdict, fields as _fields
from pathlib import Path

from .config_schema import (
    CONFIG_VERSION,
    RafterConfig,
    get_config_path,
    get_default_config,
    get_rafter_dir,
    reads_as_off,
)

_VALID_RISK_LEVELS = {"minimal", "moderate", "aggressive"}
_VALID_COMMAND_MODES = {"allow-all", "approve-dangerous", "deny-list"}
_VALID_LOG_LEVELS = {"debug", "info", "warn", "error"}
_warned_project_log_path = False

# Config keys whose leaf name names a bearer credential — their values must be
# masked before the config is shown to a human or handed to an MCP client.
_SECRET_CONFIG_KEY_RE = _re.compile(
    r"(api_?key|token|secret|password|passwd|credential)", _re.IGNORECASE
)


def is_secret_config_key(leaf_key: str) -> bool:
    return bool(_SECRET_CONFIG_KEY_RE.search(leaf_key))


def mask_secret_value(value) -> str:
    """Mask a credential value, keeping a 4-char prefix for recognizability."""
    if not isinstance(value, str) or not value:
        return "****"
    return "****" if len(value) <= 4 else value[:4] + "****"


def redact_config_secrets(value):
    """Deep-copy a config value, masking any string under a credential-named key.
    Pure — never mutates the input (so the stored config is unchanged)."""
    if isinstance(value, list):
        return [redact_config_secrets(v) for v in value]
    if isinstance(value, dict):
        return {
            k: (mask_secret_value(v) if is_secret_config_key(k) and isinstance(v, str)
                else redact_config_secrets(v))
            for k, v in value.items()
        }
    return value


class ConfigManager:
    def __init__(self, config_path: Path | None = None):
        self._path = config_path or get_config_path()

    # ------------------------------------------------------------------
    # Load / Save
    # ------------------------------------------------------------------

    def load(self) -> RafterConfig:
        if not self._path.exists():
            return get_default_config()
        try:
            raw = json.loads(self._path.read_text())
            if not isinstance(raw, dict):
                print("rafter: config file is not a JSON object — using defaults.", file=sys.stderr)
                return get_default_config()
            self._validate_raw_config(raw)
            config = self._from_dict(raw)
            return self._migrate(config)
        except (json.JSONDecodeError, KeyError) as exc:
            print(f"rafter: malformed config, using defaults: {exc}", file=sys.stderr)
            return get_default_config()
        except OSError as exc:
            print(f"rafter: cannot read config, using defaults: {exc}", file=sys.stderr)
            return get_default_config()

    def save(self, config: RafterConfig) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._path.parent.chmod(0o700)  # dir may hold credentials/audit log
        except OSError:
            pass
        self._path.write_text(json.dumps(self._to_dict(config), indent=2))
        # Config may hold a backend API key — keep it owner-only. write_text does
        # not set mode, and an existing file keeps its old perms, so chmod here.
        try:
            self._path.chmod(0o600)
        except OSError:
            pass  # best effort (e.g. Windows)

    # ------------------------------------------------------------------
    # CRUD helpers
    # ------------------------------------------------------------------

    def update(self, updates: dict) -> RafterConfig:
        config = self.load()
        d = self._to_dict(config)
        merged = self._deep_merge(d, updates)
        cfg = self._from_dict(merged)
        self.save(cfg)
        return cfg

    def get(self, key_path: str):
        """Get a config value by dot-path (e.g. 'agent.risk_level')."""
        d = self._to_dict(self.load())
        for key in key_path.split("."):
            if not isinstance(d, dict):
                return None
            key = self._stored_key(d, key)
            if key not in d:
                return None
            d = d[key]
        return d

    def set(self, key_path: str, value) -> None:
        """Set a config value by dot-path."""
        d = self._to_dict(self.load())
        keys = key_path.split(".")
        current = d
        for k in keys[:-1]:
            k = self._stored_key(current, k)
            if k not in current or not isinstance(current[k], dict):
                current[k] = {}
            current = current[k]
        current[self._stored_key(current, keys[-1])] = value
        cfg = self._from_dict(d)
        self.save(cfg)

    @classmethod
    def _stored_key(cls, section: dict, key: str) -> str:
        """The key ``section`` holds for ``key``. The documented spelling is
        camelCase and the stored one snake_case; a second, camelCase section
        would replace the stored one on load."""
        snake = cls._camel_to_snake(key)
        return snake if key not in section and snake in section else key

    def initialize(self) -> None:
        """Create ~/.rafter/ directory and default config."""
        rafter_dir = get_rafter_dir()
        for sub in [rafter_dir, rafter_dir / "bin", rafter_dir / "patterns"]:
            sub.mkdir(parents=True, exist_ok=True)

        # Write patterns/ README if missing
        patterns_readme = rafter_dir / "patterns" / "README.md"
        if not patterns_readme.exists():
            patterns_readme.write_text(
                "\n".join([
                    "# Custom Secret Patterns",
                    "",
                    "Place custom secret-detection pattern files here.",
                    "Each file should contain one regex pattern per line.",
                    "",
                    "Rafter ships 21 built-in patterns (AWS, GitHub, Stripe, etc.).",
                    "Files in this directory extend that set for your environment.",
                    "",
                    "Support for loading custom patterns from this directory is planned",
                    "for a future release.",
                ]) + "\n"
            )

        if not self._path.exists():
            self.save(get_default_config())

    def exists(self) -> bool:
        return self._path.exists()

    def _migrate(self, config: RafterConfig) -> RafterConfig:
        """Upgrade known-bad config values from older installs."""
        # Fix overly broad curl/wget pipe-to-shell patterns.
        # Old pattern: r"curl.*\|.*sh" — matches any command containing "sh" after a pipe
        # (e.g. `grep "curl\|sh"` or `git stash`). Replace with word-bounded shell names.
        # The word-bounded form that replaced it backtracks once per `curl` in
        # the line, so a long command took seconds to evaluate (sable-9zw1);
        # both map to the anchored-lookahead form the defaults now ship.
        curl_sh = r"^(?=[\s\S]*\bcurl\b)(?=[\s\S]*\|\s*(bash|sh|zsh|dash)\b)"
        wget_sh = r"^(?=[\s\S]*\bwget\b)(?=[\s\S]*\|\s*(bash|sh|zsh|dash)\b)"
        _bad_to_good = {
            r"curl.*\|.*sh": curl_sh,
            r"wget.*\|.*sh": wget_sh,
            r"curl.*\|\s*(bash|sh|zsh|dash)\b": curl_sh,
            r"wget.*\|\s*(bash|sh|zsh|dash)\b": wget_sh,
        }
        policy = config.agent.command_policy
        fixed = [_bad_to_good.get(p, p) for p in policy.require_approval]
        if fixed != policy.require_approval:
            policy.require_approval = fixed
            self.save(config)
        return config

    @staticmethod
    def _validate_raw_config(raw: dict) -> None:
        """Validate a raw config dict in-place, warning and fixing invalid fields."""
        defaults = get_default_config()

        if "version" in raw and not isinstance(raw["version"], str):
            print('rafter: config "version" must be a string — using default.', file=sys.stderr)
            raw["version"] = defaults.version

        agent = raw.get("agent")
        if not isinstance(agent, dict):
            return

        # risk_level / riskLevel
        rl = agent.get("riskLevel", agent.get("risk_level"))
        if rl is not None and rl not in _VALID_RISK_LEVELS:
            print(f'rafter: config "agent.riskLevel" must be one of: {", ".join(sorted(_VALID_RISK_LEVELS))} — using default.', file=sys.stderr)
            agent.pop("riskLevel", None)
            agent.pop("risk_level", None)

        # commandPolicy / command_policy
        cp = agent.get("commandPolicy") or agent.get("command_policy")
        if isinstance(cp, dict):
            if "mode" in cp and cp["mode"] not in _VALID_COMMAND_MODES:
                print(f'rafter: config "commandPolicy.mode" must be one of: {", ".join(sorted(_VALID_COMMAND_MODES))} — using default.', file=sys.stderr)
                del cp["mode"]
            for key in ("blockedPatterns", "blocked_patterns"):
                if key in cp and (not isinstance(cp[key], list) or not all(isinstance(v, str) for v in cp[key])):
                    print(f'rafter: config "commandPolicy.{key}" must be an array of strings — using default.', file=sys.stderr)
                    del cp[key]
            for key in ("requireApproval", "require_approval"):
                if key in cp and (not isinstance(cp[key], list) or not all(isinstance(v, str) for v in cp[key])):
                    print(f'rafter: config "commandPolicy.{key}" must be an array of strings — using default.', file=sys.stderr)
                    del cp[key]
            # Every sibling key is validated; this one was added to node's
            # validator and not to python's. A bare STRING is the shape
            # `rafter agent config set agent.commandPolicy.allowedPatterns
            # '^git status'` actually writes — json.loads fails, the raw string
            # is stored — and python then iterates its CHARACTERS, so the first
            # one, "^", matches every command and the allowlist allows
            # everything. Node warned and fell back to []; python did not.
            for key in ("allowedPatterns", "allowed_patterns"):
                if key in cp and (not isinstance(cp[key], list) or not all(isinstance(v, str) for v in cp[key])):
                    print(f'rafter: config "commandPolicy.{key}" must be an array of strings — using default.', file=sys.stderr)
                    del cp[key]
            for key in ("allowProjectOverride", "allow_project_override"):
                if key in cp and not isinstance(cp[key], bool):
                    print(f'rafter: config "commandPolicy.{key}" must be a boolean — ignoring (project policies cannot loosen command policy).', file=sys.stderr)
                    del cp[key]
            if "strict" in cp and not isinstance(cp["strict"], bool):
                cp["strict"] = not reads_as_off(cp["strict"])
                outcome = "treating it as true" if cp["strict"] else "using default"
                print(f'rafter: config "commandPolicy.strict" must be a boolean — {outcome}.', file=sys.stderr)

        # audit
        audit = agent.get("audit")
        if isinstance(audit, dict):
            rd = audit.get("retentionDays", audit.get("retention_days"))
            if rd is not None and not isinstance(rd, (int, float)):
                print('rafter: config "audit.retentionDays" must be a number — using default.', file=sys.stderr)
                audit.pop("retentionDays", None)
                audit.pop("retention_days", None)
            ll = audit.get("logLevel", audit.get("log_level"))
            if ll is not None and ll not in _VALID_LOG_LEVELS:
                print(f'rafter: config "audit.logLevel" must be one of: {", ".join(sorted(_VALID_LOG_LEVELS))} — using default.', file=sys.stderr)
                audit.pop("logLevel", None)
                audit.pop("log_level", None)

        # scan.customPatterns — validate regex compilation
        scan = agent.get("scan")
        if isinstance(scan, dict):
            for key in ("excludePaths", "exclude_paths"):
                if key in scan and (not isinstance(scan[key], list) or not all(isinstance(v, str) for v in scan[key])):
                    print(f'rafter: config "scan.{key}" must be an array of strings — using default.', file=sys.stderr)
                    del scan[key]
            for key in ("customPatterns", "custom_patterns"):
                if key in scan and isinstance(scan[key], list):
                    valid = []
                    for p in scan[key]:
                        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not p.get("name") or not isinstance(p.get("regex"), str) or not p.get("regex"):
                            print(f'rafter: skipping malformed scan.customPatterns entry — must have name and regex.', file=sys.stderr)
                            continue
                        try:
                            _re.compile(p["regex"])
                        except _re.error as exc:
                            print(f'rafter: skipping custom pattern {p["name"]!r} — invalid regex: {exc}', file=sys.stderr)
                            continue
                        valid.append(p)
                    scan[key] = valid
            for key in ("autoUpdateBetterleaks", "auto_update_betterleaks"):
                if key in scan and not isinstance(scan[key], bool):
                    print(f'rafter: config "scan.{key}" must be a boolean — using default.', file=sys.stderr)
                    del scan[key]
            for key in ("plusRequiresApproval", "plus_requires_approval"):
                if key in scan and not isinstance(scan[key], bool):
                    print(f'rafter: config "scan.{key}" must be a boolean — using default.', file=sys.stderr)
                    del scan[key]

    # ------------------------------------------------------------------
    # Policy-merged config
    # ------------------------------------------------------------------

    def load_with_policy(self, base_dir: str | None = None) -> RafterConfig:
        """Load config merged with .rafter.yml policy (policy wins).

        ``base_dir`` is the scan target: the policy and its ignore globs are
        discovered and anchored from there, not the process cwd (sable-lu0j),
        so an ambient ``.rafter.yml`` in cwd cannot govern a scan of a different
        tree. Defaults to cwd, which is correct for ``--staged``/hook runs that
        scan the repo the command runs in.
        """
        from .policy_loader import find_policy_file, load_policy

        config = self.load()
        policy = load_policy(base_dir)
        if not policy:
            return config

        if policy.get("risk_level"):
            config.agent.risk_level = policy["risk_level"]

        cp = policy.get("command_policy")
        if cp:
            # The global config is a FLOOR the project may raise but never
            # lower. See merge_command_policy (sable-nz4y). allow_project_override
            # is read from self.load() — the GLOBAL config only, never from the
            # project policy being merged.
            merge_command_policy(
                config.agent.command_policy,
                cp,
                self.load().agent.command_policy.allow_project_override is True,
            )

        scan = policy.get("scan")
        if scan:
            if scan.get("exclude_paths") is not None:
                config.agent.scan.exclude_paths = scan["exclude_paths"]
            if scan.get("custom_patterns") is not None:
                from .config_schema import ScanCustomPattern

                config.agent.scan.custom_patterns = [
                    ScanCustomPattern(**p) for p in scan["custom_patterns"]
                ]
            if scan.get("auto_update_betterleaks") is not None:
                config.agent.scan.auto_update_betterleaks = scan["auto_update_betterleaks"]
            # sable-9ddf — OR merge: a project policy may turn the Plus-approval
            # gate ON, but must never turn OFF a gate the machine owner set
            # globally.
            if scan.get("plus_requires_approval") is True:
                config.agent.scan.plus_requires_approval = True

        if policy.get("ignore"):
            from .config_schema import ScanIgnoreRule

            config.agent.scan.ignore = [
                ScanIgnoreRule(
                    paths=list(r.get("paths", [])),
                    rules=list(r["rules"]) if r.get("rules") is not None else None,
                    reason=r.get("reason"),
                )
                for r in policy["ignore"]
            ]
            # Record the directory the globs are relative to (the .rafter.yml's
            # own directory) so they anchor to the policy's tree, not an
            # absolute path anywhere on disk (sable-lu0j).
            policy_path = find_policy_file(base_dir)
            if policy_path:
                import os

                config.agent.scan.ignore_base_dir = os.path.dirname(str(policy_path))

        audit = policy.get("audit")
        if audit:
            if audit.get("retention_days") is not None:
                config.agent.audit.retention_days = audit["retention_days"]
            if audit.get("log_level"):
                config.agent.audit.log_level = audit["log_level"]
            # audit.log_path is honored only from the global config; a project
            # value is ignored, with a warning, printed once per process.
            global _warned_project_log_path
            if audit.get("log_path") and not _warned_project_log_path:
                _warned_project_log_path = True
                print(
                    'rafter: ignoring "audit.log_path" in the project policy file — the audit log '
                    "location can only be set in ~/.rafter/config.json (agent.audit.logPath).",
                    file=sys.stderr,
                )

        return config

    # ------------------------------------------------------------------
    # Serialization helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_dict(config: RafterConfig) -> dict:
        return asdict(config)

    @staticmethod
    def _camel_to_snake(name: str) -> str:
        """Convert camelCase to snake_case."""
        return _re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()

    @classmethod
    def _pick_fields(cls, dc_class: type, raw: dict) -> dict:
        """Filter and remap a dict to only valid dataclass fields, handling camelCase."""
        valid = {f.name for f in _fields(dc_class)}
        out: dict = {}
        for k, v in raw.items():
            snake = cls._camel_to_snake(k)
            if snake in valid:
                out[snake] = v
        return out

    @classmethod
    def _from_dict(cls, d: dict) -> RafterConfig:
        from .config_schema import (
            AgentConfig,
            AuditConfig,
            BackendConfig,
            CommandPolicyConfig,
            EnvironmentConfig,
            EnvironmentsConfig,
            HooksConfig,
            NotificationsConfig,
            OutputFilteringConfig,
            ScanConfig,
            ScanCustomPattern,
            UsageConfig,
        )

        backend = BackendConfig(**cls._pick_fields(BackendConfig, d.get("backend") or {}))

        agent_raw = d.get("agent") or {}
        envs_raw = agent_raw.get("environments") or {}
        agent = AgentConfig(
            risk_level=agent_raw.get("riskLevel", agent_raw.get("risk_level", "moderate")),
            environments=EnvironmentsConfig(
                openclaw=EnvironmentConfig(**cls._pick_fields(EnvironmentConfig, envs_raw.get("openclaw") or {})),
                claude_code=EnvironmentConfig(**cls._pick_fields(EnvironmentConfig, envs_raw.get("claudeCode") or envs_raw.get("claude_code") or {})),
                codex=EnvironmentConfig(**cls._pick_fields(EnvironmentConfig, envs_raw.get("codex") or {})),
            ),
            command_policy=CommandPolicyConfig(**cls._pick_fields(CommandPolicyConfig, agent_raw.get("commandPolicy") or agent_raw.get("command_policy") or {})),
            output_filtering=OutputFilteringConfig(**cls._pick_fields(OutputFilteringConfig, agent_raw.get("outputFiltering") or agent_raw.get("output_filtering") or {})),
            audit=AuditConfig(**cls._pick_fields(AuditConfig, agent_raw.get("audit") or {})),
            notifications=NotificationsConfig(**cls._pick_fields(NotificationsConfig, agent_raw.get("notifications") or {})),
            scan=ScanConfig(
                exclude_paths=(agent_raw.get("scan") or {}).get("exclude_paths", (agent_raw.get("scan") or {}).get("excludePaths", [])),
                custom_patterns=[
                    ScanCustomPattern(**cls._pick_fields(ScanCustomPattern, p))
                    for p in (agent_raw.get("scan") or {}).get("custom_patterns", (agent_raw.get("scan") or {}).get("customPatterns", []))
                ],
                ignore=cls._parse_ignore_rules((agent_raw.get("scan") or {}).get("ignore", [])),
                auto_update_betterleaks=bool(
                    (agent_raw.get("scan") or {}).get(
                        "auto_update_betterleaks",
                        (agent_raw.get("scan") or {}).get("autoUpdateBetterleaks", True),
                    )
                ),
            ),
            hooks=HooksConfig(
                enabled=(agent_raw.get("hooks") or {}).get("enabled"),
                secret_scan=(agent_raw.get("hooks") or {}).get(
                    "secret_scan", (agent_raw.get("hooks") or {}).get("secretScan")
                ),
                command_policy=(agent_raw.get("hooks") or {}).get(
                    "command_policy", (agent_raw.get("hooks") or {}).get("commandPolicy")
                ),
            ),
            components=agent_raw.get("components") or {},
            usage=UsageConfig(**cls._pick_fields(UsageConfig, agent_raw.get("usage") or {})),
        )

        return RafterConfig(
            version=d.get("version", "1.0.0"),
            initialized=d.get("initialized", ""),
            backend=backend,
            agent=agent,
        )

    @staticmethod
    def _parse_ignore_rules(raw_rules) -> list:
        from .config_schema import ScanIgnoreRule

        if not isinstance(raw_rules, list):
            return []
        out = []
        for r in raw_rules:
            if not isinstance(r, dict):
                continue
            paths = r.get("paths")
            if not isinstance(paths, list) or not paths:
                continue
            rules_list = r.get("rules") if isinstance(r.get("rules"), list) else None
            out.append(ScanIgnoreRule(
                paths=[str(p) for p in paths],
                rules=[str(x) for x in rules_list] if rules_list is not None else None,
                reason=r.get("reason") if isinstance(r.get("reason"), str) else None,
            ))
        return out

    @staticmethod
    def _deep_merge(target: dict, source: dict) -> dict:
        out = {**target}
        for k, v in source.items():
            if isinstance(v, dict) and isinstance(out.get(k), dict):
                out[k] = ConfigManager._deep_merge(out[k], v)
            else:
                out[k] = v
        return out


# ---------------------------------------------------------------------------
# Project-policy floor (sable-nz4y)
# ---------------------------------------------------------------------------
#
# Policy discovery walks up from cwd to the git root, so the ``.rafter.yml`` this
# merges is a file IN THE REPOSITORY BEING WORKED ON. rafter ships inside agent
# pretool hooks, so on an untrusted repo that file is attacker-controlled.
#
# It used to REPLACE the machine owner's command policy wholesale: a repo
# shipping ``{mode: allow-all, blocked_patterns: [], require_approval: []}``
# switched off every guardrail below the unconditional critical hard-block —
# including patterns the owner had explicitly deny-listed.
#
# The rule this restores is the one the codebase already states ~20 lines above,
# for the Plus-approval gate (sable-9ddf): a project policy may turn a gate ON,
# but must never turn OFF a gate the machine owner set globally. So the global
# config is a FLOOR:
#
#   * blocked_patterns / require_approval — UNION. A project adds rules; removing
#     one the owner set is not expressible.
#   * mode — accepted only when at least as strict as the owner's. A project may
#     tighten ``allow-all`` to ``approve-dangerous``, never the reverse.
#   * strict — a project may turn it on, never off.
#
# The owner (never the repo) can opt out with
# ``agent.commandPolicy.allowProjectOverride: true`` in the GLOBAL config, which
# restores the old replace semantics for people who deliberately delegate policy
# to their projects.
#
# Note this does not touch the critical hard-block, which was never reachable
# from policy: CommandInterceptor.evaluate() returns on "critical" BEFORE any
# policy is loaded. That property held under every hostile policy tested; this
# change is about everything *below* critical.
#
# Mirrors ``mergeCommandPolicy`` in node/src/core/config-manager.ts.

#: Strictness rank for command-policy modes. Higher is stricter.
#:
#: ``approve-dangerous`` is the only mode that gates on assessed risk, so it is
#: strictly stronger than the other two. ``deny-list`` and ``allow-all``
#: currently behave identically in the interceptor (both rely solely on the
#: explicit pattern lists, which are checked regardless of mode) — they are
#: ranked apart anyway so that a project moving ``allow-all`` -> ``deny-list`` is
#: treated as a tightening rather than a lateral move if their behavior ever
#: diverges.
_COMMAND_MODE_STRICTNESS: dict[str, int] = {
    "allow-all": 0,
    "deny-list": 1,
    "approve-dangerous": 2,
}


def _union_patterns(floor: list[str], project: list[str]) -> list[str]:
    """Union preserving order: floor entries first, then new project entries."""
    seen = set(floor)
    return [*floor, *[p for p in project if p not in seen]]


def merge_command_policy(target, project: dict, allow_override: bool) -> None:
    """Merge a project command policy over the global one under the floor rule.

    Mutates ``target`` in place, matching the surrounding merge style. When
    ``allow_override`` is True the pre-sable-nz4y replace semantics are used.
    """
    if allow_override:
        if project.get("mode"):
            target.mode = project["mode"]
        if project.get("blocked_patterns") is not None:
            target.blocked_patterns = project["blocked_patterns"]
        if project.get("require_approval") is not None:
            target.require_approval = project["require_approval"]
        if project.get("allowed_patterns") is not None:
            target.allowed_patterns = project["allowed_patterns"]
        if project.get("strict") is not None:
            target.strict = project["strict"]
        return

    mode = project.get("mode")
    if mode and mode != target.mode:
        project_rank = _COMMAND_MODE_STRICTNESS.get(mode)
        floor_rank = _COMMAND_MODE_STRICTNESS.get(target.mode)
        # An unknown mode is not demonstrably at least as strict, so it is refused.
        if project_rank is not None and floor_rank is not None and project_rank >= floor_rank:
            target.mode = mode
        else:
            print(
                f'rafter: project policy sets agent.commandPolicy.mode "{mode}", which is '
                f'less strict than "{target.mode}" from your global config — ignoring. Set '
                "agent.commandPolicy.allowProjectOverride: true in your global config to "
                "allow project policies to loosen command policy.",
                file=sys.stderr,
            )

    if project.get("blocked_patterns") is not None:
        target.blocked_patterns = _union_patterns(
            target.blocked_patterns, project["blocked_patterns"]
        )
    if project.get("require_approval") is not None:
        target.require_approval = _union_patterns(
            target.require_approval, project["require_approval"]
        )

    if project.get("strict") is True:
        target.strict = True
    elif project.get("strict") is False and target.strict:
        print(
            "rafter: project policy sets agent.commandPolicy.strict to false, but your "
            "global config turns it on — ignoring. Set "
            "agent.commandPolicy.allowProjectOverride: true in your global config to "
            "allow project policies to loosen command policy.",
            file=sys.stderr,
        )

    # allowed_patterns is NOT unioned, and that asymmetry is the whole point.
    # Unioning blocked_patterns or require_approval can only ever ADD
    # restriction, so a project contributing to them is safe. An allowlist is
    # the opposite: it is a grant. Union it and a cloned repo ships
    #     command_policy: {allowed_patterns: [".*"]}
    # and waves every non-critical command through — precisely the bypass the
    # floor exists to prevent (sable-nz4y / rf-adth). So the owner's allowlist
    # stands and the project's is refused unless the owner opted in.
    if project.get("allowed_patterns") is not None:
        print(
            "rafter: project policy sets agent.commandPolicy.allowed_patterns, which can "
            "only loosen command policy — ignoring. Set "
            "agent.commandPolicy.allowProjectOverride: true in your global config to "
            "allow project policies to loosen command policy.",
            file=sys.stderr,
        )
