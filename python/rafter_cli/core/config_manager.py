"""Configuration manager: load, save, merge, policy overlay."""
from __future__ import annotations

import errno
import json
import re as _re
from dataclasses import asdict, fields as _fields, replace
from pathlib import Path

from ..utils.user_file import LeftAlone, write_user_file
from .config_keys import has_top_level_plus_approval, read_config_file, set_in_config_file
from .config_schema import (
    CONFIG_VERSION,
    RafterConfig,
    get_config_path,
    get_default_config,
    get_rafter_dir,
)
from .scan_limits import tighten_scan_limits
from .warn_once import reading_file, warn_once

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


class ConfigFileError(Exception):
    """The config file cannot be changed without losing what is in it."""


class ConfigShapeError(ConfigFileError):
    """A section of the file holds something a value cannot be set in."""


class ConfigManager:
    def __init__(self, config_path: Path | None = None):
        self._path = config_path or get_config_path()
        #: Did ``record`` have to leave something out?
        self.unrecorded = False
        #: Was that because a section is not what rafter can add to?
        self.wrong_shape = False

    def _is_missing(self) -> bool:
        """No file, or one with nothing in it."""
        try:
            return not self._path.exists() or not self._path.read_bytes().decode("utf-8-sig", errors="replace").strip()
        except OSError:
            return False  # the reader says why

    # ------------------------------------------------------------------
    # Load / Save
    # ------------------------------------------------------------------

    def load(self) -> RafterConfig:
        return self._load()[0]

    def _load(self) -> tuple[RafterConfig, dict]:
        """The config, and the usable part of the file it came from."""
        if self._is_missing():
            return get_default_config(), {}
        try:
            content = self._path.read_bytes()
            reading_file(self._path, content)
            # One bad byte must not cost the owner the rest of the file.
            raw = json.loads(content.decode("utf-8-sig", errors="replace"))
        except json.JSONDecodeError as exc:
            warn_once(f"rafter: malformed config, using defaults: {exc}")
            return get_default_config(), {}
        except OSError as exc:
            warn_once(f"rafter: cannot read config, using defaults: {exc}")
            return get_default_config(), {}
        if not isinstance(raw, dict):
            warn_once("Warning: config file is not a JSON object — using defaults.")
            return get_default_config(), {}

        usable = read_config_file([raw])
        config = self._migrate(self._from_dict(usable))
        if has_top_level_plus_approval(raw):
            config.agent.scan.plus_requires_approval = True
        return config, usable

    def save(self, config: RafterConfig) -> None:
        self._write(self._to_dict(config))

    def _write(self, raw: dict) -> None:
        text = json.dumps(raw, indent=2)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._path.parent.chmod(0o700)  # dir may hold credentials/audit log
        except OSError:
            pass
        # It may hold a backend API key: owner-only before any content is in it.
        write_user_file(self._path, text, copy=False, mode=0o600)

    def _read_for_change(self) -> dict:
        """What the file holds, as it is; the default config when there is no file."""
        if self._is_missing():
            return self._to_dict(get_default_config())

        def refuse(why: str) -> ConfigFileError:
            return ConfigFileError(f"{self._path} {why}. Fix the file first; nothing was written to it, and it is unchanged.")

        try:
            text = self._path.read_bytes().decode("utf-8-sig")
        except UnicodeDecodeError:
            raise refuse("is not valid UTF-8") from None
        except OSError:
            raise refuse("cannot be read") from None
        try:
            raw = json.loads(text)
            json.dumps(raw, allow_nan=False, indent=2)  # as written: with indent, nesting is more limited
        except (ValueError, RecursionError):
            raise refuse("is not valid JSON") from None
        if not isinstance(raw, dict):
            raise refuse("is not a JSON object")
        return raw

    # ------------------------------------------------------------------
    # CRUD helpers
    # ------------------------------------------------------------------

    def update(self, updates: dict) -> RafterConfig:
        raw = self._read_for_change()

        def apply(node: dict, path: list[str]) -> None:
            for k, v in node.items():
                if isinstance(v, dict):
                    apply(v, [*path, k])
                else:
                    self._put(raw, [*path, k], v)

        apply(updates, [])
        self._write(raw)
        return self.load()

    def _put(self, raw: dict, path: list[str], value) -> None:
        key = set_in_config_file(raw, path, value)
        if key:
            raise ConfigShapeError(f'Left {self._path} unchanged: "{key}" is not an object. Fix the file and run this again.')

    def get(self, key_path: str):
        """Get a config value by dot-path (e.g. 'agent.risk_level')."""
        config, usable = self._load()
        # The file may hold known keys that only the Node CLI uses.
        d = self._deep_merge(usable, self._to_dict(config))
        for key in key_path.split("."):
            if isinstance(d, dict) and key in d:
                d = d[key]
            else:
                return None
        return d

    def set(self, key_path: str | list[str], value) -> None:
        """Set a config value by dot-path; a list when a segment holds a dot.
        Raises ConfigFileError when the file cannot be read in full."""
        raw = self._read_for_change()
        self._put(raw, key_path if isinstance(key_path, list) else key_path.split("."), value)
        try:
            self._write(raw)
        except (OSError, LeftAlone) as exc:
            code = getattr(exc, "errno", None)
            raise ConfigFileError(f"{self._path} cannot be written ({errno.errorcode.get(code, code or exc)}).") from None

    def record(self, key_path: str | list[str], value) -> bool:
        """``set``, for a caller whose own work is done whether or not the
        config can record it. False when it could not."""
        try:
            self.set(key_path, value)
            return True
        except ConfigFileError as exc:
            warn_once(f"Warning: {exc}")
            self.unrecorded = True
            self.wrong_shape = self.wrong_shape or isinstance(exc, ConfigShapeError)
            return False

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
                ]) + "\n",
                encoding="utf-8", newline="\n",
            )

        if self._is_missing():
            self.save(get_default_config())

    def exists(self) -> bool:
        return self._path.exists()

    def _migrate(self, config: RafterConfig) -> RafterConfig:
        """Upgrade known-bad config values from older installs, in memory: a load
        never writes the file, which may hold what this version cannot use."""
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
        policy.require_approval = [_bad_to_good.get(p, p) for p in policy.require_approval]
        return config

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
        allow_override = config.agent.command_policy.allow_project_override is True
        policy = load_policy(base_dir)
        if not policy:
            return config

        if policy.get("risk_level"):
            config.agent.risk_level = policy["risk_level"]

        cp = policy.get("command_policy")
        if cp:
            # The global config is a FLOOR the project may raise but never
            # lower. See merge_command_policy (sable-nz4y). allow_project_override
            # is read before the merge — from the GLOBAL config only, never from
            # the project policy being merged.
            merge_command_policy(
                config.agent.command_policy,
                cp,
                allow_override,
            )

        scan = policy.get("scan")
        if scan:
            if scan.get("exclude_paths") is not None:
                config.agent.scan.exclude_paths = scan["exclude_paths"]
                exclude_file = find_policy_file(base_dir)
                config.agent.scan.exclude_paths_file = str(exclude_file) if exclude_file else None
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
            tighten_scan_limits(config.agent.scan, scan)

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
                config.agent.scan.ignore_file = str(policy_path)

        audit = policy.get("audit")
        if audit:
            if audit.get("retention_days") is not None:
                config.agent.audit.retention_days = audit["retention_days"]
            if audit.get("log_level"):
                config.agent.audit.log_level = audit["log_level"]
            # audit.log_path is honored only from the global config; a project
            # value is ignored, with a warning.
            if audit.get("log_path"):
                warn_once(
                    'rafter: ignoring "audit.log_path" in the project policy file — the audit log '
                    "location can only be set in ~/.rafter/config.json (agent.audit.logPath)."
                )

        return config

    # ------------------------------------------------------------------
    # Serialization helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_dict(config: RafterConfig) -> dict:
        return asdict(config)

    @staticmethod
    def _pick_fields(dc_class: type, raw: dict) -> dict:
        """Filter a dict to the fields of a dataclass."""
        valid = {f.name for f in _fields(dc_class)}
        return {k: v for k, v in raw.items() if k in valid}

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
            SkillsConfig,
            UsageConfig,
        )

        d = read_config_file([d])
        backend = BackendConfig(**cls._pick_fields(BackendConfig, d.get("backend") or {}))

        agent_raw = d.get("agent") or {}

        def section(dc_class: type, name: str):
            return dc_class(**cls._pick_fields(dc_class, agent_raw.get(name) or {}))

        envs_raw = agent_raw.get("environments") or {}
        scan_raw = agent_raw.get("scan") or {}
        agent = AgentConfig(
            risk_level=agent_raw.get("risk_level") or "moderate",
            environments=EnvironmentsConfig(**{
                name: replace(default, **cls._pick_fields(EnvironmentConfig, envs_raw.get(name) or {}))
                for name, default in vars(EnvironmentsConfig()).items()
            }),
            skills=section(SkillsConfig, "skills"),
            command_policy=section(CommandPolicyConfig, "command_policy"),
            output_filtering=section(OutputFilteringConfig, "output_filtering"),
            audit=section(AuditConfig, "audit"),
            notifications=section(NotificationsConfig, "notifications"),
            scan=ScanConfig(
                exclude_paths=scan_raw.get("exclude_paths") or [],
                custom_patterns=[
                    ScanCustomPattern(**cls._pick_fields(ScanCustomPattern, p))
                    for p in scan_raw.get("custom_patterns") or []
                ],
                ignore=cls._parse_ignore_rules(scan_raw.get("ignore")),
                auto_update_betterleaks=scan_raw.get("auto_update_betterleaks") is not False,
                plus_requires_approval=scan_raw.get("plus_requires_approval") is True,
                cooldown=scan_raw.get("cooldown"),
                monthly_cap=scan_raw.get("monthly_cap"),
                require_approval=scan_raw.get("require_approval") is True,
            ),
            hooks=section(HooksConfig, "hooks"),
            components=agent_raw.get("components") or {},
            usage=section(UsageConfig, "usage"),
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
        return

    mode = project.get("mode")
    if mode and mode != target.mode:
        project_rank = _COMMAND_MODE_STRICTNESS.get(mode)
        floor_rank = _COMMAND_MODE_STRICTNESS.get(target.mode)
        # An unknown mode is not demonstrably at least as strict, so it is refused.
        if project_rank is not None and floor_rank is not None and project_rank >= floor_rank:
            target.mode = mode
        else:
            warn_once(
                f'Warning: project policy sets agent.commandPolicy.mode "{mode}", which is '
                f'less strict than "{target.mode}" from your global config — ignoring. Set '
                "agent.commandPolicy.allowProjectOverride: true in your global config to "
                "allow project policies to loosen command policy."
            )

    if project.get("blocked_patterns") is not None:
        target.blocked_patterns = _union_patterns(
            target.blocked_patterns, project["blocked_patterns"]
        )
    if project.get("require_approval") is not None:
        target.require_approval = _union_patterns(
            target.require_approval, project["require_approval"]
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
        warn_once(
            "Warning: project policy sets agent.commandPolicy.allowed_patterns, which can "
            "only loosen command policy — ignoring. Set "
            "agent.commandPolicy.allowProjectOverride: true in your global config to "
            "allow project policies to loosen command policy."
        )
