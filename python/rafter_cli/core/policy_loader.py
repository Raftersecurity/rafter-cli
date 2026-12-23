"""Load and parse .rafter.yml policy files."""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

from ..utils.git import get_git_root
from .config_schema import reads_as_off, yaml_boolean


#: Policy file candidates, in precedence order (sable-c1c).
#:
#: The cloud scanner (rafter-backend) reads ``.rafter/config.yml`` (subdir
#: + ``config.yml``), while the CLI canonical is ``.rafter.yml``. The CLI
#: reads both indefinitely so customers writing either shape get the same
#: behavior locally. Canonical dotfile takes precedence; backend file is
#: the fallback. Schema compatibility (top-level ``exclude_paths`` /
#: ``custom_patterns`` vs nested ``scan.*``) is handled in ``_map_policy``.
POLICY_FILE_CANDIDATES: list[Path] = [
    Path(".rafter.yml"),
    Path(".rafter.yaml"),
    Path(".rafter") / "config.yml",
    Path(".rafter") / "config.yaml",
]

# Back-compat alias for code outside this module that imported the previous
# constant. Resolves to the canonical-dotfile names only (subset).
POLICY_FILENAMES = [".rafter.yml", ".rafter.yaml"]
_KNOWN_DOC_KEYS = {"id", "path", "url", "description", "tags", "cache"}


def find_policy_file(start_dir: str | Path | None = None) -> Path | None:
    """Walk from ``start_dir`` (default cwd) up to git root looking for a policy file.

    Returns the first candidate that exists, in the precedence order
    declared by ``POLICY_FILE_CANDIDATES``.
    """
    cwd = Path(start_dir) if start_dir else Path.cwd()
    # Bound the walk by the git root of the START dir, not the process cwd
    # (sable-lu0j) — otherwise discovering a policy for a scan target in another
    # tree stops at the wrong root.
    root = get_git_root(str(cwd))
    stop = Path(root) if root else cwd.anchor and Path(cwd.anchor)

    current = cwd
    while True:
        for candidate_rel in POLICY_FILE_CANDIDATES:
            candidate = current / candidate_rel
            if candidate.exists():
                return candidate
        parent = current.parent
        if parent == current:
            break
        if stop and current == Path(stop):
            break
        current = parent

    return None


def load_policy(base_dir: str | Path | None = None) -> dict | None:
    """Load and parse the policy file, returning None if not found.

    ``base_dir`` is the scan target: the policy is discovered from there, not
    the process cwd (sable-lu0j), so an ambient ``.rafter.yml`` in cwd cannot
    govern a scan of a different tree.
    """
    path = find_policy_file(base_dir)
    if not path:
        return None
    try:
        import yaml

        raw = yaml.safe_load(path.read_text())
        if not raw or not isinstance(raw, dict):
            return None
        raw = _normalize_key_spelling(raw)
        return _validate_policy(_map_policy(raw), raw)
    except OSError as e:
        print(f"Warning: Cannot read policy file {path}: {e}", file=sys.stderr)
        return None
    except Exception as e:
        # Any failure to decode, parse or map the file — not just YAMLError —
        # drops the WHOLE policy so the scan runs on defaults. Keeping the
        # parts that did parse could apply a garbled suppression. Matches the
        # Node loader.
        print(f"Warning: Failed to parse policy file {path}: {e}", file=sys.stderr)
        return None


#: camelCase spelling -> snake_case key, for every multi-word key the loader
#: reads, per nesting level (sable-req5). The hosted scanner accepts both
#: spellings with snake_case winning on collision; so do both CLIs. Keep this
#: table identical to CAMEL_ALIASES in node/src/core/policy-loader.ts.
_CAMEL_ALIASES: dict[str, dict[str, str]] = {
    "top": {
        "riskLevel": "risk_level",
        "commandPolicy": "command_policy",
        "excludePaths": "exclude_paths",
        "customPatterns": "custom_patterns",
    },
    "command_policy": {
        "blockedPatterns": "blocked_patterns",
        "requireApproval": "require_approval",
        "allowedPatterns": "allowed_patterns",
    },
    "scan": {
        "excludePaths": "exclude_paths",
        "customPatterns": "custom_patterns",
        "autoUpdateBetterleaks": "auto_update_betterleaks",
        "plusRequiresApproval": "plus_requires_approval",
    },
    "audit": {
        "retentionDays": "retention_days",
        "logLevel": "log_level",
        "logPath": "log_path",
    },
    "docs.cache": {
        "ttlSeconds": "ttl_seconds",
    },
}


def _snake_keys(d: dict, aliases: dict[str, str]) -> dict:
    """Copy ``d`` with known camelCase keys renamed to snake_case; snake_case wins."""
    out = {k: v for k, v in d.items() if k not in aliases}
    for camel, snake in aliases.items():
        if camel in d and snake not in d:
            out[snake] = d[camel]
    return out


def _normalize_key_spelling(raw: dict) -> dict:
    """Rewrite camelCase policy keys to the snake_case the mapper reads."""
    raw = _snake_keys(raw, _CAMEL_ALIASES["top"])
    for section in ("command_policy", "scan", "audit"):
        if isinstance(raw.get(section), dict):
            raw[section] = _snake_keys(raw[section], _CAMEL_ALIASES[section])
    if isinstance(raw.get("docs"), list):
        raw["docs"] = [
            {**e, "cache": _snake_keys(e["cache"], _CAMEL_ALIASES["docs.cache"])}
            if isinstance(e, dict) and isinstance(e.get("cache"), dict) else e
            for e in raw["docs"]
        ]
    return raw


def _map_policy(raw: dict) -> dict:
    """Map YAML keys to a normalized policy dict (snake_case throughout)."""
    policy: dict = {}

    if raw.get("version"):
        policy["version"] = str(raw["version"])
    if raw.get("risk_level"):
        policy["risk_level"] = raw["risk_level"]

    cp = raw.get("command_policy")
    if isinstance(cp, dict):
        policy["command_policy"] = {}
        if cp.get("mode"):
            policy["command_policy"]["mode"] = cp["mode"]
        if isinstance(cp.get("blocked_patterns"), list):
            policy["command_policy"]["blocked_patterns"] = cp["blocked_patterns"]
        if isinstance(cp.get("require_approval"), list):
            policy["command_policy"]["require_approval"] = cp["require_approval"]
        # Without this the allowlist is unreachable from .rafter.yml: the
        # interceptor reads allowed_patterns off the merged config and nothing
        # ever put it there. Any new command_policy key needs a line HERE and
        # in config_manager's merge, or it is documentation for a feature that
        # does not run. (rf-3n1i)
        if isinstance(cp.get("allowed_patterns"), list):
            policy["command_policy"]["allowed_patterns"] = cp["allowed_patterns"]
        if "strict" in cp:
            policy["command_policy"]["strict"] = yaml_boolean(cp["strict"])

    scan = raw.get("scan")
    if isinstance(scan, dict):
        policy["scan"] = {}
        if isinstance(scan.get("exclude_paths"), list):
            policy["scan"]["exclude_paths"] = scan["exclude_paths"]
        if isinstance(scan.get("custom_patterns"), list):
            policy["scan"]["custom_patterns"] = [
                {"name": p.get("name", ""), "regex": p.get("regex", ""), "severity": p.get("severity", "high")}
                for p in scan["custom_patterns"]
            ]
        if isinstance(scan.get("auto_update_betterleaks"), bool):
            policy["scan"]["auto_update_betterleaks"] = scan["auto_update_betterleaks"]
        if isinstance(scan.get("plus_requires_approval"), bool):
            policy["scan"]["plus_requires_approval"] = scan["plus_requires_approval"]

    # sable-c1c — backend flat-shape compat. rafter-backend reads
    # exclude_paths / custom_patterns at the top level (no `scan:` nesting),
    # so customers writing the backend shape get the same behavior locally.
    # Nested form takes precedence if both are present in the same file.
    if "scan" not in policy or not policy["scan"].get("exclude_paths"):
        if isinstance(raw.get("exclude_paths"), list):
            policy.setdefault("scan", {})
            policy["scan"]["exclude_paths"] = raw["exclude_paths"]
    if "scan" not in policy or not policy["scan"].get("custom_patterns"):
        if isinstance(raw.get("custom_patterns"), list):
            policy.setdefault("scan", {})
            policy["scan"]["custom_patterns"] = [
                {"name": p.get("name", ""), "regex": p.get("regex", ""), "severity": p.get("severity", "high")}
                for p in raw["custom_patterns"]
            ]

    ignore = raw.get("ignore")
    if isinstance(ignore, list):
        rules: list[dict] = []
        for entry in ignore:
            if not isinstance(entry, dict):
                print('Warning: skipping malformed ignore entry — must be an object with paths.', file=sys.stderr)
                continue
            paths = entry.get("paths")
            if not isinstance(paths, list) or not paths:
                print('Warning: skipping ignore entry — "paths" must be a non-empty array of strings.', file=sys.stderr)
                continue
            # Dropping a non-list `rules` would widen the entry to every pattern.
            if "rules" in entry and not isinstance(entry["rules"], list):
                print('Warning: skipping ignore entry — "rules" must be an array of strings.', file=sys.stderr)
                continue
            rule: dict = {"paths": [str(p) for p in paths]}
            if isinstance(entry.get("rules"), list):
                rule["rules"] = [str(r) for r in entry["rules"]]
            if isinstance(entry.get("reason"), str) and entry["reason"]:
                rule["reason"] = entry["reason"]
            rules.append(rule)
        if rules:
            policy["ignore"] = rules

    audit = raw.get("audit")
    if isinstance(audit, dict):
        policy["audit"] = {}
        if audit.get("retention_days") is not None:
            try:
                policy["audit"]["retention_days"] = int(audit["retention_days"])
            except (ValueError, TypeError):
                print(f'Warning: "audit.retention_days" must be a number — ignoring.', file=sys.stderr)
        if audit.get("log_level"):
            policy["audit"]["log_level"] = audit["log_level"]
        if audit.get("log_path"):
            policy["audit"]["log_path"] = str(audit["log_path"])

    docs_raw = raw.get("docs")
    if isinstance(docs_raw, list):
        docs: list[dict] = []
        seen_ids: set[str] = set()
        for entry in docs_raw:
            if not isinstance(entry, dict):
                print("Warning: skipping malformed docs entry — must be an object.", file=sys.stderr)
                continue
            has_path = isinstance(entry.get("path"), str) and entry["path"]
            has_url = isinstance(entry.get("url"), str) and entry["url"]
            if bool(has_path) == bool(has_url):
                print('Warning: skipping docs entry — must have exactly one of "path" or "url".', file=sys.stderr)
                continue
            source_kind = "path" if has_path else "url"
            source = entry["path"] if has_path else entry["url"]
            doc_id = entry.get("id")
            if not (isinstance(doc_id, str) and doc_id):
                doc_id = _derive_doc_id(source, source_kind)
            if doc_id in seen_ids:
                print(f'Warning: skipping docs entry with duplicate id "{doc_id}".', file=sys.stderr)
                continue
            seen_ids.add(doc_id)

            normalized: dict = {"id": doc_id}
            if has_path:
                normalized["path"] = entry["path"]
            if has_url:
                normalized["url"] = entry["url"]
            if isinstance(entry.get("description"), str):
                normalized["description"] = entry["description"]
            tags = entry.get("tags")
            if isinstance(tags, list) and all(isinstance(t, str) for t in tags):
                normalized["tags"] = list(tags)
            elif tags is not None:
                print(f'Warning: docs entry "{doc_id}" — tags must be a list of strings, ignoring.', file=sys.stderr)
            cache = entry.get("cache")
            if isinstance(cache, dict):
                ttl = cache.get("ttl_seconds")
                if not has_url:
                    print(f'Warning: docs entry "{doc_id}" — cache is only valid with url, ignoring.', file=sys.stderr)
                elif isinstance(ttl, (int, float)) and ttl > 0:
                    normalized["cache"] = {"ttl_seconds": int(ttl)}
                else:
                    print(f'Warning: docs entry "{doc_id}" — cache.ttl_seconds must be a positive number, ignoring.', file=sys.stderr)
            for key in entry:
                if key not in _KNOWN_DOC_KEYS:
                    print(f'Warning: docs entry "{doc_id}" — unknown key "{key}", ignoring.', file=sys.stderr)
            docs.append(normalized)
        policy["docs"] = docs

    return policy


def _derive_doc_id(source: str, kind: str) -> str:
    if kind == "path":
        base = Path(source).name
        stem = base.rsplit(".", 1)[0] if "." in base else base
        return stem or base
    return hashlib.sha256(source.encode("utf-8")).hexdigest()[:8]


_VALID_TOP_LEVEL_KEYS = {
    "version", "risk_level", "command_policy", "scan", "ignore", "audit", "docs",
    # sable-c1c — backend flat-shape compat keys.
    "exclude_paths", "custom_patterns",
}
_VALID_RISK_LEVELS = {"minimal", "moderate", "aggressive"}
_VALID_COMMAND_MODES = {"allow-all", "approve-dangerous", "deny-list"}
_VALID_LOG_LEVELS = {"debug", "info", "warn", "error"}


def _validate_policy(policy: dict, raw: dict) -> dict:
    """Validate a mapped policy. Warn on stderr for invalid fields and strip them."""

    # 1. Unknown top-level keys
    for key in raw:
        if key not in _VALID_TOP_LEVEL_KEYS:
            print(f'Warning: Unknown policy key "{key}" \u2014 ignoring.', file=sys.stderr)

    # 2. Type checking + strip invalid
    if "version" in policy and not isinstance(policy["version"], str):
        print('Warning: "version" must be a string \u2014 ignoring.', file=sys.stderr)
        del policy["version"]

    if "risk_level" in policy and policy["risk_level"] not in _VALID_RISK_LEVELS:
        print('Warning: "risk_level" must be one of: minimal, moderate, aggressive \u2014 ignoring.', file=sys.stderr)
        del policy["risk_level"]

    cp = policy.get("command_policy")
    if isinstance(cp, dict):
        if "mode" in cp and cp["mode"] not in _VALID_COMMAND_MODES:
            print('Warning: "command_policy.mode" must be one of: allow-all, approve-dangerous, deny-list \u2014 ignoring.', file=sys.stderr)
            del cp["mode"]
        if "allowed_patterns" in cp:
            if not isinstance(cp["allowed_patterns"], list) or not all(isinstance(v, str) for v in cp["allowed_patterns"]):
                print(
                    'rafter: "command_policy.allowed_patterns" must be a list of strings — ignoring.',
                    file=sys.stderr,
                )
                cp.pop("allowed_patterns", None)
        if "strict" in cp and not isinstance(cp["strict"], bool):
            if reads_as_off(cp["strict"]):
                print('Warning: "command_policy.strict" must be a boolean \u2014 ignoring.', file=sys.stderr)
                del cp["strict"]
            else:
                print('Warning: "command_policy.strict" must be a boolean \u2014 treating it as true.', file=sys.stderr)
                cp["strict"] = True
        if "blocked_patterns" in cp:
            if not isinstance(cp["blocked_patterns"], list) or not all(isinstance(v, str) for v in cp["blocked_patterns"]):
                print('Warning: "command_policy.blocked_patterns" must be an array of strings \u2014 ignoring.', file=sys.stderr)
                del cp["blocked_patterns"]
        if "require_approval" in cp:
            if not isinstance(cp["require_approval"], list) or not all(isinstance(v, str) for v in cp["require_approval"]):
                print('Warning: "command_policy.require_approval" must be an array of strings \u2014 ignoring.', file=sys.stderr)
                del cp["require_approval"]

    scan = policy.get("scan")
    if isinstance(scan, dict):
        if "exclude_paths" in scan:
            if not isinstance(scan["exclude_paths"], list) or not all(isinstance(v, str) for v in scan["exclude_paths"]):
                print('Warning: "scan.exclude_paths" must be an array of strings \u2014 ignoring.', file=sys.stderr)
                del scan["exclude_paths"]
        if "custom_patterns" in scan:
            valid_patterns = []
            for p in scan["custom_patterns"] if isinstance(scan["custom_patterns"], list) else []:
                if not (isinstance(p, dict) and isinstance(p.get("name"), str) and p.get("name") != "" and isinstance(p.get("regex"), str) and p.get("regex") != "" and isinstance(p.get("severity"), str)):
                    print(f'Warning: skipping malformed custom_patterns entry {p!r} \u2014 must have name, regex, severity.', file=sys.stderr)
                    continue
                try:
                    re.compile(p["regex"])
                except re.error as exc:
                    print(f'Warning: skipping custom pattern {p["name"]!r} \u2014 invalid regex: {exc}', file=sys.stderr)
                    continue
                valid_patterns.append(p)
            if valid_patterns:
                scan["custom_patterns"] = valid_patterns
            else:
                del scan["custom_patterns"]

    # sable-o4k — only a bool reaches the mapped policy (the mapping guards the
    # type), so warn directly off the raw value when present but malformed.
    raw_scan = raw.get("scan")
    if isinstance(raw_scan, dict) and "auto_update_betterleaks" in raw_scan and not isinstance(raw_scan["auto_update_betterleaks"], bool):
        print('Warning: "scan.auto_update_betterleaks" must be a boolean — ignoring.', file=sys.stderr)
    # sable-9ddf — same guard for the Plus-approval flag.
    if isinstance(raw_scan, dict) and "plus_requires_approval" in raw_scan and not isinstance(raw_scan["plus_requires_approval"], bool):
        print('Warning: "scan.plus_requires_approval" must be a boolean — ignoring.', file=sys.stderr)

    ignore = policy.get("ignore")
    if ignore is not None:
        if not isinstance(ignore, list):
            print('Warning: "ignore" must be an array — ignoring.', file=sys.stderr)
            del policy["ignore"]
        else:
            valid_rules: list[dict] = []
            for entry in ignore:
                if not isinstance(entry, dict):
                    print('Warning: skipping malformed ignore entry — must be an object with paths.', file=sys.stderr)
                    continue
                paths = entry.get("paths")
                if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p for p in paths):
                    print('Warning: skipping ignore entry — "paths" must be a non-empty array of strings.', file=sys.stderr)
                    continue
                if "rules" in entry and (not isinstance(entry["rules"], list) or not all(isinstance(r, str) for r in entry["rules"])):
                    print('Warning: skipping ignore entry — "rules" must be an array of strings.', file=sys.stderr)
                    continue
                if "reason" in entry and not isinstance(entry["reason"], str):
                    print('Warning: ignore entry "reason" must be a string — dropping reason.', file=sys.stderr)
                    del entry["reason"]
                valid_rules.append(entry)
            if valid_rules:
                policy["ignore"] = valid_rules
            else:
                del policy["ignore"]

    audit = policy.get("audit")
    if isinstance(audit, dict):
        if "retention_days" in audit and not isinstance(audit["retention_days"], (int, float)):
            print('Warning: "audit.retention_days" must be a number \u2014 ignoring.', file=sys.stderr)
            del audit["retention_days"]
        if "log_level" in audit and audit["log_level"] not in _VALID_LOG_LEVELS:
            print('Warning: "audit.log_level" must be one of: debug, info, warn, error \u2014 ignoring.', file=sys.stderr)
            del audit["log_level"]
        if "log_path" in audit and not isinstance(audit["log_path"], str):
            print('Warning: "audit.log_path" must be a string \u2014 ignoring.', file=sys.stderr)
            del audit["log_path"]

    return policy
