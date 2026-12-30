"""Load and parse .rafter.yml policy files."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from ..utils.git import get_git_root
from ..utils.rule_text import read_rule_text
from .policy_keys import camel_aliases, unknown_key_warnings
from .scan_limits import COOLDOWN_EXPECTED, INVALID, MONTHLY_CAP_EXPECTED, limit_as_written, parse_cooldown, parse_monthly_cap
from .warn_once import reading_file, warn_once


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


_unknown_keys_reported = True


def leave_out_unknown_keys() -> None:
    """For the agent hooks: nobody edits the policy there, and Windsurf shows
    the agent stderr as the reason for a block."""
    global _unknown_keys_reported
    _unknown_keys_reported = False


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

        reading_file(path, path.read_bytes())
        text = read_rule_text(path)
        raw = yaml.safe_load(text)
        if not raw or not isinstance(raw, dict):
            return None
        if _unknown_keys_reported:
            for warning in unknown_key_warnings(raw):
                warn_once(warning)
        raw = _normalize_key_spelling(raw)
        if isinstance(raw.get("scan"), dict):
            raw["scan"].update(_limits_as_written(text))
        return _validate_policy(_map_policy(raw), raw)
    except OSError as e:
        warn_once(f"Warning: Cannot read policy file {path}: {e}")
        return None
    except Exception as e:
        # Any failure to decode, parse or map the file — not just YAMLError —
        # drops the WHOLE policy so the scan runs on defaults. Keeping the
        # parts that did parse could apply a garbled suppression. Matches the
        # Node loader.
        warn_once(f"Warning: Failed to parse policy file {path}: {e}")
        return None


def _limits_as_written(text: str) -> dict:
    """The scan limits as the text of the file gives them; of a key given twice, the last."""
    import yaml

    loaded = yaml.load(text, Loader=yaml.BaseLoader)  # every scalar is a string
    scan = _normalize_key_spelling(loaded).get("scan") if isinstance(loaded, dict) else None
    if not isinstance(scan, dict):
        return {}
    return {k: limit_as_written(k, scan[k]) for k in ("cooldown", "monthly_cap", "require_approval") if k in scan}


def _snake_keys(d: dict, aliases: dict[str, str]) -> dict:
    """Copy ``d`` with known camelCase keys renamed to snake_case; snake_case wins."""
    out = {k: v for k, v in d.items() if k not in aliases}
    for camel, snake in aliases.items():
        if camel in d and snake not in d:
            out[snake] = d[camel]
    return out


def _normalize_key_spelling(raw: dict) -> dict:
    """Rewrite camelCase policy keys to the snake_case the mapper reads. The hosted
    scanner accepts both spellings too, with snake_case winning (sable-req5)."""
    raw = _snake_keys(raw, camel_aliases(""))
    for section in ("command_policy", "scan", "audit"):
        if isinstance(raw.get(section), dict):
            raw[section] = _snake_keys(raw[section], camel_aliases(section))
    if isinstance(raw.get("docs"), list):
        raw["docs"] = [
            {**e, "cache": _snake_keys(e["cache"], camel_aliases("docs[].cache"))}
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
        if parse_cooldown(scan.get("cooldown")) is not INVALID:
            policy["scan"]["cooldown"] = scan["cooldown"]
        if parse_monthly_cap(scan.get("monthly_cap")) is not INVALID:
            policy["scan"]["monthly_cap"] = scan["monthly_cap"]
        if isinstance(scan.get("require_approval"), bool):
            policy["scan"]["require_approval"] = scan["require_approval"]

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
                warn_once('Warning: skipping malformed ignore entry — must be an object with paths.')
                continue
            paths = entry.get("paths")
            if not isinstance(paths, list) or not paths:
                warn_once('Warning: skipping ignore entry — "paths" must be a non-empty array of strings.')
                continue
            # Dropping a non-list `rules` would widen the entry to every pattern.
            if "rules" in entry and not isinstance(entry["rules"], list):
                warn_once('Warning: skipping ignore entry — "rules" must be an array of strings.')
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
                warn_once('Warning: "audit.retention_days" must be a number — ignoring.')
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
                warn_once("Warning: skipping malformed docs entry — must be an object.")
                continue
            has_path = isinstance(entry.get("path"), str) and entry["path"]
            has_url = isinstance(entry.get("url"), str) and entry["url"]
            if bool(has_path) == bool(has_url):
                warn_once('Warning: skipping docs entry — must have exactly one of "path" or "url".')
                continue
            source_kind = "path" if has_path else "url"
            source = entry["path"] if has_path else entry["url"]
            doc_id = entry.get("id")
            if not (isinstance(doc_id, str) and doc_id):
                doc_id = _derive_doc_id(source, source_kind)
            if doc_id in seen_ids:
                warn_once(f'Warning: skipping docs entry with duplicate id "{doc_id}".')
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
                warn_once(f'Warning: docs entry "{doc_id}" — tags must be a list of strings, ignoring.')
            cache = entry.get("cache")
            if isinstance(cache, dict):
                ttl = cache.get("ttl_seconds")
                if not has_url:
                    warn_once(f'Warning: docs entry "{doc_id}" — cache is only valid with url, ignoring.')
                elif isinstance(ttl, (int, float)) and ttl > 0:
                    normalized["cache"] = {"ttl_seconds": int(ttl)}
                else:
                    warn_once(f'Warning: docs entry "{doc_id}" — cache.ttl_seconds must be a positive number, ignoring.')
            docs.append(normalized)
        policy["docs"] = docs

    return policy


def _derive_doc_id(source: str, kind: str) -> str:
    if kind == "path":
        base = Path(source).name
        stem = base.rsplit(".", 1)[0] if "." in base else base
        return stem or base
    return hashlib.sha256(source.encode("utf-8")).hexdigest()[:8]


_VALID_RISK_LEVELS = {"minimal", "moderate", "aggressive"}
_VALID_COMMAND_MODES = {"allow-all", "approve-dangerous", "deny-list"}
_VALID_LOG_LEVELS = {"debug", "info", "warn", "error"}


def _validate_policy(policy: dict, raw: dict) -> dict:
    """Validate a mapped policy. Warn on stderr for invalid fields and strip them."""

    if "version" in policy and not isinstance(policy["version"], str):
        warn_once('Warning: "version" must be a string — ignoring.')
        del policy["version"]

    if "risk_level" in policy and policy["risk_level"] not in _VALID_RISK_LEVELS:
        warn_once('Warning: "risk_level" must be one of: minimal, moderate, aggressive — ignoring.')
        del policy["risk_level"]

    cp = policy.get("command_policy")
    if isinstance(cp, dict):
        if "mode" in cp and cp["mode"] not in _VALID_COMMAND_MODES:
            warn_once('Warning: "command_policy.mode" must be one of: allow-all, approve-dangerous, deny-list — ignoring.')
            del cp["mode"]
        if "allowed_patterns" in cp:
            if not isinstance(cp["allowed_patterns"], list) or not all(isinstance(v, str) for v in cp["allowed_patterns"]):
                warn_once('Warning: "command_policy.allowed_patterns" must be an array of strings — ignoring.')
                cp.pop("allowed_patterns", None)
        if "blocked_patterns" in cp:
            if not isinstance(cp["blocked_patterns"], list) or not all(isinstance(v, str) for v in cp["blocked_patterns"]):
                warn_once('Warning: "command_policy.blocked_patterns" must be an array of strings — ignoring.')
                del cp["blocked_patterns"]
        if "require_approval" in cp:
            if not isinstance(cp["require_approval"], list) or not all(isinstance(v, str) for v in cp["require_approval"]):
                warn_once('Warning: "command_policy.require_approval" must be an array of strings — ignoring.')
                del cp["require_approval"]

    scan = policy.get("scan")
    if isinstance(scan, dict):
        if "exclude_paths" in scan:
            if not isinstance(scan["exclude_paths"], list) or not all(isinstance(v, str) for v in scan["exclude_paths"]):
                warn_once('Warning: "scan.exclude_paths" must be an array of strings — ignoring.')
                del scan["exclude_paths"]
        if "custom_patterns" in scan:
            valid_patterns = []
            for p in scan["custom_patterns"] if isinstance(scan["custom_patterns"], list) else []:
                if not (isinstance(p, dict) and isinstance(p.get("name"), str) and p.get("name") != "" and isinstance(p.get("regex"), str) and p.get("regex") != "" and isinstance(p.get("severity"), str)):
                    warn_once('Warning: skipping malformed custom_patterns entry — must have name, regex, severity.')
                    continue
                try:
                    re.compile(p["regex"])
                except (re.error, OverflowError, RecursionError):
                    warn_once(f'Warning: skipping custom pattern "{p["name"]}" — invalid regex.')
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
        warn_once('Warning: "scan.auto_update_betterleaks" must be a boolean — ignoring.')
    # sable-9ddf — same guard for the Plus-approval flag.
    if isinstance(raw_scan, dict) and "plus_requires_approval" in raw_scan and not isinstance(raw_scan["plus_requires_approval"], bool):
        warn_once('Warning: "scan.plus_requires_approval" must be a boolean — ignoring.')
    if isinstance(raw_scan, dict):
        if "cooldown" in raw_scan and parse_cooldown(raw_scan["cooldown"]) is INVALID:
            warn_once(f'Warning: "scan.cooldown" must be {COOLDOWN_EXPECTED} — ignoring.')
        if "monthly_cap" in raw_scan and parse_monthly_cap(raw_scan["monthly_cap"]) is INVALID:
            warn_once(f'Warning: "scan.monthly_cap" must be {MONTHLY_CAP_EXPECTED} — ignoring.')
        if "require_approval" in raw_scan and not isinstance(raw_scan["require_approval"], bool):
            warn_once('Warning: "scan.require_approval" must be a boolean — ignoring.')

    ignore = policy.get("ignore")
    if ignore is not None:
        if not isinstance(ignore, list):
            warn_once('Warning: "ignore" must be an array — ignoring.')
            del policy["ignore"]
        else:
            valid_rules: list[dict] = []
            for entry in ignore:
                if not isinstance(entry, dict):
                    warn_once('Warning: skipping malformed ignore entry — must be an object with paths.')
                    continue
                paths = entry.get("paths")
                if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and p for p in paths):
                    warn_once('Warning: skipping ignore entry — "paths" must be a non-empty array of strings.')
                    continue
                if "rules" in entry and (not isinstance(entry["rules"], list) or not all(isinstance(r, str) for r in entry["rules"])):
                    warn_once('Warning: skipping ignore entry — "rules" must be an array of strings.')
                    continue
                if "reason" in entry and not isinstance(entry["reason"], str):
                    warn_once('Warning: ignore entry "reason" must be a string — dropping reason.')
                    del entry["reason"]
                valid_rules.append(entry)
            if valid_rules:
                policy["ignore"] = valid_rules
            else:
                del policy["ignore"]

    audit = policy.get("audit")
    if isinstance(audit, dict):
        if "retention_days" in audit and not isinstance(audit["retention_days"], (int, float)):
            warn_once('Warning: "audit.retention_days" must be a number — ignoring.')
            del audit["retention_days"]
        if "log_level" in audit and audit["log_level"] not in _VALID_LOG_LEVELS:
            warn_once('Warning: "audit.log_level" must be one of: debug, info, warn, error — ignoring.')
            del audit["log_level"]
        if "log_path" in audit and not isinstance(audit["log_path"], str):
            warn_once('Warning: "audit.log_path" must be a string — ignoring.')
            del audit["log_path"]

    return policy
