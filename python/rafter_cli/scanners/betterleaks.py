"""Betterleaks scanner — wraps system betterleaks binary."""
from __future__ import annotations

import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import NamedTuple

from ..core.pattern_engine import Pattern, PatternMatch
from ..utils.binary_manager import BinaryManager

# Per-invocation timeout for the betterleaks subprocess.
SCAN_TIMEOUT_S = 60

# Config env vars betterleaks consults before the target's own .toml, in its order.
CONFIG_PATH_ENV_VARS = ("BETTERLEAKS_CONFIG", "GITLEAKS_CONFIG")
CONFIG_TOML_ENV_VARS = ("BETTERLEAKS_CONFIG_TOML", "GITLEAKS_CONFIG_TOML")


_NO_VALIDATION = "--validation=false"
_UNKNOWN_VALIDATION_FLAG = b"unknown flag: --validation"


def git_skipped_paths(dir_path: str) -> list[str] | None:
    """Paths under ``dir_path`` that a git-aware scan must skip, relative to
    it: what git ignores (a wholly ignored directory as one ``dir/`` entry),
    submodules (a gitlink, mode 160000, in the index) and untracked nested
    repositories (which ``ls-files --others`` lists as one ``dir/`` entry). Git
    lists no files inside either kind, so the file-list scan this replaced
    never scanned them. A tracked path that is now a directory on disk is NOT
    skipped: its files are untracked and get scanned. Returns None when
    ``dir_path`` is not inside a git work tree or git is unavailable, so the
    caller scans the directory whole. Mirrors ``gitSkippedPaths`` in
    node/src/scanners/betterleaks.ts.
    """
    def ls(*args: str) -> list[str] | None:
        try:
            r = subprocess.run(
                ["git", "-C", dir_path, "ls-files", "-z", *args, "--", "."],
                capture_output=True, timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if r.returncode != 0:
            return None
        return [p for p in r.stdout.decode("utf-8", "surrogateescape").split("\0") if p]

    ignored = ls("--others", "--ignored", "--exclude-standard", "--directory")
    staged = ls("--cached", "--stage")
    untracked = ls("--others", "--exclude-standard")
    if ignored is None or staged is None or untracked is None:
        return None
    # ``--stage`` lines read "<mode> <object> <stage>\t<path>".
    submodules = [line.split("\t", 1)[1] for line in staged if line.startswith("160000 ")]
    nested_repos = [rel for rel in untracked if rel.endswith("/")]
    return ignored + submodules + nested_repos


def _toml_string(s: str) -> str:
    """Write ``s`` as a TOML basic string. JSON escapes every control character
    TOML forbids raw except DEL (U+007F), which would make the whole config
    unreadable and drop the scan to the patterns engine."""
    return json.dumps(s, ensure_ascii=False).replace("\x7f", "\\u007f")


def _is_utf8(s: str) -> bool:
    try:
        s.encode("utf-8")
        return True
    except UnicodeEncodeError:  # surrogateescape-decoded raw bytes
        return False


def _path_prefix_pattern(p: str) -> str:
    """A regex (RE2, JS and Python read it alike) matching ``p`` and everything
    below it. Only on Windows is ``\\`` a separator; on POSIX it is an ordinary
    filename character and stays literal, or an ignored ``a\\b`` would also
    skip ``a/b``."""
    slashed = (p.replace("\\", "/") if sys.platform == "win32" else p).rstrip("/")
    return "^" + re.sub(r"[\\.+*?()|\[\]{}^$]", r"\\\g<0>", slashed) + "(?:/.*)?$"


def _read_text(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


_LEGACY_ALLOWLIST = re.compile(r"^[ \t]*\[[ \t]*allowlist[ \t]*\][ \t]*(#.*)?$", re.MULTILINE)


def scan_config_toml(dir_path: str, skipped: list[str], base_toml: str | None) -> str:
    """The betterleaks config for one git-aware directory scan: the config the
    scan would otherwise use (``base_toml``, its text; betterleaks' default
    rules when None) plus a global path allowlist for ``skipped``, so one
    ``betterleaks dir <root>`` walk passes over those paths without reading them.

    The base config is copied in, not extended: betterleaks 1.1.x stops
    following ``[extend]`` two levels down, so wrapping a repo config that
    itself extends a shared config (which extends the defaults) silently
    dropped the default rules. A relative ``extend.path`` in the copy still
    resolves as it did, against the working directory. The deprecated
    ``[allowlist]`` table is renamed to ``[[allowlists]]``, its equivalent,
    since betterleaks rejects a config that has both.

    #262 — rafter used to hand betterleaks the git-visible files as path
    arguments, 64 per call. betterleaks 1.1.x rebuilds its config and detector
    for every path argument (~0.2s each with the default rules), and its
    ``extend`` depth counter is a process global it never resets, so with a
    config that extends another (``[extend] useDefault = true``) only the first
    two path arguments of a call got the extended rules: every later file was
    scanned with the repo's own rules alone. A single walk builds one detector
    and applies the full rule set to every file. Mirrors ``scanConfigToml`` in
    node/src/scanners/betterleaks.ts.
    """
    # A path git reports in bytes that are not UTF-8 cannot be written into a
    # TOML file, so it is left out: that file is scanned rather than skipped.
    joined = (os.path.join(dir_path, rel) for rel in skipped)
    patterns = [r"(?:^|/)\.git(?:/.*)?$"] + [_path_prefix_pattern(p) for p in joined if _is_utf8(p)]
    lines = [
        "# Generated by rafter for one scan (scan_config_toml, rafter's betterleaks scanner).",
        *(["[extend]", "useDefault = true"] if base_toml is None else [_LEGACY_ALLOWLIST.sub("[[allowlists]]", base_toml)]),
        "",
        "[[allowlists]]",
        'description = "rafter: paths git ignores"',
        "paths = [",
        *(f"  {_toml_string(p)}," for p in patterns),
        "]",
        "",
    ]
    return "\n".join(lines)


@dataclass
class BetterleaksScanResult:
    file: str
    matches: list[PatternMatch] = field(default_factory=list)
    # Mirrors ScanResult.read_error and Node's optional `readError?` (sable-p8lb).
    # betterleaks never sets this itself, but union_scan_results() and the MCP
    # scan_secrets handler read `.read_error` on whichever engine's result they
    # are given. In Node that access on a plain object simply yields `undefined`;
    # in Python it raised AttributeError because the field did not exist here.
    read_error: str | None = None


class BetterleaksCheckResult(NamedTuple):
    available: bool
    stdout: str
    stderr: str
    error: str  # OSError / timeout message, empty on success


class BetterleaksScanner:
    def __init__(self) -> None:
        self._binary_manager = BinaryManager()
        # Prefer managed binary, fall back to system PATH
        if self._binary_manager.is_betterleaks_installed():
            self._path: str | None = str(self._binary_manager.get_betterleaks_path())
        else:
            self._path = self._binary_manager.find_betterleaks_on_path()

    def is_available(self) -> bool:
        return self.check().available

    def check(self) -> BetterleaksCheckResult:
        """Run 'betterleaks version' and return structured result with captured output."""
        if not self._path:
            return BetterleaksCheckResult(
                available=False, stdout="", stderr="",
                error="betterleaks not found (not installed via rafter and not on PATH)",
            )
        try:
            result = subprocess.run(
                [self._path, "version"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5,
            )
            ok = result.returncode == 0
            return BetterleaksCheckResult(
                available=ok,
                stdout=result.stdout.strip(),
                stderr=result.stderr.strip(),
                error="" if ok else f"exit code {result.returncode}",
            )
        except subprocess.TimeoutExpired:
            return BetterleaksCheckResult(available=False, stdout="", stderr="", error="timed out")
        except (OSError, FileNotFoundError) as exc:
            return BetterleaksCheckResult(available=False, stdout="", stderr="", error=str(exc))

    @staticmethod
    def collect_diagnostics(binary_path: str | None = None) -> str:
        """Collect OS/arch/libc context to help diagnose why a binary fails."""
        lines: list[str] = []

        if binary_path:
            try:
                result = subprocess.run(
                    ["file", binary_path], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5
                )
                lines.append(f"  file: {result.stdout.strip()}")
            except Exception:
                lines.append("  file: (unavailable)")

        try:
            result = subprocess.run(
                ["uname", "-a"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5
            )
            lines.append(f"  uname: {result.stdout.strip()}")
        except Exception:
            lines.append("  uname: (unavailable)")

        lines.append(f"  python arch: {platform.machine()}, system: {platform.system()}")

        if platform.system() == "Linux":
            try:
                result = subprocess.run(
                    "ldd --version 2>&1 || true", shell=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=5
                )
                ldd_out = result.stdout + result.stderr
                if "musl" in ldd_out:
                    lines.append(
                        "  libc: musl (betterleaks Linux releases target glibc; "
                        "musl systems need a static/musl build)"
                    )
                elif "GLIBC" in ldd_out or "GNU" in ldd_out:
                    import re
                    m = re.search(r"(\d+\.\d+)", ldd_out)
                    lines.append(f"  libc: glibc {m.group(1) if m else '(version unknown)'}")
                else:
                    lines.append("  libc: unknown")
            except Exception:
                lines.append("  libc: (detection failed)")

        return "\n".join(lines)

    def scan_file(self, file_path: str) -> BetterleaksScanResult:
        results = self._run_scan(file_path)
        return BetterleaksScanResult(
            file=file_path,
            matches=[self._convert(r) for r in results],
        )

    def scan_directory(
        self, dir_path: str, *, use_git: bool = False, respect_gitignore: bool = True,
    ) -> list[BetterleaksScanResult]:
        """Scan a directory: git history with use_git, else the filesystem.

        `betterleaks dir` has no notion of .gitignore, so given a directory it
        walks node_modules, build output and local secret stores (.env) alike:
        slow enough to hit the timeout on an ordinary checkout, and noisy
        (#262). With respect_gitignore (the default, matching the patterns
        engine) and a target inside a git work tree, it walks the tree once
        under a generated config that skips what git ignores (see
        scan_config_toml).
        """
        skipped = None if use_git or not respect_gitignore else git_skipped_paths(dir_path)
        if skipped is None:
            results = self._run_scan(dir_path, use_git=use_git)
        else:
            with tempfile.TemporaryDirectory(prefix="betterleaks-cfg-") as cfg_dir:
                # The generated config is passed as -c, which outranks every
                # other source, so it carries whichever config betterleaks
                # would have chosen, in betterleaks' own order: env path, env
                # content, the target's file.
                env_path = next((os.environ[v] for v in CONFIG_PATH_ENV_VARS if os.environ.get(v)), None)
                env_toml = next((os.environ[v] for v in CONFIG_TOML_ENV_VARS if os.environ.get(v)), None)
                repo_path = next(
                    (p for p in (os.path.join(dir_path, n) for n in (".betterleaks.toml", ".gitleaks.toml"))
                     if os.path.exists(p)),
                    None,
                )
                if env_path:
                    base_toml = _read_text(env_path)
                elif env_toml:
                    base_toml = env_toml
                else:
                    base_toml = _read_text(repo_path) if repo_path else None
                cfg = os.path.join(cfg_dir, "scan.toml")
                with open(cfg, "w", encoding="utf-8") as fh:
                    fh.write(scan_config_toml(dir_path, skipped, base_toml))
                results = self._run_scan(dir_path, extra_args=["-c", cfg])
        grouped: dict[str, list[PatternMatch]] = {}
        for r in results:
            f = r.get("File", "unknown")
            grouped.setdefault(f, []).append(self._convert(r))
        return [BetterleaksScanResult(file=f, matches=m) for f, m in grouped.items()]

    # ------------------------------------------------------------------

    def _run_scan(
        self, target: str | list[str], *, use_git: bool = False, extra_args: list[str] | None = None,
    ) -> list[dict]:
        if not self._path:
            raise RuntimeError("Betterleaks not available")

        with tempfile.TemporaryDirectory(prefix="betterleaks-") as tmp_dir:
            report_path = os.path.join(tmp_dir, "report.json")
            # betterleaks uses subcommands: `dir <path>` for filesystem,
            # `git <path>` for git history; report destination is --report-path.
            # `--` ensures a target path beginning with `-` isn't parsed as a flag.
            subcommand = "git" if use_git else "dir"
            targets = [target] if isinstance(target, str) else target
            cmd = [
                self._path, subcommand, *(extra_args or []),
                "-f", "json", "--report-path", report_path, "--", *targets,
            ]
            # betterleaks 1.1.2 can send each finding to its issuer's API
            # ("validation", documented as default true and today gated behind
            # an experiment), and a scanned repo's own config, which rafter
            # copies in, can define where to send it. Rafter must never send a
            # user's secret anywhere, so validation is always off. A build that
            # predates the flag rejects it, and cannot validate either, so it
            # runs without it.
            result = self._exec([cmd[0], cmd[1], _NO_VALIDATION, *cmd[2:]])
            if result.returncode == 1 and _UNKNOWN_VALIDATION_FLAG in (result.stderr or b""):
                result = self._exec(cmd)

            # Exit-code semantics (mirror Node):
            #   0          = clean (no findings)
            #   1          = findings reported (the `--exit-code` default)
            #   anything else = scanner / runtime error — surface, don't pretend "clean"
            if result.returncode not in (0, 1):
                stderr_tail = (result.stderr or b"").decode("utf-8", "replace").strip()[-500:]
                raise RuntimeError(
                    f"Betterleaks scan failed (exit {result.returncode}): {stderr_tail or '(no stderr)'}"
                )

            if not os.path.exists(report_path):
                # betterleaks always writes a report (`null` or `[]` when clean),
                # so a missing one is a failure, not a clean scan (sable-pg5b).
                stderr_tail = (result.stderr or b"").decode("utf-8", "replace").strip()[-500:]
                raise RuntimeError(
                    f"Betterleaks scan failed (exit {result.returncode} without a report): {stderr_tail or '(no stderr)'}"
                )

            return self._parse_report(report_path)

    @staticmethod
    def _exec(cmd: list[str]) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(cmd, capture_output=True, timeout=SCAN_TIMEOUT_S)
        except subprocess.TimeoutExpired as exc:
            # An error, never an empty result: returning [] here made the
            # betterleaks-only engine report a scan that never finished as
            # clean (#262).
            raise RuntimeError(f"Betterleaks scan failed (timed out after {SCAN_TIMEOUT_S}s)") from exc
        except (OSError, FileNotFoundError) as exc:
            raise RuntimeError(f"Betterleaks invocation failed: {exc}") from exc

    @staticmethod
    def _parse_report(report_path: str) -> list[dict]:
        """Read a betterleaks JSON report into a findings list.

        Anything but an array (or the literal ``null`` a clean scan writes)
        raises: returning [] made "could not look" read as "found nothing" to
        every machine consumer (sable-pg5b). Callers fall back to the patterns
        engine and mark the run degraded. Mirrors `parseResults` in
        node/src/scanners/betterleaks.ts — keep the two in sync.
        """
        with open(report_path, encoding="utf-8", errors="replace") as f:
            content = f.read().strip()
        if not content:
            raise RuntimeError("Betterleaks scan failed (empty report)")
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Betterleaks scan failed (unparseable report: {exc})") from exc

        # #217 — betterleaks >=1.1.2 writes the literal `null` (not `[]`)
        # for a clean scan via the `dir`/`git` subcommands we invoke.
        if parsed is None:
            return []

        if not isinstance(parsed, list):
            # sable-o4k — a stale/incompatible binary emits a non-array shape.
            raise RuntimeError(
                "Betterleaks scan failed (report is not an array; possible version mismatch "
                "— run: rafter agent update-betterleaks)"
            )
        return parsed

    @staticmethod
    def _convert(result: dict) -> PatternMatch:
        rule_id = result.get("RuleID", result.get("Description", "unknown"))
        severity = BetterleaksScanner._get_severity(rule_id, result.get("Tags", []))
        secret = result.get("Secret", result.get("Match", ""))
        # betterleaks 1.1.x reports StartColumn one past the 1-based column on
        # every line but the first. Report the true column, as the regex engine
        # does, so the union can merge the two engines' findings.
        line, column = result.get("StartLine"), result.get("StartColumn")
        if line is not None and column is not None and line > 1 and column > 1:
            column -= 1
        return PatternMatch(
            pattern=Pattern(
                name=rule_id,
                regex="",
                severity=severity,
                description=result.get("Description", ""),
            ),
            match=secret,
            line=line,
            column=column,
            redacted=BetterleaksScanner._redact(secret),
        )

    @staticmethod
    def _get_severity(rule_id: str, tags: list) -> str:
        lower = rule_id.lower()
        tags = tags or []
        # Critical: private keys, passwords, db credentials, access tokens,
        # personal access tokens, or anything tagged as both key+secret.
        if (
            any(k in lower for k in ("private-key", "password", "database", "access-token", "secret-key"))
            or lower.endswith("-pat")
            or ("key" in tags and "secret" in tags)
        ):
            return "critical"
        # High: api keys, generic tokens, or anything tagged 'api'.
        if (
            any(k in lower for k in ("api-key", "-token"))
            or lower.startswith("token-")
            or "api" in tags
        ):
            return "high"
        # Medium: anything advertised as generic.
        if "generic" in lower or "generic" in tags:
            return "medium"
        return "high"

    @staticmethod
    def _redact(match: str) -> str:
        if len(match) <= 8:
            return "*" * len(match)
        v = 4
        # Cap the mask: betterleaks returns whole PEM blocks as the secret.
        return match[:v] + "*" * min(len(match) - v * 2, 16) + match[-v:]
