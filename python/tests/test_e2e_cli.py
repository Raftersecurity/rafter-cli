"""End-to-end CLI tests — invoke rafter as a subprocess and validate
exit codes, stdout, and stderr. Mirrors node/tests/e2e-cli.test.ts."""

import json
import os
import pathlib
import re
import site
import subprocess
import sys
import tempfile

import pytest

# A fake AWS key ID, assembled at runtime so the file holds no key-shaped literal.
FAKE_AWS_KEY_ID = "AKIA" + "IOSFODNN7ABCDEFG"

# Captured under the real HOME so user-site packages (e.g. typer) remain
# importable in subprocesses launched with HOME overridden via env_override.
_USER_BASE = site.getuserbase()


def rafter(args, *, cwd=None, env_override=None):
    """Run rafter CLI as a subprocess and return (stdout, stderr, exitcode)."""
    if isinstance(args, str):
        args = args.split()
    env = os.environ.copy()
    env["PYTHONUSERBASE"] = _USER_BASE
    if env_override:
        env.update(env_override)
    result = subprocess.run(
        [sys.executable, "-m", "rafter_cli", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        env=env,
        timeout=30,
    )
    return result.stdout, result.stderr, result.returncode


# Resolve project root (python/ is one level up from tests/)
_PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


# ---------------------------------------------------------------------------
# Version and help
# ---------------------------------------------------------------------------


class TestVersionAndHelp:
    def test_short_version_flag(self):
        long_out, _, _ = rafter("--version")
        short_out, _, rc = rafter("-V")
        assert rc == 0
        assert short_out.strip() == long_out.strip()

    def test_version_matches_pyproject(self):
        """--version output must match pyproject.toml version (and is itself a semver string)."""
        pyproject = (_PROJECT_ROOT / "python" / "pyproject.toml").read_text()
        m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.MULTILINE)
        assert m, "Could not find version in pyproject.toml"
        expected = m.group(1)
        stdout, _, rc = rafter("--version")
        assert rc == 0
        assert expected in stdout
        assert re.search(r"\d+\.\d+\.\d+", stdout)

    def test_help_lists_all_top_level_commands(self):
        stdout, _, rc = rafter("--help")
        assert rc == 0
        for cmd in [
            "scan", "agent", "mcp", "policy", "ci",
            "hook", "brief", "notify", "run", "get",
            "usage", "issues", "completion",
        ]:
            assert cmd in stdout, f"Missing command '{cmd}' in --help output"

    @pytest.mark.parametrize(
        "command, expected_subcommands",
        [
            ("agent", ["scan", "exec", "audit"]),
            ("scan", ["remote"]),
            ("policy", ["export"]),
            ("mcp", ["serve"]),
            ("ci", ["init"]),
        ],
    )
    def test_command_help_shows_subcommands(self, command, expected_subcommands):
        stdout, _, rc = rafter(f"{command} --help")
        assert rc == 0
        for sub in expected_subcommands:
            assert sub in stdout


# ---------------------------------------------------------------------------
# Command routing
# ---------------------------------------------------------------------------


class TestCommandRouting:
    def test_no_arguments_shows_help(self):
        stdout, stderr, _ = rafter([])
        combined = stdout + stderr
        assert "rafter" in combined.lower()

    def test_unknown_command_exits_nonzero(self):
        _, _, rc = rafter("nonexistent-command")
        assert rc != 0

    def test_agent_config_show_routes_to_config(self):
        with tempfile.TemporaryDirectory(prefix="rafter-route-") as tmp:
            stdout, _, rc = rafter("agent config show", env_override={"HOME": tmp})
            # May exit 0 or 1 depending on config presence, but should not crash
            assert rc in (0, 1)

    def test_policy_export_routes_to_exporter(self):
        stdout, _, rc = rafter("policy export --format claude")
        assert rc == 0
        assert len(stdout) > 0


# ---------------------------------------------------------------------------
# rafter secrets — local secret scanning
# ---------------------------------------------------------------------------


class TestSecretsScanning:
    def test_help_advertises_secrets_only_scope(self):
        stdout, _, rc = rafter("secrets --help")
        assert rc == 0
        assert "secrets only" in stdout.lower()
        assert "rafter run" in stdout.lower()

    def test_exits_0_for_clean_file(self, tmp_path):
        f = tmp_path / "clean.txt"
        f.write_text("no secrets here\n")
        _, _, rc = rafter(f"secrets {f} --engine patterns --quiet")
        assert rc == 0

    def test_exits_1_when_secrets_detected(self, tmp_path):
        f = tmp_path / "secrets.txt"
        f.write_text(FAKE_AWS_KEY_ID + "\n")
        _, _, rc = rafter(f"secrets {f} --engine patterns --quiet")
        assert rc == 1

    def test_json_outputs_valid_json(self, tmp_path):
        f = tmp_path / "secrets.txt"
        f.write_text("AKIA" + "IOSFODNN7" + "ABCDEFG\n")
        stdout, _, rc = rafter(f"secrets {f} --engine patterns --json")
        assert rc == 1
        parsed = json.loads(stdout)
        assert isinstance(parsed, dict)
        assert isinstance(parsed["results"], list)
        assert parsed["results"][0]["matches"][0]["pattern"]["name"] == "AWS Access Key ID"

    def test_json_output_includes_scan_mode_note(self, tmp_path):
        f = tmp_path / "secrets.txt"
        f.write_text("AKIA" + "IOSFODNN7" + "ABCDEFG\n")
        stdout, _, rc = rafter(f"secrets {f} --engine patterns --json")
        assert rc == 1
        parsed = json.loads(stdout)
        assert parsed["scan_mode"] == "local"
        assert parsed["triage_applied"] is False
        assert isinstance(parsed["_note"], str)
        assert "agentic" in parsed["_note"].lower()
        assert "local" in parsed["_note"].lower()

    def test_json_scan_mode_note_present_when_no_findings(self, tmp_path):
        f = tmp_path / "clean.txt"
        f.write_text("nothing to see here\n")
        stdout, _, rc = rafter(f"secrets {f} --engine patterns --json")
        assert rc == 0
        parsed = json.loads(stdout)
        assert parsed["scan_mode"] == "local"
        assert parsed["triage_applied"] is False
        assert parsed["results"] == []
        assert isinstance(parsed["_note"], str)

    def test_sarif_format_outputs_sarif_schema(self, tmp_path):
        f = tmp_path / "secrets.txt"
        f.write_text(FAKE_AWS_KEY_ID + "\n")
        stdout, _, rc = rafter(f"secrets {f} --engine patterns --format sarif")
        assert rc == 1
        sarif = json.loads(stdout)
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        assert sarif["runs"][0]["tool"]["driver"]["name"] == "rafter"
        assert len(sarif["runs"][0]["results"]) > 0

    def test_scans_directory_recursively(self, tmp_path):
        sub = tmp_path / "src"
        sub.mkdir()
        (sub / "config.ts").write_text("const key = '" + "AKIA" + "IOSFODNN7" + "ABCDEFG';\n")
        stdout, _, rc = rafter(f"secrets {tmp_path} --engine patterns --json")
        assert rc == 1
        parsed = json.loads(stdout)
        assert len(parsed["results"]) > 0

    def test_exits_2_for_nonexistent_path(self):
        _, _, rc = rafter("secrets /tmp/nonexistent-rafter-path-12345 --engine patterns")
        assert rc == 2

    def test_invalid_engine_does_not_crash(self, tmp_path):
        """Python implementation rejects unknown engines with exit code 2."""
        f = tmp_path / "clean.txt"
        f.write_text("ok\n")
        _, _, rc = rafter(f"secrets {f} --engine badengine")
        # Python rejects invalid engines with exit code 2
        assert rc == 2

    def test_invalid_format_does_not_crash(self, tmp_path):
        """Python implementation falls back gracefully for unknown formats."""
        f = tmp_path / "clean.txt"
        f.write_text("ok\n")
        _, _, rc = rafter(f"secrets {f} --engine patterns --format xml")
        assert rc == 0

    def test_engine_gitleaks_no_longer_accepted(self, tmp_path):
        """`--engine gitleaks` was removed; the validator should reject it."""
        f = tmp_path / "clean.txt"
        f.write_text("no secrets\n")
        _, stderr, rc = rafter(f"secrets {f} --engine gitleaks --quiet")
        assert rc == 2, f"expected rc=2; got rc={rc}, stderr={stderr!r}"
        assert "Invalid engine" in stderr

    def test_with_gitleaks_no_longer_accepted(self):
        """`--with-gitleaks` was removed; typer/click should report unknown option."""
        _, stderr, rc = rafter("agent init --with-gitleaks")
        assert rc != 0
        assert "no such option" in stderr.lower() or "no such option" in stderr.lower()


# ---------------------------------------------------------------------------
# `scan local` back-compat alias
# ---------------------------------------------------------------------------
# The canonical command is `rafter secrets`. `scan local` remains a hidden
# alias so existing scripts and pre-commit configs that predate the rename
# continue to work. These tests pin the alias contract: same routing, same
# output, no deprecation warning. Delete this whole class if the alias is
# ever formally removed.


class TestScanLocalAliasBackCompat:
    def test_alias_produces_identical_json_to_secrets(self, tmp_path):
        f = tmp_path / "secrets.txt"
        f.write_text(FAKE_AWS_KEY_ID + "\n")
        canonical_stdout, _, canonical_rc = rafter(f"secrets {f} --engine patterns --json")
        alias_stdout, _, alias_rc = rafter(f"scan local {f} --engine patterns --json")
        assert canonical_rc == 1
        assert alias_rc == 1
        assert json.loads(alias_stdout) == json.loads(canonical_stdout)

    def test_alias_routes_to_scanner(self):
        _, _, rc = rafter("scan local /tmp/nonexistent-rafter-alias-routing-test")
        assert rc == 2

    def test_alias_does_not_emit_deprecation(self, tmp_path):
        f = tmp_path / "clean.txt"
        f.write_text("no secrets\n")
        _, stderr, _ = rafter(f"scan local {f} --engine patterns")
        assert "deprecated" not in stderr.lower()


# ---------------------------------------------------------------------------
# Command risk assessment
# ---------------------------------------------------------------------------


class TestCommandRiskAssessment:
    def test_agent_exec_blocks_critical_commands(self):
        _, _, rc = rafter(["agent", "exec", "rm -rf /"])
        assert rc != 0

    def test_agent_exec_allows_safe_commands(self):
        _, _, rc = rafter(["agent", "exec", "echo hello"])
        assert rc == 0


# ---------------------------------------------------------------------------
# Agent mode flag
# ---------------------------------------------------------------------------


class TestAgentModeFlag:
    def test_agent_flag_produces_plain_output(self, tmp_path):
        f = tmp_path / "clean.txt"
        f.write_text("no secrets\n")
        stdout, _, rc = rafter(f"-a secrets {f} --engine patterns")
        assert rc == 0
        # Should not contain ANSI escape codes
        assert "\x1b[" not in stdout


# ---------------------------------------------------------------------------
# Agent scan deprecation
# ---------------------------------------------------------------------------


class TestAgentScanDeprecation:
    def test_agent_scan_emits_deprecation_warning(self, tmp_path):
        f = tmp_path / "clean.txt"
        f.write_text("no secrets\n")
        _, stderr, _ = rafter(f"agent scan {f} --engine patterns")
        assert "deprecated" in stderr.lower()
        assert "rafter secrets" in stderr



# ---------------------------------------------------------------------------
# Version parity (node/package.json == python/pyproject.toml)
# ---------------------------------------------------------------------------


class TestVersionParity:
    def test_node_and_python_versions_match(self):
        node_pkg = json.loads(
            (_PROJECT_ROOT / "node" / "package.json").read_text()
        )
        pyproject = (_PROJECT_ROOT / "python" / "pyproject.toml").read_text()
        m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.MULTILINE)
        assert m, "Could not find version in pyproject.toml"
        assert node_pkg["version"] == m.group(1)


# ---------------------------------------------------------------------------
# Backend commands without API key
# ---------------------------------------------------------------------------


class TestBackendWithoutApiKey:
    def test_run_exits_1_without_api_key(self):
        _, stderr, rc = rafter(
            "run --repo test/repo --branch main",
            env_override={"RAFTER_API_KEY": ""},
        )
        assert rc == 1
        assert "api key" in stderr.lower() or "api key" in stderr

    def test_usage_exits_1_without_api_key(self):
        _, _, rc = rafter("usage", env_override={"RAFTER_API_KEY": ""})
        assert rc == 1


# ---------------------------------------------------------------------------
# agent exec: approval needs a person at a terminal (rf-ss67)
# ---------------------------------------------------------------------------


def _exec(args, *, stdin_text="", home=None):
    """Run `rafter agent exec ...` with stdin as a PIPE (never a TTY), which is
    what an agent's shell looks like. Returns (stdout, stderr, exitcode)."""
    env = os.environ.copy()
    env["PYTHONUSERBASE"] = _USER_BASE
    if home:
        env["HOME"] = str(home)
    result = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "agent", "exec", *args],
        capture_output=True,
        text=True,
        input=stdin_text,
        env=env,
        timeout=30,
    )
    return result.stdout, result.stderr, result.returncode


class TestAgentExecStagedDiffFailsClosed:
    """`agent exec git commit` must not run a commit it could not scan."""

    def _repo(self, tmp_path, name, content):
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        (tmp_path / name).write_bytes(content)
        subprocess.run(["git", "add", name], cwd=tmp_path, check=True)

    def test_blocks_commit_when_git_diff_fails(self, tmp_path):
        self._repo(tmp_path, "a.js", b"const a = 1;\n")
        (tmp_path / ".git" / "index").write_bytes(b"corrupt")
        _, err, rc = rafter(["agent", "exec", "git commit -m x"], cwd=tmp_path,
                            env_override={"HOME": str(tmp_path)})
        assert rc == 2
        assert "could not run" in err

    def test_scans_non_utf8_staged_diff(self, tmp_path):
        self._repo(tmp_path, "latin1.txt", b"caf\xe9\nAWS_ACCESS_KEY_ID=" + FAKE_AWS_KEY_ID.encode() + b"\n")
        out, err, rc = rafter(["agent", "exec", "git commit -m x"], cwd=tmp_path,
                              env_override={"HOME": str(tmp_path)})
        assert rc == 1
        assert "Secrets detected" in out + err


class TestMalformedPolicyScansWithDefaults:
    """A .rafter.yml that cannot be loaded is not a scan failure: the hook and
    `secrets --staged` scan with DEFAULT settings and warn. The file also
    carries a suppress-everything ignore rule, so a loader that kept the parts
    it could read would hide the secret; only defaults may apply."""

    def _stage(self, tmp_path, body):
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        (tmp_path / ".rafter.yml").write_text(
            'ignore:\n  - paths: ["**"]\nscan:\n  custom_patterns: [null]\n'
        )
        (tmp_path / "a.js").write_text(body)
        subprocess.run(["git", "add", "a.js"], cwd=tmp_path, check=True)

    def _run(self, tmp_path, args, stdin_text=None):
        env = os.environ.copy()
        env.update({"PYTHONUSERBASE": _USER_BASE, "HOME": str(tmp_path)})
        r = subprocess.run([sys.executable, "-m", "rafter_cli", *args], input=stdin_text,
                           capture_output=True, text=True, cwd=tmp_path, env=env, timeout=30)
        return r.stdout, r.stderr, r.returncode

    def _hook(self, tmp_path):
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git commit -m x"}})
        out, err, _ = self._run(tmp_path, ["hook", "pretool"], payload)
        return json.loads(out), err

    def test_still_denies_staged_secret_and_warns(self, tmp_path):
        self._stage(tmp_path, 'const k = "' + FAKE_AWS_KEY_ID + '";\n')
        out, err = self._hook(tmp_path)
        out = out["hookSpecificOutput"]
        assert out["permissionDecision"] == "deny"
        assert "AWS Access Key ID" in out["permissionDecisionReason"]
        assert re.search(r"Warning: .*\.rafter\.yml", err)
        _, err, rc = self._run(tmp_path, ["secrets", "--staged"])
        assert rc == 1
        assert re.search(r"Warning: .*\.rafter\.yml", err)

    def test_allows_clean_diff_and_warns(self, tmp_path):
        self._stage(tmp_path, "const a = 1;\n")
        out, err = self._hook(tmp_path)
        assert out == {}
        assert re.search(r"Warning: .*\.rafter\.yml", err)
        _, err, rc = self._run(tmp_path, ["secrets", "--staged"])
        assert rc == 0
        assert re.search(r"Warning: .*\.rafter\.yml", err)


class TestDiffDriversIgnored:
    """A repo's diff.external replaces the patch `git diff` prints. Set to
    `true` it prints nothing, which hid a staged secret from the scan."""

    def test_staged_secret_found_despite_diff_external(self, tmp_path):
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        subprocess.run(["git", "config", "diff.external", "true"], cwd=tmp_path, check=True)
        (tmp_path / "a.js").write_text('const k = "' + FAKE_AWS_KEY_ID + '";\n')
        subprocess.run(["git", "add", "a.js"], cwd=tmp_path, check=True)
        env = {**os.environ, "PYTHONUSERBASE": _USER_BASE, "HOME": str(tmp_path)}
        r = subprocess.run([sys.executable, "-m", "rafter_cli", "secrets", "--staged", "--engine", "patterns"],
                           capture_output=True, text=True, cwd=tmp_path, env=env, timeout=30)
        assert r.returncode == 1, r.stdout + r.stderr


    def test_agent_exec_blocks_staged_secret_despite_diff_external(self, tmp_path):
        """The same driver hid a staged secret from agent exec's commit scan,
        and ran its command (sable-5p3z)."""
        subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
        marker = tmp_path / "driver-ran"
        driver = tmp_path / "driver.sh"
        driver.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        driver.chmod(0o755)
        subprocess.run(["git", "config", "diff.external", str(driver)], cwd=tmp_path, check=True)
        (tmp_path / "a.js").write_text('const k = "' + FAKE_AWS_KEY_ID + '";\n')
        subprocess.run(["git", "add", "a.js"], cwd=tmp_path, check=True)
        env = {**os.environ, "PYTHONUSERBASE": _USER_BASE, "HOME": str(tmp_path),
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
        r = subprocess.run([sys.executable, "-m", "rafter_cli", "agent", "exec", "git commit -qm c"],
                           capture_output=True, text=True, cwd=tmp_path, env=env, timeout=60, stdin=subprocess.DEVNULL)
        assert r.returncode != 0, r.stdout + r.stderr
        count = subprocess.run(["git", "rev-list", "--all", "--count"], cwd=tmp_path, capture_output=True, text=True)
        assert count.stdout.strip() == "0"
        assert not marker.exists()


class TestAgentExecApproval:
    """Every test proves the command did NOT run: the file mode is the witness."""

    def test_force_no_longer_skips_approval(self, tmp_path):
        f = tmp_path / "forced.txt"
        f.write_text("x")
        f.chmod(0o600)
        out, err, rc = _exec([f"chmod 777 {f}", "--force"], home=tmp_path)
        assert rc == 1
        assert "--force no longer skips approval" in out
        # The denial line itself — not the notice, which also mentions a
        # terminal — and a clean exit, not an EOFError from input().
        assert "Command denied: approval needs an interactive terminal" in out
        assert "Traceback" not in err
        assert "Forcing execution" not in out
        assert (f.stat().st_mode & 0o777) == 0o600

    def test_force_still_parses_for_safe_commands(self, tmp_path):
        out, _, rc = _exec(["echo safe", "--force"], home=tmp_path)
        assert rc == 0 and "safe" in out

    def test_piped_yes_is_not_an_approval(self, tmp_path):
        f = tmp_path / "piped.txt"
        f.write_text("x")
        f.chmod(0o600)
        out, err, rc = _exec([f"chmod 777 {f}"], stdin_text="yes\n", home=tmp_path)
        assert rc == 1
        assert "Command denied: approval needs an interactive terminal" in out
        assert "approved by user" not in out
        assert "Traceback" not in err
        assert (f.stat().st_mode & 0o777) == 0o600

    def test_dry_run_allowed_exits_0_and_runs_nothing(self, tmp_path):
        f = tmp_path / "dry.txt"
        out, _, rc = _exec(["--dry-run", f"touch {f}"], home=tmp_path)
        assert rc == 0
        assert "Dry run: ALLOWED" in out and "Not executed" in out
        assert not f.exists()

    def test_dry_run_approval_exits_2_blocked_exits_1(self, tmp_path):
        f = tmp_path / "dry2.txt"
        f.write_text("x")
        f.chmod(0o600)
        out, _, rc = _exec(["--dry-run", f"chmod 777 {f}"], home=tmp_path)
        assert rc == 2 and "REQUIRES APPROVAL" in out and "HIGH" in out
        assert (f.stat().st_mode & 0o777) == 0o600
        out, _, rc = _exec(["--dry-run", "rm -rf /"], home=tmp_path)
        assert rc == 1 and "Dry run: BLOCKED" in out

    def test_documented_double_dash_form(self, tmp_path):
        out, _, rc = _exec(["--", "echo", "hello", "world"], home=tmp_path)
        assert rc == 0 and "hello world" in out

    def test_multi_word_parts_are_requoted(self):
        from rafter_cli.commands.agent import _join_command_parts

        assert _join_command_parts(['echo "a b"']) == 'echo "a b"'
        assert _join_command_parts(["echo", "hello", "world"]) == "echo hello world"
        assert _join_command_parts(["echo", "a b"]) == "echo 'a b'"
        assert _join_command_parts(["sh", "-c", "rm -rf /"]) == "sh -c 'rm -rf /'"
