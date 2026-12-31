"""Limits on remote scans. The tables are shared with node/tests/scan-limits.test.ts;
the API is a server on localhost."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from rafter_cli.core.command_interceptor import CommandInterceptor
from rafter_cli.core.scan_limits import (
    INVALID,
    LimitStop,
    ScanRequest,
    claim_scan,
    load_scan_limits,
    parse_cooldown,
    parse_monthly_cap,
    repo_target,
    site_target,
)

ROOT = Path(__file__).resolve().parents[2]
CASES = json.loads((ROOT / "fixtures/scan-limits.json").read_text(encoding="utf-8"))
RUN = ["run", "--repo", "o/r", "--branch", "main", "--skip-interactive"]


def iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


class Api:
    def __init__(self):
        self.posts, self.gets, self.usage, self.status, self.delay, self.scan = [], 0, None, 200, 0, "completed"
        self.answered, self.drop, self.on_usage = 0, False, None
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def send(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                api.posts.append(self.path)
                if api.drop:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    return
                scan_id = f"scan-{len(api.posts)}"
                time.sleep(api.delay)
                api.answered += 1
                self.send(api.status, {"scan_id": scan_id})

            def do_GET(self):
                if "static/scan" in self.path:
                    return self.send(200, {"status": api.scan})
                if "static/usage" not in self.path:
                    return self.send(404, {})  # some machines have a program that looks at every open port
                api.gets += 1
                if api.on_usage:
                    api.on_usage()
                if not api.usage:
                    return self.send(500, {})
                reset = iso(datetime.now(timezone.utc) + timedelta(days=5))
                self.send(200, {"quota": {"fast": {"used": api.usage["fast"] + api.answered}, "plus": {"used": api.usage["plus"]}, "quota_reset_date": reset}})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/api/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def api(tmp_path, monkeypatch):
    api = Api()
    (tmp_path / "repo").mkdir()
    subprocess.run(["git", "init", "-q"], cwd=tmp_path / "repo", check=True)
    monkeypatch.chdir(tmp_path / "repo")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("RAFTER_API_URL", api.url)
    yield api
    api.server.shutdown()


@pytest.fixture
def home(api, tmp_path):
    return tmp_path


def configure(home: Path, **scan) -> None:
    (home / ".rafter").mkdir(exist_ok=True)
    (home / ".rafter/config.json").write_text(json.dumps({"agent": {"scan": scan}}))


def state(home: Path) -> Path:
    return home / ".rafter/remote-scans.json"


def scans(home: Path) -> list:
    return json.loads(state(home).read_text())["scans"]


def start(home: Path, *args: str, **env: str) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-m", "rafter_cli", *args], cwd=home / "repo", stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ, "RAFTER_API_KEY": "test-key", "RAFTER_DISABLE_AUTO_UPDATE": "1", **env},
    )


def cli(home: Path, *args: str, **env: str) -> subprocess.CompletedProcess:
    p = start(home, *args, **env)
    out, err = p.communicate(timeout=60)
    return subprocess.CompletedProcess(args, p.returncode, out, err)


# ── values and names ────────────────────────────────────────────────


@pytest.mark.parametrize("parse,cases", [(parse_cooldown, "cooldowns"), (parse_monthly_cap, "monthly_caps")])
def test_values(parse, cases):
    got = [parse(value) for value, _ in CASES[cases]]
    assert ["invalid" if v is INVALID else v for v in got] == [want for _, want in CASES[cases]]


def test_one_repository_has_one_name_and_so_has_one_site():
    assert {repo_target(r) for r in CASES["same_repo"]} == {"github:o/r"}
    assert "github:o/r" not in {repo_target(r, p) for r, p in CASES["other_repos"]}
    assert {site_target(s) for s in CASES["same_site"]} == {"site:example.com"}


@pytest.mark.parametrize("text,want", CASES["policies"], ids=[t for t, _ in CASES["policies"]])
def test_reads_the_policy(home, text, want):
    (home / "repo/.rafter.yml").write_text(text)
    got = load_scan_limits()
    assert [got.cooldown, got.monthly_cap, got.require_approval] == want


# ── the decision ────────────────────────────────────────────────────


@pytest.mark.parametrize("s", CASES["scenarios"], ids=lambda s: s["name"])
def test_decision(api, home, s):
    now = datetime.now(timezone.utc)
    configure(home, **s.get("user", {}))
    if "project" in s:
        (home / "repo/.rafter.yml").write_text(json.dumps({"scan": s["project"]}))
    if "scans" in s:
        state(home).write_text(json.dumps({"version": 1, "scans": [
            {"id": f"e{i}", "kind": "code", "target": "github:o/r", "scan_id": f"s{i}", "commit": None,
             "started_at": iso(now - timedelta(minutes=e["minutes"])), **e,
             **({"answered_at": iso(now + timedelta(minutes=e["answered_in_minutes"]))} if "answered_in_minutes" in e else {})}
            for i, e in enumerate(s["scans"])
        ]}))
    before = state(home).read_text() if "scans" in s else None
    api.usage = s.get("usage")
    if s.get("answered_meanwhile"):
        api.on_usage = lambda: state(home).write_text(json.dumps({"version": 1, "scans": [
            {**e, "scan_id": "s0", "answered_at": iso(datetime.now(timezone.utc))} for e in scans(home)
        ]}))

    result = claim_scan(
        ScanRequest(kind=s.get("kind", "code"), target=s.get("target", "github:o/r"), name="o/r",
                    command="rafter run", commit=lambda: s.get("commit")),
        "k", how="HOW", approved=s.get("approved", False),
    )

    if s["stopped_by"] is None:
        assert not isinstance(result, LimitStop)
        if "user" not in s and "project" not in s:
            assert result is None
            assert state(home).read_text() == before
        else:
            assert len(scans(home)) == len(s.get("scans", [])) + 1
        return
    assert isinstance(result, LimitStop)
    got = result.json
    assert got["limits"] == s["stopped_by"]
    assert got["message"].endswith("HOW")
    if "last" in s:
        assert (got["last_scan"] or {}).get("id") == s["last"]
    if s.get("last"):
        assert got["last_scan"]["get"] == s.get("get", f"rafter get {s['last']}")
    assert got["same_commit_scanned"] is s.get("same_commit", False)
    assert got["message"].startswith(s.get("starts_with", ""))
    if "used" in s:
        assert (got["monthly_cap"]["used"], got["monthly_cap"]["counted"]) == (s["used"], s["counted"])
    if "free_in_minutes" in s:
        if s["free_in_minutes"] is None:
            assert got["next_allowed_at"] is None
        else:
            free = datetime.fromisoformat(got["next_allowed_at"].replace("Z", "+00:00")) - now
            assert abs(free.total_seconds() / 60 - s["free_in_minutes"]) < 1
    assert len(scans(home)) == len(s.get("scans", [])) if "scans" in s else not state(home).exists()


# ── the CLI ─────────────────────────────────────────────────────────


def test_writes_and_asks_nothing_when_no_limit_is_set(api, home):
    (home / "repo/.rafter.yml").write_text("bogus: 1\ncommand_policy:\n  require_approval: [npm publish]\n")
    assert cli(home, *RUN, "--quiet").stderr == ""
    api.posts.clear()
    assert cli(home, *RUN).returncode == 0
    assert (api.gets, api.posts) == (0, ["/api/static/scan"])
    assert not state(home).exists()


def test_stops_with_exit_7_sends_no_scan_request_and_says_the_same_in_json(api, home):
    configure(home, require_approval=True)
    r = cli(home, *RUN, "--quiet", "--yes", "--format", "json", RAFTER_CONFIRM="1")
    assert r.returncode == 7
    got = json.loads(r.stdout)
    assert (got["error"], got["limits"]) == ("scan_limit_reached", ["require_approval"])
    assert got["message"] == r.stderr.rstrip()
    assert cli(home, "sites", "scan", "https://example.com").returncode == 7
    assert cli(home, "sites", "create", "https://example.com").returncode == 7
    assert api.posts == []


def test_an_override_needs_a_reason_warns_is_audited_and_is_counted(api, home):
    configure(home, cooldown="1h", monthly_cap=1)
    assert cli(home, *RUN).returncode == 0
    assert cli(home, *RUN, "--override-limit", " ").returncode == 2
    r = cli(home, *RUN, "--quiet", "--override-limit", "Ann: release check")
    assert r.returncode == 0
    assert "Warning: scan limit overridden (scan.cooldown, scan.monthly_cap) for o/r. Reason given: Ann: release check." in r.stderr
    assert len(api.posts) == 2
    entry = json.loads((home / ".rafter/audit.jsonl").read_text())
    assert entry["eventType"] == "policy_override"
    assert entry["resolution"] == {"actionTaken": "overridden", "overrideReason": "Ann: release check"}
    api.usage = {"fast": 0, "plus": 0}
    assert json.loads(cli(home, "usage").stdout)["scan_limits"] == {
        "cooldown": "1h", "monthly_cap": 1, "require_approval": False, "overrides_this_month": 1,
    }


def test_of_scans_started_at_once_only_as_many_pass_as_the_limit_allows(api, home):
    configure(home, monthly_cap=3)
    api.usage, api.delay = {"fast": 1, "plus": 0}, 1.5
    running = [start(home, "run", "--repo", f"o/r{i}", "--branch", "main", "--skip-interactive", "--quiet") for i in range(5)]
    assert sorted(p.wait(60) for p in running) == [0, 0, 7, 7, 7]
    assert len(api.posts) == 2


def test_claims_made_at_once_are_all_in_the_record(api, home):
    configure(home, monthly_cap=1000)
    claim = (
        "import os; from rafter_cli.core.scan_limits import ScanRequest, claim_scan\n"
        "for i in range(15): claim_scan(ScanRequest('site', f'site:{os.getpid()}-{i}', 'n', 'c'), 'k', how='')"
    )
    running = [subprocess.Popen([sys.executable, "-c", claim], cwd=home / "repo") for _ in range(5)]
    assert [p.wait(60) for p in running] == [0] * 5
    assert len(scans(home)) == 75


def test_a_broken_connection_holds_back_for_ten_minutes_not_for_the_cooldown(api, home):
    configure(home, cooldown="24h")
    api.drop = True
    assert cli(home, *RUN).returncode == 1
    r = cli(home, *RUN, "--format", "json")
    assert r.returncode == 7
    assert "No answer came back, so it may not have started" in r.stderr
    free = datetime.fromisoformat(json.loads(r.stdout)["next_allowed_at"].replace("Z", "+00:00"))
    assert free - datetime.now(timezone.utc) < timedelta(minutes=10)


def test_the_reason_is_kept_without_secrets_and_cut_between_characters(api, home):
    configure(home, require_approval=True)
    key = "AKIA" + "Q3EGR7XZ2MNB4TYU"
    cli(home, *RUN, "--override-limit", f"{key} {'a' * 499}\U0001f600")
    assert key not in state(home).read_text() + (home / ".rafter/audit.jsonl").read_text()
    cli(home, *RUN, "--override-limit", f"{'a' * 499}\U0001f600b")
    assert scans(home)[1]["override"]["reason"] == "a" * 499 + "\U0001f600"


def test_a_request_that_fails_or_a_scan_that_failed_starts_no_cooldown(api, home):
    configure(home, cooldown="1h")
    api.status = 500
    assert cli(home, *RUN).returncode == 1
    assert scans(home) == []
    api.status, api.scan = 200, "failed"
    assert cli(home, *RUN[:-1]).returncode == 1
    assert [s["failed"] for s in scans(home)] == [True]
    assert cli(home, *RUN).returncode == 0


def test_a_record_that_cannot_be_read_is_named_holds_back_nothing_and_is_kept(api, home):
    configure(home, cooldown="1h")
    state(home).write_text("junk")
    r = cli(home, *RUN, "--quiet")
    assert r.returncode == 0
    assert "Warning: ~/.rafter/remote-scans.json cannot be used (not valid JSON)" in r.stderr
    assert len(scans(home)) == 1
    assert "junk" in [p.read_text() for p in (home / ".rafter/backups").rglob("*") if p.is_file()]


def test_records_the_commit_at_the_tip_of_the_branch_for_the_checkouts_own_repository(api, home):
    import shutil

    configure(home, cooldown="1h")
    (home / "bin").mkdir()
    (home / "bin/git").write_text(
        '#!/bin/sh\n[ "$1" = ls-remote ] && { echo "abc1234def	refs/heads/main"; exit 0; }\n' f'exec {shutil.which("git")} "$@"\n'
    )
    (home / "bin/git").chmod(0o755)
    subprocess.run(["git", "remote", "add", "origin", "git@github.com:o/r.git"], cwd=home / "repo", check=True)
    env = {"PATH": f"{home / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    cli(home, *RUN, **env)
    assert scans(home)[0]["commit"] == "abc1234def"
    assert cli(home, *RUN, **env).stderr.startswith("This commit (abc1234) was already scanned, ")
    cli(home, "run", "--repo", "o/elsewhere", "--branch", "main", "--skip-interactive", **env)
    assert scans(home)[1]["commit"] is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs a pseudo-terminal")
@pytest.mark.parametrize("answer,code", [("n", 7), ("", 7), ("y", 0)])
def test_asks_a_person_at_a_terminal(api, home, answer, code):
    import pty

    configure(home, require_approval=True)
    ours, theirs = pty.openpty()
    p = subprocess.Popen(
        [sys.executable, "-m", "rafter_cli", *RUN], cwd=home / "repo", stdin=theirs, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env={**os.environ, "RAFTER_API_KEY": "k"},
    )
    os.write(ours, f"{answer}\n".encode())
    out, err = p.communicate(timeout=60)
    os.close(ours)
    os.close(theirs)
    assert "Start this scan anyway? [y/N]" in err
    assert (p.returncode, len(api.posts)) == (code, 1 if code == 0 else 0)


def test_the_mcp_tools_answer_with_the_limit(api, home, monkeypatch):
    from rafter_cli.commands.mcp_server import handle_sites_create, handle_sites_scan

    configure(home, require_approval=True)
    monkeypatch.setenv("RAFTER_API_KEY", "k")
    for got in (handle_sites_create("https://example.com"), handle_sites_scan(project_id="p1")):
        assert got["error"] == "scan_limit_reached"
        assert "again with override_limit set to who allowed it and why." in got["message"]
    assert api.posts == []
    with pytest.raises(RuntimeError, match="override_limit needs a text"):
        handle_sites_scan(project_id="p1", override_limit=" ")
    handle_sites_scan(project_id="p1", override_limit="Ann, in chat")
    assert api.posts == ["/api/static/sites/scan"]


def test_an_override_is_logged_or_the_scan_does_not_start(api, home):
    (home / ".rafter").mkdir()

    def config(**audit):
        (home / ".rafter/config.json").write_text(json.dumps({"agent": {"audit": audit, "scan": {"require_approval": True}}}))

    config(log_all_actions=False)
    assert cli(home, *RUN, "--override-limit", "Ann").returncode == 0
    assert '"overrideReason": "Ann"' in (home / ".rafter/audit.jsonl").read_text()
    config(log_path=str(home / "repo"))
    r = cli(home, *RUN, "--quiet", "--override-limit", "Ann")
    assert r.returncode == 7
    assert "Scan not started. The override could not be written to the audit log (EISDIR)" in r.stderr
    assert len(api.posts) == len(scans(home)) == 1


def hook(tool_name: str, **tool_input) -> str:
    payload = {"session_id": "s", "permission_mode": "default", "tool_name": tool_name, "tool_input": tool_input}
    p = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"], input=json.dumps(payload), capture_output=True, text=True, timeout=60,
    )
    return json.loads(p.stdout or "{}").get("hookSpecificOutput", {}).get("permissionDecision", "allow")


def test_the_agent_hook_asks_the_person_about_an_override(home, monkeypatch):
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(home))
    risk = {c: CommandInterceptor().evaluate(c) for c in CASES["asked"] + CASES["not_asked"]}
    assert [c for c in CASES["asked"] if not (risk[c].requires_approval and risk[c].risk_level == "high")] == []
    assert [c for c in CASES["not_asked"] if not risk[c].allowed] == []
    assert hook("Bash", command=CASES["asked"][0]) == "ask"
    assert hook("Bash", command=CASES["not_asked"][0]) == "allow"
    assert hook("mcp__rafter__sites_scan", projectId="p", override_limit="Ann") == "ask"
    assert hook("mcp__rafter__sites_scan", projectId="p") == "allow"
    assert hook("mcp__other__deploy", override_limit="Ann") == "allow"


def test_an_agents_command_cannot_change_the_limits():
    def risk(command):
        return CommandInterceptor().evaluate(command).risk_level

    for key in ("scan.cooldown", "scan.monthly_cap", "scan.monthlyCap", "agent.scan.require_approval",
                "agent.scan.requireApproval", "scan.plus_requires_approval", "agent.scan.plusRequiresApproval", "agent.scan"):
        assert (key, risk(f"rafter agent config set {key} off")) == (key, "critical")
    assert risk("(rafter agent config set scan.cooldown off)") == "critical"
    assert risk("rafter agent config set scan.exclude_paths '[]'") != "critical"
    assert risk("rafter agent config get scan.cooldown") == "low"
