#!/usr/bin/env python3
"""Run the action's own trigger, poll, results and comment scripts and check
what a customer is told when a scan cannot be run or its result is not clean.

Drives github-action/action.yml against a localhost stand-in for the API.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
STEPS = yaml.safe_load((ROOT / "action.yml").read_text())["runs"]["steps"]
REPLY = {}


class Api(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self._send({"scan_id": "s1"})

    def do_GET(self):
        self._send(REPLY["get"])


def run(name, **env):
    """Run one step's script the way the runner would; return (exit, log, outputs)."""
    step = next(s for s in STEPS if s.get("name") == name)
    with tempfile.TemporaryDirectory() as tmp:
        script = step["run"].replace("${{ runner.temp }}", tmp).replace(
            "${{ github.action_path }}", str(ROOT))
        for expr in ("github.event.pull_request.number", "github.repository"):
            script = script.replace("${{ %s }}" % expr, "1")
        for key, value in env.pop("files", {}).items():
            Path(tmp, key).write_text(value)
        out = Path(tmp, "out")
        out.touch()
        base = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
            env={**base, "GITHUB_OUTPUT": str(out), **env},
            capture_output=True, text=True, timeout=60,
        )
        return proc.returncode, proc.stdout + proc.stderr, out.read_text()


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    failures = []

    def check(label, ok, log):
        print(("ok   " if ok else "FAIL ") + label)
        if not ok:
            failures.append(label)
            print("     " + log.strip()[-300:].replace("\n", "\n     "))

    # The runner expands every ${{ }} when it loads the action, even inside a
    # message, and refuses the whole file for a context composites do not have.
    text = (ROOT / "action.yml").read_text()
    contexts = set(re.findall(r"\$\{\{[^}]*?\b([a-z]+)\.[A-Za-z_]", text))
    check("the runner can load the action",
          contexts <= {"inputs", "github", "steps", "runner", "env", "job"}, str(sorted(contexts)))

    trigger = dict(RAFTER_URL=url, SCAN_MODE="fast", GH_REPOSITORY="o/r", GH_BRANCH="main",
                   RAFTER_API_KEY="k", PR_HEAD_REPO="", SEVERITY_THRESHOLD="none")

    code, log, _ = run("Trigger Rafter scan", **{**trigger, "RAFTER_API_KEY": ""})
    check("a missing key names the secret to add", code == 1 and "RAFTER_API_KEY" in log, log)

    fork = {**trigger, "PR_HEAD_REPO": "stranger/r"}
    code, log, out = run("Trigger Rafter scan", **fork)
    check("a report-only fork run says NOT SCANNED and is skipped",
          code == 0 and "NOT SCANNED" in log and "status=skipped" in out, log)
    code, log, _ = run("Trigger Rafter scan", **{**fork, "SEVERITY_THRESHOLD": "high"})
    check("a gating fork run fails", code == 1 and "NOT SCANNED" in log, log)

    code, log, _ = run("Trigger Rafter scan", **trigger, GITHUB_SERVER_URL="https://codeberg.org")
    check("a non-github.com server is refused", code == 1 and "codeberg.org" in log, log)

    poll = dict(RAFTER_URL=url, RAFTER_API_KEY="k", SCAN_ID="s1", TIMEOUT_MINUTES="1")
    REPLY["get"] = {"status": "failed", "error": "This repository appears to be private."}
    code, log, _ = run("Wait for scan completion", **poll)
    check("a failed scan says why", code == 1 and "appears to be private" in log, log)

    results = dict(RAFTER_URL=url, RAFTER_API_KEY="k", SCAN_ID="s1")
    REPLY["get"] = {"status": "completed", "partial": True, "vulnerabilities": []}
    code, log, out = run("Fetch results", **results)
    check("a partial scan is flagged", code == 0 and "PARTIAL" in log and "partial=true" in out, log)

    with tempfile.TemporaryDirectory() as bin_dir:
        gh = Path(bin_dir, "gh")
        gh.write_text('#!/bin/sh\n[ "$1" = api ] && exit 0\nexit 1\n')
        gh.chmod(0o755)
        code, log, _ = run(
            "Comment on PR", PATH=f"{bin_dir}:{os.environ['PATH']}", FINDINGS_COUNT="0",
            CRITICAL_COUNT="0", HIGH_COUNT="0", MEDIUM_COUNT="0", LOW_COUNT="0",
            SEVERITY_THRESHOLD="none", PARTIAL="", SCAN_ID="s1",
            files={"rafter-results.md": '{"markdown": ""}'},
        )
        check("a comment the token cannot post is a warning, not a failure",
              code == 0 and "::warning::" in log, log)

    server.shutdown()
    print(f"Failures: {len(failures)}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
