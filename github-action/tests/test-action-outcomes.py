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
        if "cut_short" in REPLY:
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(REPLY.pop("cut_short").encode())
            return
        self._send({"scan_id": "s1"})

    def do_GET(self):
        reply = REPLY["get"]
        self._send(reply.pop(0) if isinstance(reply, list) else reply)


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

    REPLY["cut_short"] = "part\n::error::forged"
    code, log, _ = run("Trigger Rafter scan", **trigger)
    check("a reply that breaks off is logged on one line",
          code == 1 and "part::error::forged" in log and "\n::error::forged" not in log, log)

    poll = dict(RAFTER_URL=url, RAFTER_API_KEY="k", SCAN_ID="s1", TIMEOUT_MINUTES="1")
    REPLY["get"] = {"status": "failed", "error": "This repository appears to be private."}
    code, log, _ = run("Wait for scan completion", **poll)
    check("a failed scan says why", code == 1 and "appears to be private" in log, log)

    with tempfile.TemporaryDirectory() as bin_dir:
        Path(bin_dir, "sleep").write_text("#!/bin/sh\n")
        Path(bin_dir, "sleep").chmod(0o755)
        fast = {**poll, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
        REPLY["get"] = [{"status": "##[stop-commands]x"}, {"status": "completed"}]
        _, log, _ = run("Wait for scan completion", **fast)
        check("a polled status cannot carry an old-style log command",
              "Scan status: # #[stop-commands]x (poll 1" in log and "##[" not in log, log)
        REPLY["get"] = [{"status": "queued\n::error::forged\r\x1b[2J"}, {"status": "completed"}]
        code, log, out = run("Wait for scan completion", **fast)
        check("a polled status is logged on one line without control characters",
              code == 0 and "queued::error::forged[2J (poll 1" in log and "status=completed" in out, log)
        REPLY["get"] = ["", {"status": "completed"}]
        code, log, out = run("Wait for scan completion", **fast)
        check("an empty poll reply is retried as an unreadable one",
              code == 0 and "Report not readable yet" in log and "status=completed" in out, log)

    results = dict(RAFTER_URL=url, RAFTER_API_KEY="k", SCAN_ID="s1")
    REPLY["get"] = {"status": "completed", "partial": True, "vulnerabilities": []}
    code, log, out = run("Fetch results", **results)
    check("a partial scan is flagged", code == 0 and "PARTIAL" in log and "partial=true" in out, log)

    REPLY["get"] = {"status": "failed", "error": "The clone broke.", "vulnerabilities": []}
    code, log, out = run("Fetch results", **results)
    check("a scan that fails after the last poll does not pass",
          code == 1 and "The clone broke." in log and "status=failed" in out, log)

    REPLY["get"] = {"status": "failed", "error": "The clone broke."}
    code, log, out = run("Fetch results", **results)
    check("a failed scan with no findings list is failed, not unreadable",
          code == 1 and "failed: The clone broke." in log and "status=failed" in out, log)

    REPLY["get"] = {"status": "failed", "error": "50% done%0A###[error]x"}
    _, log, _ = run("Fetch results", **results)
    check("server text in an annotation is shown as it was sent, on one line",
          "failed: 50%25 done%250A## #[error]x\n" in log, log)

    REPLY["get"] = {"status": "completed", "vulnerabilities": [], "partial": True, "missing_scanners": ["a%0Ab"]}
    _, log, out = run("Fetch results", **results)
    check("a step output keeps its text and only the annotation is encoded",
          "missing_scanners=a%0Ab\n" in out and "(a%250Ab)" in log, log + out)

    for state in ("processing", "cancelled", "FAILED", "comp\nleted", ""):
        REPLY["get"] = {"status": state, "vulnerabilities": []}
        code, log, out = run("Fetch results", **results)
        check(f"a report with status {state!r} is not a finished result",
              code == 1 and "status=unreadable" in out and "_count=" not in out
              and f"has status '{state}'".replace("\n", "") in log, f"exit {code}\n{log}\n{out}")
    REPLY["get"] = {"vulnerabilities": []}
    code, log, out = run("Fetch results", **results)
    check("a report without a status is counted", code == 0 and "findings_count=0" in out, log)

    clean = json.dumps({"status": "completed", "vulnerabilities": []})
    for label, body in (("an empty report", ""), ("two reports in one body", clean + clean)):
        REPLY["get"] = body
        code, log, out = run("Fetch results", **results)
        check(f"{label} is not a clean scan",
              code == 1 and "status=unreadable" in out and "_count=" not in out, f"exit {code}\n{log}\n{out}")

    def gate(reply, threshold, allow=""):
        """Fetch `reply`, then judge its own outputs the way the job would."""
        REPLY["get"] = {"status": "completed", "vulnerabilities": [], **reply}
        _, _, out = run("Fetch results", **results)
        got = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        counts = {f"{k}_COUNT": got[f"{k.lower()}_count"] for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        for key in ("ERROR", "UNKNOWN"):
            counts[f"{key}_COUNT"] = got.get(f"{key.lower()}_count", "")
        code, log, _ = run("Evaluate severity threshold", **counts, SEVERITY_THRESHOLD=threshold,
                           PARTIAL=got.get("partial", ""), ALLOW_PARTIAL=allow,
                           MISSING_SCANNERS=got.get("missing_scanners", ""))
        return code, log

    partial = {"partial": True, "missing_scanners": ["semgrep", "trivy"]}
    finding = {"vulnerabilities": [{"rule_id": "r", "severity": "error", "file_path": "a", "line_start": 1}]}
    code, log = gate(partial, "high", allow="false")
    check("allow-partial: false fails a partial scan and names the scanners and the way out",
          code == 1 and "::error::INCOMPLETE" in log and "semgrep, trivy" in log and "allow-partial: true" in log, log)
    for unset in ("", "yes"):
        code, log = gate(partial, "high", allow=unset)
        check(f"allow-partial {unset!r}: a partial scan passes with an error annotation naming both choices",
              code == 0 and "::error::INCOMPLETE" in log and "coming release will fail" in log
              and "allow-partial: false" in log and "allow-partial: true" in log, log)
    code, log = gate({"warning_code": "SCAN_PARTIAL"}, "critical", allow="false")
    check("the SCAN_PARTIAL warning code counts as partial", code == 1 and "INCOMPLETE" in log, log)
    code, log = gate({"partial": True, "missing_scanners": ["a\n::error::forged"]}, "high")
    check("a scanner name cannot forge a log command", "INCOMPLETE" in log and "\n::error::forged" not in log, log)
    code, log = gate(partial, "high", allow="true")
    check("allow-partial lets a partial scan through", code == 0 and "INCOMPLETE" not in log, log)
    code, log = gate({**partial, **finding}, "high", allow="true")
    check("allow-partial still fails on a finding over the threshold", code == 1 and "exceed" in log, log)
    code, log = gate(partial, "none", allow="false")
    check("a report-only job only warns on a partial scan", code == 0 and "::error::" not in log, log)
    code, log = gate({}, "high", allow="false")
    check("a complete clean scan passes the gate", code == 0, log)
    code, log = gate(finding, "high")
    check("a finding over the threshold is reported as a finding", code == 1 and "INCOMPLETE" not in log, log)

    unrated = {"vulnerabilities": [{"rule_id": "a"}, {"rule_id": "b", "severity": "blocker"}]}
    code, log = gate(unrated, "low")
    check("findings without a known severity pass with a warning that counts them",
          code == 0 and "::warning::Findings with an unknown or missing severity: 2." in log, log)
    code, log = gate(finding, "critical")
    check("threshold critical passes a finding rated error, with a warning that names high",
          code == 0 and "::warning::Findings rated 'error': 1." in log and "severity-threshold: high" in log, log)
    code, log = gate({"vulnerabilities": [{"severity": s} for s in ("critical", "high", "medium", "note")]}, "critical")
    check("threshold critical fails a critical finding, and rated findings bring no warning",
          code == 1 and "::warning::" not in log, log)

    with tempfile.TemporaryDirectory() as bin_dir:
        gh = Path(bin_dir, "gh")
        gh.write_text('#!/bin/sh\n[ "$1" = api ] && exit 0\nexit 1\n')
        gh.chmod(0o755)
        code, log, _ = run(
            "Comment on PR", PATH=f"{bin_dir}:{os.environ['PATH']}", FINDINGS_COUNT="0",
            CRITICAL_COUNT="0", HIGH_COUNT="0", MEDIUM_COUNT="0", LOW_COUNT="0",
            SEVERITY_THRESHOLD="none", PARTIAL="", ALLOW_PARTIAL="", SCAN_ID="s1",
            files={"rafter-results.md": '{"markdown": ""}'},
        )
        check("a comment the token cannot post is a warning, not a failure",
              code == 0 and "::warning::" in log, log)

        marker = "<!-- rafter-security-scan -->"
        heading = "## :warning: Rafter Security Scan\n\n**3 security findings detected**"
        pages = [[
            {"id": 10, "body": heading},
            {"id": 11, "body": f"> {heading}\n\nIs this one real?"},
            {"id": 12, "body": "The Rafter Security Scan is green now."},
            {"id": 13, "body": f"The bot starts with `{marker}`."},
        ], [{"id": 20, "body": f"{marker}\n{heading}"}]]
        calls, posted, listed = (Path(bin_dir, n) for n in ("calls", "posted", "listed"))
        for number, page in enumerate(pages, 1):
            Path(f"{listed}{number}").write_text(json.dumps(page))

        def comment(report, post_exit=0, **env):
            """Comment on a pull request that has `pages`; return (exit, log, gh calls, body)."""
            calls.write_text("")
            gh.write_text(f'''#!/bin/bash
echo "$@" >> {calls}
if [ "$1 $2" = "api -X" ]; then exit 0; fi
if [ "$1" = api ]; then
  for last; do :; done
  jq -r "$last" {listed}1
  [[ " $* " != *" --paginate "* ]] || jq -r "$last" {listed}2
  exit 0
fi
while [ $# -gt 0 ]; do [ "$1" = --body-file ] && cat "$2" > {posted}; shift; done
exit {post_exit}
''')
            code, log, _ = run("Comment on PR", **{**dict(
                PATH=f"{bin_dir}:{os.environ['PATH']}", FINDINGS_COUNT="3",
                CRITICAL_COUNT="0", HIGH_COUNT="1", MEDIUM_COUNT="0", LOW_COUNT="0",
                ERROR_COUNT="1", UNKNOWN_COUNT="2", SEVERITY_THRESHOLD="critical",
                PARTIAL="", ALLOW_PARTIAL="", SCAN_ID="s1",
                files={"rafter-results.md": json.dumps({"markdown": report})},
            ), **env})
            return code, log, calls.read_text().splitlines(), posted.read_text()

        code, log, made, body = comment("# Short report\n\nlast line")
        check("the new comment is posted, then exactly the action's own old ones are deleted",
              code == 0 and "pr comment 1" in made[1]
              and [c.split("/")[-1] for c in made[2:]] == ["10", "20"]
              and all("-X DELETE" in c for c in made[2:]), str(made))
        check("the new comment starts with the marker that finds it later",
              body.startswith(f"{marker}\n## :rotating_light: Rafter Security Scan\n"), body)
        check("the comment is posted without needing a checkout", "--repo 1" in made[1], str(made))
        check("the comment says which findings the threshold does not check",
              "| Unknown | 2 |" in body and "unknown or missing severity: 2." in body
              and "Findings rated 'error': 1." in body, body)
        check("a short report is posted whole", "\nlast line\n\n</details>\n" in body and "cut here" not in body, body)
        code, log, made, _ = comment("x", post_exit=1)
        check("a comment that cannot be posted leaves the previous one in place",
              code == 0 and "::warning::" in log and not any("DELETE" in c for c in made), str(made))

        wide = "\u00e9" * 20 + "\n"
        code, _, _, body = comment(wide * 6000 + "last line", SEVERITY_THRESHOLD="none")
        shown = body.count(wide)
        check("a long report is cut near GitHub's limit in characters, and the comment says so",
              code == 0 and 63000 < len(body) <= 65536 and f"not shown in full: {6001 - shown})" in body,
              f"length {len(body)}, shown {shown}\n{body[:900]}")
        check("nothing but the report comes after the start of the report",
              all(0 <= body.find(t) < body.find("<details>") for t in ("cut here", "report-only", "Scan ID: s1"))
              and body.endswith("\u00e9\n\n</details>\n"), body[:900] + body[-60:])
        code, _, _, body = comment("# Title\n" + "\u00e9" * 70000 + "\nend")
        check("a line over the limit is shown in part",
              code == 0 and 63000 < len(body) <= 65536 and "# Title\n" + "\u00e9" * 60000 in body
              and "not shown in full: 2)" in body, f"length {len(body)}\n{body[:900]}")

        _, _, _, body = comment("", FINDINGS_COUNT="0", HIGH_COUNT="0", ERROR_COUNT="0",
                                UNKNOWN_COUNT="0", SEVERITY_THRESHOLD="high", PARTIAL="true")
        check("the comment on a partial scan with no findings shows no check mark and names both choices",
              "allow-partial: false" in body and "allow-partial: true" in body and "Partial scan" in body
              and ":warning:" in body and "white_check_mark" not in body and "No security findings" not in body, body)

    server.shutdown()
    print(f"Failures: {len(failures)}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
