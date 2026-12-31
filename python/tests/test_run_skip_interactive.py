"""Without waiting, the scan ID is the only result: it must be on stdout."""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest


@pytest.fixture
def run(tmp_path):
    class Api(BaseHTTPRequestHandler):
        status = 200

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            body = b'{"scan_id": "scan-1"}' if self.status < 300 else b'{"error": "limit"}'
            self.send_response(self.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {
        **os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "RAFTER_DISABLE_AUTO_UPDATE": "1",
        "RAFTER_API_URL": f"http://127.0.0.1:{server.server_port}/api",
        "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    }

    def go(status, *args):
        Api.status = status
        return subprocess.run(
            [sys.executable, "-m", "rafter_cli", *args, "--repo", "a/b", "--branch", "main", "-k", "test"],
            cwd=tmp_path, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
        )

    yield go
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("args, status", [
    (["run", "--format", "json"], 200),
    (["run", "--format", "json", "--quiet"], 201),
    (["run"], 201),
    (["scan", "remote", "--quiet"], 200),
])
def test_prints_the_scan_id(run, args, status):
    p = run(status, *args, "--skip-interactive")
    assert p.returncode == 0, p.stderr
    if "json" in args:
        assert json.loads(p.stdout) == {"scan_id": "scan-1"}
    else:
        assert p.stdout == "scan-1\n"
    assert ("Scan ID: scan-1" in p.stderr) is ("--quiet" not in args)


def test_prints_nothing_on_stdout_when_the_scan_was_refused(run):
    p = run(429, "run", "--format", "json", "--skip-interactive")
    assert (p.returncode, p.stdout) == (3, "")
