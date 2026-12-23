#!/usr/bin/env python3
"""Minimal stand-in for the Rafter backend, used to reproduce sable-l10k.

Serves the two endpoints the GitHub Action talks to and injects exactly one
transient 500 into the poll sequence:

  POST /api/static/scan            -> 200 {"scan_id": ...}
  GET  /api/static/scan?scan_id=.. -> poll 1: 200 {"status": "processing"}
                                      poll 2: 500 {"error": "Failed to fetch
                                                report from storage: Object not found"}
                                      poll 3: 200 {"status": "completed", ...}

A backend that is eventually consistent about report objects looks exactly like
this from the client's side. The question the repro answers is whether the
action survives it.

Env:
  PORT          listen port (default 8787)
  FAIL_ON       1-based GET index that starts failing (default 2)
  FAIL_STATUS   status code to fail with (default 500; 404 exercises the
                read-after-write-lag branch, 429 the rate-limit branch)
  EARLY_HINTS_RETRY_AFTER  when set, an injected failure is preceded by a raw
                "103 Early Hints" block carrying this Retry-After. `curl -D`
                dumps EVERY header block it received, so this is what proves the
                client reads the final response's headers and not an earlier
                block's — a bare 429 preceded by hinted Retry-After must still
                fail fast.
  FAIL_RETRY_AFTER  when set, injected failures carry this literal Retry-After
                header value. sable-96ex: a 429 is retried ONLY when one is
                present, so setting/omitting this is what separates the two
                halves of that contract. A '|' splits it into SEVERAL
                Retry-After headers ("5|900"), which must count as no usable
                delay in every surface.
  FAIL_FOREVER  if "1", every GET from FAIL_ON onward fails (persistent case)
  FAIL_COUNT    how many consecutive GETs fail starting at FAIL_ON (default 1;
                ignored when FAIL_FOREVER is set)
  COMPLETE_AFTER  GET index from which status is "completed" (default FAIL_ON,
                i.e. as soon as the injected failures are done). Set it higher
                than the failure window to make the RESULTS fetch fail rather
                than the poll.
  RESULTS_SHAPE  what the completed JSON body looks like (sable-fgk7). Default
                "ok": {"status":"completed","vulnerabilities":[]}. Others:
                  with-findings  three findings: one critical, one high, one low
                  missing-key    {"scan_id":..,"status":"completed"} — parses,
                                 has no vulnerabilities array at all
                  not-json       a 200 whose body is an HTML error page
                  error-object   a 200 whose body is {"error": ...}
                Each of the last three used to make the action report
                "No security findings detected" and pass every threshold.
  SHAPE_FROM     GET index from which the JSON body takes RESULTS_SHAPE
                (default COMPLETE_AFTER + 1, so the poll loop sees one healthy
                "completed" and the RESULTS fetch gets the shaped body).
                md/sarif fetches are never shaped.
  POST_STATUS, POST_BODY   answer to the scan request (default 200 and a scan id)
  JSON_BODY      JSON body of every GET once the scan is done, poll included
  RESULTS_BODY   the same, from GET SHAPE_FROM on, so the poll sees JSON_BODY
  MD_STATUS, MD_BODY, SARIF_STATUS, SARIF_BODY   answers to format=md and sarif
  REQUEST_LOG    file that receives one line per request that carries an API key:
                 method, path, body. Editors and port scanners send others.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

PORT = int(os.environ.get("PORT", "8787"))
FAIL_ON = int(os.environ.get("FAIL_ON", "2"))
FAIL_STATUS = int(os.environ.get("FAIL_STATUS", "500"))
FAIL_FOREVER = os.environ.get("FAIL_FOREVER") == "1"
FAIL_COUNT = int(os.environ.get("FAIL_COUNT", "1"))
#: Sent verbatim, so a test can inject a malformed value ("soon", "-1") and
#: check the client refuses to act on it.
FAIL_RETRY_AFTER = os.environ.get("FAIL_RETRY_AFTER")
EARLY_HINTS_RETRY_AFTER = os.environ.get("EARLY_HINTS_RETRY_AFTER")
COMPLETE_AFTER = int(os.environ.get("COMPLETE_AFTER", str(FAIL_ON)))
RESULTS_SHAPE = os.environ.get("RESULTS_SHAPE", "ok")
SHAPE_FROM = int(os.environ.get("SHAPE_FROM", str(COMPLETE_AFTER + 1)))

POST_STATUS = int(os.environ.get("POST_STATUS", "200"))
REQUEST_LOG = os.environ.get("REQUEST_LOG")

SCAN_ID = "repro-sable-l10k-0001"

# Severities chosen so every count output is pinned to a distinct value:
# findings=3, critical=1, high=1, medium=0, low=1.
WITH_FINDINGS = [
    {"rule_id": "sql-injection", "severity": "critical", "file_path": "db.php", "line_start": 12},
    {"rule_id": "xss-echo", "severity": "high", "file_path": "view.php", "line_start": 40},
    {"rule_id": "weak-hash", "severity": "low", "file_path": "auth.php", "line_start": 7},
]

state = {"polls": 0}


class Handler(BaseHTTPRequestHandler):
    def _record(self, body=""):
        if REQUEST_LOG and self.headers.get("x-api-key"):
            with open(REQUEST_LOG, "a", encoding="utf-8") as log:
                log.write(f"{self.command} {self.path} {body}\n")

    def _send_override(self, code, body):
        self._send_raw(code, body.encode(), "application/json")

    def _send(self, code, payload, retry_after=None):
        self._send_raw(
            code, json.dumps(payload).encode(), "application/json", retry_after
        )

    def _send_raw(self, code, body, content_type, retry_after=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if retry_after is not None:
            for value in retry_after.split("|"):
                self.send_header("Retry-After", value)
        self.end_headers()
        self.wfile.write(body)

    def _send_shaped_results(self):
        """The completed JSON body under RESULTS_SHAPE (never for md/sarif)."""
        if RESULTS_SHAPE == "with-findings":
            return self._send(200, {"scan_id": SCAN_ID, "status": "completed",
                                    "vulnerabilities": WITH_FINDINGS})
        if RESULTS_SHAPE == "missing-key":
            return self._send(200, {"scan_id": SCAN_ID, "status": "completed"})
        if RESULTS_SHAPE == "not-json":
            return self._send_raw(200, b"<html><body><h1>502 Bad Gateway</h1></body></html>",
                                  "text/html")
        if RESULTS_SHAPE == "error-object":
            return self._send(200, {"error": "Failed to fetch report from storage: Object not found"})
        raise SystemExit(f"unknown RESULTS_SHAPE {RESULTS_SHAPE!r}")

    def do_POST(self):
        if urlparse(self.path).path != "/api/static/scan":
            return self._send(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length") or 0)
        self._record(self.rfile.read(length).decode())
        if "POST_BODY" in os.environ:
            return self._send_override(POST_STATUS, os.environ["POST_BODY"])
        self._send(200, {"scan_id": SCAN_ID})

    def do_GET(self):
        self._record()
        parsed = urlparse(self.path)
        if parsed.path != "/api/static/scan":
            return self._send(404, {"error": "not found"})

        qs = parse_qs(parsed.query)
        fmt = (qs.get("format") or ["json"])[0]

        state["polls"] += 1
        n = state["polls"]

        failing = (FAIL_FOREVER and n >= FAIL_ON) or (
            FAIL_ON <= n < FAIL_ON + FAIL_COUNT
        )
        if failing:
            # The verbatim customer-facing body.
            if FAIL_STATUS == 429:
                if EARLY_HINTS_RETRY_AFTER is not None:
                    # Written raw: BaseHTTPRequestHandler has no informational
                    # response, and the point is the wire, not the API.
                    self.wfile.write(
                        b"HTTP/1.1 103 Early Hints\r\nRetry-After: "
                        + EARLY_HINTS_RETRY_AFTER.encode()
                        + b"\r\n\r\n"
                    )
                return self._send(
                    FAIL_STATUS,
                    {"error": "Too many requests"},
                    retry_after=FAIL_RETRY_AFTER,
                )
            return self._send(
                FAIL_STATUS,
                {"error": "Failed to fetch report from storage: Object not found"},
            )

        if n < COMPLETE_AFTER:
            return self._send(200, {"scan_id": SCAN_ID, "status": "processing"})

        prefix = fmt.upper()
        if fmt != "json" and f"{prefix}_BODY" in os.environ:
            return self._send_override(int(os.environ.get(f"{prefix}_STATUS", "200")),
                                       os.environ[f"{prefix}_BODY"])
        if fmt == "json" and "RESULTS_BODY" in os.environ and n >= SHAPE_FROM:
            return self._send_override(200, os.environ["RESULTS_BODY"])
        if fmt == "json" and "JSON_BODY" in os.environ:
            return self._send_override(200, os.environ["JSON_BODY"])

        if fmt == "json" and RESULTS_SHAPE != "ok" and n >= SHAPE_FROM:
            return self._send_shaped_results()

        completed = {"scan_id": SCAN_ID, "status": "completed", "vulnerabilities": []}
        if fmt == "md":
            completed["markdown"] = "# Rafter\n\nNo findings.\n"
        elif fmt == "sarif":
            completed = {"version": "2.1.0", "runs": []}
        return self._send(200, completed)

    def log_message(self, fmt, *args):
        # Keep the runner log readable: one line per request, to stderr.
        super().log_message(fmt, *args)


if __name__ == "__main__":
    print(
        f"mock rafter api on :{PORT} ({FAIL_STATUS} on poll #{FAIL_ON}, "
        f"forever={FAIL_FOREVER}, retry-after={FAIL_RETRY_AFTER})",
        flush=True,
    )
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
