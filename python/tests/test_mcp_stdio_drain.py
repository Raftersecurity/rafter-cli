"""The stdio server answers every request it has read, also when its input closes right after them."""
import json
import os
import subprocess
import sys
import threading
import time

import pytest

INITIALIZE = [
    {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
]
# The server's own `mcp serve`, with a scan that takes `scan` seconds, limits of
# `drain` and `cancelled` seconds, and a tool that notes when another runs beside it.
SERVE = """
import sys, time
from rafter_cli.commands import mcp_runtime, mcp_server
scan, mcp_runtime.DRAIN_SECONDS, mcp_runtime.CANCELLED_SECONDS = map(float, sys.argv[1:4])
mcp_runtime.EXIT_SECONDS, mcp_runtime.LAST_RESORT_SECONDS = 1, 3
scanning = []
def slow_scan(*args):
    scanning.append(1)
    time.sleep(scan)
    scanning.clear()
    return [], [], []
mcp_server.scan_secrets_with_suppressed = slow_scan
mcp_server.handle_evaluate_command = lambda command: (
    {"text": "x" * 1_000_000} if command == "big" else {"beside": bool(scanning)})
mcp_server.serve(transport="stdio")
"""


def _call(id, tool, **arguments):
    return {"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}


def _env(tmp_path):
    return {**os.environ, "HOME": str(tmp_path), "RAFTER_DISABLE_AUTO_UPDATE": "1"}


def _pipe(requests, tmp_path, command):
    text = "".join(json.dumps(r) + "\n" for r in INITIALIZE + requests)
    run = subprocess.run(command, input=text, capture_output=True, text=True, timeout=60, cwd=tmp_path, env=_env(tmp_path))
    return run, [json.loads(line) for line in run.stdout.splitlines()]


def test_piped_requests_are_all_answered_in_order(tmp_path):
    (tmp_path / "f.txt").write_text("nothing\n" * 2000)
    requests = [
        _call(1, "scan_secrets", path=str(tmp_path)),
        _call(2, "evaluate_command", command="ls"),
        _call(3, "read_audit_log", limit=1),
        _call(4, "scan_secrets", path=str(tmp_path / "f.txt"), engine="patterns"),
        {"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
        _call(6, "get_config"),
    ]
    for _ in range(5):
        run, answers = _pipe(requests, tmp_path, [sys.executable, "-m", "rafter_cli", "mcp", "serve"])
        assert run.returncode == 0, run.stderr
        assert sorted(a["id"] for a in answers) == [0, 1, 2, 3, 4, 5, 6]
        assert [a["id"] for a in answers if a["id"] not in (0, 5)] == [1, 2, 3, 4, 6]
        assert all("result" in a and not a["result"].get("isError") for a in answers)


def test_the_limit_starts_again_with_each_answer(tmp_path):
    scans = [_call(i, "scan_secrets", path=str(tmp_path), engine="patterns") for i in (1, 2, 3)]
    run, answers = _pipe(scans, tmp_path, [sys.executable, "-c", SERVE, "1", "2", "9"])
    assert run.returncode == 0, run.stderr
    assert [a["id"] for a in answers] == [0, 1, 2, 3]


def test_a_stuck_tool_does_not_keep_the_server_alive(tmp_path):
    requests = [_call(1, "get_config"), _call(2, "scan_secrets", path=str(tmp_path)), _call(3, "get_config")]
    start = time.monotonic()
    run, answers = _pipe(requests, tmp_path, [sys.executable, "-c", SERVE, "3600", "2", "9"])
    assert time.monotonic() - start < 30
    assert run.returncode == 1
    assert "result" in answers[1] and answers[1]["id"] == 1
    assert [(a["id"], a["error"]["message"]) for a in answers[2:]] == [
        (i, "No answer within 2.0 seconds after the input closed") for i in (2, 3)]


@pytest.mark.parametrize("scan, answer", [("2", {"beside": False}), ("3600", "is still running")])
def test_the_next_tool_waits_for_a_cancelled_one_and_the_server_still_ends(tmp_path, scan, answer):
    server = subprocess.Popen([sys.executable, "-c", SERVE, scan, "20", "4"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, cwd=tmp_path, env=_env(tmp_path))
    watchdog = threading.Timer(60, server.kill)
    watchdog.start()
    try:
        def send(*messages):
            server.stdin.write("".join(json.dumps(m) + "\n" for m in messages))
            server.stdin.flush()

        send(*INITIALIZE, _call(1, "scan_secrets", path=str(tmp_path)))
        server.stdout.readline()
        time.sleep(1)
        send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}},
             _call(2, "evaluate_command", command="ls"))
        assert json.loads(server.stdout.readline())["error"]["message"] == "Request cancelled"
        second = json.loads(server.stdout.readline())["result"]
        if second["isError"]:
            assert answer in second["content"][0]["text"]
        else:
            assert json.loads(second["content"][0]["text"]) == answer
        server.stdin.close()
        assert server.wait(timeout=15) == 0
    finally:
        watchdog.cancel()
        server.kill()


def test_a_client_that_does_not_read_does_not_keep_the_server_alive(tmp_path):
    requests = INITIALIZE + [{"jsonrpc": "2.0", "id": i, "method": "tools/list"} for i in range(1, 60)]
    server = subprocess.Popen([sys.executable, "-c", SERVE, "0", "2", "4"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, cwd=tmp_path, env=_env(tmp_path))
    try:
        server.stdin.write("".join(json.dumps(r) + "\n" for r in requests))
        server.stdin.close()
        assert server.wait(timeout=30) == 1
    finally:
        server.kill()


def test_a_client_that_reads_late_still_gets_every_answer(tmp_path):
    server = subprocess.Popen([sys.executable, "-c", SERVE, "0", "20", "4"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, cwd=tmp_path, env=_env(tmp_path))
    watchdog = threading.Timer(60, server.kill)
    watchdog.start()
    try:
        server.stdin.write("".join(json.dumps(r) + "\n" for r in INITIALIZE + [_call(1, "evaluate_command", command="big")]))
        server.stdin.close()
        start = server.stdout.read(1000)  # the big answer has begun, and the pipe is full
        time.sleep(6)  # past LAST_RESORT_SECONDS, which SERVE sets to 3
        lines = (start + server.stdout.read()).splitlines()
        assert [json.loads(line)["id"] for line in lines] == [0, 1]
        assert server.wait(timeout=15) == 0
    finally:
        watchdog.cancel()
        server.kill()
