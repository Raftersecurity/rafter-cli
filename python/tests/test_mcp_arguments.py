"""Every MCP tool reads or refuses an argument as the Node server does."""
import asyncio
import json
import time
from pathlib import Path

from mcp.server.fastmcp.exceptions import ToolError

from rafter_cli.commands.mcp_arguments import check_arguments, parse_timestamp
from rafter_cli.commands.mcp_server import create_mcp_server

CASES = json.loads((Path(__file__).resolve().parents[2] / "fixtures" / "mcp-argument-cases.json").read_text())


def test_every_call_gets_a_result_or_a_tool_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("RAFTER_API_KEY", raising=False)
    server = create_mcp_server()
    wrong = []
    for case in json.loads(json.dumps(CASES["calls"]).replace("{dir}", str(tmp_path))):
        try:
            asyncio.run(server.call_tool(case["tool"], case["args"]))
            got = None
        except ToolError as exc:
            got = str(exc)
        expected = case["error"]
        right = got is None if expected is None else got is not None and expected in got
        if not right or (got and "Invalid arguments" in got and not got.startswith("Invalid")):
            wrong.append({**case, "got": got})
    assert wrong == []


def test_the_tool_gets_text_that_looks_like_json_unchanged(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    asyncio.run(create_mcp_server().call_tool("suppress_finding", {"path": "a", "rules": '["x"]', "reason": "[1]"}))
    policy = (tmp_path / ".rafter.yml").read_text()
    assert "[1]" in policy and "- x" in policy


def test_values_are_read_in_every_form_that_clients_send():
    # 1 == True in Python, so compare the JSON.
    read = [check_arguments("t", {"properties": {"x": {"type": c["type"]}}}, {"x": c["value"]})["x"] for c in CASES["values"]]
    assert json.dumps(read) == json.dumps([c["read"] for c in CASES["values"]])


def test_times_are_read_in_every_form_that_clients_send(monkeypatch):
    def iso(text):
        read = parse_timestamp(text)
        return read and read.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    # A time without a zone is UTC, which only a machine in another zone can show.
    monkeypatch.setenv("TZ", "Asia/Kolkata")
    tzset = getattr(time, "tzset", lambda: None)  # not on Windows
    tzset()
    try:
        assert [{"text": c["text"], "time": iso(c["text"])} for c in CASES["times"]] == CASES["times"]
    finally:
        monkeypatch.undo()
        tzset()
