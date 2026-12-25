"""Input and output in a locale that is not UTF-8, as on Windows."""
import json
import os
import subprocess
import sys

import pytest

RISKY = "git push --force origin main"


def _rafter(*args, stdin=b"", cwd=None, encoding="cp1252"):
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", *args], input=stdin, capture_output=True, cwd=cwd,
        env={**os.environ, "PYTHONIOENCODING": encoding},
    )


@pytest.mark.parametrize("encoding", ["cp1252", "utf-8"])
@pytest.mark.parametrize("text", ["Á".encode(), "日本語 ✓".encode(), b"\xff\xfe"], ids=["letter", "wide", "not UTF-8"])
def test_the_hook_reads_every_command(text, encoding):
    raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": f"echo TEXT; {RISKY}"}}).encode().replace(b"TEXT", text)
    r = _rafter("hook", "pretool", stdin=raw, encoding=encoding)
    assert b'"deny"' in r.stdout, r


def test_the_hooks_read_input_with_a_byte_order_mark():
    raw = json.dumps({"tool_name": "Bash", "tool_input": {"command": RISKY}}).encode("utf-8-sig")
    assert b'"deny"' in _rafter("hook", "pretool", stdin=raw).stdout


def test_the_post_hook_redacts_after_text_that_is_not_ascii():
    key = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT"
    raw = json.dumps({"tool_name": "Bash", "tool_response": {"output": f"Á aws = {key}"}}, ensure_ascii=False).encode()
    r = _rafter("hook", "posttool", stdin=raw)
    assert r.returncode == 0 and key.encode() not in r.stdout and len(r.stdout) > 5, r


def test_a_check_mark_does_not_end_the_command(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    r = _rafter("agent", "install-hook", cwd=tmp_path)
    assert r.returncode == 0, r.stderr
    assert "✓".encode() in r.stdout + r.stderr
