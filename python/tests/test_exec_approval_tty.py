"""`rafter agent exec` approval at a real terminal (issue #397).

The command is run under a pseudo-terminal, so stdin is a TTY and the approval
prompt is offered; the test types an answer, or ends input, at the prompt.
"""
import json
import os
import select
import sys
import time

import pytest

pty = pytest.importorskip("pty")


def _exec_at_terminal(command, answer, home):
    """Run `rafter agent exec COMMAND` under a pty and type ANSWER (None = Ctrl-D)."""
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["HOME"] = str(home)
        os.environ["NO_COLOR"] = "1"
        os.execv(sys.executable, [sys.executable, "-m", "rafter_cli", "agent", "exec", command])
    out, sent, deadline = b"", False, time.time() + 60
    while time.time() < deadline:
        if select.select([fd], [], [], 0.2)[0]:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        if not sent and b"(yes/no)" in out:
            os.write(fd, b"\x04" if answer is None else answer.encode() + b"\r")
            sent = True
    _, status = os.waitpid(pid, 0)
    assert sent, out.decode(errors="replace")
    return out.decode(errors="replace"), os.waitstatus_to_exitcode(status)


def _logged(home):
    log = home / ".rafter" / "audit.jsonl"
    return [json.loads(l)["resolution"]["actionTaken"] for l in log.read_text().splitlines()] if log.exists() else []


@pytest.fixture
def target(tmp_path):
    f = tmp_path / "f"
    f.write_text("")
    f.chmod(0o600)
    return f


@pytest.mark.parametrize("answer", ["yes", "y", "YES"])
def test_yes_runs_the_command(tmp_path, target, answer):
    out, rc = _exec_at_terminal(f"chmod 777 {target}", answer, tmp_path)
    assert rc == 0, out
    assert "approved by user" in out
    assert target.stat().st_mode & 0o777 == 0o777
    assert _logged(tmp_path) == ["overridden"]


@pytest.mark.parametrize("answer", ["no", "", None], ids=["no", "empty", "eof"])
def test_anything_else_cancels_and_is_logged_blocked(tmp_path, target, answer):
    out, rc = _exec_at_terminal(f"chmod 777 {target}", answer, tmp_path)
    assert rc == 1, out
    assert "Command cancelled" in out
    assert target.stat().st_mode & 0o777 == 0o600
    assert _logged(tmp_path) == ["blocked"]
