"""The notice after ten minutes of waiting. Mirrors node/tests/scan-long-wait.test.ts."""
from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from rafter_cli.commands import backend

NOTICE = (
    "Large repositories can take up to 30 minutes. The scan goes on if you stop waiting.\n"
    "Get the result later with: rafter get scan-1\n"
)


@pytest.fixture
def wait(monkeypatch):
    """Wait for a scan that completes after ``minutes``, on a fake clock."""

    def run(minutes: float, quiet: bool = False, on_poll=lambda now: None) -> int:
        now = [1000.0]

        def api_get(*_args, **_kwargs):
            on_poll(now[0] - 1000)
            done = now[0] - 1000 >= minutes * 60
            body = {"status": "completed", "vulnerabilities": []} if done else {"status": "processing"}
            return MagicMock(status_code=200, text=json.dumps(body), json=lambda: body)

        monkeypatch.setattr(backend, "api_get", api_get)
        monkeypatch.setattr(backend.time, "monotonic", lambda: now[0])
        monkeypatch.setattr(backend.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
        return backend._handle_scan_status_interactive("scan-1", {}, "json", quiet)

    return run


def test_printed_once_on_stderr_only_and_the_scan_completes(wait, capsys):
    assert wait(29) == 0
    out, err = capsys.readouterr()
    assert err.count(NOTICE) == 1
    assert json.loads(out)["status"] == "completed"


def test_comes_at_ten_minutes_not_before(wait, capsys):
    seen = {}
    wait(11, on_poll=lambda t: seen.__setitem__(t, NOTICE in capsys.readouterr().err))
    assert [t for t, notice in seen.items() if notice] == [610]


def test_not_printed_when_the_scan_finishes_at_ten_minutes(wait, capsys):
    wait(10)
    assert NOTICE not in capsys.readouterr().err


def test_not_printed_with_quiet(wait, capsys):
    assert wait(29, quiet=True) == 0
    assert capsys.readouterr().err == ""
