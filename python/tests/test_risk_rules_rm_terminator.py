"""sable-5adm: rm -rf on / or a critical dir is critical whatever ends the path.

A shell token end right after the path (``rm -rf /;``, ``/|cat``, ``/&&``,
``/)``, ``/>``, a backtick) is still ``rm -rf /``; the critical rm rules ended
the path only at whitespace or end of input. Twins fail the table if the wider
terminator starts hard-blocking other paths.

Shared byte-for-byte with node/tests/risk-rules-rm-terminator.test.ts.
"""
import json
from pathlib import Path

import pytest

from rafter_cli.core.risk_rules import assess_command_risk

_BATTERY = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "battery" / "sable-5adm-rm-terminator-battery.json").read_text()
)


@pytest.mark.parametrize("case", _BATTERY, ids=[c["label"] for c in _BATTERY])
def test_rm_terminator(case):
    assert (assess_command_risk(case["cmd"]) == "critical") == case["critical"]
