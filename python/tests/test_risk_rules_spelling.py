"""sable-mktm: a rule holds for every spelling of the command it names.

Rules spelled one form of a command (``dd if=… of=/dev/sd``, ``chmod 777``,
``curl … | bash``, ``kill -9``, the compact fork bomb), so another device name,
operand order, mode spelling, interpreter, signal name or spacing slipped a
tier. Each row pins a floor (``at_least``) or, for a twin, a ceiling
(``at_most``). Shared with node/tests/risk-rules-spelling.test.ts.
"""
import json
from pathlib import Path

import pytest

from rafter_cli.core.risk_rules import assess_command_risk

_ORDER = ["low", "medium", "high", "critical"]
_BATTERY = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "battery" / "sable-mktm-spelling-battery.json").read_text()
)


@pytest.mark.parametrize("case", _BATTERY, ids=[c["cmd"] for c in _BATTERY])
def test_spelling(case):
    got = _ORDER.index(assess_command_risk(case["cmd"]))
    if "at_least" in case:
        assert got >= _ORDER.index(case["at_least"]), _ORDER[got]
    if "at_most" in case:
        assert got <= _ORDER.index(case["at_most"]), _ORDER[got]
