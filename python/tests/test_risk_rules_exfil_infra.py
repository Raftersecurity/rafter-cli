"""sable-07ld: secret exfiltration and infra destruction need approval.

A secret read and sent off the machine in one command, and the catastrophic
infrastructure deletes, rated low and ran without approval. Rated cases must
reach at least ``high``; twins must stay below it.

Shared byte-for-byte with node/tests/risk-rules-exfil-infra.test.ts.
"""
import json
from pathlib import Path

import pytest

from rafter_cli.core.risk_rules import assess_command_risk

_BATTERY = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "battery" / "sable-07ld-exfil-infra-battery.json").read_text()
)


@pytest.mark.parametrize("case", _BATTERY, ids=[c["label"] for c in _BATTERY])
def test_exfil_infra(case):
    assert (assess_command_risk(case["cmd"]) in ("high", "critical")) == case["approval"]


def test_exfil_pattern_is_linear_on_adversarial_input():
    # Fails if a scan in the exfil rule goes unbounded again: each `curl` once
    # scanned to the end of the line, so 50k of them took over a minute.
    import re
    import time

    from rafter_cli.core.risk_rules import EXFIL_PATTERN

    cmd = "cat ~/.ssh/id_rsa " + "curl -x " * 50_000
    t0 = time.monotonic()
    re.search(EXFIL_PATTERN, cmd)
    assert time.monotonic() - t0 < 2.0
