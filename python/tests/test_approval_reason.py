"""A high-risk command that matched no policy pattern used to be denied with
"Rule: policy match" (#405). The denial names the built-in check instead.
Shared expectations with node/tests/approval-reason.test.ts.
"""
import json
import os
import subprocess
import sys

import pytest

from rafter_cli.core.risk_rules import match_high_reason

CASES = [
    ("bash -c $'echo\\x20hi'; ls", "builtin: $'...' string that decodes to several words (obfuscation)"),
    ("echo hi${IFS}there", "builtin: $IFS used to split words (obfuscation)"),
    ("{rm,-rf,x}", "builtin: brace list as the command name (obfuscation)"),
    ("cat x.sh | bash", "builtin: shell reads its program from a pipe, file or stdin"),
]


def _pretool(command, home):
    r = subprocess.run(
        [sys.executable, "-m", "rafter_cli", "hook", "pretool"],
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}),
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config")},
    )
    return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("command,reason", CASES)
def test_a_high_risk_denial_names_its_reason(tmp_path, command, reason):
    assert match_high_reason(command) == reason
    message = _pretool(command, tmp_path)
    assert f"Rule: {reason}\n" in message
    assert "policy match" not in message
