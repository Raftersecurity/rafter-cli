"""sable-9zw1: a 400 KB command took a minute or more in the pretool hook.

The curl/wget rules backtracked once per ``curl`` (also when an older install
saved them in ~/.rafter/config.json), and the interceptor re-sanitized the
command for every policy pattern. Fails if any of the three comes back.
"""
import json
import os
import subprocess
import sys
import time


def test_long_command_with_legacy_saved_config_is_fast(tmp_path):
    (tmp_path / ".rafter").mkdir()
    (tmp_path / ".rafter" / "config.json").write_text(json.dumps({
        "version": "1.0.0",
        "agent": {"commandPolicy": {"mode": "approve-dangerous", "blockedPatterns": [], "requireApproval": [
            "rm -rf", r"curl.*\|\s*(bash|sh|zsh|dash)\b", r"wget.*\|\s*(bash|sh|zsh|dash)\b"]}},
    }))
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "cat x " + "curl -x " * 50_000}})
    env = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
    env["HOME"] = str(tmp_path)
    t0 = time.monotonic()
    r = subprocess.run([sys.executable, "-m", "rafter_cli", "hook", "pretool"], input=payload,
                       capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0, r.stderr
    # ~5-10 s today: the tokenizer runs 17 times per evaluation. Main took over
    # a minute, so this bound still catches the quadratic regression.
    assert time.monotonic() - t0 < 30.0
