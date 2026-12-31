"""Is a file that hides findings committed? Twin of node/src/core/rule-files.ts."""
from __future__ import annotations

import os
import subprocess


def rule_file_state(file: str) -> str | None:
    """How a file that hides findings differs from the last commit, or None when it
    does not. An exclusion that is not committed leaves no trace for a reviewer.
    None too outside a git repository, where nothing is committed."""
    try:
        r = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "status", "--porcelain", "--ignored", "--", os.path.basename(file)],
            cwd=os.path.dirname(file) or ".", capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        )
    except OSError:
        return None
    if r.returncode != 0 or not r.stdout.strip():
        return None
    if r.stdout.startswith(("??", "!!")):
        return "not committed"
    if r.stdout.startswith("A "):
        return "new in this commit"
    return "changed in this commit" if r.stdout[1] == " " else "changed since the last commit"
