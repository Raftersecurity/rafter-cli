#!/usr/bin/env python3
"""Check that every version and bundled resource that must agree does, and
report every disagreement, not just the first.

    python3 scripts/check-version-sync.py      # exit 1 on any mismatch

Rules:
  1. node/package.json and python/pyproject.toml carry the same version.
  2. Both copies of rafter-security-skill.md carry that version: it is the
     version ClawHub publishes the skill under (rf-zgwj).
  3. node/resources/ and python/rafter_cli/resources/ hold byte-identical
     files, Python package files aside. Each runtime installs its own copy, so
     a skill edited in one tree ships different text from the two packages.

The skills under resources/skills/ carry their own version, which moves with
their content rather than the package; rule 3 keeps the two copies of each
in step.

Runs on every PR (test-comprehensive.yml) as well as in the release gate
(validate-release.yml), so drift shows up on the PR that causes it rather
than on the release PR (sable-n3w8). Standard library only.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NODE_RES = ROOT / "node" / "resources"
PY_RES = ROOT / "python" / "rafter_cli" / "resources"
PY_ONLY = re.compile(r"(^|/)(__init__\.py|__pycache__(/.*)?)$")


def frontmatter_version(path: Path) -> str | None:
    m = re.search(r"^version:\s*(\S+)\s*$", path.read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else None


def tree(root: Path) -> set[str]:
    return {
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and not PY_ONLY.search(p.relative_to(root).as_posix())
    }


def check() -> list[str]:
    problems: list[str] = []

    node_version = json.loads((ROOT / "node" / "package.json").read_text())["version"]
    m = re.search(r'^version = "([^"]+)"', (ROOT / "python" / "pyproject.toml").read_text(), re.M)
    py_version = m.group(1) if m else None
    if py_version != node_version:
        problems.append(f"python/pyproject.toml version={py_version} but node/package.json version={node_version}")

    for res in (NODE_RES, PY_RES):
        skill = res / "rafter-security-skill.md"
        v = frontmatter_version(skill)
        if v != node_version:
            problems.append(f"{skill.relative_to(ROOT)} version={v} but package version={node_version}")

    node_files, py_files = tree(NODE_RES), tree(PY_RES)
    for rel in sorted(node_files - py_files):
        problems.append(f"node/resources/{rel} has no copy under python/rafter_cli/resources/")
    for rel in sorted(py_files - node_files):
        problems.append(f"python/rafter_cli/resources/{rel} has no copy under node/resources/")
    for rel in sorted(node_files & py_files):
        if (NODE_RES / rel).read_bytes() != (PY_RES / rel).read_bytes():
            problems.append(f"resources/{rel} differs between node/ and python/rafter_cli/")

    return problems


def main() -> int:
    problems = check()
    for p in problems:
        print(f"FAIL: {p}")
    if problems:
        print(f"{len(problems)} mismatch(es). Fix each one above; see scripts/check-version-sync.py for the rules.")
        return 1
    print("OK: versions and bundled resources agree across node/ and python/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
