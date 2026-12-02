"""sable-n3w8: scripts/check-version-sync.py reports every mismatch.

The old release gate checked two manifests and stopped at the first
mismatch, so a missed bump surfaced one file at a time on the release PR.
Runs the script against a planted copy of the repo layout.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check-version-sync.py"


def _tree(root: Path, version: str = "1.2.3") -> None:
    (root / "scripts").mkdir()
    shutil.copy(SCRIPT, root / "scripts" / SCRIPT.name)
    (root / "node").mkdir()
    (root / "node" / "package.json").write_text(json.dumps({"version": version}))
    (root / "python").mkdir()
    (root / "python" / "pyproject.toml").write_text(f'[project]\nversion = "{version}"\n')
    for res in (root / "node" / "resources", root / "python" / "rafter_cli" / "resources"):
        (res / "skills" / "x").mkdir(parents=True)
        (res / "rafter-security-skill.md").write_text(f"---\nname: rafter\nversion: {version}\n---\n")
        (res / "skills" / "x" / "SKILL.md").write_text("---\nversion: 0.1.0\n---\nbody\n")
    (root / "python" / "rafter_cli" / "resources" / "__init__.py").write_text("")


def _run(root: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(root / "scripts" / SCRIPT.name)], capture_output=True, text=True)


def test_in_sync_passes(tmp_path):
    _tree(tmp_path)
    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout


def test_every_mismatch_is_reported(tmp_path):
    _tree(tmp_path)
    (tmp_path / "python" / "pyproject.toml").write_text('[project]\nversion = "1.2.4"\n')
    for res in ("node/resources", "python/rafter_cli/resources"):
        (tmp_path / res / "rafter-security-skill.md").write_text("---\nversion: 1.2.2\n---\n")
    (tmp_path / "python/rafter_cli/resources/skills/x/SKILL.md").write_text("---\nversion: 0.1.0\n---\nedited\n")
    (tmp_path / "node/resources/only-node.md").write_text("x")
    r = _run(tmp_path)
    assert r.returncode == 1
    fails = [l for l in r.stdout.splitlines() if l.startswith("FAIL: ")]
    assert len(fails) == 5, r.stdout
    for needle in ("pyproject.toml version=1.2.4", "node/resources/rafter-security-skill.md version=1.2.2",
                   "python/rafter_cli/resources/rafter-security-skill.md version=1.2.2",
                   "skills/x/SKILL.md differs", "only-node.md has no copy"):
        assert any(needle in f for f in fails), (needle, r.stdout)
