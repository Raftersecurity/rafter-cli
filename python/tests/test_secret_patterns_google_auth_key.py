"""Google auth keys (sable-f109).

AI Studio has issued only `AQ.` keys since 2026-05-28, and the pattern engine
knew only `AIza`: an auth key in a chat message or a trace scanned clean.
Fixtures are shared with the node twin
(node/tests/secret-patterns-google-auth-key.test.ts) and assembled at runtime so
the repo holds no key-shaped literal.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from rafter_cli.scanners.regex_scanner import RegexScanner

FIXTURES = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "battery" / "sable-f109-google-auth-key-fixtures.json").read_text()
)


def _build(row: dict) -> str:
    return row["prefix"] + row["fill"] * row["len"] + row["suffix"]


def _names(matches) -> set[str]:
    out = set()
    for m in matches or []:
        p = getattr(m, "pattern", None)
        out.add(p.name if p is not None else getattr(m, "name", "?"))
    return out


@pytest.mark.parametrize("row", FIXTURES, ids=[r["label"] for r in FIXTURES])
def test_shared_google_auth_key_fixtures(row):
    found = _names(RegexScanner().scan_text(_build(row)))
    if row["expect"] is None:
        assert found == set(), f"{row['label']}: expected no match, got {found}"
    else:
        assert row["expect"] in found, f"{row['label']}: expected {row['expect']}, got {found}"


def test_reports_the_whole_key_as_the_match():
    key = "AQ.Ab8RN6" + "aZ9_" * 11
    matches = RegexScanner().scan_text(f"cred={key} ok")
    assert key in [m.match for m in matches]
