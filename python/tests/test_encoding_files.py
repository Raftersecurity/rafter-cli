"""Files and git output in a locale that is not UTF-8, as on Windows.

On Linux an ISO-8859-1 locale stands in for cp1252: text read without an
encoding comes out wrong in the same way, and a file name is read as the
characters its bytes stand for, so a UTF-8 rule names it as it would on Windows.
"""
import json
import os
import shutil
import subprocess
import sys

import pytest

KEY = "AKIA" + "Z7Q2M4X9" + "K3L8WPRT"
_PROBE = "import locale, sys; print(locale.getpreferredencoding(False).lower())"


@pytest.fixture(scope="module")
def locale_env(tmp_path_factory) -> dict:
    """Environment variables that give Python a system encoding other than UTF-8."""
    base = {"PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
    if sys.platform == "win32":
        return base  # the system's own encoding, cp1252

    def works(env: dict) -> bool:
        r = subprocess.run([sys.executable, "-c", _PROBE], capture_output=True, env={**os.environ, **env})
        return r.stdout.strip().replace(b"_", b"-") in (b"iso-8859-1", b"iso8859-1")

    for name in ("en_US.ISO-8859-1", "en_US.ISO8859-1", "en_US.iso88591"):
        env = {**base, "LC_ALL": name}
        if works(env):
            return env
    if shutil.which("localedef"):
        root = tmp_path_factory.mktemp("locales")
        subprocess.run(
            ["localedef", "-i", "en_US", "-f", "ISO-8859-1", str(root / "en_US.ISO-8859-1")], capture_output=True
        )
        env = {**base, "LC_ALL": "en_US.ISO-8859-1", "LOCPATH": str(root)}
        if works(env):
            return env
    pytest.skip("no ISO-8859-1 locale here")


@pytest.fixture
def home(tmp_path):
    path = tmp_path / "home"
    path.mkdir()
    return path


@pytest.fixture
def rafter(locale_env, home):
    def run(*args, cwd=None, input=None):
        env = {
            **os.environ, **locale_env,
            "HOME": str(home), "USERPROFILE": str(home), "RAFTER_DISABLE_AUTO_UPDATE": "1",
        }
        env.pop("PYTHONIOENCODING", None)
        return subprocess.run([sys.executable, "-m", "rafter_cli", *args], input=input, capture_output=True, cwd=cwd, env=env)

    return run


def _disk_name(name: str) -> str:
    """The name to create on disk so that the CLI, in this locale, reads ``name``."""
    if sys.platform == "win32":
        return name
    return os.fsdecode(name.encode("iso-8859-1"))


def _findings(result) -> dict:
    """{file name: [pattern names]} from `secrets --json`."""
    data = json.loads(result.stdout.decode("utf-8"))
    rows = data["results"] if isinstance(data, dict) else data
    return {os.path.basename(r["file"]): sorted(m["pattern"]["name"] for m in r["matches"]) for r in rows}


def _scan(rafter, path, *args):
    r = rafter("secrets", str(path), "--engine", "patterns", "--json", *args, cwd=path)
    assert r.returncode in (0, 1), r.stderr
    return r


POLICY = """\
# règles du projet
scan:
  exclude_paths:
    - données/
  custom_patterns:
    - name: Clé interne
      regex: 'cl[é]-[0-9]{8}'
      severity: high
"""


def _git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.hooksPath=/dev/null", *args],
        cwd=cwd, check=True, capture_output=True,
    )


@pytest.mark.parametrize("mark", ["utf-8", "utf-8-sig"], ids=["no mark", "byte order mark"])
def test_a_policy_with_other_letters_is_read(rafter, tmp_path, mark):
    repo = tmp_path / "repo"
    (repo / _disk_name("données")).mkdir(parents=True)
    _git(repo, "init", "-q")
    (repo / ".rafter.yml").write_bytes(POLICY.encode(mark))
    (repo / _disk_name("données") / "a.py").write_bytes(f"k = '{KEY}'\n".encode())
    (repo / "b.py").write_bytes("k = 'clé-12345678'\n".encode())
    r = _scan(rafter, repo)
    assert _findings(r) == {"b.py": ["Clé interne"]}, r.stdout + r.stderr


def test_one_byte_that_is_not_utf8_does_not_drop_the_policy(rafter, tmp_path):
    (tmp_path / ".rafter.yml").write_bytes(b"# r\xe8gles\nscan:\n  exclude_paths:\n    - skip/\n")
    (tmp_path / "skip").mkdir()
    (tmp_path / "skip" / "a.py").write_bytes(f"k = '{KEY}'\n".encode())
    r = _scan(rafter, tmp_path)
    assert _findings(r) == {}, r.stdout + r.stderr
    assert b"is not valid UTF-8" in r.stderr, r.stderr


def test_an_ignore_file_with_a_mark_and_other_letters_is_read(rafter, tmp_path):
    (tmp_path / _disk_name("résumé.py")).write_bytes(f"k = '{KEY}'\n".encode())
    (tmp_path / "plain.py").write_bytes(f"k = '{KEY}'\n".encode())
    (tmp_path / ".rafterignore").write_bytes("résumé.py\nplain.py\n".encode("utf-8-sig"))
    assert _findings(_scan(rafter, tmp_path)) == {}


def test_a_scanned_file_that_is_not_utf8_is_still_scanned(rafter, tmp_path):
    (tmp_path / "a.py").write_bytes(b"# \xff\xfe\x81\n" + f"k = '{KEY}'\n".encode())
    assert list(_findings(_scan(rafter, tmp_path))) == ["a.py"]


def test_custom_pattern_files_hold_other_letters(rafter, home, tmp_path):
    patterns = home / ".rafter" / "patterns"
    patterns.mkdir(parents=True)
    (patterns / "maison.txt").write_bytes("# clés\ncl[é]-[0-9]{8}\n".encode("utf-8-sig"))
    (patterns / "bureau.json").write_bytes(
        json.dumps([{"name": "Schlüssel", "pattern": "schl[ü]-[0-9]{8}"}], ensure_ascii=False).encode("utf-8-sig")
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_bytes("a = 'clé-12345678'\nb = 'schlü-12345678'\n".encode())
    assert _findings(_scan(rafter, repo)) == {"a.py": ["Custom (maison)", "Schlüssel"]}


def test_a_staged_file_with_other_letters_in_its_name_and_text(rafter, tmp_path):
    repo = tmp_path / "dépôt"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / ".rafter.yml").write_bytes(POLICY.encode())
    (repo / "café.py").write_bytes("# ✓ 日本語\nk = 'clé-12345678'\n".encode())
    _git(repo, "add", "-A")
    r = rafter("secrets", "--staged", "--engine", "patterns", "--json", cwd=repo)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "Clé interne" in json.dumps(json.loads(r.stdout.decode("utf-8")), ensure_ascii=False), r.stdout


def test_a_baseline_with_other_letters_is_read(rafter, home, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / _disk_name("é.py")).write_bytes(f"k = '{KEY}'\n".encode())
    found = json.loads(_scan(rafter, repo).stdout)
    rows = found["results"] if isinstance(found, dict) else found
    entries = [
        {"file": r["file"], "line": m["line"], "pattern": m["pattern"]["name"], "note": "clé de démonstration"}
        for r in rows for m in r["matches"]
    ]
    assert entries
    (home / ".rafter").mkdir(exist_ok=True)
    (home / ".rafter" / "baseline.json").write_bytes(
        json.dumps({"version": 1, "entries": entries}, ensure_ascii=False).encode()
    )
    assert _findings(_scan(rafter, repo, "--baseline")) == {}


def test_agent_init_keeps_what_the_users_files_hold(rafter, home):
    text = "préférences — 日本語 ✓"
    configs = {
        ".claude/settings.json": {"env": {"NOTE": text}},
        ".gemini/settings.json": {"note": text},
        ".continue/config.json": {"note": text},
    }
    for name, data in configs.items():
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_bytes(json.dumps(data, ensure_ascii=False).encode("utf-8-sig"))
    mine = f"# Mes règles\r\n{text}\r\n".encode("utf-8-sig")
    # A byte that is not UTF-8 comes back as it was.
    old = b"# r\xe8gles\n"
    (home / ".claude" / "CLAUDE.md").write_bytes(mine)
    (home / ".gemini" / "GEMINI.md").write_bytes(old)
    (home / ".aider.conf.yml").write_bytes(f"# {text}\nmodel: modèle\n".encode("utf-8-sig"))

    r = rafter(
        "agent", "init", "--with-claude-code", "--with-gemini", "--with-continue", "--with-aider", cwd=home,
    )
    assert r.returncode == 0, r.stdout + r.stderr

    for name, data in configs.items():
        after = json.loads((home / name).read_bytes().decode("utf-8-sig"))
        assert {k: after[k] for k in data} == data, name
    claude = (home / ".claude" / "CLAUDE.md").read_bytes()
    assert claude.startswith(mine) and b"rafter:start" in claude, claude[:200]
    gemini = (home / ".gemini" / "GEMINI.md").read_bytes()
    assert gemini.startswith(old) and b"rafter:start" in gemini, gemini[:200]
    aider = (home / ".aider.conf.yml").read_bytes().decode("utf-8")
    assert "RAFTER.md" in aider and "model:" in aider
    import yaml

    assert yaml.safe_load(aider)["model"] == "modèle"


def test_config_with_a_mark_and_other_letters_is_read(rafter, home):
    (home / ".rafter").mkdir()
    (home / ".rafter" / "config.json").write_bytes(
        json.dumps({"version": "1.0.0", "agent": {"riskLevel": "aggressive", "note": "réglé"}}, ensure_ascii=False)
        .encode("utf-8-sig")
    )
    r = rafter("agent", "config", "get", "agent.riskLevel")
    assert r.returncode == 0 and b"aggressive" in r.stdout, r.stdout + r.stderr


SCAN = {
    "repository_name": "données/é.py",
    "results": [{"file": "données/é.py", "matches": [{"line": 1, "pattern": {"name": "Clé", "severity": "high"}}]}],
}


@pytest.mark.parametrize(
    "args",
    [
        ("report",),
        ("notify", "--dry-run", "--webhook", "https://example.invalid/hook"),
        ("issues", "create", "from-text", "--dry-run", "--repo", "o/r"),
    ],
    ids=["report", "notify", "issues"],
)
def test_piped_input_is_utf8_with_or_without_a_mark(rafter, tmp_path, args):
    page = tmp_path / "report.html"
    args = (*args, "-o", str(page)) if args == ("report",) else args
    r = rafter(*args, input=json.dumps(SCAN, ensure_ascii=False).encode("utf-8-sig"))
    assert r.returncode == 0, r.stderr
    # `report` writes its page to the file, the others JSON with its letters escaped.
    out = page.read_text(encoding="utf-8") if page.exists() else json.dumps(json.loads(r.stdout), ensure_ascii=False)
    assert "données/é.py" in out, out
