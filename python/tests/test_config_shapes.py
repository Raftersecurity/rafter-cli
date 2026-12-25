"""Every config `agent init` adds to, in every shape a user might have it.

One run takes all nine files in the same shape.
"""
import os
import subprocess
import sys

import pytest

JSON_FILES = [
    ".claude/settings.json", ".codex/hooks.json", ".gemini/settings.json", ".cursor/mcp.json",
    ".codeium/windsurf/mcp_config.json", ".continue/config.json", ".config/opencode/opencode.json",
]
YAML_FILES = [".hermes/config.yaml", ".aider.conf.yml"]
FILES = JSON_FILES + YAML_FILES
FLAGS = [
    f"--with-{p}"
    for p in ("claude-code", "codex", "gemini", "cursor", "windsurf", "continue", "opencode", "hermes", "aider")
]
COMPONENTS = [
    "claude-code.hooks", "codex.hooks", "gemini.mcp", "cursor.mcp", "windsurf.mcp", "continue.mcp",
    "opencode.mcp", "hermes.mcp", "aider.read",
]
MARK = b"\xef\xbb\xbf"
LETTERS = "日本語 é ✓".encode()

# shape -> (JSON, YAML); None where the format has no such shape.
KEPT = {
    "plain": (b'{"theme": "dark"}\n', b"theme: dark\n"),
    "comments": (None, b"# keep-me\ntheme: dark  # inline-keep\n"),
    "anchors": (None, b"base: &b\n  a: 1\nother: *b\ntheme: dark\n"),
    "byte order mark": (MARK + b'{"theme": "dark"}\n', MARK + b"theme: dark\n"),
    "empty": (b"", b""),
    "other letters": (b'{"theme": "' + LETTERS + b'"}\n', b'theme: "' + LETTERS + b'"\n'),
    "CRLF": (b'{\r\n  "theme": "dark"\r\n}\r\n', b"theme: dark\r\nread:\r\n  - a.md\r\n"),
    "link": (b'{"theme": "dark"}\n', b"theme: dark\n"),
}
LEFT = {
    "comments": (b'{\n  // keep-me\n  "theme": "dark"\n}\n', None),
    "trailing comma": (b'{"theme": "dark",}\n', None),
    "does not parse": (None, b"theme: [unclosed\n"),
    "list": (b"[1, 2]\n", b"- a\n- b\n"),
    "string": (b'"x"\n', b"just text\n"),
    "not UTF-8": (b'{"theme": "d\xe9cor"}\n', b"theme: d\xe9cor\n"),
    "wrong types": (b'{"mcpServers": "x", "hooks": [1], "mcp": 3}\n', b"mcp_servers: x\nread: 3\n"),
    "null": (b'{"hooks": null, "mcpServers": null, "mcp": null}\n', None),
    "entries": (b'{"hooks": {"PreToolUse": {}}, "mcpServers": 1, "mcp": []}\n', None),
    "flow": (None, b"# c\nmcp_servers: {}\nread: [a.md]\n"),
    "read-only": (b'{"theme": "dark"}\n', b"theme: dark\n"),
}


def _lay(home, shape, json_text, yaml_text) -> dict:
    written = {}
    for name in FILES:
        content = yaml_text if name in YAML_FILES else json_text
        if content is None:
            continue
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        real = path
        if shape == "link":
            real = home / "mine" / name.replace("/", "_")
            real.parent.mkdir(exist_ok=True)
            path.symlink_to(real)
        real.write_bytes(content)
        if shape == "read-only":
            real.chmod(0o444)
        written[name] = content
    return written


def _agent(home, *args):
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "RAFTER_DISABLE_AUTO_UPDATE": "1"}
    return subprocess.run([sys.executable, "-m", "rafter_cli", "agent", *args], capture_output=True, cwd=home, env=env)


def _lost(before: bytes, after: bytes) -> list:
    lines = [l for l in (b"keep-me", b"inline-keep", LETTERS, b"&b", b"theme", b"a.md") if l in before and l not in after]
    if before.startswith(MARK) and not after.startswith(MARK):
        lines.append("byte order mark")
    if b"\r\n" in before and after.count(b"\r\n") != after.count(b"\n"):
        lines.append("CRLF")
    return lines


@pytest.mark.parametrize("shape", KEPT)
def test_what_can_be_added_to_keeps_what_it_held(tmp_path, shape):
    if shape == "link" and sys.platform == "win32":
        pytest.skip("symlinks")
    written = _lay(tmp_path, shape, *KEPT[shape])
    r = _agent(tmp_path, "init", *FLAGS)
    assert r.returncode == 0, r.stdout + r.stderr
    for name, before in written.items():
        after = (tmp_path / name).read_bytes()
        assert _lost(before, after) == [] and b"rafter" in after.lower(), (name, after)
        assert shape != "link" or (tmp_path / name).is_symlink(), name
    for verb in ("disable", "enable"):
        r = _agent(tmp_path, verb, *COMPONENTS, *(["--force"] if verb == "enable" else []))
        assert r.returncode == 0, r.stdout + r.stderr
        for name, before in written.items():
            assert _lost(before, (tmp_path / name).read_bytes()) == [], (verb, name)


@pytest.mark.parametrize("shape", LEFT)
def test_what_cannot_be_added_to_is_left_and_reported(tmp_path, shape):
    if shape == "read-only" and (sys.platform == "win32" or os.geteuid() == 0):
        pytest.skip("POSIX modes, not as root")
    written = _lay(tmp_path, shape, *LEFT[shape])
    r = _agent(tmp_path, "init", *FLAGS)
    out = (r.stdout + r.stderr).decode("utf-8", "replace")
    for name, before in written.items():
        assert (tmp_path / name).read_bytes() == before, (name, out)
        assert name.split("/")[-1] in out, name
    assert r.returncode == 1 and "Not installed" in out, out
    assert "initialized!" not in out and "Traceback" not in out and "TypeError" not in out, out
