"""Another tool's config file is added to or left alone, never replaced."""
import json
import os
import subprocess
import sys

import pytest
import yaml

from rafter_cli.core.suppression_writer import write_suppression

# file -> (component id, `agent init` flag)
JSON_FILES = {
    ".claude/settings.json": ("claude-code.hooks", "claude-code"),
    ".codex/hooks.json": ("codex.hooks", "codex"),
    ".gemini/settings.json": ("gemini.mcp", "gemini"),
    ".cursor/mcp.json": ("cursor.mcp", "cursor"),
    ".cursor/hooks.json": ("cursor.hooks", "cursor"),
    ".codeium/windsurf/mcp_config.json": ("windsurf.mcp", "windsurf"),
    ".continue/config.json": ("continue.mcp", "continue"),
    ".config/opencode/opencode.json": ("opencode.mcp", "opencode"),
    "project/.mcp.json": ("claude-code.mcp", "claude-code"),
}
YAML_FILES = {".hermes/config.yaml": ("hermes.mcp", "hermes"), ".aider.conf.yml": ("aider.read", "aider")}
FILES = {**JSON_FILES, **YAML_FILES}


def _run(home, *args):
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "RAFTER_DISABLE_AUTO_UPDATE": "1"}
    return subprocess.run(
        [sys.executable, "-m", "rafter_cli", "agent", *args], capture_output=True, cwd=home / "project", env=env
    )


def _lay(tmp_path, content) -> dict:
    (tmp_path / "project").mkdir()
    written = {}
    for name in FILES:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        written[name] = content(name)
        path.write_bytes(written[name])
    return written


def _init(home):
    # A project install is what writes .mcp.json.
    flags = [f"--with-{flag}" for flag in sorted({flag for _, flag in FILES.values()})]
    user = _run(home, "init", *flags)
    project = _run(home, "init", "--local", "--with-claude-code")
    assert (user.returncode, project.returncode) == (0, 0), user.stderr + project.stderr
    return user.stdout + user.stderr + project.stdout + project.stderr


def test_a_byte_order_mark_loses_no_setting(tmp_path):
    def marked(name):
        data = {"mine": "KEEPME"}
        return (yaml.safe_dump(data) if name in YAML_FILES else json.dumps(data)).encode("utf-8-sig")

    _lay(tmp_path, marked)
    _init(tmp_path)
    for name in FILES:
        after = (tmp_path / name).read_bytes().decode("utf-8-sig")
        assert yaml.safe_load(after)["mine"] == "KEEPME", name
        assert "rafter" in after.lower(), name


BROKEN = {"json": b'{\n  // mine\n  "mine": "KEEPME",\n}\n', "yaml": b"mine: KEEPME\n  bad: [\n"}
NOT_A_MAPPING = {"json": b'["KEEPME"]', "yaml": b"- KEEPME\n"}


@pytest.mark.parametrize("bad", [BROKEN, NOT_A_MAPPING], ids=["does not parse", "not a mapping"])
def test_init_leaves_what_it_cannot_read(tmp_path, bad):
    written = _lay(tmp_path, lambda name: bad["yaml" if name in YAML_FILES else "json"])
    output = _init(tmp_path).decode("utf-8", "replace")
    for name, content in written.items():
        after = (tmp_path / name).read_bytes()
        # Aider only reads a list: an entry appended to YAML that does not parse loses nothing.
        if name == ".aider.conf.yml" and bad is BROKEN:
            assert after.startswith(content), name
        else:
            assert after == content, name
    assert "unchanged" in output


@pytest.mark.parametrize("verb", ["enable", "disable"])
def test_a_component_leaves_what_it_cannot_read(tmp_path, verb):
    # Aider is covered above: it has its own way with YAML that does not parse.
    written = _lay(tmp_path, lambda name: BROKEN["yaml" if name in YAML_FILES else "json"])
    for name, (component, _) in FILES.items():
        if component == "aider.read":
            continue
        r = _run(tmp_path, verb, component)
        assert (tmp_path / name).read_bytes() == written[name], (component, r.stdout)
        # A project's .mcp.json is found from the working directory.
        assert r.returncode == 1 and b"unchanged" in r.stderr, (component, r.stdout + r.stderr)


@pytest.mark.parametrize(
    "content, why",
    [(b"# r\xe8gles\nscan: {}\n", "not UTF-8"), (b"scan: [\n", "not valid YAML"), (b"- a\n", "not a mapping")],
)
def test_suppress_leaves_a_policy_it_cannot_read(tmp_path, content, why):
    policy = tmp_path / ".rafter.yml"
    policy.write_bytes(content)
    with pytest.raises(ValueError) as e:
        write_suppression(["a.py"], cwd=tmp_path)
    assert why in str(e.value) and "\n" not in str(e.value)
    assert policy.read_bytes() == content
