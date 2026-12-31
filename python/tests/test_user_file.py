"""The one writer for files that are not rafter's alone: a copy first, then a rename."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from rafter_cli.core.suppression_writer import write_suppression
from rafter_cli.utils import user_file
from rafter_cli.utils.config_file import is_rafter_hook, load_config
from rafter_cli.utils.user_file import LeftAlone, remove_user_file, write_user_file
from rafter_cli.utils.yaml_edit import edit_yaml

posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes and links")


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    path = tmp_path / "home"
    path.mkdir()
    monkeypatch.setenv("HOME", str(path))
    monkeypatch.setenv("USERPROFILE", str(path))
    monkeypatch.chdir(tmp_path)
    user_file.set_quiet(False)
    return path


def copies(path) -> list:
    directory = user_file.copies_dir(os.path.realpath(path))
    return sorted(p for p in directory.iterdir() if p.name != "original-path") if directory.is_dir() else []


def test_the_old_content_is_copied_before_a_change(tmp_path, capsys):
    f = tmp_path / "settings.json"
    f.write_bytes(b"old\r\n")
    assert write_user_file(f, "new")
    [copy] = copies(f)
    assert copy.read_bytes() == b"old\r\n" and f.read_bytes() == b"new"
    assert (copy.parent / "original-path").read_text(encoding="utf-8").strip() == os.path.realpath(f)
    out = capsys.readouterr()
    assert str(copy) in out.err and out.out == ""


@posix
def test_copies_are_private(tmp_path):
    f = tmp_path / "f"
    f.write_text("a", encoding="utf-8")
    write_user_file(f, "b")
    [copy] = copies(f)
    assert [p.stat().st_mode & 0o777 for p in (user_file.backups_root(), copy.parent, copy)] == [0o700, 0o700, 0o600]


def test_nothing_is_copied_when_nothing_changes_and_quiet_says_nothing(tmp_path, capsys):
    f = tmp_path / "f"
    f.write_bytes(b"same")
    assert not write_user_file(f, "same") and copies(f) == []
    user_file.set_quiet(True)
    write_user_file(f, "other")
    assert capsys.readouterr().err == ""


def test_the_last_ten_copies_are_kept_and_nothing_else_is_deleted(tmp_path):
    f = tmp_path / "f"
    f.write_text("0", encoding="utf-8")
    write_user_file(f, "1")
    directory = copies(f)[0].parent
    (directory / "notes.txt").write_text("mine", encoding="utf-8")
    for n in range(2, 15):
        write_user_file(f, str(n))
    kept = [p.read_text(encoding="utf-8") for p in copies(f) if p.name != "notes.txt"]
    assert kept == [str(n) for n in range(4, 14)]
    assert (directory / "notes.txt").exists()


def test_no_copy_means_no_change(tmp_path, home):
    (home / ".rafter").mkdir()
    (home / ".rafter" / "backups").write_text("in the way", encoding="utf-8")
    f = tmp_path / "f"
    f.write_text("old", encoding="utf-8")
    for change in (lambda: write_user_file(f, "new"), lambda: remove_user_file(f)):
        with pytest.raises(LeftAlone, match="no copy"):
            change()
        assert f.read_text(encoding="utf-8") == "old"


def test_a_write_that_fails_leaves_the_old_file(tmp_path, monkeypatch):
    f = tmp_path / "f"
    f.write_text("old", encoding="utf-8")

    def full(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(LeftAlone, match="No space left"):
        write_user_file(f, "new")
    assert f.read_text(encoding="utf-8") == "old" and [p.name for p in tmp_path.glob("*.tmp")] == []


@posix
def test_a_read_only_file_is_left(tmp_path):
    f = tmp_path / "f"
    f.write_text("old", encoding="utf-8")
    f.chmod(0o444)
    with pytest.raises(LeftAlone, match="read-only"):
        write_user_file(f, "new")
    assert f.read_text(encoding="utf-8") == "old"


@posix
def test_a_link_stays_and_its_target_keeps_its_mode(tmp_path, home):
    target = home / "dotfiles" / "settings.json"
    target.parent.mkdir()
    target.write_text("old", encoding="utf-8")
    target.chmod(0o640)
    link = home / "settings.json"
    link.symlink_to(target)
    write_user_file(link, "new")
    assert link.is_symlink() and target.read_text(encoding="utf-8") == "new" and target.stat().st_mode & 0o777 == 0o640


@posix
def test_a_link_out_of_a_project_is_left(tmp_path, home):
    outside = home / ".bashrc"
    outside.write_text("old", encoding="utf-8")
    project = tmp_path / "project"
    (project / ".git").mkdir(parents=True)
    (project / "AGENTS.md").symlink_to(outside)
    with pytest.raises(LeftAlone, match="outside"):
        write_user_file(project / "AGENTS.md", "new")
    assert outside.read_text(encoding="utf-8") == "old"


HAND_WRITTEN = "# mine\nmodel: x  # why\nmcp_servers:\n  other:\n    command: o\n# end\n"


@pytest.mark.parametrize(
    "text, after",
    [
        (HAND_WRITTEN, {"model": "x", "mcp_servers": {"other": {"command": "o"}, "rafter": {"command": "rafter"}}}),
        ("# c\nread:\n  - a.md  # a\nmodel: x\n", {"read": ["a.md", "RAFTER.md"], "model": "x"}),
        ("# c\nread:\n  - a.md\n  - RAFTER.md\nmodel: x\n", {"read": ["a.md"], "model": "x"}),
        ("# c\nmodel: x\r\n", {"model": "x", "read": ["RAFTER.md"]}),
        ("# c\nignore:\n- paths:\n  - a\n", {"ignore": [{"paths": ["a"]}, {"paths": ["b"]}]}),
    ],
)
def test_yaml_is_edited_without_losing_a_comment(text, after):
    result = edit_yaml(text, after)
    assert result is not None and yaml.safe_load(result) == after, result
    assert [l for l in text.splitlines() if "#" in l] == [l for l in result.splitlines() if "#" in l]


def test_yaml_that_cannot_be_edited_keeps_its_comments_by_staying():
    assert edit_yaml("# c\nread: [a.md]\n", {"read": ["a.md", "b"]}) is None
    assert edit_yaml("read: [a.md]\n", {"read": ["a.md", "b"]}) is None
    written = edit_yaml("read: [a.md]\n", {"read": ["a.md", "b"]}, may_dump=True)
    assert yaml.safe_load(written) == {"read": ["a.md", "b"]}


def test_suppress_keeps_comments_and_a_copy(tmp_path):
    policy = tmp_path / ".rafter.yml"
    policy.write_text("# why we ignore\nignore:\n  - paths: [a]  # fixtures\nscan: {}\n", encoding="utf-8")
    old = policy.read_bytes()
    write_suppression(["b"], cwd=tmp_path)
    text = policy.read_text(encoding="utf-8")
    assert "# why we ignore" in text and "# fixtures" in text
    assert [r["paths"] for r in yaml.safe_load(text)["ignore"]] == [["a"], ["b"]]
    assert copies(policy)[0].read_bytes() == old


@pytest.mark.parametrize(
    "name, content, flag",
    [
        (".claude/settings.json", '{"hooks": []}', "claude-code"),
        (".claude/settings.json", '{"hooks": {"PreToolUse": "x"}}', "claude-code"),
        (".cursor/mcp.json", '{"mcpServers": ["x"]}', "cursor"),
        (".gemini/settings.json", '{"mcpServers": "x"}', "gemini"),
        (".claude/CLAUDE.md", "mine\n<!-- rafter:start -->\nmore of mine\n", "claude-code"),
    ],
)
def test_an_unknown_shape_is_left(home, name, content, flag):
    f = home / name
    f.parent.mkdir(parents=True)
    f.write_text(content, encoding="utf-8")
    r = _init(home, f"--with-{flag}")
    assert f.read_text(encoding="utf-8") == content, r.stderr
    assert b"unchanged" in r.stdout + r.stderr


def _init(home, *args):
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "RAFTER_DISABLE_AUTO_UPDATE": "1"}
    return subprocess.run([sys.executable, "-m", "rafter_cli", "agent", "init", *args], capture_output=True, env=env, cwd=home)


def test_init_copies_what_it_changes_once(home):
    f = home / ".claude" / "settings.json"
    f.parent.mkdir(parents=True)
    f.write_text('{"mine": 1}', encoding="utf-8")
    first = _init(home, "--with-claude-code")
    [copy] = copies(f)
    assert copy.read_text(encoding="utf-8") == '{"mine": 1}' and str(copy).encode() in first.stderr
    _init(home, "--with-claude-code", "--quiet")
    assert len(copies(f)) == 1


@pytest.mark.parametrize(
    "name, content, args",
    [
        (".rafter/config.json", b"{ mine", ("config", "set", "agent.riskLevel", "minimal")),
        (".rafter/baseline.json", b"{ mine", ("baseline", "add", "--file", "a.py", "--pattern", "x")),
        (".claude/settings.json", b'{"mine": "r\xe8gle"}', ("init", "--with-claude-code")),
        (".aider.conf.yml", b"# r\xe8gle\nmodel: x\n", ("init", "--with-aider")),
    ],
)
def test_what_does_not_parse_is_not_written_over(home, name, content, args):
    f = home / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(content)
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "RAFTER_DISABLE_AUTO_UPDATE": "1"}
    r = subprocess.run([sys.executable, "-m", "rafter_cli", "agent", *args], capture_output=True, env=env, cwd=home)
    assert f.read_bytes() == content, r.stdout + r.stderr
    assert b"unchanged" in r.stdout + r.stderr and b"Traceback" not in r.stderr, r.stderr


def test_yaml_with_two_equal_keys_is_left(tmp_path):
    f = tmp_path / "c.yaml"
    f.write_text("a: 1\na: 2\n", encoding="utf-8")
    with pytest.raises(LeftAlone, match="duplicated key"):
        load_config(f, "YAML")


@pytest.mark.parametrize(
    "text, after",
    [
        ("read:  # files aider reads\n  - RAFTER.md\nmodel: x\n", {"model": "x"}),
        ("mcp_servers:  # mine\n  rafter:\n    command: rafter\n", {}),
    ],
)
def test_a_key_line_with_a_comment_stays(text, after):
    result = edit_yaml(text, after)
    assert result is not None and yaml.safe_load(result).keys() >= after.keys()
    assert text.splitlines()[0] in result and "rafter" not in result.lower().replace("mcp_servers", "")


def test_a_copy_that_cannot_be_kept_is_a_refusal(tmp_path, home):
    (home / ".rafter").mkdir()
    (home / ".rafter" / "backups").write_text("in the way", encoding="utf-8")
    with pytest.raises(LeftAlone, match="no copy"):
        user_file.keep_copy(tmp_path / "f", b"x")


def test_global_hook_is_not_written_when_no_copy_can_be_kept(home):
    (home / ".gitconfig").write_text("[core]\n\thooksPath = /elsewhere\n", encoding="utf-8")
    (home / ".rafter").mkdir()
    (home / ".rafter" / "backups").write_text("in the way", encoding="utf-8")
    r = _agent(home, "install-hook", "--global")
    assert r.returncode == 1 and b"no copy" in r.stderr and b"Traceback" not in r.stderr, r.stderr
    assert not (home / ".rafter" / "git-hooks" / "pre-commit").exists()


@posix
def test_the_config_file_is_private_before_it_holds_anything(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(os, "fsync", lambda fd: seen.append(os.fstat(fd).st_mode & 0o777))
    write_user_file(tmp_path / "config.json", "{}", mode=0o600)
    (tmp_path / "config.json").chmod(0o644)
    write_user_file(tmp_path / "config.json", "{ }", mode=0o600)
    assert seen[0] == 0o600 and seen[-1] == 0o600 and (tmp_path / "config.json").stat().st_mode & 0o777 == 0o600


def _sudo() -> bool:
    return sys.platform != "win32" and os.geteuid() != 0 and subprocess.run(
        ["sudo", "-n", "true"], capture_output=True
    ).returncode == 0


def test_under_sudo_the_files_keep_their_owner(home):
    if sys.platform == "win32" or not _sudo():
        pytest.skip("needs sudo without a password")
    f = home / ".claude" / "settings.json"
    f.parent.mkdir()
    f.write_text('{"mine": 1}', encoding="utf-8")
    (home / ".rafter").mkdir()
    (home / ".rafter" / "config.json").write_text("{}", encoding="utf-8")
    env = [f"HOME={home}", "RAFTER_DISABLE_AUTO_UPDATE=1", f"PYTHONPATH={os.environ.get('PYTHONPATH', '')}"]
    command = [sys.executable, "-m", "rafter_cli", "agent", "enable", "claude-code.hooks"]
    r = subprocess.run(["sudo", "-n", "env", *env, *command], capture_output=True, cwd=home)
    assert r.returncode == 0, r.stdout + r.stderr
    [copy] = copies(f)
    for path in (f, home / ".rafter" / "config.json", user_file.backups_root(), copy.parent, copy, copy.parent / "original-path"):
        assert path.stat().st_uid == os.getuid(), path
    f.write_text('{"mine": 2}', encoding="utf-8")
    r = _agent(home, "enable", "claude-code.hooks")
    assert r.returncode == 0 and len(copies(f)) == 2, r.stdout + r.stderr


def _agent(home, *args):
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "RAFTER_DISABLE_AUTO_UPDATE": "1"}
    return subprocess.run([sys.executable, "-m", "rafter_cli", "agent", *args], capture_output=True, env=env, cwd=home)


# ── what was in a file before rafter ────────────────────────────────


def _said(r) -> str:
    return (r.stdout + r.stderr).decode()


def _put(home, name: str, content: str):
    f = home / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(content.encode())
    return f


def test_the_copy_just_made_is_kept_when_older_ones_are_dated_later(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"mine")
    directory = user_file.copies_dir(os.path.realpath(f))
    directory.mkdir(parents=True)
    for i in range(10):
        (directory / f"20990101T000000.{i:06d}Z-111111").write_bytes(b"later")
    write_user_file(f, "new")
    assert b"mine" in [c.read_bytes() for c in copies(f)] and len(copies(f)) == 10


def test_force_keeps_the_bak_it_replaces(home):
    skill = _put(home, ".openclaw/workspace/skills/rafter-security/SKILL.md", "current\n")
    bak = _put(home, ".openclaw/workspace/skills/rafter-security/SKILL.md.bak", "older\n")
    r = _agent(home, "init", "--with-openclaw", "--force")
    assert bak.read_bytes() == b"current\n", _said(r)
    assert [c.read_bytes() for c in copies(bak)] == [b"older\n"]


@pytest.mark.parametrize("number", ["1e400", "-1e400", "[NaN]", "Infinity"])
def test_json_with_a_number_that_cannot_be_written_back_is_left(tmp_path, number):
    f = tmp_path / "c.json"
    f.write_text(f'{{"mine": {number}}}\n', encoding="utf-8")
    with pytest.raises(LeftAlone, match="a number rafter cannot write back"):
        load_config(f)


def test_numbers_that_can_be_written_back_are_read(tmp_path):
    f = tmp_path / "c.json"
    f.write_text('{"a": 9007199254740993, "b": -1.5e3, "c": "1e400"}', encoding="utf-8")
    assert load_config(f) == {"a": 9007199254740993, "b": -1500.0, "c": "1e400"}


MINE = {"type": "command", "command": "custom-check"}
LOOKALIKE = {"type": "command", "command": "lefthook pretool"}


@pytest.mark.parametrize(
    "name, event, args",
    [
        (".claude/settings.json", "PreToolUse", ("init", "--with-claude-code")),
        (".claude/settings.json", "PreToolUse", ("disable", "claude-code.hooks")),
        (".codex/hooks.json", "PreToolUse", ("init", "--with-codex")),
        (".codex/hooks.json", "PreToolUse", ("disable", "codex.hooks")),
        (".gemini/settings.json", "BeforeTool", ("init", "--with-gemini")),
        (".gemini/settings.json", "BeforeTool", ("disable", "gemini.hooks")),
    ],
)
def test_only_its_own_hooks_are_taken_out_of_a_group(home, name, event, args):
    rafter = {"type": "command", "command": "rafter hook pretool"}
    groups = [{"matcher": "Bash", "hooks": [rafter, MINE]}, {"matcher": "X", "hooks": [LOOKALIKE]}, {"matcher": "Y", "hooks": []}]
    f = _put(home, name, json.dumps({"hooks": {event: groups}}))
    r = _agent(home, *args)
    after = json.loads(f.read_bytes())["hooks"][event]
    assert after[:3] == [{"matcher": "Bash", "hooks": [MINE]}, *groups[1:]], _said(r)
    assert args[0] != "disable" or len(after) == 3


@pytest.mark.parametrize("args", [("init", "--with-cursor"), ("disable", "cursor.hooks")])
def test_a_cursor_hook_that_only_looks_like_rafters_stays(home, args):
    f = _put(home, ".cursor/hooks.json", json.dumps({"hooks": {"preToolUse": [LOOKALIKE, MINE]}}))
    r = _agent(home, *args)
    assert json.loads(f.read_bytes())["hooks"]["preToolUse"][:2] == [LOOKALIKE, MINE], _said(r)


def test_status_sees_the_hooks_that_init_wrote_and_no_others(home):
    _put(home, ".claude/settings.json", json.dumps({"hooks": {"PreToolUse": [{"hooks": [LOOKALIKE]}]}}))
    lines = lambda: [" ".join(x.split()) for x in _agent(home, "status").stdout.decode().splitlines()]
    assert any(x.startswith("PreToolUse: not installed") for x in lines())
    _agent(home, "init", "--with-claude-code")
    assert {"PreToolUse: installed", "PostToolUse: installed"} <= set(lines())


def test_disable_takes_every_cursor_hook_that_init_wrote(home):
    f = _put(home, ".cursor/hooks.json", json.dumps({"hooks": {"postToolUse": [MINE]}}))
    _agent(home, "init", "--with-cursor")
    assert len(json.loads(f.read_bytes())["hooks"]) == 3
    _agent(home, "disable", "cursor.hooks")
    assert json.loads(f.read_bytes())["hooks"] == {"preToolUse": [], "postToolUse": [MINE], "beforeShellExecution": []}


HOOKS = json.loads((Path(__file__).resolve().parents[2] / "fixtures" / "hook-commands.json").read_text(encoding="utf-8"))


def test_rafters_hook_commands_are_known_from_the_users():
    assert [c for c in HOOKS["rafters"] if not is_rafter_hook(c, "pretool")] == []
    assert [c for c in HOOKS["rafters"] if is_rafter_hook(c, "posttool")] == []
    assert [c for c in HOOKS["others"] if is_rafter_hook(c, "pretool")] == []


@pytest.mark.parametrize("args", [("init", "--with-claude-code"), ("disable", "claude-code.hooks")])
def test_the_users_hooks_that_wrap_or_name_rafters_stay(home, args):
    groups = [{"matcher": "Bash", "hooks": [{"type": "command", "command": c} for c in HOOKS["others"]]}]
    f = _put(home, ".claude/settings.json", json.dumps({"hooks": {"PreToolUse": groups}}))
    r = _agent(home, *args)
    assert json.loads(f.read_bytes())["hooks"]["PreToolUse"][0] == groups[0], _said(r)


def test_disable_leaves_the_bytes_of_a_file_that_holds_no_rafter_hook(home):
    text = '{\n\t"hooks": {"PreToolUse": [], "PostToolUse": []},\n\t"model": "x"}'
    f = _put(home, ".claude/settings.json", text)
    _agent(home, "disable", "claude-code.hooks")
    assert f.read_bytes().decode() == text
    assert copies(f) == []


LEGACY = "# Rafter security MCP server\nmcp-server-command: rafter mcp serve\n"


def test_the_old_aider_lines_go_and_a_string_that_looks_like_them_stays(home):
    f = _put(home, ".aider.conf.yml", "note: |-\n  # Rafter security MCP server\nmcp-server-command: rafter mcp serve\nread:\n- notes.md\n")
    r = _agent(home, "init", "--with-aider")
    assert yaml.safe_load(f.read_bytes()) == {"note": "# Rafter security MCP server", "read": ["notes.md", "RAFTER.md"]}, _said(r)


@pytest.mark.parametrize(
    "text",
    [
        f"{LEGACY}mcp-server-command: rafter mcp serve\nread:\n- notes.md\n",
        'note: "a\nmcp-server-command: rafter mcp serve\nb"\nmcp-server-command: rafter mcp serve\n',
    ],
    ids=["two equal keys", "the line inside a quoted string"],
)
def test_an_aider_file_that_cannot_be_cleaned_up_is_left(home, text):
    f = _put(home, ".aider.conf.yml", text)
    r = _agent(home, "init", "--with-aider")
    assert f.read_bytes() == text.encode() and r.returncode == 1, _said(r)


@pytest.mark.parametrize("text", ["read: [\n", "- a\n"])
def test_aider_read_disable_names_a_file_it_cannot_read(home, text):
    f = _put(home, ".aider.conf.yml", text)
    r = _agent(home, "disable", "aider.read")
    assert r.returncode == 1 and f"Left {f} unchanged".encode() in r.stderr.replace(b"\n", b""), _said(r)
    assert f.read_bytes() == text.encode()


@posix
def test_a_read_only_file_is_not_removed(home):
    text = '{"mcpServers":{"rafter":{"command":"rafter","args":["mcp","serve"]}}}\n'
    f = _put(home, ".mcp.json", text)
    f.chmod(0o444)
    r = _agent(home, "disable", "claude-code.mcp")
    assert r.returncode == 1 and b"it is read-only" in r.stderr, _said(r)
    assert f.read_bytes() == text.encode()


def _git_env_is_the_test_home(monkeypatch):
    for name in ("GIT_CONFIG_GLOBAL", "XDG_CONFIG_HOME"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


@pytest.mark.parametrize("name", [".gitconfig", ".config/git/config"])
def test_the_git_config_is_copied_before_hooks_path_is_first_set(home, monkeypatch, name):
    _git_env_is_the_test_home(monkeypatch)
    old = "[user]\n\tname = Review\n"
    f = _put(home, name, old)
    r = _agent(home, "install-hook", "--global")
    assert r.returncode == 0, _said(r)
    [copy] = copies(f)
    assert copy.read_bytes() == old.encode() and str(copy).encode() in r.stderr
    assert b"hooksPath" in f.read_bytes()
    _agent(home, "install-hook", "--global")
    assert len(copies(f)) == 1


@posix
def test_a_read_only_git_config_is_left(home, monkeypatch):
    _git_env_is_the_test_home(monkeypatch)
    f = _put(home, ".gitconfig", "[user]\n\tname = Review\n")
    f.chmod(0o444)
    r = _agent(home, "install-hook", "--global")
    assert r.returncode == 1 and b"it is read-only" in r.stderr, _said(r)
    assert b"hooksPath" not in f.read_bytes()


def test_an_edited_global_hook_is_kept_and_said(home, monkeypatch):
    _git_env_is_the_test_home(monkeypatch)
    assert _agent(home, "install-hook", "--global").returncode == 0
    hook = home / ".rafter" / "git-hooks" / "pre-commit"
    edited = hook.read_bytes() + b"# mine\n"
    hook.write_bytes(edited)
    r = _agent(home, "install-hook", "--global")
    assert r.returncode == 0 and hook.read_bytes() == edited, _said(r)
    assert b"changed by hand" in r.stdout


@pytest.mark.parametrize("component", ["claude-code", "codex", "gemini", "cursor"])
def test_disable_says_it_removed_the_hooks_init_wrote(home, component):
    assert _agent(home, "enable", f"{component}.hooks", "--force").returncode == 0
    name = {"claude-code": ".claude/settings.json", "codex": ".codex/hooks.json",
            "gemini": ".gemini/settings.json", "cursor": ".cursor/hooks.json"}[component]
    f = home / name
    f.write_text(f.read_text(encoding="utf-8").replace("rafter hook", "/opt/bin/rafter hook"), encoding="utf-8")
    r = _agent(home, "disable", f"{component}.hooks")
    assert f"Disabled {component}.hooks".encode() in r.stdout and b"rafter hook" not in f.read_bytes(), _said(r)
