"""Every place that turns bytes into text names the encoding.

Left out, Python takes the system's: cp1252 on Windows.
"""
import ast
from pathlib import Path

import rafter_cli

PACKAGE = Path(rafter_cli.__file__).parent
# open() of these is not a text file.
NOT_TEXT_OPENERS = {"os", "tarfile", "webbrowser"}


def _mode(call: ast.Call, position: int) -> str | None:
    """The mode given to an open-like call; "" when left out, None when not a constant."""
    node = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if node is None and len(call.args) > position:
        node = call.args[position]
    if node is None:
        return ""
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _unnamed(source: str) -> list[int]:
    lines = []
    for call in ast.walk(ast.parse(source)):
        if not isinstance(call, ast.Call):
            continue
        keywords = {k.arg: k.value for k in call.keywords}
        if "encoding" in keywords:
            continue
        func = call.func
        name = getattr(func, "attr", getattr(func, "id", None))
        owner = getattr(getattr(func, "value", None), "id", None)

        def text_mode(position: int, default: str = "r") -> bool:
            mode = _mode(call, position)
            return mode is None or "b" not in (mode or default)

        # subprocess, in any of the ways it is asked for text.
        bad = any(
            k in keywords and getattr(keywords[k], "value", True) is not False
            for k in ("text", "universal_newlines", "errors")
        ) and name in ("run", "Popen", "check_output", "check_call", "call")
        bad = bad or (owner == "subprocess" and name in ("getoutput", "getstatusoutput")) or (owner, name) == ("os", "popen")
        if name in ("read_text", "write_text", "TextIOWrapper"):
            bad = True
        elif name == "open" and owner not in NOT_TEXT_OPENERS:
            # open(file, mode) and io.open(file, mode); path.open(mode).
            bad = text_mode(1 if isinstance(func, ast.Name) or owner in ("io", "codecs") else 0)
        elif name == "fdopen":
            bad = text_mode(1)
        elif name in ("NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile"):
            bad = text_mode(1 if name == "SpooledTemporaryFile" else 0, "w+b")
        if bad:
            lines.append(call.lineno)
    return lines


def test_every_text_read_write_and_subprocess_names_its_encoding():
    found = [
        f"{path.relative_to(PACKAGE).as_posix()}:{line}"
        for path in sorted(PACKAGE.rglob("*.py"))
        for line in _unnamed(path.read_text(encoding="utf-8"))
    ]
    assert not found, "\n".join(found)


def test_the_check_sees_each_kind_of_call():
    bad = [
        "p.read_text()", "p.write_text(x)", "open(p)", "open(p, 'w')", "p.open()", "p.open('a')",
        "os.fdopen(fd, 'w')", "tempfile.NamedTemporaryFile('w')", "io.TextIOWrapper(b)",
        "subprocess.run(a, text=True)", "subprocess.check_output(a, universal_newlines=True)",
        "subprocess.Popen(a, errors='replace')", "subprocess.getoutput(a)", "os.popen(a)",
    ]
    good = [
        "p.read_text(encoding='utf-8')", "open(p, 'rb')", "p.open('wb')", "os.open(p, flags)",
        "tarfile.open(p, 'r:gz')", "tempfile.TemporaryFile()", "subprocess.run(a, capture_output=True)",
        "subprocess.run(a, text=True, encoding='utf-8')",
    ]
    assert [c for c in bad if not _unnamed(c)] == []
    assert [c for c in good if _unnamed(c)] == []
