"""``fmt`` lines carry rich markup, so the builtin ``print`` shows it as text."""
import ast
from pathlib import Path

import rafter_cli
from rafter_cli.utils.formatter import fmt, print_formatted


def _is_fmt(node) -> bool:
    return isinstance(node, ast.Call) and getattr(getattr(node.func, "value", None), "id", None) == "fmt"


def test_no_fmt_line_goes_to_the_builtin_print():
    package = Path(rafter_cli.__file__).parent
    found = [
        f"{path.relative_to(package).as_posix()}:{call.lineno}"
        for path in sorted(package.rglob("*.py"))
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(call, ast.Call) and getattr(call.func, "id", None) == "print"
        and any(_is_fmt(node) for arg in call.args for node in ast.walk(arg))
    ]
    assert not found, "\n".join(found)


def test_a_name_with_brackets_is_printed_whole(capsys):
    name = "/tmp/[red]/[bold]x[/bold]/" + "long/" * 30
    print_formatted(fmt.warning(f"Left {name} unchanged"))
    out = capsys.readouterr().out
    assert f"Left {name} unchanged" in out and "[yellow]" not in out
