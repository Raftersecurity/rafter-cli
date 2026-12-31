"""The would-stage patterns search a long command in time linear in its length.

Python cannot interrupt a running regular-expression search, so one search that
grows with the square of the input outlasts the hook's time budget. Each shape
below made one search quadratic; at this size the old patterns took ten or more
seconds. Shared shapes with node/tests/hook-would-stage-long-commands.test.ts.
"""
import time

import pytest

from rafter_cli.commands.hook_would_stage import _SEPARATOR_IN_VALUE, _UNKNOWN_PROGRAM

SIZE = 60_000
LIMIT_S = 3.0

SHAPES = {
    "a long option value": (_SEPARATOR_IN_VALUE, "git -c a" + "a" * SIZE),
    "a long run of newlines after a separator": (_UNKNOWN_PROGRAM, "x; " + "\n" * SIZE),
}


@pytest.mark.parametrize("name", SHAPES)
def test_one_search_is_linear(name):
    pattern, command = SHAPES[name]
    start = time.perf_counter()
    pattern.search(command)
    assert time.perf_counter() - start < LIMIT_S
