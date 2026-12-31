"""A long command is rated in time linear in its length.

Python cannot interrupt a running regular-expression search, so one search that
grows with the square of the input outlasts the hook's time budget. Each shape
below made one search quadratic; at this size the old code took ten or more
seconds. Shared shapes with node/tests/risk-rules-long-commands.test.ts.
"""
import time

import pytest

from rafter_cli.core.risk_rules import assess_command_risk

SIZE = 80_000
LIMIT_S = 5.0

SHAPES = {
    "assignments after separators": "x; a=",
    "wrapper options across separators": "sudo -a;",
    "assignments naming a wrapper": "a=sudo ",
}


@pytest.mark.parametrize("name", list(SHAPES))
def test_a_long_command_is_rated_in_linear_time(name):
    unit = SHAPES[name]
    command = unit * (SIZE // len(unit))
    start = time.perf_counter()
    assess_command_risk(command)
    assert time.perf_counter() - start < LIMIT_S, name


def test_a_long_word_after_a_cleared_grep_pattern_is_rated_quickly():
    # The obfuscation check reads the first 20,000 characters, so this shape is
    # timed at that length; the old code took about 4.5 s here.
    command = "grep 'a$' " + "a" * 20_000
    start = time.perf_counter()
    assess_command_risk(command)
    assert time.perf_counter() - start < 1.5
