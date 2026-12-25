"""How long a scan may still run. Twin of node/src/utils/time-budget.ts."""
from __future__ import annotations

import subprocess
import time


class TimeUp(Exception):
    """A scan's time is up. ``partial`` holds what it had found by then."""

    def __init__(self) -> None:
        super().__init__("time budget used up")
        self.partial: list = []


class TimeBudget:
    """The default never ends."""

    def __init__(self, deadline: float | None = None) -> None:
        self._deadline = deadline

    def check(self) -> None:
        if self._deadline is not None and time.monotonic() > self._deadline:
            raise TimeUp()

    def run(self, args: list[str], **kwargs) -> subprocess.CompletedProcess:
        """subprocess.run, stopped when the time is up."""
        self.check()
        timeout = None if self._deadline is None else max(0.001, self._deadline - time.monotonic())
        try:
            return subprocess.run(args, timeout=timeout, **kwargs)
        except subprocess.TimeoutExpired:
            raise TimeUp() from None
