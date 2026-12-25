"""How long a scan may still run. Twin of node/src/utils/time-budget.ts."""
from __future__ import annotations

import contextlib
import signal
import subprocess
import threading
import time


class OutOfTime(BaseException):
    """``at_most`` stopped the work. Not an Exception, so no handler inside takes it for an error of its own."""


def can_interrupt() -> bool:
    """Whether ``at_most`` can stop work here. Windows has no SIGALRM."""
    return hasattr(signal, "setitimer")


@contextlib.contextmanager
def at_most(seconds: float):
    """Stop the block after ``seconds``, but not in the middle of a search
    made of many short matches: Python looks for signals only inside a long one."""
    if not can_interrupt() or threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(_signum, _frame):
        raise OutOfTime()

    previous = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, seconds))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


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
