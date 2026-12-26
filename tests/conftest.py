"""Shared rule for all tests: a refused Tk window is asked for again.

On Windows a new Tk window sometimes fails inside a long test run with
"Can't find a usable tk.tcl", although the file is there. A moment later the
same call works. Every retry shows up as a warning in the pytest summary.
"""

from __future__ import annotations

import time
import tkinter as tk
import warnings

import pytest

TRIES = 6
PAUSE_S = 0.2


@pytest.fixture(scope="session", autouse=True)
def ask_again_for_a_window():
    """Wrap ``tk.Tk.__init__`` so a passing refusal does not skip or fail a test."""
    real = tk.Tk.__init__

    def init(self, *args, **kwargs) -> None:
        for attempt in range(1, TRIES + 1):
            try:
                real(self, *args, **kwargs)
                return
            except tk.TclError as exc:
                if attempt == TRIES or "Can't find a usable" not in str(exc):
                    raise
                warnings.warn(f"Tk window refused, try {attempt} of {TRIES}", stacklevel=2)
                time.sleep(PAUSE_S)

    tk.Tk.__init__ = init
    yield
    tk.Tk.__init__ = real
