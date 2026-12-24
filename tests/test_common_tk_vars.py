"""Tests for the safe read of number fields."""
import sys
import tkinter as tk
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools._common.tk_vars import read_int  # noqa: E402


class _Field:
    """Stands in for a ``tk.IntVar`` bound to an entry the user types in."""

    def __init__(self, value):
        self.value = value

    def get(self):
        if self.value in ("", "12a"):
            raise tk.TclError(f'expected floating-point number but got "{self.value}"')
        return self.value


def test_keeps_the_last_good_number_while_typing():
    field = _Field(3000)
    assert read_int(field, 1) == 3000
    for half_typed in ("", "12a"):
        field.value = half_typed
        assert read_int(field, 1) == 3000
    field.value = 500
    assert read_int(field, 1) == 500


def test_default_when_there_never_was_a_number():
    assert read_int(_Field(""), 1500) == 1500
