"""Safe reads of number fields the user can type in."""

from __future__ import annotations

import tkinter as tk
from typing import Any


def read_int(var: Any, default: int) -> int:
    """Return the number in *var*, or its last good value while it is not a number.

    ``IntVar.get()`` raises on an empty or half-typed field. In a timer callback
    that error ends the timer, and the app silently stops updating.

    Args:
        var: A ``tk.IntVar`` bound to an entry field.
        default: Used when the field never held a number.
    """
    try:
        value = int(var.get())
    except (tk.TclError, ValueError, TypeError):
        return getattr(var, "_last_good", default)
    var._last_good = value
    return value


__all__ = ["read_int"]
