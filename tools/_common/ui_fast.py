"""Helpers that keep a window quick while it shows a lot.

* :func:`run_in_steps` builds widgets in short slices, so the window can paint
  and answer clicks in between.
* :func:`fast_label` makes a plain Tk label that looks like a ``CTkLabel`` but
  costs a fraction of it. A ``CTkLabel`` is a frame, a canvas and a label; in a
  panel with hundreds of lines that adds up to seconds.
"""

from __future__ import annotations

import time
import tkinter as tk
from typing import Any, Iterator

import customtkinter as ctk

from tools._common import ui_theme as theme
from tools._common.threadsafe import safe_after


def run_in_steps(widget: Any, steps: Iterator[Any], budget_ms: int = 25) -> None:
    """Run *steps* to the end on the UI thread, one short slice at a time.

    To cancel, call ``steps.close()``; the next slice then finds it finished.

    Args:
        widget: Any live widget, used for scheduling.
        steps: A generator that yields between small pieces of work.
        budget_ms: How long one slice may run before Tk gets its turn.
    """

    def slice_() -> None:
        deadline = time.perf_counter() + budget_ms / 1000
        try:
            while time.perf_counter() < deadline:
                next(steps)
        except StopIteration:
            return
        except tk.TclError:
            return  # The window (or the panel) was destroyed meanwhile.
        safe_after(widget, 5, slice_)

    slice_()


def fast_label(
    parent: Any,
    text: str,
    size: int,
    *,
    color: str = theme.TEXT,
    bg: str = theme.SURFACE,
    bold: bool = False,
    wraplength: int = 0,
) -> tk.Label:
    """Return a plain label for long lists of read-only text.

    Args:
        parent: Any widget.
        text: The text to show.
        size: Font size, in the same unit as a ``CTkLabel`` font.
        color: Text colour.
        bg: Background colour; plain Tk labels cannot be transparent.
        bold: Use the bold weight.
        wraplength: Wrap after this many pixels (0 = no wrapping).

    Returns:
        The label, not yet placed.
    """
    scale = ctk.ScalingTracker.get_widget_scaling(parent)
    # A negative Tk font size means pixels, which is what CustomTkinter uses.
    font = (theme.FONT_FAMILY, -round(size * scale), "bold" if bold else "normal")
    return tk.Label(
        parent, text=text, font=font, fg=color, bg=bg, bd=0, padx=0, pady=0,
        justify="left", anchor="w", wraplength=round(wraplength * scale),
    )


__all__ = ["fast_label", "run_in_steps"]
