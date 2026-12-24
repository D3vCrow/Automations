"""The look of the toolbox: one dark palette for the launcher and every tool.

Greys carry the layout, one blue marks the main action, and green, amber and
red are kept for status. Change a colour here and it changes everywhere.

* :func:`apply_app_theme` sets the CustomTkinter defaults. The launcher and
  ``tools._runner`` call it before the first window is built.
* :func:`apply_dark_treeview_style` does the same for the plain ttk widgets
  (tables, dropdowns, scrollbars). Call it in a tool's ``_build_ui``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from tkinter import ttk
from typing import Any, Dict, Optional

from tools._common.verdict import VerdictState, contrast_text_color, state_style

# --- Surfaces, from the back to the front ---
BG = "#161616"             # window
PANEL = "#1c1c1c"          # frames and tab pages on the window
INSET = "#131313"          # sunk areas: charts, logs, tables, text fields
SURFACE = "#262626"        # cards
SURFACE_ALT = INSET        # older name, used by the network dashboards
CONTROL = "#363636"        # buttons and dropdowns
CONTROL_HOVER = "#454545"
BORDER = "#3a3a3a"

# --- Text; every one is readable (contrast 4.5 or more) on a card ---
TEXT = "#ececec"
TEXT_MUTED = "#b4b4b4"     # descriptions
TEXT_FAINT = "#949494"     # hints, units, times
TEXT_OFF = "#7a7a7a"       # what cannot be used now
INK = "#111111"            # text on an amber or yellow fill

# --- The one accent, and the button that destroys something ---
ACCENT = "#2f74b5"
ACCENT_HOVER = "#255d92"
DANGER = "#b93a3a"
DANGER_HOVER = "#942b2b"

# --- Status: as text, as a fill under white text, as a quiet background ---
GOOD, WARN, BAD, INFO = "#5bbf60", "#f9a825", "#ef6b68", "#5aa9e6"
GOOD_FILL, GOOD_FILL_HOVER = "#2e7d32", "#256428"
GOOD_TINT, WARN_TINT, BAD_TINT, INFO_TINT = "#1c2a1e", "#30270f", "#351d1e", "#1a2836"

# --- Type; sizes are pixels in CustomTkinter widgets ---
FONT_FAMILY = "Segoe UI"
SMALL, BODY = 11, 12       # nothing readable is smaller than SMALL

TREE_BG: str = INSET
TREE_FG: str = TEXT
TREE_HEADING_BG: str = CONTROL
TREE_HEADING_FONT: tuple[str, int, str] = (FONT_FAMILY, 9, "bold")
TREE_ROW_HEIGHT = 25


def _ctk_defaults() -> Dict[str, Dict[str, Any]]:
    """Return what differs from CustomTkinter's own "blue" theme."""
    return {
        "CTk": {"fg_color": BG},
        "CTkToplevel": {"fg_color": BG},
        "CTkFrame": {"fg_color": PANEL, "top_fg_color": PANEL, "border_color": BORDER},
        # A plain button is grey. The main action gets fg_color=ACCENT.
        "CTkButton": {"fg_color": CONTROL, "hover_color": CONTROL_HOVER,
                      "border_color": BORDER, "text_color": TEXT,
                      "text_color_disabled": TEXT_OFF},
        "CTkLabel": {"text_color": TEXT},
        "CTkEntry": {"border_width": 1, "fg_color": INSET, "border_color": "#4a4a4a",
                     "text_color": TEXT, "placeholder_text_color": TEXT_FAINT},
        "CTkCheckBox": {"border_width": 2, "fg_color": ACCENT, "hover_color": ACCENT_HOVER,
                        "border_color": "#6e6e6e", "checkmark_color": "#ffffff", "text_color": TEXT},
        "CTkSwitch": {"fg_color": CONTROL, "progress_color": ACCENT, "text_color": TEXT},
        "CTkRadioButton": {"border_width_unchecked": 2, "fg_color": ACCENT,
                           "hover_color": ACCENT_HOVER, "border_color": "#6e6e6e",
                           "text_color": TEXT},
        "CTkProgressBar": {"fg_color": CONTROL, "progress_color": ACCENT},
        "CTkSlider": {"fg_color": CONTROL, "progress_color": ACCENT,
                      "button_color": "#d0d0d0", "button_hover_color": "#ffffff"},
        "CTkOptionMenu": {"fg_color": CONTROL, "button_color": CONTROL,
                          "button_hover_color": CONTROL_HOVER, "text_color": TEXT},
        "CTkComboBox": {"border_width": 1, "fg_color": INSET, "border_color": "#4a4a4a",
                        "button_color": CONTROL, "button_hover_color": CONTROL_HOVER,
                        "text_color": TEXT},
        "CTkScrollbar": {"button_color": "#4a4a4a", "button_hover_color": "#5e5e5e"},
        "CTkSegmentedButton": {"fg_color": SURFACE, "selected_color": ACCENT,
                               "selected_hover_color": ACCENT_HOVER,
                               "unselected_color": SURFACE,
                               "unselected_hover_color": CONTROL_HOVER, "text_color": TEXT},
        "CTkTextbox": {"fg_color": INSET, "border_color": BORDER, "text_color": TEXT,
                       "scrollbar_button_color": "#4a4a4a",
                       "scrollbar_button_hover_color": "#5e5e5e"},
        "CTkScrollableFrame": {"label_fg_color": SURFACE},
        "DropdownMenu": {"fg_color": SURFACE, "hover_color": CONTROL_HOVER, "text_color": TEXT},
    }


def apply_app_theme() -> None:
    """Give CustomTkinter the toolbox look. Call it before the first window."""
    import customtkinter as ctk

    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("blue")
    theme = ctk.ThemeManager.theme
    for widget, values in _ctk_defaults().items():
        theme[widget].update(values)
    theme["CTkFont"].update({"family": FONT_FAMILY, "size": 13})


def attach_popup(window: Any, parent: Any) -> None:
    """Keep the popup *window* above *parent*, with a dark title bar.

    ``transient`` makes Windows build a new frame for the window. That one
    starts light, so CustomTkinter's own dark setting is lost and set again here.
    """
    window.transient(parent)

    def paint() -> None:
        import ctypes
        from ctypes import wintypes

        try:
            user32, dwm = ctypes.WinDLL("user32"), ctypes.WinDLL("dwmapi")
            user32.GetParent.restype = wintypes.HWND
            user32.GetParent.argtypes = [wintypes.HWND]
            user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND] + [ctypes.c_int] * 4 + [wintypes.UINT]
            frame = user32.GetParent(window.winfo_id())
            on = ctypes.c_int(1)
            for dark_mode in (20, 19):  # 19 on Windows 10 before version 2004
                if dwm.DwmSetWindowAttribute(wintypes.HWND(frame), dark_mode,
                                             ctypes.byref(on), ctypes.sizeof(on)) == 0:
                    break
            # Same size and place, but draw the frame again.
            no_size, no_move, no_order, no_focus, frame_changed = 1, 2, 4, 0x10, 0x20
            user32.SetWindowPos(frame, None, 0, 0, 0, 0,
                                no_size | no_move | no_order | no_focus | frame_changed)
        except (AttributeError, OSError, RuntimeError):
            pass  # Not Windows, or the popup is closed already: only the colour is lost.
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ != "TclError":
                raise

    window.after(60, paint)  # CustomTkinter shows the window after 5 ms


def apply_dark_treeview_style(
    master: Optional[object] = None,
    base_theme: str = "clam",
) -> ttk.Style:
    """Configure a :class:`ttk.Style` with the toolbox dark-Treeview palette.

    Args:
        master: Optional widget to scope the style to. Pass ``None`` to
            configure the global (root-owned) style.
        base_theme: ttk base theme to switch to before applying overrides.
            ``"clam"`` exposes the most configuration knobs on Windows;
            fall through silently if the theme is unavailable.

    Returns:
        The configured :class:`ttk.Style`. Callers that need extra
        overrides can chain additional ``configure`` calls.
    """
    style = ttk.Style(master) if master is not None else ttk.Style()

    try:
        style.theme_use(base_theme)
    except Exception:
        # Rare on stripped Python builds (e.g. some CI runners) — the
        # default theme is still usable, so carry on.
        pass

    # "clam" draws light 3-D edges; giving every edge the fill colour hides them.
    def flat(fill: str) -> Dict[str, str]:
        return dict(background=fill, bordercolor=fill, lightcolor=fill, darkcolor=fill)

    style.configure(
        "Treeview",
        **{**flat(TREE_BG), "bordercolor": BORDER},
        foreground=TREE_FG,
        fieldbackground=TREE_BG,
        borderwidth=0,
        rowheight=TREE_ROW_HEIGHT,
        font=(FONT_FAMILY, 9),
    )
    style.map("Treeview", background=[("selected", ACCENT)], foreground=[("selected", "#ffffff")])
    style.configure(
        "Treeview.Heading",
        **flat(TREE_HEADING_BG),
        foreground=TREE_FG,
        relief="flat",
        font=TREE_HEADING_FONT,
        padding=(6, 4),
    )
    style.map("Treeview.Heading", background=[("active", CONTROL_HOVER)])

    for bar in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
        style.configure(bar, **{**flat("#4a4a4a"), "bordercolor": PANEL},
                        troughcolor=PANEL, arrowcolor=TEXT_MUTED, relief="flat")
        style.map(bar, background=[("disabled", PANEL), ("active", "#5e5e5e")],
                  arrowcolor=[("disabled", PANEL)])

    style.configure("TCombobox", **{**flat(CONTROL), "bordercolor": BORDER},
                    fieldbackground=INSET, foreground=TEXT, arrowcolor=TEXT, padding=4)
    style.map("TCombobox", fieldbackground=[("readonly", INSET)],
              foreground=[("readonly", TEXT)], background=[("active", CONTROL_HOVER)],
              selectbackground=[("readonly", INSET)], selectforeground=[("readonly", TEXT)])
    style.configure("TSeparator", background=BORDER)

    # The open list of a dropdown is a classic Tk listbox, set through options.
    root = getattr(style, "master", None)
    if root is not None:
        for option, value in (("background", SURFACE), ("foreground", TEXT),
                              ("selectBackground", ACCENT), ("selectForeground", "#ffffff")):
            root.option_add(f"*TCombobox*Listbox.{option}", value)
    return style


# ---------------------------------------------------------------------------
# Dashboard tokens (network tools' Overview screens)
#
# The Treeview palette above styles the toolbox's tables. The tokens below are
# for the network dashboards' card/chart surfaces. The five *status* colours
# are NOT redefined here — they are the verdict states from
# :mod:`tools._common.verdict`, so the plain-language banner, the metric cards
# and the live chart all read from one palette.
# ---------------------------------------------------------------------------

# On-dark text/accent variant of each status hue. The verdict fills are tuned
# for a solid banner background under contrast text; as thin text on a near-black
# card the darker green/blue/red read muddy, so text uses a lifted variant of the
# SAME hue. Fills (pills, banner, chart band) stay exactly the verdict palette.
_ON_DARK_TEXT = {
    VerdictState.GRAY: TEXT_FAINT,
    VerdictState.GREEN: GOOD,
    VerdictState.BLUE: INFO,
    VerdictState.AMBER: WARN,
    VerdictState.RED: BAD,
}

# Metric-neutral card word per state. Distinct from the banner's short label
# ("Possible attack" etc.), which is the whole-network verdict; a single slow
# metric is just a "Problem", not an attack.
_CARD_WORD = {
    VerdictState.GRAY: "No data",
    VerdictState.GREEN: "Good",
    VerdictState.BLUE: "Provider",
    VerdictState.AMBER: "Worth a look",
    VerdictState.RED: "Problem",
}


@dataclass(frozen=True)
class StatusStyle:
    """Everything a surface needs to paint one status, from one source.

    Attributes:
        state: The verdict state this style is for.
        fill: Exact verdict hex — pill/banner background, chart band.
        ink: Contrast text colour to use *on* ``fill``.
        text: On-dark text/accent hex (lifted hue) for values on a dark card.
        icon: The state's glyph (paired with a word so colour is never alone).
        label: The verdict short label (e.g. ``"Healthy"``).
    """

    state: VerdictState
    fill: str
    ink: str
    text: str
    icon: str
    label: str


def status_style(state: VerdictState) -> StatusStyle:
    """Resolve *state* to its paint bits, deriving colour from the verdict palette.

    Args:
        state: The verdict state.

    Returns:
        A :class:`StatusStyle` whose ``fill`` is the shared verdict colour, so
        cards and chart agree with the banner by construction.
    """
    fill, icon, label = state_style(state)
    return StatusStyle(
        state=state,
        fill=fill,
        ink=contrast_text_color(fill),
        text=_ON_DARK_TEXT[state],
        icon=icon,
        label=label,
    )


def card_word(state: VerdictState) -> str:
    """Metric-neutral status word for a dashboard card (e.g. ``"Worth a look"``).

    Args:
        state: The metric's verdict state.

    Returns:
        A short, non-alarming word suitable for a single metric.
    """
    return _CARD_WORD[state]


# ---------------------------------------------------------------------------
# Shared Canvas line chart
#
# Both network dashboards draw a small live line chart on their Overview
# (NSM's latency/signal trace, NID's connection-activity trace). The drawing
# logic lived on NSM's App as ``_draw_line_chart``; it is a pure Canvas
# painter that reads only its arguments, so it belongs here where both tools
# reach it (audits/2026-04-17-debt-review.md flags the shadow-copy risk of
# duplicating it per tool). NSM keeps thin method wrappers for call-site and
# test stability; NID calls these module functions directly.
# ---------------------------------------------------------------------------


def axis_ceiling(vals, threshold=None) -> float:
    """Upper bound for a chart axis.

    15% above the peak, but never below a *threshold* reference (with 10%
    headroom) when one is given, so a threshold line such as the 200 ms
    "slow" mark stays on-screen even when every reading is well under it.
    That is what stops a harmless sub-threshold spike from filling the
    auto-zoomed chart and looking like an incident.

    Args:
        vals: The values plotted on this axis (may be empty).
        threshold: Optional reference value to keep visible.

    Returns:
        The axis ceiling (never below 10).
    """
    hi = max(vals) * 1.15 if vals else 100
    if threshold is not None:
        hi = max(hi, threshold * 1.1)
    return hi if hi >= 10 else 10


def draw_line_chart(canvas, series_list, width, height, show_legend=True,
                    threshold=None, left_unit="ms", right_unit="%"):
    """Draw a multi-series line chart on a tkinter Canvas.

    Args:
        canvas: The target :class:`tkinter.Canvas`.
        series_list: list of dicts with keys ``label`` (str), ``color`` (str),
            ``points`` (list of ``(float_ts, float_val)``; ``None`` breaks the
            line) and ``axis`` (``"left"`` or ``"right"``).
        width: Canvas width in pixels.
        height: Canvas height in pixels.
        show_legend: Draw the top-left colour/label legend.
        threshold: optional dict ``{"axis", "value", "label"}`` drawing a
            reference line + shaded "over the limit" band on that axis.
        left_unit: Unit label for the left axis (e.g. ``"ms"``; ``""`` to omit).
        right_unit: Unit label for the right axis. Only drawn when a series
            actually uses the right axis.
    """
    canvas.delete("all")
    if width < 80 or height < 40:
        return

    # A right axis is only reserved when a series needs it, so a single-axis
    # chart (NID's counts) doesn't paint a phantom 0-100 scale on the right.
    has_right = any(s.get("axis", "left") == "right" for s in series_list)

    ml, mr, mt, mb = 50, (50 if has_right else 20), 18, 22  # margins
    dw = width - ml - mr
    dh = height - mt - mb
    if dw < 20 or dh < 20:
        return

    # Collect all timestamps for X range
    all_ts = []
    for s in series_list:
        for t, _ in s["points"]:
            all_ts.append(t)
    if not all_ts:
        canvas.create_text(width // 2, height // 2, text="No data yet",
                           fill=TEXT_FAINT, font=(FONT_FAMILY, 10))
        return

    t_min, t_max = min(all_ts), max(all_ts)
    if t_max - t_min < 1:
        t_max = t_min + 1

    # Compute Y ranges per axis
    def y_range(axis):
        vals = [v for s in series_list if s.get("axis", "left") == axis
                for _, v in s["points"] if v is not None]
        thr = (threshold["value"] if threshold
               and threshold.get("axis", "left") == axis else None)
        return 0, axis_ceiling(vals, thr)

    left_lo, left_hi = y_range("left")
    right_lo, right_hi = y_range("right")

    def map_x(t):
        return ml + (t - t_min) / (t_max - t_min) * dw

    def map_y(v, axis="left"):
        lo, hi = (left_lo, left_hi) if axis == "left" else (right_lo, right_hi)
        if hi == lo:
            return mt + dh // 2
        return mt + (1 - (v - lo) / (hi - lo)) * dh

    # Grid lines (horizontal)
    for i in range(5):
        y = mt + i * dh // 4
        canvas.create_line(ml, y, ml + dw, y, fill=BORDER, dash=(2, 4))
        # Left axis labels
        val = left_hi - i * (left_hi - left_lo) / 4
        canvas.create_text(ml - 4, y, text=f"{val:.0f}", anchor="e",
                           fill=TEXT_FAINT, font=(FONT_FAMILY, 8))
        # Right axis labels (only when a series uses the right axis)
        if has_right:
            val_r = right_hi - i * (right_hi - right_lo) / 4
            canvas.create_text(ml + dw + 4, y, text=f"{val_r:.0f}", anchor="w",
                               fill=TEXT_FAINT, font=(FONT_FAMILY, 8))

    # Axis unit labels
    if left_unit:
        canvas.create_text(ml - 4, mt - 8, text=left_unit, anchor="e",
                           fill=TEXT_FAINT, font=(FONT_FAMILY, 8))
    if has_right and right_unit:
        canvas.create_text(ml + dw + 4, mt - 8, text=right_unit, anchor="w",
                           fill=TEXT_FAINT, font=(FONT_FAMILY, 8))

    # X-axis time labels (~5 labels)
    span = t_max - t_min
    step = max(1, span / 5)
    t_cur = t_min
    while t_cur <= t_max:
        x = map_x(t_cur)
        try:
            lbl = datetime.fromtimestamp(t_cur).strftime("%H:%M:%S")
        except (OSError, ValueError, OverflowError):
            lbl = ""
        canvas.create_text(x, mt + dh + 12, text=lbl,
                           fill=TEXT_FAINT, font=(FONT_FAMILY, 8))
        canvas.create_line(x, mt, x, mt + dh, fill=SURFACE, dash=(1, 6))
        t_cur += step

    # Threshold band + line, drawn under the series. The shaded zone above
    # the line is "too slow"; everything below it is healthy. Colour comes
    # from the shared RED verdict, so it matches the banner and cards.
    if threshold:
        taxis = threshold.get("axis", "left")
        ty = map_y(threshold["value"], taxis)
        red = status_style(VerdictState.RED).fill
        canvas.create_rectangle(ml, mt, ml + dw, ty, fill=red, outline="",
                                stipple="gray12")
        canvas.create_line(ml, ty, ml + dw, ty, fill=red, dash=(5, 4))
        tlabel = threshold.get("label", "")
        if tlabel:
            canvas.create_text(ml + dw - 2, ty - 5, text=tlabel, anchor="se",
                               fill=status_style(VerdictState.RED).text, font=(FONT_FAMILY, 8))

    # Draw series
    for s in series_list:
        pts = s["points"]
        axis = s.get("axis", "left")
        color = s["color"]
        coords = []
        for t, v in pts:
            if v is None:
                # Break the line at None values
                if len(coords) >= 4:
                    canvas.create_line(*coords, fill=color, width=2, smooth=False)
                coords = []
                continue
            coords.extend([map_x(t), map_y(v, axis)])
        if len(coords) >= 4:
            canvas.create_line(*coords, fill=color, width=2, smooth=False)

    # Legend
    if show_legend:
        lx = ml + 6
        ly = mt + 4
        for s in series_list:
            canvas.create_rectangle(lx, ly, lx + 10, ly + 8, fill=s["color"], outline="")
            canvas.create_text(lx + 14, ly + 4, text=s["label"], anchor="w",
                               fill=TEXT, font=(FONT_FAMILY, 8))
            lx += len(s["label"]) * 7 + 30


__all__ = [
    "TREE_BG",
    "TREE_FG",
    "TREE_HEADING_BG",
    "TREE_HEADING_FONT",
    "TREE_ROW_HEIGHT",
    "apply_app_theme",
    "apply_dark_treeview_style",
    "BG", "PANEL", "INSET", "SURFACE", "SURFACE_ALT", "CONTROL", "CONTROL_HOVER", "BORDER",
    "TEXT", "TEXT_MUTED", "TEXT_FAINT", "INK",
    "ACCENT", "ACCENT_HOVER", "DANGER", "DANGER_HOVER",
    "GOOD", "WARN", "BAD", "INFO", "GOOD_FILL", "GOOD_FILL_HOVER",
    "GOOD_TINT", "WARN_TINT", "BAD_TINT", "INFO_TINT",
    "FONT_FAMILY", "SMALL", "BODY",
    "StatusStyle",
    "status_style",
    "card_word",
    "axis_ceiling",
    "draw_line_chart",
]
