"""What the launcher shows of the watcher: state lines, notes and switches."""

from __future__ import annotations

import threading
from typing import Callable, Dict, Optional, Tuple

import customtkinter as ctk

from tools._common import ui_theme as theme
from tools._common.threadsafe import safe_after
from tools._common.toast import show_toast
from tools._common.watcher import GB, KINDS, Message, Status, Watcher

SWITCH_TEXTS: Dict[str, Tuple[str, str]] = {
    "drives": ("A drive is getting full", "At 20 GB free, and once more at 8 GB."),
    "crash": ("Windows crashed", "Or the PC lost power. Looked up once, when the toolbox starts."),
    "internet": ("The internet is gone", "After a full minute. Asks 1.1.1.1 or 8.8.8.8 every 20 seconds."),
}


def free_text(free: int) -> str:
    """Return for example "6.8 GB free" or "1.4 TB free"."""
    if free >= 1000 * GB:
        return f"{free / GB / 1024:.1f} TB free"
    return f"{free / GB:.1f} GB free" if free < 10 * GB else f"{free / GB:.0f} GB free"


class WatchLines(ctk.CTkFrame):
    """The lines below the meters: every drive, the internet, the last crash."""

    def __init__(self, parent: ctk.CTkFrame) -> None:
        super().__init__(parent, fg_color="transparent")
        self._rows: Dict[str, Tuple[ctk.CTkFrame, ctk.CTkLabel]] = {}

    def show(self, status: Status) -> None:
        """Bring the lines up to date."""
        lines: Dict[str, Tuple[str, str]] = {}
        for name, (free, _total) in sorted((status.space or {}).items()):
            level = status.low_drives.get(name, "")
            colour = {"urgent": theme.BAD, "low": theme.WARN}.get(level, theme.TEXT)
            lines[f"Drive {name}"] = (free_text(free), colour)
        if status.down_since is not None:
            lines["Internet"] = (f"gone since {status.down_since:%H:%M}", theme.BAD)
        elif status.is_online:
            lines["Internet"] = ("OK", theme.TEXT)
        if status.last_crash is not None:
            lines["Last crash"] = (f"{status.last_crash.day} {status.last_crash:%b}", theme.TEXT)
        for name in [n for n in self._rows if n not in lines]:
            self._rows.pop(name)[0].destroy()
        for name, (text, colour) in lines.items():
            if name not in self._rows:
                row = ctk.CTkFrame(self, fg_color="transparent")
                row.pack(fill="x", pady=(4, 0))
                ctk.CTkLabel(row, text=name, height=20).pack(side="left")
                value = ctk.CTkLabel(row, text="", height=20)
                value.pack(side="right")
                self._rows[name] = (row, value)
            value = self._rows[name][1]
            if value.cget("text") != text or value.cget("text_color") != colour:
                value.configure(text=text, text_color=colour)


class WatchNotes(ctk.CTkFrame):
    """The notes above the apps. Each stays until it is closed or solved.

    Args:
        parent: The frame that holds the search row and the cards.
        after: The packed widget right above the notes.
        open_tool: Opens the app with this file name.
        tool_name: Returns the name of that app, or "" when it is missing.
    """

    TEXT_WIDTH = 260  # with less room than this for the text, the button goes below it

    def __init__(self, parent: ctk.CTkFrame, after: ctk.CTkBaseClass,
                 open_tool: Callable[[str], None], tool_name: Callable[[str], str]) -> None:
        super().__init__(parent, fg_color="transparent")
        self._after, self._open_tool, self._tool_name = after, open_tool, tool_name
        self._notes: Dict[str, ctk.CTkFrame] = {}

    def add(self, message: Message) -> None:
        """Show *message*; it replaces the older note of the same kind."""
        self.close(message.kind)
        if message.solved and not message.toast:
            return  # good news that needs no words: the old note is gone
        fill, colour = (theme.SURFACE, theme.GOOD) if message.solved else (theme.WARN_TINT, theme.WARN)
        note = ctk.CTkFrame(self, corner_radius=8, fg_color=fill)
        note.pack(fill="x", pady=(0, 6))
        note.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(note, text=message.title, height=20, anchor="w", text_color=colour,
                     font=ctk.CTkFont(size=13, weight="bold")).grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 0))
        words = ctk.CTkLabel(note, text=message.text, height=20, anchor="w", justify="left",
                             font=ctk.CTkFont(size=12), text_color=theme.TEXT)
        words.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 8))
        ctk.CTkButton(note, text="✕", width=30, height=28, fg_color="transparent",
                      command=lambda: self.close(message.kind)).grid(row=0, column=2, rowspan=2, padx=(4, 8))
        name = self._tool_name(message.tool) if message.tool else ""
        opener = ctk.CTkButton(note, text=f"Open {name}", height=28,
                               command=lambda: self._open_tool(message.tool)) if name else None

        def fit_text(event) -> None:
            scale = ctk.ScalingTracker.get_widget_scaling(note)
            width = int(event.width / scale) - 72  # close button and margins
            if opener is not None:
                needed = int(opener.winfo_reqwidth() / scale) + 8
                is_beside = width - needed >= self.TEXT_WIDTH
                if is_beside:
                    width -= needed
                    opener.grid(row=0, column=1, rowspan=2, columnspan=1, padx=(4, 0), pady=0, sticky="")
                else:
                    opener.grid(row=2, column=0, rowspan=1, columnspan=2, padx=12, pady=(0, 10), sticky="w")
            if width > 60 and words.cget("wraplength") != width:
                words.configure(wraplength=width)

        # Not words.bind: its width follows from the line breaks, so it would never rest.
        note.bind("<Configure>", fit_text)
        self._notes[message.kind] = note
        if not self.winfo_manager():
            self.pack(fill="x", padx=(6, 12), pady=(0, 4), after=self._after)

    def close(self, kind: str) -> None:
        """Remove the note of this kind, if there is one."""
        note = self._notes.pop(kind, None)
        if note is not None:
            note.destroy()
        if not self._notes:
            self.pack_forget()  # an empty frame would keep its height


class WatchSettings(ctk.CTkToplevel):
    """The window with one switch per check, and a test message."""

    def __init__(self, parent: ctk.CTk, watcher: Watcher) -> None:
        super().__init__(parent)
        self.title("Message settings")
        self.geometry("440x330")
        self.resizable(False, False)
        self._watcher = watcher
        ctk.CTkLabel(self, text="Tell me when", font=ctk.CTkFont(size=16, weight="bold")).pack(
            anchor="w", padx=20, pady=(16, 6))
        for kind in KINDS:
            self._add_switch(kind)
        ctk.CTkLabel(self, text="The toolbox watches only while it is open. It can be minimized.",
                     text_color=theme.TEXT_FAINT, font=ctk.CTkFont(size=12)).pack(anchor="w", padx=20, pady=(8, 0))
        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x", side="bottom", padx=20, pady=16)
        self._test = ctk.CTkButton(row, text="Send a test message", command=self._send_test)
        self._test.pack(side="left")
        self._answer = ctk.CTkLabel(row, text="", text_color=theme.TEXT_MUTED)
        self._answer.pack(side="left", padx=10)
        ctk.CTkButton(row, text="Close", width=80, command=self.destroy).pack(side="right")
        self.bind("<Escape>", lambda _e: self.destroy())
        theme.attach_popup(self, parent)

    def _add_switch(self, kind: str) -> None:
        title, detail = SWITCH_TEXTS[kind]
        value = ctk.BooleanVar(value=self._watcher.is_on(kind))
        ctk.CTkCheckBox(self, text=title, variable=value,
                        command=lambda: self._watcher.switch(kind, value.get())).pack(anchor="w", padx=20, pady=(8, 0))
        ctk.CTkLabel(self, text=detail, height=18, text_color=theme.TEXT_MUTED,
                     font=ctk.CTkFont(size=12)).pack(anchor="w", padx=52)

    def _send_test(self) -> None:
        self._test.configure(state="disabled")
        self._answer.configure(text="Sending...")

        def send() -> None:
            shown = show_toast("test", "This is a test", "Messages from the toolbox look like this.")
            safe_after(self, 0, lambda: self._show_answer(shown))

        threading.Thread(target=send, daemon=True, name="toast-test").start()

    def _show_answer(self, shown: bool) -> None:
        if self.winfo_exists():
            self._test.configure(state="normal")
            self._answer.configure(text="Sent." if shown else "Windows did not take it.")


class WatchView:
    """Connects the watcher with the launcher's window.

    Args:
        window: The launcher.
        watcher: The running watcher.
        lines: Where the state goes.
        notes: Where the messages go.
    """

    def __init__(self, window: ctk.CTk, watcher: Watcher, lines: WatchLines, notes: WatchNotes) -> None:
        self._window, self._watcher, self._lines, self._notes = window, watcher, lines, notes
        self._shown: Optional[Status] = None
        self._settings: Optional[WatchSettings] = None

    def refresh(self) -> None:
        """Show what is new. Call it from the window's own loop."""
        status = self._watcher.status
        if status is not self._shown:
            self._shown = status
            self._lines.show(status)
        while not self._watcher.messages.empty():
            self._notes.add(self._watcher.messages.get())

    def open_settings(self) -> None:
        """Open the switches, or bring them to the front."""
        if self._settings is not None and self._settings.winfo_exists():
            self._settings.lift()
            self._settings.focus_set()
            return
        self._settings = WatchSettings(self._window, self._watcher)


__all__ = ["WatchLines", "WatchNotes", "WatchSettings", "WatchView", "free_text"]
