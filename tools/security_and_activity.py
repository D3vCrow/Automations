"""
security_and_activity.py

SECURITY & ACTIVITY
- "Risks": the Security Audit, a scan of this PC with a baseline to compare with
- "Who used this PC": the Account Activity Monitor, with logins, camera and microphone
- One "Run as administrator" button for both

Each part lives in its own file and can still run alone (the portable EXEs do that).
"""

from __future__ import annotations

from typing import Any, Callable, Dict

import customtkinter as ctk

from tools import account_activity_monitor, security_audit
from tools._common import ui_theme as theme
from tools._common.elevate import is_admin, restart_as_admin

TOOL_NAME = "Security & Activity"
TOOL_DESCRIPTION = "Checks this PC for risks and shows who used it."
TOOL_SEARCH_WORDS = "security audit, account activity monitor, logins, camera, microphone, spy, startup, ports"

RISKS, ACTIVITY = "Risks", "Who used this PC"
_PARTS: Dict[str, Callable[..., Any]] = {RISKS: security_audit.App, ACTIVITY: account_activity_monitor.App}


class App(ctk.CTkFrame):
    """The window: a switch at the top, and the chosen part below it.

    Args:
        window: The window to fill.
    """

    def __init__(self, window: Any) -> None:
        super().__init__(window, fg_color="transparent")
        self._window = window
        self.parts: Dict[str, Any] = {}  # a part is built when it is opened first
        window.title(TOOL_NAME)
        window.geometry("1300x800")
        window.minsize(900, 600)

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=10, pady=(8, 2))
        self.switch = ctk.CTkSegmentedButton(top, values=list(_PARTS), height=32, command=self.show)
        self.switch.pack(side="left")
        if is_admin():
            ctk.CTkLabel(top, text="Running as administrator", text_color=theme.TEXT_FAINT).pack(side="right", padx=4)
        else:
            ctk.CTkButton(top, text="Run as administrator", width=160, command=self._restart_as_admin).pack(side="right")
            self._note = ctk.CTkLabel(top, text="Some checks need administrator rights", text_color=theme.TEXT_FAINT)
            self._note.pack(side="right", padx=10)
        self.pack(fill="both", expand=True)
        self.show(RISKS)

    def show(self, name: str) -> None:
        """Bring one part to the front; build it if this is its first time."""
        self.switch.set(name)
        for part in self.parts.values():
            part.pack_forget()
        if name not in self.parts:
            self.parts[name] = _PARTS[name](self, window=self._window)
        self.parts[name].pack(fill="both", expand=True)

    def _restart_as_admin(self) -> None:
        """Open this app again with full rights; this window then closes."""
        if self.parts[RISKS].scanning:
            self._note.configure(text="Wait until the audit is done")
        elif restart_as_admin(__file__):
            self.close()
        else:
            self._note.configure(text="Not started as administrator")

    def close(self) -> None:
        """Stop the background work of both parts and close the window."""
        for part in self.parts.values():
            part.running = False
        self._window.destroy()


def run_tool() -> None:
    """Tool entry point."""
    window = ctk.CTkToplevel()
    app = App(window)
    window.protocol("WM_DELETE_WINDOW", app.close)


if __name__ == "__main__":
    theme.apply_app_theme()
    main = ctk.CTk()
    main.protocol("WM_DELETE_WINDOW", App(main).close)
    main.mainloop()
