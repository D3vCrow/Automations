"""Tests for tools/security_and_activity.py: one window around two apps."""

from __future__ import annotations

import sys
import tkinter as tk
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import account_activity_monitor, security_and_activity as both, security_audit  # noqa: E402


def names(widget, kind):
    """Return the text of every widget of this kind below *widget*."""
    found = []
    for child in widget.winfo_children():
        if isinstance(child, kind):
            found.append(str(child.cget("text")))
        found += names(child, kind)
    return found


@pytest.fixture
def window(tmp_path, monkeypatch):
    """A transparent window off the screen. No part reads this PC or writes in the repo."""
    monkeypatch.setattr(both, "is_admin", lambda: False)
    monkeypatch.setattr(security_audit, "is_admin", lambda: False)
    monkeypatch.setattr(security_audit, "data_dir", lambda: tmp_path)
    monkeypatch.setattr(account_activity_monitor.App, "_worker_loop", lambda self: None)
    try:
        root = both.ctk.CTk()
    except Exception as exc:  # noqa: BLE001 - no screen on this machine
        pytest.skip(f"no window possible: {exc}")
    root.overrideredirect(True)
    root.attributes("-alpha", 0.0)
    yield root
    try:
        root.destroy()
    except tk.TclError:
        pass  # the test closed it


def test_the_launcher_shows_one_card_for_both():
    from Main import discover_tools

    tools, failures = discover_tools(PROJECT_ROOT / "tools")
    files = {tool["filename"] for tool in tools}
    assert not failures
    assert "security_and_activity.py" in files
    assert not files & {"security_audit.py", "account_activity_monitor.py"}


def test_every_part_names_a_tool_that_exists():
    for part in (security_audit, account_activity_monitor):
        assert (PROJECT_ROOT / "tools" / part.TOOL_PART_OF).is_file()
        assert callable(part.run_tool)  # it can still run alone


def test_the_second_part_is_built_only_when_it_is_opened(window):
    app = both.App(window)
    window.update()
    assert list(app.parts) == [both.RISKS] and window.title() == both.TOOL_NAME
    app.show(both.ACTIVITY)
    window.update()
    risks, activity = app.parts[both.RISKS], app.parts[both.ACTIVITY]
    assert activity.winfo_manager() and not risks.winfo_manager()
    assert window.title() == both.TOOL_NAME
    app.show(both.RISKS)
    app.show(both.ACTIVITY)
    assert app.parts[both.ACTIVITY] is activity  # not built again
    assert names(app, both.ctk.CTkButton).count("Run as administrator") == 1
    app.close()
    assert not risks.running and not activity.running


def test_the_restart_opens_the_whole_app_and_waits_for_a_running_audit(window, monkeypatch):
    asked = []
    monkeypatch.setattr(both, "restart_as_admin", lambda file: asked.append(Path(file).name))
    app = both.App(window)
    app.parts[both.RISKS].scanning = True
    app._restart_as_admin()
    assert not asked and "Wait" in app._note.cget("text")
    app.parts[both.RISKS].scanning = False
    app._restart_as_admin()  # the user said no
    assert asked == ["security_and_activity.py"]
    assert window.winfo_exists() and "Not started" in app._note.cget("text")
    monkeypatch.setattr(both, "restart_as_admin", lambda file: True)
    app._restart_as_admin()
    with pytest.raises(tk.TclError):
        window.winfo_exists()  # closed


@pytest.mark.parametrize("part, title", [(security_audit, "Security Audit"),
                                         (account_activity_monitor, "Account Activity Monitor")])
def test_alone_a_part_has_its_own_title_and_button(window, monkeypatch, part, title):
    monkeypatch.setattr(account_activity_monitor.ActivityMonitorEngine, "__init__",
                        lambda self: setattr(self, "_admin", False))
    app = part.App(window)
    window.update()
    assert window.title() == title
    assert names(app, both.ctk.CTkButton).count("Run as administrator") == 1
    app.running = False
