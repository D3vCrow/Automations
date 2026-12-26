"""Tests for tools/_common/watcher_ui.py. The windows are real, but nobody can see them."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ctk = pytest.importorskip("customtkinter")

from tools._common import watcher as w, watcher_ui as ui  # noqa: E402

LONG = "Only 6.8 GB free. It lost 16 GB within the last hour. Programs can fail to save their work. " * 3


@pytest.fixture(scope="module")
def window():
    """One window for all tests: Windows sometimes refuses a new one right after the last."""
    try:
        root = ctk.CTk()
    except Exception as exc:  # noqa: BLE001 - no screen on this machine
        pytest.skip(f"no window possible: {exc}")
    root.overrideredirect(True)  # never in front, never in the taskbar
    root.attributes("-alpha", 0.0)
    root.geometry("700x400-9000-9000")  # a withdrawn window would get no size events
    yield root
    root.destroy()


@pytest.fixture
def notes(window):
    content = ctk.CTkFrame(window)
    content.pack(fill="both", expand=True)
    top = ctk.CTkFrame(content, height=40)
    top.pack(fill="x")
    opened = []
    box = ui.WatchNotes(content, top, open_tool=opened.append, tool_name=lambda _id: "Folder Size Analyzer")
    box.root, box.opened = window, opened
    yield box
    content.destroy()


def texts(box):
    """Return the title and the text of every note."""
    return [[child.cget("text") for child in note.winfo_children() if isinstance(child, ctk.CTkLabel)]
            for note in box._notes.values()]


@pytest.mark.parametrize("width", [420, 700, 1100])
def test_the_text_finds_its_width_and_then_rests(notes, monkeypatch, width):
    """Each new line break once made the text narrower, which broke it again, without end."""
    breaks = []
    plain = ctk.CTkLabel.configure

    def count(self, *args, **kwargs):
        if "wraplength" in kwargs:
            breaks.append(kwargs["wraplength"])
            assert len(breaks) < 50, f"it never rests: {breaks[:6]}"
        return plain(self, *args, **kwargs)

    monkeypatch.setattr(ctk.CTkLabel, "configure", count)
    failed = []
    notes.root.report_callback_exception = lambda *error: failed.append(error[1])
    notes.root.geometry(f"{width}x400-9000-9000")
    notes.add(w.Message("drives", "Drive C: is almost full", LONG, "folder_size_analyzer.py"))
    for _ in range(20):
        notes.root.update()
    assert not failed
    assert 1 <= len(breaks) <= 4
    assert width * 0.3 < breaks[-1] < width


@pytest.mark.parametrize("width, is_beside", [(1100, True), (380, False)])
def test_the_button_goes_below_the_text_when_there_is_little_room(notes, width, is_beside):
    notes.root.geometry(f"{width}x400-9000-9000")
    notes.add(w.Message("drives", "Drive C: is almost full", LONG, "folder_size_analyzer.py"))
    for _ in range(10):
        notes.root.update()
    children = notes._notes["drives"].winfo_children()
    text = next(c for c in children if isinstance(c, ctk.CTkLabel) and c.cget("text") == LONG)
    button = next(c for c in children if isinstance(c, ctk.CTkButton) and c.cget("text").startswith("Open "))
    if is_beside:
        assert button.winfo_x() >= text.winfo_x() + text.winfo_width()
    else:
        assert button.winfo_y() >= text.winfo_y() + text.winfo_height()
        assert text.winfo_width() > width * 0.6


def test_a_newer_message_replaces_the_note_and_good_news_removes_it(notes):
    notes.add(w.Message("drives", "Drive C: is getting full", "19 GB free."))
    notes.add(w.Message("internet", "The internet is gone", "No answer since 12:00."))
    notes.add(w.Message("drives", "Drive C: is almost full", "Only 6.8 GB free."))
    assert texts(notes) == [["The internet is gone", "No answer since 12:00."],
                            ["Drive C: is almost full", "Only 6.8 GB free."]]
    notes.add(w.Message("drives", "Drive C: has space again", "146 GB free.", solved=True, toast=False))
    notes.add(w.Message("internet", "The internet is back", "It was gone for 6 minutes.", solved=True))
    assert texts(notes) == [["The internet is back", "It was gone for 6 minutes."]]
    notes.close("internet")
    assert not notes.winfo_manager()  # takes no room while there is nothing to tell


def test_the_button_opens_the_app_that_helps(notes):
    notes.add(w.Message("drives", "Drive C: is almost full", "Only 6.8 GB free.", "folder_size_analyzer.py"))
    buttons = [child for child in notes._notes["drives"].winfo_children() if isinstance(child, ctk.CTkButton)]
    next(b for b in buttons if b.cget("text") == "Open Folder Size Analyzer").invoke()
    assert notes.opened == ["folder_size_analyzer.py"]


@pytest.mark.parametrize("free, words", [
    (6.84, "6.8 GB free"), (131.2, "131 GB free"), (1433.6, "1.4 TB free"),
])
def test_free_space_in_words(free, words):
    assert ui.free_text(int(free * w.GB)) == words
