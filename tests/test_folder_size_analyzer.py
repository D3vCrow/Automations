"""Tests for tools/folder_size_analyzer.py — utilities + data model (Plan B / B4).

Covers:
    * format_size across the 0 B / B / KB / MB / GB / TB boundaries.
    * format_date on the zero-timestamp sentinel and a known epoch.
    * format_change: what is worth telling.
    * get_drive_info on a valid path + graceful fallback on a bogus path.
    * FolderInfo defaults + documented always-True __lt__ quirk.
    * The real window, off the screen: what grew, and folders that open at once.

The scan itself is tested in test_folder_history.py.
"""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import folder_size_analyzer as fsa  # noqa: E402


# ── format_size ──────────────────────────────────────────────────────

def test_format_size_zero():
    assert fsa.format_size(0) == "0 B"


def test_format_size_bytes_uses_integer_suffix():
    assert fsa.format_size(512) == "512 B"
    assert fsa.format_size(1023) == "1023 B"


def test_format_size_kb_mb_gb_tb_boundaries():
    assert fsa.format_size(1024) == "1.0 KB"
    assert fsa.format_size(1024 * 1024) == "1.0 MB"
    assert fsa.format_size(1024 ** 3) == "1.0 GB"
    assert fsa.format_size(1024 ** 4) == "1.0 TB"


def test_format_size_mid_unit_rounds_to_one_decimal():
    assert fsa.format_size(1_536) == "1.5 KB"  # 1.5 KB exact
    assert fsa.format_size(2_500_000) == "2.4 MB"  # rounds down via %.1f


# ── format_date ──────────────────────────────────────────────────────

def test_format_date_zero_returns_unknown():
    assert fsa.format_date(0) == "Unknown"


def test_format_date_formats_to_minute_resolution():
    # Use a fixed local-time instant; compare against datetime for tz-safety.
    ts = datetime(2026, 4, 17, 9, 30, 45).timestamp()
    assert fsa.format_date(ts) == "2026-04-17 09:30"


# ── format_change ────────────────────────────────────────────────────

@pytest.mark.parametrize("change, words", [
    (None, ""), (0, ""), (1000, ""), (-1000, ""), (3 * 1024 ** 3, "+3.0 GB"), (-5 * 1024 ** 2, "-5.0 MB"),
])
def test_format_change_tells_only_what_matters(change, words):
    assert fsa.format_change(change) == words


# ── get_drive_info ───────────────────────────────────────────────────

def test_get_drive_info_returns_positive_totals_for_real_path(tmp_path):
    info = fsa.get_drive_info(str(tmp_path))
    assert set(info.keys()) == {"total", "used", "free"}
    assert info["total"] > 0
    assert info["used"] >= 0
    assert info["free"] >= 0


def test_get_drive_info_returns_zeros_for_bogus_path():
    info = fsa.get_drive_info("Z:\\definitely-not-a-real-drive-xyzzy")
    assert info == {"total": 0, "used": 0, "free": 0}


# ── FolderInfo ───────────────────────────────────────────────────────

def test_folder_info_defaults(tmp_path):
    info = fsa.FolderInfo(str(tmp_path))
    assert info.path == str(tmp_path)
    assert info.name == tmp_path.name
    assert info.size == 0
    assert info.file_count == 0
    assert info.created_time == 0
    assert info.modified_time == 0
    assert info.accessed_time == 0
    assert info.size_percentage == 0.0


def test_folder_info_lt_always_true_is_overridden_by_sort_key():
    """__lt__ returns True unconditionally; sorting relies on explicit keys."""
    a = fsa.FolderInfo("a")
    b = fsa.FolderInfo("b")
    # Documents the current contract — if sort() is ever called without a key,
    # results will not be meaningful.
    assert (a < b) is True
    assert (b < a) is True


# ── The window ───────────────────────────────────────────────────────

@pytest.fixture
def app(tmp_path, monkeypatch):
    """The real window, transparent and off the screen, on a small folder of its own."""
    monkeypatch.setattr(fsa, "HISTORY_PATH", tmp_path / "history.db")
    monkeypatch.setattr(fsa.threading, "Thread", AtOnce)
    monkeypatch.setattr(fsa.os.path, "expanduser", lambda _path: str(tmp_path / "home"))
    grow(tmp_path / "home" / "Films" / "2026" / "a", 5)
    grow(tmp_path / "home" / "Old" / "b", 3)
    try:
        root = fsa.ctk.CTk()
    except fsa.tk.TclError as exc:
        pytest.skip(f"no window possible: {exc}")
    root.overrideredirect(True)
    root.attributes("-alpha", 0.0)
    window = fsa.FolderSizeAnalyzerApp(root)
    root.geometry("1200x800-9000-9000")
    wait(window)
    yield window
    root.destroy()


def grow(path: Path, megabytes: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as file:
        file.truncate(megabytes * 1024 ** 2)


class AtOnce:
    """A thread that runs in its start(): without a main loop, no other thread can reach the window."""

    def __init__(self, target, daemon):
        self.start = target


def wait(window) -> None:
    window.update()
    assert not window.is_scanning


def table(window):
    """Return name -> (size, change) as the user reads it."""
    rows = [window.tree.item(row, "values") for row in window.tree.get_children()]
    return {row[0]: (row[1], row[2]) for row in rows}


def test_the_second_scan_shows_what_grew_shrank_and_went(app, tmp_path):
    home = tmp_path / "home"
    assert table(app) == {"Films": ("5.0 MB", ""), "Old": ("3.0 MB", "")}
    assert "No earlier scan" in app.compare_label.cget("text")
    grow(home / "Films" / "2026" / "a", 9)
    grow(home / "New" / "c", 2)
    grow(home / "loose.bin", 1)
    (home / "Old" / "b").unlink()
    (home / "Old").rmdir()
    app._start_scan()
    wait(app)
    assert table(app) == {"Films": ("9.0 MB", "+4.0 MB"), "New": ("2.0 MB", "+2.0 MB"),
                          fsa.LOOSE_NAME: ("1.0 MB", "+1.0 MB")}
    assert app.compare_label.cget("text").startswith("7.0 MB more, 3.0 MB less (gone: old)")
    app._sort_by_title("Change")
    assert list(table(app)) == ["Films", "New", fsa.LOOSE_NAME]


def test_a_folder_below_the_scan_opens_at_once_with_its_own_changes(app, tmp_path, monkeypatch):
    grow(tmp_path / "home" / "Films" / "2026" / "a", 9)
    app._start_scan()
    wait(app)
    monkeypatch.setattr(app, "_start_scan", lambda: pytest.fail("it scanned again"))
    app._open_folder(str(tmp_path / "home" / "Films"))
    assert table(app) == {"2026": ("9.0 MB", "+4.0 MB")}
    assert "press Scan to measure again" in app.status_label.cget("text")
    app._go_up()
    assert set(table(app)) == {"Films", "Old"}


def test_a_folder_the_scan_does_not_know_is_scanned(app, tmp_path):
    grow(tmp_path / "other" / "x" / "y", 2)
    app._open_folder(str(tmp_path / "other"))
    assert app.is_scanning
    wait(app)
    assert table(app) == {"x": ("2.0 MB", "")}


def test_a_stopped_scan_is_not_remembered(app, tmp_path, monkeypatch):
    monkeypatch.setattr(fsa, "measure_tree", lambda *_: (_ for _ in ()).throw(fsa.ScanStopped({})))
    before = len(app.history.snapshots(str(tmp_path / "home"), before=float("inf")))
    app._start_scan()
    wait(app)
    assert "Stopped early" in app.status_label.cget("text")
    assert len(app.history.snapshots(str(tmp_path / "home"), before=float("inf"))) == before
