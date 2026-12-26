"""Tests for tools/_common/folder_history.py."""

from __future__ import annotations

import os
import sqlite3
import sys
import threading
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools._common import folder_history as fh  # noqa: E402

MB = 1024 * 1024
DAY = 86400.0
NOON = datetime(2026, 12, 24, 12).timestamp()


def grow(path: Path, size: int) -> None:
    """Make a file of *size* bytes without writing them."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as file:
        file.truncate(size)


def tree(root: Path) -> None:
    grow(root / "a.txt", 100)
    grow(root / "sub" / "b.bin", 200)
    grow(root / "sub" / "deep" / "c.bin", 300)
    grow(root / ".cache" / "big.bin", 9999)  # a dot folder can be the one that fills the drive
    (root / "empty").mkdir()


# ── measure_tree ─────────────────────────────────────────────────────

def test_every_folder_has_its_total_and_its_own_files(tmp_path):
    tree(tmp_path)
    found = {os.path.relpath(p, tmp_path): (f.total.size, f.total.files, f.loose.size)
             for p, f in fh.measure_tree(str(tmp_path)).items()}
    assert found == {
        ".": (10599, 4, 100), "sub": (500, 2, 200), os.path.join("sub", "deep"): (300, 1, 300),
        ".cache": (9999, 1, 9999), "empty": (0, 0, 0),
    }


def test_the_dates_come_from_the_oldest_and_the_newest_file(tmp_path):
    grow(tmp_path / "x" / "old", 1)
    grow(tmp_path / "x" / "new", 1)
    os.utime(tmp_path / "x" / "old", (1000, 1000))
    os.utime(tmp_path / "x" / "new", (2000, 3000))
    total = fh.measure_tree(str(tmp_path))[str(tmp_path)].total
    assert (total.accessed, total.modified) == (2000, 3000)
    assert 0 < total.created < float("inf")


def test_progress_names_only_the_folders_directly_inside(tmp_path):
    tree(tmp_path)
    seen = []
    fh.measure_tree(str(tmp_path), on_top_folder=seen.append)
    assert sorted(map(os.path.basename, seen)) == [".cache", "empty", "sub"]


def test_a_stopped_scan_leaves_out_the_unfinished_folder(tmp_path):
    for name in ("one", "two", "three"):
        grow(tmp_path / name / "in" / "f", 5)
        grow(tmp_path / name / "g", 5)
    stop, seen = threading.Event(), []

    def on_top(path):
        seen.append(path)
        if len(seen) == 2:
            stop.set()

    with pytest.raises(fh.ScanStopped) as stopped:
        fh.measure_tree(str(tmp_path), stop, on_top)
    left = stopped.value.args[0]
    assert left[seen[0]].total.size == 10  # finished before the stop
    assert seen[1] not in left and os.path.join(seen[1], "in") not in left
    assert left[str(tmp_path)].total.size == 10


# ── FolderHistory ────────────────────────────────────────────────────

@pytest.fixture
def history(tmp_path):
    return fh.FolderHistory(tmp_path / "history.db")


def scan(history, root, taken):
    folders = fh.measure_tree(str(root))
    history.add(str(root), folders, taken)
    return folders


def test_an_earlier_scan_tells_what_a_folder_was(history, tmp_path):
    root = tmp_path / "Root"
    grow(root / "Films" / "a", 5 * MB)
    grow(root / "small" / "b", 1000)
    grow(root / "loose.bin", 2 * MB)
    scan(history, root, NOON)
    grow(root / "Films" / "a", 9 * MB)
    scan(history, root, NOON + 60)
    newest, oldest = history.snapshots(str(root), before=NOON + 100)
    assert history.sizes(oldest.id, str(root)) == {"films": 5 * MB, "": 2 * MB}  # the small one is not kept
    assert history.sizes(newest.id, str(root).upper()) == {"films": 9 * MB, "": 2 * MB}
    assert [s.taken for s in history.snapshots(str(root), before=NOON + 60)] == [NOON]


def test_a_scan_of_the_drive_also_answers_for_a_folder_in_it(history, tmp_path):
    root = tmp_path / "root"
    grow(root / "users" / "temp" / "film" / "x", 3 * MB)
    grow(root / "users2" / "y", 3 * MB)
    scan(history, root, NOON)
    scan(history, root / "users2", NOON + 1)
    deep = str(root / "users" / "temp")
    (only,) = history.snapshots(deep, before=NOON + 100)
    assert history.sizes(only.id, deep) == {"film": 3 * MB}
    assert history.snapshots(str(tmp_path), before=NOON + 100) == []  # never measured


def test_a_drive_letter_is_a_root_like_any_other(history):
    folders = {"Q:\\": fh.Folder(fh.Stats(9 * MB), fh.Stats()), "Q:\\Users": fh.Folder(fh.Stats(9 * MB), fh.Stats())}
    if os.name != "nt":
        pytest.skip("Windows paths")
    history.add("Q:\\", folders, NOON)
    (only,) = history.snapshots("q:\\users", before=NOON + 1)
    assert history.sizes(only.id, "Q:\\") == {"q:\\": 9 * MB, "users": 9 * MB} or \
        history.sizes(only.id, "Q:\\") == {"users": 9 * MB}


def test_old_scans_are_thinned_to_one_a_day_and_twenty_in_all(history, tmp_path):
    root = tmp_path / "root"
    grow(root / "x", 2 * MB)
    for hour in range(5):
        scan(history, root, NOON - 3 * DAY + hour * 3600)
    for minute in range(3):
        scan(history, root, NOON + minute * 60)
    taken = [s.taken for s in history.snapshots(str(root), before=NOON + DAY)]
    assert taken == [NOON + 120, NOON + 60, NOON, NOON - 3 * DAY + 4 * 3600]
    for day in range(1, 40):
        scan(history, root, NOON + day * DAY)
    assert len(history.snapshots(str(root), before=NOON + 99 * DAY)) == fh.FolderHistory.KEEP
    with sqlite3.connect(tmp_path / "history.db") as db:  # nothing stays behind
        assert db.execute("SELECT COUNT(DISTINCT scan) FROM sizes").fetchone()[0] == fh.FolderHistory.KEEP
    db.close()


def test_a_damaged_history_is_put_aside_and_a_new_one_starts(tmp_path):
    path = tmp_path / "history.db"
    path.write_bytes(b"this is no database" * 100)
    history = fh.FolderHistory(path)
    assert history.snapshots(str(tmp_path), before=NOON) == []
    assert history.sizes(1, str(tmp_path)) == {}
    grow(tmp_path / "root" / "x", 2 * MB)
    scan(history, tmp_path / "root", NOON)
    assert len(history.snapshots(str(tmp_path / "root"), before=NOON + 1)) == 1
    assert path.with_suffix(".corrupt").exists()


def test_a_missing_place_for_the_history_stops_nothing(tmp_path):
    history = fh.FolderHistory(tmp_path / "no such folder" / "history.db")
    grow(tmp_path / "x", 10)
    scan(history, tmp_path, NOON)
    assert history.snapshots(str(tmp_path), before=NOON + 1) == []


@pytest.mark.parametrize("ages, picked", [([], None), ([60], 60), ([60, 1800, DAY], 1800), ([700, DAY], 700)])
def test_the_scan_to_compare_with_is_not_the_one_from_just_now(ages, picked):
    found = fh.pick([fh.Snapshot(i, NOON - age) for i, age in enumerate(ages)], NOON)
    assert (NOON - found.taken if found else None) == picked
