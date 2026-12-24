"""Tests for the helpers behind the 2026-12 speed round.

Covers ``_common.fast_walk``, ``_common.tree_sync``, ``_common.ui_fast`` and
``BackgroundAlertStore``. No window is opened: the table and the widget are
small fakes that record what was asked of them.
"""

from __future__ import annotations

import os
import sqlite3
import time

import pytest

from tools._common.alert_store import AlertStore, BackgroundAlertStore
from tools._common.fast_walk import dir_size, first_symlink, walk_files
from tools._common.tree_sync import sync_rows
from tools._common.ui_fast import run_in_steps


# -- fast_walk ---------------------------------------------------------------


@pytest.fixture
def tree_dir(tmp_path):
    (tmp_path / "a.txt").write_bytes(b"x" * 10)
    (tmp_path / "sub" / "deep").mkdir(parents=True)
    (tmp_path / "sub" / "b.txt").write_bytes(b"x" * 20)
    (tmp_path / "sub" / "deep" / "c.txt").write_bytes(b"x" * 30)
    (tmp_path / ".hidden").mkdir()
    (tmp_path / ".hidden" / "d.txt").write_bytes(b"x" * 40)
    return tmp_path


def _os_walk_size(path) -> int:
    return sum(
        os.path.getsize(os.path.join(root, name))
        for root, _dirs, files in os.walk(path)
        for name in files
    )


def test_dir_size_matches_os_walk(tree_dir):
    assert dir_size(str(tree_dir)) == _os_walk_size(tree_dir) == 100


def test_dir_size_of_missing_folder_is_zero(tmp_path):
    assert dir_size(str(tmp_path / "nope")) == 0


def test_walk_files_skips_named_folders(tree_dir):
    names = {e.name for e, _st in walk_files(str(tree_dir), skip_dir=lambda n: n.startswith("."))}
    assert names == {"a.txt", "b.txt", "c.txt"}


def test_walk_files_reports_each_folder(tree_dir):
    seen: list[str] = []
    list(walk_files(str(tree_dir), on_dir=seen.append))
    assert len(seen) == 4  # root, sub, sub/deep, .hidden


def test_walk_does_not_enter_a_junction(tree_dir, tmp_path_factory):
    if os.name != "nt":
        pytest.skip("junctions are a Windows feature")
    import _winapi

    outside = tmp_path_factory.mktemp("outside")
    (outside / "big.bin").write_bytes(b"x" * 5000)
    _winapi.CreateJunction(str(outside), str(tree_dir / "link"))
    assert dir_size(str(tree_dir)) == 100


def test_first_symlink(tree_dir):
    assert first_symlink(str(tree_dir)) is None
    link = tree_dir / "sub" / "deep" / "link"
    try:
        os.symlink(tree_dir / "a.txt", link)
    except OSError:
        pytest.skip("this account may not create symlinks")
    assert first_symlink(str(tree_dir)) == str(link)


# -- tree_sync ---------------------------------------------------------------


class FakeTree:
    """The five Treeview calls sync_rows uses, with a call log."""

    def __init__(self):
        self.rows: dict[str, tuple] = {}
        self.order: list[str] = []
        self.calls: list[str] = []

    def get_children(self):
        return tuple(self.order)

    def delete(self, *iids):
        self.calls.append("delete")
        for iid in iids:
            del self.rows[iid]
            self.order.remove(iid)

    def insert(self, _parent, _index, iid, values, tags):
        self.calls.append("insert")
        self.rows[iid] = (values, tags)
        self.order.append(iid)

    def item(self, iid, values, tags):
        self.calls.append("item")
        self.rows[iid] = (values, tags)

    def set_children(self, _parent, *iids):
        self.calls.append("set_children")
        self.order = list(iids)


def test_sync_rows_touches_nothing_when_nothing_changed():
    tree = FakeTree()
    rows = [("p1", ("a", 1), ()), ("p2", ("b", 2), ())]
    assert sync_rows(tree, rows) == 2
    tree.calls.clear()
    assert sync_rows(tree, rows) == 0
    assert tree.calls == []


def test_sync_rows_changes_only_the_difference():
    tree = FakeTree()
    sync_rows(tree, [("p1", ("a",), ()), ("p2", ("b",), ()), ("p3", ("c",), ())])
    tree.calls.clear()
    changed = sync_rows(tree, [("p4", ("d",), ()), ("p3", ("c",), ()), ("p1", ("A",), ("hot",))])
    assert changed == 3
    assert tree.order == ["p4", "p3", "p1"]
    assert tree.rows["p1"] == (("A",), ("hot",))
    assert sorted(tree.calls) == ["delete", "insert", "item", "set_children"]


def test_sync_rows_ignores_a_repeated_id():
    tree = FakeTree()
    sync_rows(tree, [("p1", ("first",), ()), ("p1", ("second",), ())])
    assert tree.rows == {"p1": (("first",), ())}


# -- ui_fast -----------------------------------------------------------------


class FakeWidget:
    """Keeps ``after`` callbacks in a list so the test decides when they run."""

    def __init__(self):
        self.waiting = []

    def after(self, _ms, callback):
        self.waiting.append(callback)
        return "id"

    def run_all(self):
        slices = 0
        while self.waiting:
            self.waiting.pop(0)()
            slices += 1
        return slices


def test_run_in_steps_finishes_in_several_slices():
    done = []

    def steps():
        for i in range(6):
            time.sleep(0.004)
            done.append(i)
            yield

    widget = FakeWidget()
    run_in_steps(widget, steps(), budget_ms=5)
    assert 0 < len(done) < 6
    assert widget.run_all() >= 2
    assert done == list(range(6))


def test_run_in_steps_stops_after_close():
    done = []

    def steps():
        for i in range(100):
            time.sleep(0.002)
            done.append(i)
            yield

    widget, work = FakeWidget(), steps()
    run_in_steps(widget, work, budget_ms=3)
    count = len(done)
    work.close()
    widget.run_all()
    assert len(done) == count


# -- BackgroundAlertStore ----------------------------------------------------


def _alert(title: str) -> dict:
    return {"timestamp": "2026-12-24 12:00:00", "severity": "HIGH", "category": "TEST",
            "title": title, "details": {}}


def test_background_store_saves_alerts_and_updates(tmp_path):
    db = str(tmp_path / "alerts.db")
    store = BackgroundAlertStore(db)
    first = store.insert(_alert("one"), ts_epoch=time.time())
    store.insert(_alert("two"), ts_epoch=time.time())
    store.update_seen(first, 7, "2026-12-24 12:05:00")
    assert store.count() == 2
    store.close()

    with sqlite3.connect(db) as con:
        rows = dict(con.execute("SELECT title, count FROM alerts"))
    con.close()
    assert rows == {"one": 7, "two": 1}


def test_background_store_does_not_wait_for_a_locked_database(tmp_path):
    db = str(tmp_path / "alerts.db")
    AlertStore(db)
    blocker = sqlite3.connect(db, isolation_level=None)
    blocker.execute("BEGIN IMMEDIATE")
    store = BackgroundAlertStore(db)
    started = time.perf_counter()
    for i in range(50):
        store.insert(_alert(str(i)), ts_epoch=time.time())
    waited = time.perf_counter() - started
    blocker.execute("COMMIT")
    blocker.close()
    assert waited < 0.2
    assert store.count() == 50
    store.close()


def test_failed_save_never_updates_another_alert(tmp_path, monkeypatch):
    store = BackgroundAlertStore(str(tmp_path / "alerts.db"))
    real_apply = store._apply

    def broken_apply(con, op, new_ids):
        real_apply(con, op, new_ids)
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(store, "_apply", broken_apply)
    lost = store.insert(_alert("lost"), ts_epoch=time.time())
    store.flush()
    monkeypatch.setattr(store, "_apply", real_apply)

    store.insert(_alert("kept"), ts_epoch=time.time())
    store.flush()
    store.update_seen(lost, 99, "2026-12-24 12:05:00")
    saved = store.load()
    store.close()
    assert [a["title"] for a in saved] == ["kept"]
    assert saved[0]["details"].get("_count", 1) == 1


def test_background_store_can_be_used_again_after_close(tmp_path):
    store = BackgroundAlertStore(str(tmp_path / "alerts.db"))
    store.insert(_alert("one"), ts_epoch=time.time())
    store.close()
    store.insert(_alert("two"), ts_epoch=time.time())
    assert store.count() == 2
    store.close()
