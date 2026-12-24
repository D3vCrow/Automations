"""Tests for the incident history: numbering in the monitor, and the repair script."""
from __future__ import annotations

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import network_stability_monitor as nsm  # noqa: E402
from tools._common import nsm_history as hist  # noqa: E402


# ---------- the monitor gives every incident its own row ----------

def _engine(folder: Path) -> nsm.NetworkStabilityEngine:
    return nsm.NetworkStabilityEngine(str(folder / "state.json"))


def _outage(engine: nsm.NetworkStabilityEngine, category: str = "ISP") -> None:
    engine.on_state_update("DOWN", category, "HIGH", "Internet unreachable", {})
    engine.on_state_update("OK", "DEGRADED", "INFO", "Stable", {})


def test_a_restart_does_not_overwrite_old_incidents(tmp_path):
    first = _engine(tmp_path)
    _outage(first, "ISP")
    second = _engine(tmp_path)  # the app was closed and opened again
    _outage(second, "GATEWAY")

    rows = second._db_load_incidents()
    assert [r["category"] for r in rows] == ["GATEWAY", "ISP"]
    assert all(r["end_time"] for r in rows)
    assert second.incidents.snapshot()[0].id == rows[0]["id"]


def test_an_incident_is_saved_later_when_the_database_was_busy(tmp_path, monkeypatch):
    engine = _engine(tmp_path)
    real = engine._db_conn

    def busy():
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(engine, "_db_conn", busy)
    engine.on_state_update("DOWN", "ISP", "HIGH", "Internet unreachable", {})
    monkeypatch.setattr(engine, "_db_conn", real)
    engine.on_state_update("DOWN", "ISP", "HIGH", "Internet unreachable", {})
    engine.on_state_update("OK", "DEGRADED", "INFO", "Stable", {})

    rows = engine._db_load_incidents()
    assert len(rows) == 1 and rows[0]["end_time"]
    assert engine.active_incidents == {}


# ---------- the "known good" router and DNS stay ----------

def test_saved_baseline_survives_a_start_with_another_router(tmp_path):
    _engine(tmp_path).start_baseline("192.168.1.1", ["192.168.1.1"], "192.168.1.5")
    engine = _engine(tmp_path)
    engine.start_baseline("10.0.0.66", ["10.0.0.66"], "10.0.0.5")
    engine.detect_config_changes("10.0.0.66", ["10.0.0.66"])

    assert engine.baseline_gateway == "192.168.1.1"
    titles = [e.title for e in engine.events.snapshot()]
    assert "Current gateway differs from baseline" in titles
    assert "Current DNS differs from baseline" in titles


# ---------- a dead DNS server is a failure, not "slow" ----------

DEAD = """DNS request timed out.
    timeout was 2 seconds.
Server:  UnKnown
Address:  192.0.2.1

DNS request timed out.
    timeout was 2 seconds.
"""
GOOD = """Server:  router.local
Address:  192.168.1.1

Non-authoritative answer:
Name:    google.com
Addresses:  2a00:1450:4017:80e::200e
\t  142.250.187.142
"""


@pytest.mark.parametrize("output,expected", [
    (DEAD, "FAIL"),
    (GOOD, "OK"),
    ("DNS request timed out.\n" + GOOD, "SLOW"),
    (GOOD.replace("\n\t  142.250.187.142", ""), "OK"),
    ("Server:  x\nAddress:  1.1.1.1\n\n*** x can't find a.b: Non-existent domain\n", "FAIL"),
    ("", "FAIL"),
])
def test_nslookup_state(monkeypatch, output, expected):
    monkeypatch.setattr(nsm, "safe_run", lambda *a, **k: (0, output, ""))
    assert nsm.nslookup("google.com", None)[0] == expected


# ---------- repairing the history ----------

def _incident(start: str, end: str, category: str = "ISP", severity: str = "HIGH", number: int = 1) -> dict:
    return {
        "id": number, "start_time": start, "end_time": end, "duration": "5s", "severity": severity,
        "category": category, "start_status": "DOWN" if severity == "HIGH" else "DEGRADED",
        "end_status": "OK", "cause": f"cause of {start}",
        "details": {"start_severity": severity, "start_category": category},
        "cause_timeline": [{"timestamp": start, "category": category, "reason": "r"}],
    }


@pytest.fixture
def broken(tmp_path):
    """A database where incident B was written over A and D over C, plus an intact E.

    The export files know only A.
    """
    a = _incident("2026-05-01 10:00:00", "2026-05-01 10:00:05")
    b = _incident("2026-05-02 10:00:00", "2026-05-02 10:00:05", "GATEWAY")
    c = _incident("2026-05-03 10:00:00", "2026-05-03 10:00:05", "DEGRADED", "WARN")
    d = _incident("2026-05-04 10:00:00", "2026-05-04 10:00:05")
    e = _incident("2026-05-05 10:00:00", "2026-05-05 10:00:05")

    def over(old: dict, new: dict) -> dict:
        kept = {k: old[k] for k in ("start_time", "category", "start_status")}
        return {**new, **kept}

    nsm.NetworkStabilityEngine(str(tmp_path / "state.json"))
    db = tmp_path / "network_incidents.db"
    hist.write_history(db, [over(a, b), over(c, d), e])
    exports = tmp_path / "exports"
    exports.mkdir()
    unfinished = {**a, "end_time": "", "duration": ""}
    for name, content in (("1", [unfinished]), ("2", [a])):
        (exports / f"network_export_{name}.json").write_text(
            json.dumps({"incidents": content}), encoding="utf-8")
    return db, exports, {"a": a, "b": b, "c": c, "d": d, "e": e}


def test_rebuild_brings_back_both_incidents_of_a_damaged_row(broken):
    db, exports, real = broken
    history, counts = hist.merge(hist.load_exports(exports), hist.read_db(db))
    by_start = {inc["start_time"]: inc for inc in history}

    assert len(history) == 5
    for name in "abde":
        want = {k: real[name][k] for k in hist.COLUMNS}
        assert by_start[real[name]["start_time"]] == want, name
    lost = by_start[real["c"]["start_time"]]
    assert (lost["category"], lost["severity"], lost["end_time"]) == ("DEGRADED", "WARN", "")
    assert counts["only start and category left"] == 1


def test_dry_run_changes_nothing_and_a_real_run_keeps_a_copy(broken, capsys):
    db, exports, _real = broken
    args = ["--db", str(db), "--exports", str(exports)]
    before = hist.read_db(db)
    assert hist.main([*args, "--dry-run"]) == 0
    assert hist.read_db(db) == before
    assert len(list(db.parent.glob("*.db"))) == 1

    assert hist.main(args) == 0
    backup = next(db.parent.glob("*.before-rebuild-*.db"))
    assert hist.read_db(backup) == before
    assert len(hist.read_db(db)) == 5
    with closing(sqlite3.connect(db)) as con:
        assert con.execute("SELECT max(id) FROM incidents").fetchone()[0] == 5

    # Running it twice changes nothing more.
    after = hist.read_db(db)
    assert hist.main(args) == 0
    assert [r["start_time"] for r in hist.read_db(db)] == [r["start_time"] for r in after]
