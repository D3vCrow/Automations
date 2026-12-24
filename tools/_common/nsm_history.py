"""Repair the Network Stability Monitor's incident history.

Until 24 December 2026 the monitor numbered its incidents from 1 on every
start. The database already had those numbers, so new incidents were refused,
and closing one overwrote an old row with its data. The daily export files
still hold the originals. This builds the history again from both sources.

Usage, with the monitor closed::

    python -m tools._common.nsm_history --dry-run
    python -m tools._common.nsm_history
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parents[1]
DB_PATH = TOOLS_DIR / "network_incidents.db"
EXPORT_DIR = TOOLS_DIR.parent / "exports"

COLUMNS = ("start_time", "end_time", "duration", "severity", "category",
           "start_status", "end_status", "cause", "details", "cause_timeline")
_JSON_COLUMNS = ("details", "cause_timeline")
_TIME = "%Y-%m-%d %H:%M:%S"

Incident = Dict[str, Any]
Key = Tuple[str, str]


def _seconds_apart(first: str, second: str) -> float:
    return abs((datetime.strptime(first, _TIME)
                - datetime.strptime(second, _TIME)).total_seconds())


def load_exports(folder: Path, unreadable: Optional[List[str]] = None) -> List[Incident]:
    """Return each incident of the export files once, the finished copy if there is one.

    Args:
        folder: Where the export files are.
        unreadable: Pass a list to skip files that are damaged or no export;
            their names are added to it. Without it such a file raises.
    """
    found: Dict[Tuple[str, str, int], Incident] = {}
    # Every JSON file, because exports can also be saved under another name.
    for path in sorted(folder.glob("*.json")):
        try:
            for inc in json.loads(path.read_text(encoding="utf-8")).get("incidents", []):
                key = (inc["start_time"], inc["category"], inc["id"])
                if key not in found or (inc.get("end_time") and not found[key].get("end_time")):
                    found[key] = {name: inc.get(name) for name in COLUMNS}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            if unreadable is None:
                raise
            unreadable.append(path.name)
    return list(found.values())


def split_row(row: Incident) -> Tuple[Incident, Optional[Incident]]:
    """Split a database row into its own incident and the one written over it.

    An overwritten row keeps its own start time, category and first status.
    Everything else in it belongs to the later incident.

    Returns:
        ``(own, later)``. *later* is None when the row is intact.
    """
    timeline = row["cause_timeline"] or []
    details = row["details"] or {}
    first = timeline[0] if timeline else None
    if first is None or (first["category"] == row["category"]
                         and _seconds_apart(first["timestamp"], row["start_time"]) <= 2):
        return row, None
    # The monitor stores DOWN always as HIGH, and DEGRADED only from WARN up.
    own = {**row, "end_time": "", "duration": "", "cause": "",
           "severity": "HIGH" if row["start_status"] == "DOWN" else "WARN",
           "details": {"note": "End and cause were lost to a numbering bug."},
           "cause_timeline": []}
    severity = details.get("start_severity") or row["severity"]
    later = {**row, "start_time": first["timestamp"], "category": first["category"],
             "start_status": "DOWN" if severity == "HIGH" else "DEGRADED"}
    return own, later


def merge(exported: Iterable[Incident], rows: Iterable[Incident]) -> Tuple[List[Incident], Counter]:
    """Combine both sources, oldest first. The exports win: nothing overwrote them."""
    history = list(exported)
    known = {(inc["start_time"], inc["category"]) for inc in history}
    counts: Counter = Counter({"from the exports": len(history)})

    def add(inc: Incident, label: str) -> None:
        key: Key = (inc["start_time"], inc["category"])
        if key not in known:
            known.add(key)
            history.append(inc)
            counts[label] += 1

    split = [split_row(row) for row in rows]
    # Complete data first, so that a half-lost copy never takes its place.
    for own, later in split:
        if later is None:
            add(own, "only in the database, intact")
    for _own, later in split:
        if later is not None:
            add(later, "rescued from rows they were written over")
    for own, later in split:
        if later is not None:
            add(own, "only start and category left")
    history.sort(key=lambda inc: inc["start_time"])
    return history, counts


def read_db(path: Path) -> List[Incident]:
    """Return all rows of the incident database."""
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as con:
        con.row_factory = sqlite3.Row
        rows = [dict(r) for r in con.execute(f"SELECT {', '.join(COLUMNS)} FROM incidents ORDER BY id")]
    for row in rows:
        for name in _JSON_COLUMNS:
            row[name] = json.loads(row[name]) if row[name] else None
    return rows


def write_history(path: Path, history: List[Incident]) -> None:
    """Replace the table's rows in one step: all of them or none."""
    marks = ", ".join("?" * len(COLUMNS))
    with closing(sqlite3.connect(path)) as con, con:
        con.execute("DELETE FROM incidents")
        con.executemany(
            f"INSERT INTO incidents (id, {', '.join(COLUMNS)}) VALUES (?, {marks})",
            [(number, *(json.dumps(inc[name] or ([] if name == "cause_timeline" else {}),
                                   ensure_ascii=False)
                        if name in _JSON_COLUMNS else inc[name] for name in COLUMNS))
             for number, inc in enumerate(history, 1)])


def main(argv: Optional[List[str]] = None) -> int:
    """Rebuild the history; keeps a copy of the old database."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", type=Path, default=DB_PATH)
    parser.add_argument("--exports", type=Path, default=EXPORT_DIR)
    parser.add_argument("--dry-run", action="store_true", help="Only report, change nothing.")
    args = parser.parse_args(argv)

    rows = read_db(args.db)
    history, counts = merge(load_exports(args.exports), rows)
    print(f"Rows now: {len(rows)}. After the rebuild: {len(history)}")
    for label, number in counts.items():
        print(f"  {number:>6}  {label}")
    if args.dry_run:
        return 0

    backup = args.db.with_name(f"{args.db.stem}.before-rebuild-{datetime.now():%Y%m%d-%H%M%S}.db")
    with closing(sqlite3.connect(args.db)) as source, closing(sqlite3.connect(backup)) as target:
        source.backup(target)
    write_history(args.db, history)
    print(f"Done. The old database is kept as {backup.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
