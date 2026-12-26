"""Folder sizes: measured in one walk, and remembered from scan to scan.

:func:`measure_tree` gives the size of every folder below a root. A
:class:`FolderHistory` keeps those sizes, so a later scan can say what grew.
"""

from __future__ import annotations

import os
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from tools._common.fast_walk import walk_files
from tools._common.logging import get_logger

log = get_logger("folder_history")

SMALLEST = 1024 * 1024  # smaller folders are not remembered; nobody looks for them
_LOOSE = ""  # the name under which the files directly in a folder are kept


@dataclass
class Stats:
    """What a pile of files adds up to."""

    size: int = 0
    files: int = 0
    created: float = float("inf")
    modified: float = 0.0
    accessed: float = 0.0

    def add(self, other: "Stats") -> None:
        """Count *other* in as well."""
        self.size += other.size
        self.files += other.files
        self.created = min(self.created, other.created)
        self.modified = max(self.modified, other.modified)
        self.accessed = max(self.accessed, other.accessed)


@dataclass
class Folder:
    """One folder: all files below it, and the files directly in it."""

    total: Stats
    loose: Stats


class ScanStopped(Exception):
    """The user pressed Stop."""


def key_of(path: str) -> str:
    """Return *path* in the one spelling that Windows treats as the same."""
    return os.path.normcase(os.path.abspath(path))


def measure_tree(
    root: str,
    stop: Optional[threading.Event] = None,
    on_top_folder: Optional[Callable[[str], None]] = None,
) -> Dict[str, Folder]:
    """Measure *root* and every folder below it in one walk.

    Args:
        root: An absolute path.
        stop: Ends the walk early when set.
        on_top_folder: Called with each folder directly in *root* when its turn comes.

    Returns:
        Path -> :class:`Folder`, the root first. Paths are spelled as on the disk.

    Raises:
        ScanStopped: *stop* was set. The exception's first argument holds the
            result without the folder that was not finished.
    """
    folders: Dict[str, Folder] = {}
    loose = Stats()
    top = ""

    def open_folder(path: str) -> None:
        nonlocal loose, top
        loose = Stats()
        folders[path] = Folder(Stats(), loose)
        if os.path.dirname(path) == root and path != root:
            top = path
            if on_top_folder is not None:
                on_top_folder(path)

    is_stopped = False
    for _entry, st in walk_files(root, on_dir=open_folder):
        if stop is not None and stop.is_set():
            is_stopped = True
            break
        loose.size += st.st_size
        loose.files += 1
        # The dates come with the listing, so they cost nothing extra.
        loose.created = min(loose.created, st.st_ctime)
        loose.modified = max(loose.modified, st.st_mtime)
        loose.accessed = max(loose.accessed, st.st_atime)

    if is_stopped and top:
        unfinished = (top, top + os.sep)
        folders = {p: f for p, f in folders.items() if p != unfinished[0] and not p.startswith(unfinished[1])}
    # A folder is always opened before the ones in it, so backwards every
    # total is complete before it is added to the folder above.
    for path in reversed(folders):
        folder = folders[path]
        folder.total.add(folder.loose)
        above = folders.get(os.path.dirname(path))
        if above is not None and path != root:
            above.total.add(folder.total)
    if is_stopped:
        raise ScanStopped(folders)
    return folders


@dataclass(frozen=True)
class Snapshot:
    """One remembered scan."""

    id: int
    taken: float

    def words(self) -> str:
        """Return for example "24 Dec 2026, 22:10"."""
        moment = datetime.fromtimestamp(self.taken)
        return f"{moment.day} {moment:%b %Y, %H:%M}"


class FolderHistory:
    """The remembered scans, in one small database.

    A broken or locked database never stops a scan; there is just no
    comparison then.

    Args:
        path: The database file.
    """

    KEEP = 20  # scans per scanned folder

    def __init__(self, path: Path) -> None:
        self._path = path

    def _open(self) -> sqlite3.Connection:
        db = sqlite3.connect(self._path, timeout=5)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, root TEXT, taken REAL)")
            db.execute("CREATE TABLE IF NOT EXISTS sizes (scan INTEGER, parent TEXT, name TEXT, size INTEGER, "
                       "PRIMARY KEY (scan, parent, name)) WITHOUT ROWID")
        except sqlite3.Error:
            db.close()
            raise
        return db

    def add(self, root: str, folders: Dict[str, Folder], taken: Optional[float] = None) -> None:
        """Remember a complete scan of *root*."""
        taken = time.time() if taken is None else taken
        try:
            self._write(key_of(root), folders, taken)
        except sqlite3.DatabaseError as exc:
            log.warning("history not usable, a new one starts: %s", exc)
            if isinstance(exc, sqlite3.OperationalError):
                return  # only busy or read-only: the file itself is fine
            try:
                self._path.replace(self._path.with_suffix(".corrupt"))
                self._write(key_of(root), folders, taken)
            except (OSError, sqlite3.Error) as again:
                log.warning("history not written: %s", again)

    def _write(self, root: str, folders: Dict[str, Folder], taken: float) -> None:
        def rows() -> Iterable[Tuple[str, str, int]]:
            for path, folder in folders.items():
                path = os.path.normcase(path)
                if folder.total.size >= SMALLEST:
                    yield os.path.dirname(path), os.path.basename(path) or path, folder.total.size
                if folder.loose.size >= SMALLEST:
                    yield path, _LOOSE, folder.loose.size

        with closing(self._open()) as db, db:
            scan = db.execute("INSERT INTO scans (root, taken) VALUES (?, ?)", (root, taken)).lastrowid
            db.executemany("INSERT OR REPLACE INTO sizes VALUES (?, ?, ?, ?)",
                           ((scan, parent, name, size) for parent, name, size in rows()))
            for old in self._too_many(db, root, taken):
                db.execute("DELETE FROM sizes WHERE scan = ?", (old,))
                db.execute("DELETE FROM scans WHERE id = ?", (old,))

    def _too_many(self, db: sqlite3.Connection, root: str, now: float) -> List[int]:
        """Return the scans to forget: beyond the first day, one per day is enough."""
        keep: List[int] = []
        drop: List[int] = []
        days = set()
        for scan, taken in db.execute("SELECT id, taken FROM scans WHERE root = ? ORDER BY taken DESC, id DESC", (root,)):
            day = datetime.fromtimestamp(taken).date()
            is_double = now - taken > 86400 and day in days
            days.add(day)
            (drop if is_double or len(keep) >= self.KEEP else keep).append(scan)
        return drop

    def snapshots(self, folder: str, before: float) -> List[Snapshot]:
        """Return the scans older than *before* that measured *folder*, newest first."""
        wanted = key_of(folder)
        try:
            with closing(self._open()) as db:
                found = db.execute("SELECT id, taken, root FROM scans WHERE taken < ? ORDER BY taken DESC",
                                   (before,)).fetchall()
        except sqlite3.Error as exc:
            log.warning("history not read: %s", exc)
            return []
        return [Snapshot(scan, taken) for scan, taken, root in found
                if wanted == root or wanted.startswith(root.rstrip(os.sep) + os.sep)]

    def sizes(self, scan: int, folder: str) -> Dict[str, int]:
        """Return name -> size for everything that was directly in *folder*.

        Names are in the spelling of :func:`key_of`. The files directly in the
        folder are under "".
        """
        try:
            with closing(self._open()) as db:
                return dict(db.execute("SELECT name, size FROM sizes WHERE scan = ? AND parent = ?",
                                       (scan, key_of(folder))))
        except sqlite3.Error as exc:
            log.warning("history not read: %s", exc)
            return {}


def pick(snapshots: List[Snapshot], now: float, rest: float = 600.0) -> Optional[Snapshot]:
    """Return the best scan to compare with: the newest one that is not from just now."""
    return next((s for s in snapshots if now - s.taken >= rest), snapshots[0] if snapshots else None)


__all__ = ["Folder", "FolderHistory", "ScanStopped", "SMALLEST", "Snapshot", "Stats", "key_of", "measure_tree", "pick"]
