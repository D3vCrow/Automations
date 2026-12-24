"""Fast folder walking built on ``os.scandir``.

``os.walk`` plus ``os.path.getsize`` asks Windows for every file twice: once to
list it and once to stat it. ``os.scandir`` already returns the size and dates
with the listing, so :func:`walk_files` never touches a file a second time. On
a 130,000-file TEMP folder that is about 2 s instead of 24 s.

Links are never followed. A symlink or junction inside the folder points at
data that lives somewhere else, so counting it would report space that the
folder does not use (and could loop forever).
"""

from __future__ import annotations

import os
import stat
from typing import Callable, Iterator, Optional, Tuple

# Windows-only constants; the fallbacks keep the module importable elsewhere.
_REPARSE_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
_JUNCTION_TAG = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)


def _is_junction(st: os.stat_result) -> bool:
    """Return True for an NTFS junction (OneDrive placeholders are not one)."""
    if not getattr(st, "st_file_attributes", 0) & _REPARSE_FLAG:
        return False
    return getattr(st, "st_reparse_tag", 0) == _JUNCTION_TAG


def walk_files(
    root: str,
    skip_dir: Optional[Callable[[str], bool]] = None,
    on_dir: Optional[Callable[[str], None]] = None,
) -> Iterator[Tuple[os.DirEntry, os.stat_result]]:
    """Yield ``(entry, stat)`` for every regular file below *root*.

    Folders that cannot be opened and files that vanish mid-walk are skipped,
    as ``os.walk`` does.

    Args:
        root: Folder to walk.
        skip_dir: Optional test on a sub-folder's name. Return True to leave
            that whole sub-folder out.
        on_dir: Optional callback, called with each folder path as it opens.

    Yields:
        The ``os.DirEntry`` and its ``os.stat_result`` (size and dates).
    """
    pending = [root]
    while pending:
        current = pending.pop()
        if on_dir is not None:
            on_dir(current)
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if entry.is_dir(follow_symlinks=False):
                            if _is_junction(st):
                                continue
                            if skip_dir is None or not skip_dir(entry.name):
                                pending.append(entry.path)
                            continue
                    except OSError:
                        continue
                    yield entry, st
        except OSError:
            continue


def dir_size(path: str) -> int:
    """Return the total size in bytes of every file below *path* (0 if missing)."""
    return sum(st.st_size for _entry, st in walk_files(path))


def first_symlink(root: str) -> Optional[str]:
    """Return the first symlink found anywhere below *root*, or None.

    Used as a safety check before deleting a folder tree. Symlinks are
    reported, never entered.
    """
    pending = [root]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            return entry.path
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue
    return None


__all__ = ["dir_size", "first_symlink", "walk_files"]
