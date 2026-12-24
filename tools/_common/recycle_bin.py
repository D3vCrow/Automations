"""How much still fits in the Windows Recycle Bin.

Every drive's bin has a size limit. When something does not fit, Windows
deletes it for good, and with prompts switched off (as ``send2trash`` does) it
does not say so. Check :func:`free_room` before promising "can be restored".
"""

from __future__ import annotations

import ctypes
import os
import sys
from typing import Optional

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]

_VOLUME_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume"


class _BinInfo(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_ulong), ("i64Size", ctypes.c_longlong),
                ("i64NumItems", ctypes.c_longlong)]


def _drive_root(path: str) -> str:
    return os.path.splitdrive(os.path.abspath(path))[0] + "\\"


def _capacity(root: str) -> Optional[int]:
    """Return the bin's size limit in bytes; 0 if files skip the bin, None if unknown."""
    name = ctypes.create_unicode_buffer(64)
    kernel32 = ctypes.WinDLL("kernel32")
    if not kernel32.GetVolumeNameForVolumeMountPointW(root, name, len(name)):
        return None
    guid = name.value[name.value.find("{"):name.value.find("}") + 1]
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{_VOLUME_KEY}\\{guid}") as key:
            megabytes = winreg.QueryValueEx(key, "MaxCapacity")[0]
            try:
                skips_bin = winreg.QueryValueEx(key, "NukeOnDelete")[0]
            except FileNotFoundError:
                skips_bin = 0
    except OSError:
        return None
    return 0 if skips_bin else int(megabytes) * 1024 * 1024


def _used(root: str) -> Optional[int]:
    info = _BinInfo(cbSize=ctypes.sizeof(_BinInfo))
    shell32 = ctypes.WinDLL("shell32")
    shell32.SHQueryRecycleBinW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(_BinInfo)]
    if shell32.SHQueryRecycleBinW(root, ctypes.byref(info)) != 0:
        return None
    return info.i64Size


def free_room(path: str) -> Optional[int]:
    """Return how many bytes from *path*'s drive still fit in its Recycle Bin.

    Args:
        path: Any path on the drive in question.

    Returns:
        Bytes left, 0 when that drive deletes files directly, or None when
        Windows does not tell.
    """
    if sys.platform != "win32" or winreg is None:
        return None
    root = _drive_root(path)
    capacity = _capacity(root)
    if not capacity:
        return capacity
    used = _used(root)
    return None if used is None else max(0, capacity - used)


__all__ = ["free_room"]
