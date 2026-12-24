"""Make a helper program end together with the app that started it.

Windows keeps a child process running when its parent is killed. An FFmpeg
recording then goes on with no window to stop it. A "job object" that is closed
with the parent ends the child too.
"""

from __future__ import annotations

import ctypes
import subprocess
import sys
from ctypes import wintypes
from typing import Any, Optional

_KILL_ON_JOB_CLOSE = 0x2000
_EXTENDED_LIMITS = 9

# Kept open for the life of this process; Windows closes it when we end.
_job: Optional[int] = None


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", ctypes.c_ulonglong * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _kernel32() -> Any:
    dll = ctypes.WinDLL("kernel32")
    dll.CreateJobObjectW.restype = wintypes.HANDLE
    dll.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    dll.SetInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    dll.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    return dll


def end_with_this_app(proc: "subprocess.Popen[Any]") -> bool:
    """Tie *proc* to this process, so it cannot outlive it.

    Args:
        proc: A child that was just started.

    Returns:
        True when the tie is in place.
    """
    global _job
    if sys.platform != "win32":
        return False
    kernel32 = _kernel32()
    if _job is None:
        job = kernel32.CreateJobObjectW(None, None)
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = _KILL_ON_JOB_CLOSE
        if not job or not kernel32.SetInformationJobObject(
                job, _EXTENDED_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits)):
            return False
        _job = job
    return bool(kernel32.AssignProcessToJobObject(_job, int(proc._handle)))


__all__ = ["end_with_this_app"]
