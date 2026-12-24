"""List every running process with one question to Windows.

``psutil`` asks about each process separately. On a PC with 1,100 processes the
path and the status cost up to 90 ms *each*, and that call blocks every Python
thread, so a scan froze the window for many seconds. Task Manager instead asks
Windows for the whole list at once; :func:`list_processes` does the same and
takes well under 0.1 s.

Falls back to ``psutil`` where the Windows call is not available.
"""

from __future__ import annotations

import ctypes
import struct
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

try:
    import psutil
except ImportError:  # The caller decides what to do without process data.
    psutil = None  # type: ignore[assignment]


@dataclass(frozen=True)
class ProcessInfo:
    """One running process. ``exe`` is empty when Windows does not tell."""

    pid: int
    name: str
    exe: str
    cpu_seconds: float  # total processor time used so far
    rss: int  # memory in use, in bytes
    suspended: bool


# Layout of SYSTEM_PROCESS_INFORMATION and SYSTEM_THREAD_INFORMATION (64-bit).
_PROCESS_LIST = 5
_PROCESS_PATH = 88
_BUFFER_TOO_SMALL = 0xC0000004
_HEAD = struct.Struct("<II")  # offset of the next entry, thread count
_TIMES = struct.Struct("<qq")  # at 40: user time, kernel time (100 ns units)
_NAME = struct.Struct("<HHIQ")  # at 56: byte length, capacity, padding, address
_THREADS_AT = 256
_THREAD_SIZE = 80
_THREAD_STATE = struct.Struct("<II")  # at 68: state, wait reason
_WAITING, _SUSPENDED = 5, 5


class _UnicodeString(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_ushort), ("MaximumLength", ctypes.c_ushort),
                ("Buffer", ctypes.c_void_p)]


class _ProcessPath(ctypes.Structure):
    _fields_ = [("ProcessId", ctypes.c_void_p), ("ImageName", _UnicodeString)]


def _native_available() -> bool:
    return sys.platform == "win32" and struct.calcsize("P") == 8


def _ntdll() -> Any:
    # A private handle, so our argument types never leak into other code.
    dll = ctypes.WinDLL("ntdll")
    dll.NtQuerySystemInformation.argtypes = [
        ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    dll.NtQuerySystemInformation.restype = ctypes.c_ulong
    return dll


def _drive_map() -> Dict[str, str]:
    """Map ``\\Device\\HarddiskVolume3`` style names to drive letters."""
    kernel32 = ctypes.WinDLL("kernel32")
    buf = ctypes.create_unicode_buffer(1024)
    drives = {}
    for code in range(ord("A"), ord("Z") + 1):
        letter = f"{chr(code)}:"
        if kernel32.QueryDosDeviceW(letter, buf, len(buf)):
            drives[buf.value.lower()] = letter
    return drives


def _to_drive_path(raw: str, drives: Dict[str, str]) -> str:
    parts = raw.split("\\", 3)  # '', 'Device', 'HarddiskVolume3', rest
    if len(parts) == 4:
        letter = drives.get("\\".join(parts[:3]).lower())
        if letter:
            return f"{letter}\\{parts[3]}"
    return raw


def _is_suspended(buf: Any, start: int, count: int) -> bool:
    """True when every thread is parked by a suspend (as psutil decides it)."""
    if not count:
        return False
    for i in range(count):
        at = start + _THREADS_AT + i * _THREAD_SIZE + 68
        if _THREAD_STATE.unpack_from(buf, at) != (_WAITING, _SUSPENDED):
            return False
    return True


def _list_native() -> List[ProcessInfo]:
    ntdll = _ntdll()
    size = ctypes.c_ulong(1 << 20)
    while True:
        buf = ctypes.create_string_buffer(size.value)
        status = ntdll.NtQuerySystemInformation(_PROCESS_LIST, buf, len(buf), ctypes.byref(size))
        if status != _BUFFER_TOO_SMALL:
            break
        size.value += 1 << 18  # the list may grow before the next try
    if status:
        raise OSError(f"NtQuerySystemInformation failed: 0x{status:08X}")

    drives = _drive_map()
    path_buf = ctypes.create_unicode_buffer(4096)
    path_addr = ctypes.cast(path_buf, ctypes.c_void_p).value

    found = []
    at = 0
    while True:
        step, threads = _HEAD.unpack_from(buf, at)
        user, kernel = _TIMES.unpack_from(buf, at + 40)
        length, _cap, _pad, name_addr = _NAME.unpack_from(buf, at + 56)
        (pid,) = struct.unpack_from("<Q", buf, at + 80)
        (rss,) = struct.unpack_from("<Q", buf, at + 144)
        name = ctypes.wstring_at(name_addr, length // 2) if name_addr else "System Idle Process"

        exe = ""
        if pid:
            query = _ProcessPath(pid, _UnicodeString(0, 4096 * 2 - 2, path_addr))
            if ntdll.NtQuerySystemInformation(
                    _PROCESS_PATH, ctypes.byref(query), ctypes.sizeof(query), None) == 0:
                raw = path_buf[:query.ImageName.Length // 2]
                exe = _to_drive_path(raw, drives) if raw.startswith("\\") else raw

        found.append(ProcessInfo(
            pid=pid, name=name, exe=exe, cpu_seconds=(user + kernel) / 1e7, rss=rss,
            suspended=_is_suspended(buf, at, threads)))
        if not step:
            return found
        at += step


def _list_psutil() -> List[ProcessInfo]:
    if psutil is None:
        return []
    found = []
    for proc in psutil.process_iter(["pid", "name", "exe", "cpu_times", "memory_info", "status"]):
        info = proc.info
        times, mem = info.get("cpu_times"), info.get("memory_info")
        found.append(ProcessInfo(
            pid=info["pid"], name=info.get("name") or "", exe=info.get("exe") or "",
            cpu_seconds=(times.user + times.system) if times else 0.0,
            rss=mem.rss if mem else 0,
            suspended=info.get("status") == psutil.STATUS_STOPPED))
    return found


def list_processes() -> List[ProcessInfo]:
    """Return every running process, including PID 0 (System Idle Process)."""
    if _native_available():
        try:
            return _list_native()
        except (OSError, AttributeError, ValueError, struct.error):
            pass
    return _list_psutil()


class CpuMeter:
    """Work out each process's CPU use between two looks at the list."""

    def __init__(self) -> None:
        self._before: Dict[int, float] = {}
        self._when: Optional[float] = None

    def update(self, procs: List[ProcessInfo], now: float) -> Dict[int, float]:
        """Return ``{pid: percent of one core}`` since the previous call.

        Args:
            procs: The current process list.
            now: The current ``time.perf_counter()`` value.

        Returns:
            Percentages; 0 for every process on the first call, and for a
            process that was not there last time.
        """
        elapsed = now - self._when if self._when is not None else 0.0
        used = {}
        for p in procs:
            delta = p.cpu_seconds - self._before.get(p.pid, p.cpu_seconds)
            # A negative delta means Windows gave the PID to a new process.
            used[p.pid] = max(0.0, 100.0 * delta / elapsed) if elapsed > 0 else 0.0
        self._before = {p.pid: p.cpu_seconds for p in procs}
        self._when = now
        return used


__all__ = ["CpuMeter", "ProcessInfo", "list_processes"]
