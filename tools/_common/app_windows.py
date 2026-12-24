"""Find another program's windows and ask them to close.

Closing a window lets an app save its work first. ``Popen.terminate()`` does
not: the app is gone in the same moment.
"""

from __future__ import annotations

import ctypes
import sys
from ctypes import wintypes
from typing import Iterable, List

import psutil

_WM_CLOSE = 0x0010
_SW_RESTORE = 9


def _with_children(pid: int) -> List[int]:
    """Return *pid* and every process below it (a venv starts Python as a child)."""
    try:
        return [pid, *(c.pid for c in psutil.Process(pid).children(recursive=True))]
    except psutil.Error:
        return [pid]


def visible_windows(pids: Iterable[int]) -> List[int]:
    """Return the handles of the visible top-level windows of *pids*."""
    if sys.platform != "win32":
        return []
    user32 = ctypes.WinDLL("user32")
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback, wintypes.LPARAM]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetWindowThreadProcessId.argtypes = [
        wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    wanted = set(pids)
    found: List[int] = []

    def visit(hwnd: int, _param: int) -> bool:
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value in wanted and user32.IsWindowVisible(hwnd):
            found.append(hwnd)
        return True

    user32.EnumWindows(callback(visit), 0)
    return found


def app_windows(pid: int) -> List[int]:
    """Return the visible windows of the app with process id *pid*."""
    return visible_windows(_with_children(pid))


def ask_to_close(pid: int) -> bool:
    """Close the app's windows the way the X button does.

    Returns:
        True when the app has a visible window that got the request.
    """
    windows = app_windows(pid)
    if not windows:
        return False
    user32 = ctypes.WinDLL("user32")
    user32.PostMessageW.argtypes = [
        wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    for hwnd in windows:
        user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
    return True


def bring_to_front(pid: int) -> bool:
    """Show the app's window above the others, also when it is minimized.

    Returns:
        False when the app has no visible window.
    """
    windows = app_windows(pid)
    if not windows:
        return False
    user32 = ctypes.WinDLL("user32")
    for function in (user32.IsIconic, user32.SetForegroundWindow):
        function.argtypes = [wintypes.HWND]
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    front = windows[0]  # Windows lists the topmost window first
    if user32.IsIconic(front):
        user32.ShowWindow(front, _SW_RESTORE)
    user32.SetForegroundWindow(front)
    return True


__all__ = ["app_windows", "ask_to_close", "bring_to_front", "visible_windows"]
