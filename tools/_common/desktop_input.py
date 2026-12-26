"""Small Windows helpers around the keyboard, the mouse and the window in front."""

from __future__ import annotations

import ctypes
import sys
import threading
from ctypes import wintypes
from typing import Callable, Optional

from tools._common.logging import get_logger

log = get_logger("desktop_input")

IS_WINDOWS = sys.platform == "win32"
MOD_ALT, MOD_CONTROL, _MOD_NOREPEAT = 0x1, 0x2, 0x4000
_WM_HOTKEY, _WM_QUIT = 0x0312, 0x0012


class GlobalHotkey:
    """One shortcut that works while any program is in front.

    Windows itself listens for the keys, so nothing here reads the keyboard.

    Args:
        modifiers: For example ``MOD_CONTROL | MOD_ALT``.
        key: The virtual key code; for a letter that is ``ord("L")``, on every layout.
        pressed: Called from a background thread.
    """

    def __init__(self, modifiers: int, key: int, pressed: Callable[[], object]) -> None:
        self._modifiers, self._key, self._pressed = modifiers, key, pressed
        self._thread_id = 0
        self._ready = threading.Event()
        self.is_active = False

    def start(self) -> bool:
        """Claim the shortcut. Returns False when another program has it already."""
        if IS_WINDOWS:
            threading.Thread(target=self._listen, daemon=True, name="hotkey").start()
            self._ready.wait(2)
        return self.is_active

    def stop(self) -> None:
        """Give the shortcut back."""
        if self.is_active:
            ctypes.windll.user32.PostThreadMessageW(self._thread_id, _WM_QUIT, 0, 0)

    def _listen(self) -> None:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        self._thread_id = ctypes.windll.kernel32.GetCurrentThreadId()
        self.is_active = bool(user32.RegisterHotKey(None, 1, self._modifiers | _MOD_NOREPEAT, self._key))
        if not self.is_active:
            log.info("shortcut not available, error %s", ctypes.get_last_error())
        self._ready.set()
        if not self.is_active:
            return
        message = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
            if message.message == _WM_HOTKEY:
                self._pressed()
        user32.UnregisterHotKey(None, 1)
        self.is_active = False


class _LastInput(ctypes.Structure):
    _fields_ = [("size", wintypes.UINT), ("tick", wintypes.DWORD)]


def idle_seconds() -> float:
    """Return how long nobody touched the mouse or the keyboard."""
    if not IS_WINDOWS:
        return 0.0
    last = _LastInput(ctypes.sizeof(_LastInput), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(last)):
        return 0.0
    now = ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF
    return ((now - last.tick) & 0xFFFFFFFF) / 1000  # both clocks start again after 49 days


def is_full_screen_busy() -> bool:
    """Return True while a full-screen video, game or presentation runs."""
    if not IS_WINDOWS:
        return False
    state = ctypes.c_int(0)
    try:
        if ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state)) != 0:
            return False
    except (AttributeError, OSError):
        return False
    return state.value in (2, 3, 4)  # busy (full screen), full-screen game, presentation


def window_in_front() -> int:
    """Return the handle of the window that has the keyboard, or 0."""
    if not IS_WINDOWS:
        return 0
    user32 = ctypes.WinDLL("user32")
    user32.GetForegroundWindow.restype = wintypes.HWND
    return user32.GetForegroundWindow() or 0


def bring_back(handle: Optional[int]) -> None:
    """Put the window with this handle in front again, if it still exists."""
    if not IS_WINDOWS or not handle:
        return
    user32 = ctypes.WinDLL("user32")
    user32.IsWindow.argtypes = user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    if user32.IsWindow(handle):
        user32.SetForegroundWindow(handle)


__all__ = ["GlobalHotkey", "MOD_ALT", "MOD_CONTROL", "bring_back", "idle_seconds", "is_full_screen_busy",
           "window_in_front"]
