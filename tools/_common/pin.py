"""A short PIN: how it is kept, and how typed keys are checked.

A PIN of a few digits keeps children out. It does not stop somebody who knows
Windows, because Ctrl+Alt+Del always works.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from typing import Any, Callable, Dict, Mapping

SHORTEST, LONGEST = 4, 8
_ROUNDS = 200_000


def _digest(pin: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), _ROUNDS).hex()


def is_valid(pin: str) -> bool:
    """Return True for 4 to 8 plain digits."""
    return re.fullmatch(rf"[0-9]{{{SHORTEST},{LONGEST}}}", pin) is not None


def make(pin: str) -> Dict[str, str]:
    """Return what to save for *pin*. The PIN itself is never saved."""
    salt = os.urandom(16).hex()
    return {"pin_salt": salt, "pin_hash": _digest(pin, salt)}


def is_set(saved: Mapping[str, Any]) -> bool:
    """Return True when *saved* holds a usable PIN.

    A damaged entry counts as no PIN. Otherwise nobody could unlock any more.
    """
    return all(re.fullmatch(rf"[0-9a-f]{{{size}}}", str(saved.get(name) or "")) is not None
               for name, size in (("pin_salt", 32), ("pin_hash", 64)))


def matches(pin: str, saved: Mapping[str, Any]) -> bool:
    """Return True when *pin* is the saved one."""
    return is_set(saved) and hmac.compare_digest(_digest(pin, saved["pin_salt"]), saved["pin_hash"])


class PinEntry:
    """The digits typed so far, and the pause after too many wrong tries.

    Args:
        check: Tells whether a complete PIN is right.
    """

    TRIES = 5
    PAUSE_S = 30.0

    def __init__(self, check: Callable[[str], bool]) -> None:
        self._check = check
        self._wrong = 0
        self._wait_until = 0.0
        self.digits = ""

    def pause_left(self, now: float) -> float:
        """Return the seconds until the next try is possible."""
        return max(0.0, self._wait_until - now)

    def press(self, key: str, now: float) -> str:
        """Take one key.

        Args:
            key: A digit, "enter", "backspace" or "esc". Others do nothing.
            now: A clock in seconds that only goes forward.

        Returns:
            "typing", "right", "wrong", "wait" or "closed".
        """
        if key == "esc":
            self.digits = ""
            return "closed"
        if self.pause_left(now):
            return "wait"
        if len(key) == 1 and key in "0123456789":
            self.digits = (self.digits + key)[:LONGEST]
        elif key == "backspace":
            self.digits = self.digits[:-1]
        elif key == "enter" and self.digits:
            pin, self.digits = self.digits, ""
            if self._check(pin):
                self._wrong = 0
                return "right"
            self._wrong += 1
            if self._wrong >= self.TRIES:
                self._wrong, self._wait_until = 0, now + self.PAUSE_S
                return "wait"
            return "wrong"
        return "typing"


__all__ = ["LONGEST", "PinEntry", "SHORTEST", "is_set", "is_valid", "make", "matches"]
