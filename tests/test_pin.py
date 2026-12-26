"""Tests for tools/_common/pin.py and tools/_common/desktop_input.py."""

from __future__ import annotations

import ctypes
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools._common import desktop_input, pin  # noqa: E402


def test_a_saved_pin_matches_only_itself_and_is_not_readable():
    saved = pin.make("4711")
    assert pin.is_set(saved)
    assert pin.matches("4711", saved)
    assert not pin.matches("4712", saved)
    assert "4711" not in str(saved.values())
    assert pin.make("4711") != saved  # another salt each time


@pytest.mark.parametrize("saved", [
    {}, {"pin_salt": "", "pin_hash": ""}, {"pin_salt": "zz" * 16, "pin_hash": "0" * 64},
    {"pin_salt": "0" * 32, "pin_hash": "short"}, {"pin_salt": None, "pin_hash": 5},
])
def test_a_damaged_pin_counts_as_none(saved):
    """Otherwise nobody could unlock the screen any more."""
    assert not pin.is_set(saved)
    assert not pin.matches("0000", saved)


@pytest.mark.parametrize("typed, valid", [
    ("1234", True), ("12345678", True), ("123", False), ("123456789", False), ("12a4", False),
    ("", False), ("\u0661\u0662\u0663\u0664", False),  # Arabic digits: not on the pad
])
def test_which_pins_are_possible(typed, valid):
    assert pin.is_valid(typed) is valid


def type_in(entry, keys, now=0.0):
    return [entry.press(key, now) for key in keys][-1]


def test_typing_deleting_and_the_right_pin():
    entry = pin.PinEntry(lambda typed: typed == "1234")
    assert type_in(entry, ["1", "2", "9", "backspace", "3", "4"]) == "typing"
    assert entry.digits == "1234"
    assert entry.press("enter", 0.0) == "right"
    assert entry.digits == ""


def test_other_keys_and_an_empty_enter_change_nothing():
    entry = pin.PinEntry(lambda typed: False)
    assert type_in(entry, ["a", "space", "enter", "f5"]) == "typing"
    assert type_in(entry, "123456789012") == "typing"
    assert entry.digits == "12345678"  # not longer than the longest PIN
    assert entry.press("esc", 0.0) == "closed" and entry.digits == ""


def test_five_wrong_tries_start_a_pause_that_a_right_pin_cannot_skip():
    entry = pin.PinEntry(lambda typed: typed == "1234")
    for _ in range(4):
        assert type_in(entry, ["9", "enter"], 10.0) == "wrong"
    assert type_in(entry, ["9", "enter"], 10.0) == "wait"
    assert type_in(entry, ["1", "2", "3", "4", "enter"], 39.0) == "wait"
    assert entry.press("esc", 39.0) == "closed"  # closing the pad does not end the pause
    assert entry.pause_left(39.0) == 1.0
    assert type_in(entry, ["1", "2", "3", "4", "enter"], 41.0) == "right"


def test_a_right_pin_forgets_the_wrong_ones():
    entry = pin.PinEntry(lambda typed: typed == "1")
    for _ in range(3):
        for _ in range(4):
            type_in(entry, ["9", "enter"])
        assert type_in(entry, ["1", "enter"]) == "right"


# ── Windows helpers ──────────────────────────────────────────────────

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


@windows_only
def test_the_shortcut_calls_back_and_can_be_claimed_only_once():
    pressed = threading.Event()
    keys = desktop_input.MOD_CONTROL | desktop_input.MOD_ALT, 0x86  # F23: on no normal keyboard
    first = desktop_input.GlobalHotkey(*keys, pressed.set)
    assert first.start()
    try:
        assert not desktop_input.GlobalHotkey(*keys, pressed.set).start()
        ctypes.windll.user32.PostThreadMessageW(first._thread_id, 0x0312, 1, 0)  # what Windows sends
        assert pressed.wait(2)
    finally:
        first.stop()
    for thread in threading.enumerate():
        if thread.name == "hotkey":
            thread.join(2)
    again = desktop_input.GlobalHotkey(*keys, pressed.set)
    assert again.start()  # it was given back
    again.stop()


@windows_only
def test_the_idle_time_and_the_window_in_front_are_readable():
    assert 0 <= desktop_input.idle_seconds() < 50 * 24 * 3600
    assert desktop_input.is_full_screen_busy() in (True, False)
    assert isinstance(desktop_input.window_in_front(), int)
    desktop_input.bring_back(0)
    desktop_input.bring_back(1)  # no such window
