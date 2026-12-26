"""Tests for tools.screen_lock pure helpers.

Covers the three classes of logic that are safe to exercise in a headless
pytest run:

* config I/O (``load_config`` / ``save_config``)
* crash-flag detection (``write_lock_flag`` / ``is_stale_lock_flag``)
* triple-click timing (``TripleClickDetector``)

GUI/keyboard-hook/multi-monitor behavior is deliberately out of scope for
these tests — see the manual verification list in PLAN_A_critical.md.

All filesystem access is redirected to ``tmp_path`` via an ``APPDATA``
monkeypatch so the real user profile is never touched.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import screen_lock  # noqa: E402


@pytest.fixture
def appdata(tmp_path, monkeypatch):
    """Redirect APPDATA to a tmp location; return the screen_lock subdir path.

    The helpers lazily create the ``screen_lock`` folder on first access.
    """
    monkeypatch.setenv("APPDATA", str(tmp_path))
    return tmp_path / "screen_lock"


# ─────────────────────────────────────────────
#  Config I/O
# ─────────────────────────────────────────────


class TestConfigIO:
    def test_get_config_dir_creates_folder(self, appdata):
        d = screen_lock.get_config_dir()
        assert d == appdata
        assert d.is_dir()

    def test_load_missing_config_returns_defaults(self, appdata):
        cfg = screen_lock.load_config()
        assert cfg == screen_lock.DEFAULT_CONFIG
        # Must be a COPY — mutating the return must not affect defaults.
        cfg["esc_unlock"] = True
        assert screen_lock.DEFAULT_CONFIG["esc_unlock"] is False

    def test_save_then_reload_roundtrip(self, appdata):
        screen_lock.save_config({
            "esc_unlock": True,
            "panic_corner": "bottom-right",
            "panic_target_px": 60,
            "panic_window_s": 2.0,
        })
        cfg = screen_lock.load_config()
        assert cfg["esc_unlock"] is True
        assert cfg["panic_corner"] == "bottom-right"
        assert cfg["panic_target_px"] == 60
        assert cfg["panic_window_s"] == 2.0

    def test_save_ignores_unknown_keys(self, appdata):
        screen_lock.save_config({"esc_unlock": True, "rogue_key": "x"})
        raw = (appdata / "config.json").read_text(encoding="utf-8")
        parsed = json.loads(raw)
        assert "rogue_key" not in parsed
        assert parsed["esc_unlock"] is True

    def test_load_malformed_json_returns_defaults(self, appdata):
        appdata.mkdir(parents=True, exist_ok=True)
        (appdata / "config.json").write_text("{ not valid json", encoding="utf-8")
        cfg = screen_lock.load_config()
        # Defaults, no exception.
        assert cfg == screen_lock.DEFAULT_CONFIG

    def test_load_partial_config_fills_defaults(self, appdata):
        appdata.mkdir(parents=True, exist_ok=True)
        (appdata / "config.json").write_text(
            json.dumps({"esc_unlock": True}),
            encoding="utf-8",
        )
        cfg = screen_lock.load_config()
        assert cfg["esc_unlock"] is True
        # Missing keys filled from defaults.
        assert cfg["panic_corner"] == screen_lock.DEFAULT_CONFIG["panic_corner"]
        assert cfg["panic_window_s"] == screen_lock.DEFAULT_CONFIG["panic_window_s"]


# ─────────────────────────────────────────────
#  Crash-flag detection
# ─────────────────────────────────────────────


class TestCrashFlag:
    def test_no_flag_is_not_stale(self, appdata):
        assert screen_lock.is_stale_lock_flag() is False

    def test_live_pid_is_not_stale(self, appdata):
        # Our own PID is guaranteed alive for the duration of the test.
        screen_lock.write_lock_flag(os.getpid())
        assert (appdata / "locked.flag").exists()
        assert screen_lock.is_stale_lock_flag() is False

    def test_dead_pid_is_stale(self, appdata, monkeypatch):
        # Mock _pid_alive to force "dead" so we don't have to spawn and kill
        # a real process (platform-dependent and flaky in CI).
        monkeypatch.setattr(screen_lock, "_pid_alive", lambda pid: False)
        screen_lock.write_lock_flag(999_999_999)
        assert screen_lock.is_stale_lock_flag() is True

    def test_clear_removes_flag(self, appdata):
        screen_lock.write_lock_flag(os.getpid())
        assert (appdata / "locked.flag").exists()
        screen_lock.clear_lock_flag()
        assert not (appdata / "locked.flag").exists()

    def test_clear_missing_flag_is_noop(self, appdata):
        # Must not raise when the file doesn't exist.
        screen_lock.clear_lock_flag()
        assert not (appdata / "locked.flag").exists()

    def test_malformed_flag_is_stale(self, appdata):
        appdata.mkdir(parents=True, exist_ok=True)
        (appdata / "locked.flag").write_text("not-a-pid", encoding="utf-8")
        # A garbage flag cannot be validated → treat as stale so the user is
        # prompted to clean up.
        assert screen_lock.is_stale_lock_flag() is True

    def test_write_flag_uses_current_pid_by_default(self, appdata):
        screen_lock.write_lock_flag()
        raw = (appdata / "locked.flag").read_text(encoding="utf-8").strip()
        assert raw == str(os.getpid())


# ─────────────────────────────────────────────
#  Triple-click detector
# ─────────────────────────────────────────────


class TestTripleClickDetector:
    def test_three_clicks_in_window_fires(self):
        d = screen_lock.TripleClickDetector(window_s=1.5)
        assert d.register(now=10.0) is False
        assert d.register(now=10.5) is False
        assert d.register(now=11.0) is True

    def test_two_clicks_do_not_fire(self):
        d = screen_lock.TripleClickDetector(window_s=1.5)
        assert d.register(now=0.0) is False
        assert d.register(now=0.5) is False

    def test_three_clicks_outside_window_do_not_fire(self):
        d = screen_lock.TripleClickDetector(window_s=1.5)
        assert d.register(now=0.0) is False
        assert d.register(now=1.0) is False
        # Span = 2.0 s, above the 1.5 s window.
        assert d.register(now=2.0) is False

    def test_fire_resets_state(self):
        d = screen_lock.TripleClickDetector(window_s=1.5)
        d.register(now=0.0)
        d.register(now=0.2)
        assert d.register(now=0.4) is True
        # After firing, one more click must NOT immediately re-fire.
        assert d.register(now=0.5) is False

    def test_sliding_window(self):
        """Old clicks drop out as new ones arrive; a late third click inside
        the window of the second click should still fire."""
        d = screen_lock.TripleClickDetector(window_s=1.5)
        d.register(now=0.0)  # click 1
        d.register(now=2.0)  # click 2 (far from click 1)
        # Third click: deque holds clicks 1, 2, 3 → span 3-1 = 3.0 > 1.5 → no.
        assert d.register(now=3.0) is False
        # But a FOURTH click inside the window of 2 and 3 should fire,
        # because deque now holds 2, 3, 4 (maxlen=3).
        assert d.register(now=3.4) is True

    def test_exact_window_boundary_fires(self):
        d = screen_lock.TripleClickDetector(window_s=1.5)
        d.register(now=0.0)
        d.register(now=0.75)
        # Span exactly 1.5 s — inclusive.
        assert d.register(now=1.5) is True

    def test_reset_clears_pending_clicks(self):
        d = screen_lock.TripleClickDetector(window_s=1.5)
        d.register(now=0.0)
        d.register(now=0.1)
        d.reset()
        # After reset, need three fresh clicks again.
        assert d.register(now=0.2) is False
        assert d.register(now=0.3) is False
        assert d.register(now=0.4) is True

    def test_custom_required_count(self):
        # Double-click variant: should fire on 2 clicks.
        d = screen_lock.TripleClickDetector(window_s=1.0, required=2)
        assert d.register(now=0.0) is False
        assert d.register(now=0.5) is True


# ─────────────────────────────────────────────
#  Misc module helpers
# ─────────────────────────────────────────────


class TestInstallHook:
    def test_install_hook_fails_fast_if_critical_combo_unsupported(self, monkeypatch, appdata):
        """Verify _install_hook returns False and rolls back if a critical combo fails."""
        import importlib
        import tkinter as tk

        # Create a mock keyboard module where hook() succeeds but block_key("left windows") fails.
        # "left windows" is the first entry in the new _CRITICAL_COMBOS tuple.
        mock_hook = object()
        blocked_id_counter = [0]
        unhook_called = []

        def mock_block_key(combo):
            if combo == "left windows":
                raise ValueError(f"Unsupported key name: {combo}")
            blocked_id_counter[0] += 1
            return blocked_id_counter[0]

        def mock_unhook(hook):
            unhook_called.append(hook)

        class MockKeyboard:
            @staticmethod
            def hook(handler, suppress=False):
                return mock_hook

            @staticmethod
            def block_key(combo):
                return mock_block_key(combo)

            @staticmethod
            def unhook(hook):
                mock_unhook(hook)

        # Patch the module's keyboard reference
        import sys
        original_kb = sys.modules.get("keyboard")
        sys.modules["keyboard"] = MockKeyboard()
        try:
            # Reload screen_lock to pick up the mocked keyboard
            importlib.reload(screen_lock)

            # Now mock the messagebox
            showerror_calls = []

            def mock_showerror(title, message):
                showerror_calls.append((title, message))

            monkeypatch.setattr(screen_lock.messagebox, "showerror", mock_showerror)

            # Create a minimal root window for ScreenLockApp
            root = tk.Tk()
            root.withdraw()
            try:
                # Create app and attempt to install hook
                app = screen_lock.ScreenLockApp(root)
                result = app._install_hook()

                # Verify it failed
                assert result is False

                # Verify unhook was called to rollback
                assert len(unhook_called) == 1
                assert unhook_called[0] is mock_hook

                # Verify error messagebox was shown
                assert len(showerror_calls) == 1
                assert showerror_calls[0][0] == "Screen Lock"
                assert "left windows" in showerror_calls[0][1]
            finally:
                root.destroy()
        finally:
            # Restore original keyboard module
            if original_kb is not None:
                sys.modules["keyboard"] = original_kb
            elif "keyboard" in sys.modules:
                del sys.modules["keyboard"]
            importlib.reload(screen_lock)

    def test_install_hook_rollback_unblocks_on_critical_failure(self, monkeypatch, appdata):
        """Verify _install_hook unblocks all previously blocked combos on critical failure."""
        import importlib
        import tkinter as tk

        # Track calls to keyboard functions
        mock_hook = object()
        blocked_counter = [0]
        unblock_calls = []
        unhook_calls = []

        def mock_block_key(combo):
            # 1st critical combo (left windows) succeeds, 2nd (right windows) fails.
            # Tests the rollback path: previously-blocked IDs must be unblocked.
            blocked_counter[0] += 1
            if blocked_counter[0] == 1:
                return blocked_counter[0]  # return unique block ID
            raise ValueError(f"Unsupported key name: {combo}")

        def mock_unblock_key(bid):
            unblock_calls.append(bid)

        def mock_unhook(hook):
            unhook_calls.append(hook)

        class MockKeyboard:
            @staticmethod
            def hook(handler, suppress=False):
                return mock_hook

            @staticmethod
            def block_key(combo):
                return mock_block_key(combo)

            @staticmethod
            def unblock_key(bid):
                mock_unblock_key(bid)

            @staticmethod
            def unhook(hook):
                mock_unhook(hook)

        # Patch the module's keyboard reference
        import sys
        original_kb = sys.modules.get("keyboard")
        sys.modules["keyboard"] = MockKeyboard()
        try:
            # Reload screen_lock to pick up the mocked keyboard
            importlib.reload(screen_lock)

            # Now mock the messagebox
            showerror_calls = []

            def mock_showerror(title, message):
                showerror_calls.append((title, message))

            monkeypatch.setattr(screen_lock.messagebox, "showerror", mock_showerror)

            # Create a minimal root window for ScreenLockApp
            root = tk.Tk()
            root.withdraw()
            try:
                # Create app and attempt to install hook
                app = screen_lock.ScreenLockApp(root)
                result = app._install_hook()

                # Verify it failed
                assert result is False

                # Verify unblock_key was called for the 1 successful block (left windows)
                assert len(unblock_calls) == 1
                assert set(unblock_calls) == {1}

                # Verify unhook was called once
                assert len(unhook_calls) == 1
                assert unhook_calls[0] is mock_hook

                # Verify error messagebox was shown for the failing 2nd critical combo
                assert len(showerror_calls) == 1
                assert showerror_calls[0][0] == "Screen Lock"
                assert "right windows" in showerror_calls[0][1]
            finally:
                root.destroy()
        finally:
            # Restore original keyboard module
            if original_kb is not None:
                sys.modules["keyboard"] = original_kb
            elif "keyboard" in sys.modules:
                del sys.modules["keyboard"]
            importlib.reload(screen_lock)


class TestVirtualScreenFallback:
    def test_fallback_used_when_metrics_fail(self, monkeypatch):
        # Force the helper down the fallback path regardless of platform.
        monkeypatch.setattr(screen_lock.sys, "platform", "linux")
        rect = screen_lock.get_virtual_screen_rect(fallback=(800, 600))
        assert rect == (0, 0, 800, 600)


class TestUnlockCombo:
    """Ctrl+Alt+U must unlock under every keyboard layout."""

    @pytest.fixture
    def press(self, monkeypatch):
        """Install the hook on a fake keyboard; return (press keys, unlock count)."""
        seen = []

        class FakeKeyboard:
            KEY_DOWN, KEY_UP = "down", "up"
            hook = staticmethod(lambda handler, suppress=False: seen.append(handler))
            block_key = staticmethod(lambda combo: combo)

        unlocks = []
        monkeypatch.setattr(screen_lock, "_kb", FakeKeyboard, raising=False)
        monkeypatch.setattr(screen_lock, "HAS_KEYBOARD", True)
        monkeypatch.setattr(screen_lock, "_schedule_unlock", unlocks.append)
        app = object.__new__(screen_lock.ScreenLockApp)
        app._config, app._canvas = {}, None
        assert app._install_hook()

        def send(*keys):
            for name, scan_code in keys:
                event = type("Event", (), dict(name=name, scan_code=scan_code, event_type="down"))
                assert not seen[0](event)  # a falsy answer keeps the key from Windows
            return len(unlocks)

        return send

    CTRL, ALT = ("ctrl", 29), ("alt", 56)

    def test_latin_layout(self, press):
        assert press(self.CTRL, self.ALT, ("u", 22)) == 1

    def test_greek_layout(self, press):
        assert press(("right ctrl", 29), ("left alt", 56), ("\u03b8", 22)) == 1

    def test_u_without_both_modifiers_stays_locked(self, press):
        assert press(self.CTRL, ("\u03b8", 22)) == 0

    def test_other_keys_stay_locked(self, press):
        assert press(self.CTRL, self.ALT, ("i", 23), ("\u03b9", 23)) == 0


class FakeKeyboard:
    """Takes the hook without touching the real keyboard."""

    KEY_DOWN, KEY_UP = "down", "up"
    handlers: list = []

    @classmethod
    def hook(cls, handler, suppress=False):
        cls.handlers.append(handler)
        return handler

    unhook = staticmethod(lambda hook: FakeKeyboard.handlers.remove(hook))
    block_key = staticmethod(lambda combo: combo)
    unblock_key = staticmethod(lambda bid: None)

    @classmethod
    def send(cls, name, event_type):
        """Return what the lock answers: only True lets the key through to Windows."""
        return cls.handlers[-1](type("Event", (), dict(name=name, scan_code=0, event_type=event_type)))

    @classmethod
    def press(cls, *names):
        for event_type in ("down", "up"):
            for name in names:
                cls.send(name, event_type)


class TestPinAndAutoLock:
    """The lock with a fake keyboard and a small, invisible overlay."""

    @pytest.fixture
    def app(self, appdata, monkeypatch):
        FakeKeyboard.handlers = []
        monkeypatch.setattr(screen_lock, "_kb", FakeKeyboard, raising=False)
        monkeypatch.setattr(screen_lock, "HAS_KEYBOARD", True)
        monkeypatch.setattr(screen_lock.desktop_input, "bring_back", lambda handle: self.front.append(handle))
        monkeypatch.setattr(screen_lock.desktop_input, "window_in_front", lambda: 4711)
        self.front = []
        tk = screen_lock.tk
        try:
            root = screen_lock.ctk.CTk()
        except tk.TclError as exc:
            pytest.skip(f"no window possible: {exc}")
        root.overrideredirect(True)
        root.attributes("-alpha", 0.0)

        def small_overlay(app):
            app._overlay = tk.Toplevel(root)
            app._overlay.overrideredirect(True)
            app._overlay.geometry("400x500-9000-9000")
            app._canvas = tk.Canvas(app._overlay, width=400, height=500)
            app._canvas.pack()
            app._middle = (200, 250)
            app._canvas.update()  # gives the canvas its size
            app._tick_clock()

        monkeypatch.setattr(screen_lock.ScreenLockApp, "_show_overlay", small_overlay)
        app = screen_lock.ScreenLockApp(root)
        root.geometry("430x500-9000-9000")
        root.update()
        yield app
        app.cleanup()
        root.destroy()

    @staticmethod
    def words(app):
        return app._canvas.itemcget(app._pad._words, "text")

    def test_without_a_pin_the_shortcut_unlocks_at_once(self, app):
        app.lock()
        FakeKeyboard.press("ctrl", "alt", "u")
        app.parent.update()
        assert not app.locked and not FakeKeyboard.handlers
        assert self.front == []  # the panel itself comes back

    def test_keys_held_since_before_the_lock_are_released_for_windows(self, app):
        """Ctrl+Alt+L locks while Ctrl and Alt are down. Swallowing their release would leave them stuck."""
        app._set_pin("2468")
        app.lock(stay_behind=True)
        assert [FakeKeyboard.send(name, "up") for name in ("l", "left alt", "left ctrl")] == [True] * 3
        for name in ("left ctrl", "a", "right alt"):  # pressed during the lock: nothing gets out
            assert not FakeKeyboard.send(name, "down") and not FakeKeyboard.send(name, "up")

    def test_a_lock_without_an_overlay_can_be_left(self, app, monkeypatch):
        app._set_pin("2468")
        monkeypatch.setattr(app, "_show_overlay", lambda: None)  # it failed to appear
        app.lock()
        for name in ("ctrl", "alt", "u"):
            FakeKeyboard.send(name, "down")
        assert not app.locked and not FakeKeyboard.handlers

    def test_with_a_pin_every_way_out_asks_for_it(self, app):
        app._set_pin("2468")
        assert "then the PIN" in app.lbl_unlock.cget("text")
        app.lock(stay_behind=True)
        for ask in (lambda: FakeKeyboard.press("ctrl", "alt", "u"),
                    lambda: [app._on_panic_click(None) for _ in range(3)]):
            ask()
            app.parent.update()
            assert app.locked and app._pad is not None
            FakeKeyboard.press("esc")
            app.parent.update()
            assert app.locked and app._pad is None
        FakeKeyboard.press("ctrl", "alt", "u")
        FakeKeyboard.press("1", "1", "1", "1", "enter")
        app.parent.update()
        assert app.locked and self.words(app) == "Wrong PIN"
        FakeKeyboard.press("2", "4", "6", "8")
        app.parent.update()
        assert app._canvas.itemcget(app._pad._dots, "text").count("\u25cf") == 4
        app._canvas.event_generate("<Button-1>", x=0, y=0)  # beside the pad: nothing
        FakeKeyboard.press("enter")
        app.parent.update()
        assert not app.locked
        assert self.front == [4711]  # the program that was in front, not the panel

    def test_keys_go_to_the_pad_and_not_to_the_cards(self, app):
        app._set_pin("2468")
        app.lock()
        FakeKeyboard.press("a")
        app.parent.update()
        assert len(app._peers) == 1
        app.request_unlock()
        FakeKeyboard.press("5")
        app.parent.update()
        assert app._entry.digits == "5"
        assert not any(peer.alive for peer in app._peers)
        app._pad_until = 0.0  # nobody types any more
        app._tick_clock()
        assert app._pad is None and app.locked

    def test_turning_the_pin_off_removes_it_from_the_file(self, app):
        app._set_pin("2468")
        assert screen_lock.load_config()["pin_hash"]
        app._drop_pin()
        assert screen_lock.load_config()["pin_hash"] == ""
        app.lock()
        app.request_unlock()
        assert not app.locked

    def test_an_unused_pc_locks_itself_but_not_during_a_film(self, app, monkeypatch):
        now = {"idle": 0.0, "film": False}
        monkeypatch.setattr(screen_lock.desktop_input, "idle_seconds", lambda: now["idle"])
        monkeypatch.setattr(screen_lock.desktop_input, "is_full_screen_busy", lambda: now["film"])
        now["idle"] = 9999.0
        app._look_for_idle()
        assert not app.locked  # off is the default
        app._on_auto_lock("After 5 minutes")
        assert screen_lock.load_config()["auto_lock_min"] == 5
        for idle, film, locks in ((299.0, False, False), (300.0, True, False), (300.0, False, True)):
            now.update(idle=idle, film=film)
            app._look_for_idle()
            assert app.locked is locks

    def test_a_failing_hook_shows_one_error_and_not_one_every_5_seconds(self, app, monkeypatch):
        shown = []
        monkeypatch.setattr(app, "_install_hook", lambda: shown.append(1))
        monkeypatch.setattr(screen_lock.desktop_input, "idle_seconds", lambda: 9999.0)
        monkeypatch.setattr(screen_lock.desktop_input, "is_full_screen_busy", lambda: False)
        app._on_auto_lock("After 1 minute")
        for _ in range(4):
            app._look_for_idle()
        assert len(shown) == 1 and not app.locked

    def test_a_damaged_setting_means_off(self, app):
        app._config["auto_lock_min"] = "soon"
        assert app._auto_lock_minutes() == 0
