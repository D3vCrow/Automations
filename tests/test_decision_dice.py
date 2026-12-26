"""Tests for tools/decision_dice.py — pure helpers + JSON persistence (Plan B / B4).

Covers:
    * Color helpers: hex_to_rgb, rgb_to_hex (with clamp), lerp_color.
    * build_pool: weighted sampling list + zero-total fallback.
    * load_profiles / save_profiles / load_journal / save_journal:
      missing-file, happy roundtrip, corrupt-JSON, and the journal cap.

The last tests use the real window, transparent and off the screen.
"""

from __future__ import annotations

import itertools
import json
import math
import random
import sys
import time
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import decision_dice as dd  # noqa: E402


# ── Color helpers ────────────────────────────────────────────────────

def test_hex_to_rgb_accepts_with_and_without_hash():
    assert dd.hex_to_rgb("#ff0000") == (255, 0, 0)
    assert dd.hex_to_rgb("00ff00") == (0, 255, 0)
    assert dd.hex_to_rgb("#0000ff") == (0, 0, 255)


def test_rgb_to_hex_clamps_out_of_range_values():
    assert dd.rgb_to_hex(300, -10, 128) == "#ff0080"
    assert dd.rgb_to_hex(0, 0, 0) == "#000000"
    assert dd.rgb_to_hex(255, 255, 255) == "#ffffff"


def test_rgb_to_hex_floors_floats():
    assert dd.rgb_to_hex(127.9, 127.1, 127.5) == "#7f7f7f"


def test_lerp_color_endpoints_and_midpoint():
    assert dd.lerp_color("#000000", "#ffffff", 0.0) == "#000000"
    assert dd.lerp_color("#000000", "#ffffff", 1.0) == "#ffffff"
    mid = dd.lerp_color("#000000", "#ffffff", 0.5)
    # Midpoint rounds down via int(); 127 is expected.
    assert mid == "#7f7f7f"


# ── build_pool ───────────────────────────────────────────────────────

def test_build_pool_expands_by_weight():
    outcomes = [
        {"label": "A", "weight": 3},
        {"label": "B", "weight": 1},
    ]
    pool = dd.build_pool(outcomes)
    labels = [o["label"] for o in pool]
    assert labels.count("A") == 3
    assert labels.count("B") == 1
    assert len(pool) == 4


def test_build_pool_all_zero_weights_falls_back_to_first():
    outcomes = [
        {"label": "A", "weight": 0},
        {"label": "B", "weight": 0},
    ]
    pool = dd.build_pool(outcomes)
    assert pool == [outcomes[0]]


def test_build_pool_treats_negative_weight_as_zero():
    outcomes = [
        {"label": "A", "weight": -5},
        {"label": "B", "weight": 2},
    ]
    pool = dd.build_pool(outcomes)
    assert [o["label"] for o in pool] == ["B", "B"]


# ── Profile persistence ──────────────────────────────────────────────

def test_load_profiles_returns_defaults_when_file_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(dd, "PROFILES_PATH", str(tmp_path / "missing.json"))
    profiles = dd.load_profiles()
    assert profiles == dict(dd.DEFAULT_PROFILES)
    # Returned dict must be independent of the module-level constant.
    profiles["new"] = [1, 2, 3, 4]
    assert "new" not in dd.DEFAULT_PROFILES


def test_save_and_load_profiles_roundtrip(tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    monkeypatch.setattr(dd, "PROFILES_PATH", str(path))
    payload = {"Custom": [10, 20, 30, 40]}
    dd.save_profiles(payload)
    assert path.is_file()
    assert dd.load_profiles() == payload


def test_load_profiles_returns_defaults_on_corrupt_json(tmp_path, monkeypatch):
    path = tmp_path / "profiles.json"
    path.write_text("{not valid json", encoding="utf-8")
    monkeypatch.setattr(dd, "PROFILES_PATH", str(path))
    assert dd.load_profiles() == dict(dd.DEFAULT_PROFILES)


# ── Journal persistence ──────────────────────────────────────────────

def test_load_journal_returns_empty_when_file_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(dd, "JOURNAL_PATH", str(tmp_path / "missing.json"))
    assert dd.load_journal() == []


def test_save_journal_caps_history_at_500_entries(tmp_path, monkeypatch):
    path = tmp_path / "journal.json"
    monkeypatch.setattr(dd, "JOURNAL_PATH", str(path))
    entries = [{"i": i} for i in range(750)]
    dd.save_journal(entries)
    persisted = json.loads(path.read_text(encoding="utf-8"))
    assert len(persisted) == 500
    # Cap keeps the tail, not the head.
    assert persisted[0] == {"i": 250}
    assert persisted[-1] == {"i": 749}


def test_load_journal_returns_empty_on_corrupt_json(tmp_path, monkeypatch):
    path = tmp_path / "journal.json"
    path.write_text("garbage", encoding="utf-8")
    monkeypatch.setattr(dd, "JOURNAL_PATH", str(path))
    assert dd.load_journal() == []


# ── play_sound ───────────────────────────────────────────────────────

def test_play_sound_unknown_kind_is_noop():
    # Unknown kind returns before spawning a thread; must not raise.
    dd.play_sound("not-a-real-sound-kind")


def test_play_sound_known_kind_spawns_daemon_thread(monkeypatch):
    """Known kind spawns a background thread — patched Beep keeps the test silent."""
    calls: list[tuple[int, int]] = []

    def fake_beep(freq: int, dur: int) -> None:
        calls.append((freq, dur))

    monkeypatch.setattr(dd, "_beep_thread", fake_beep)
    dd.play_sound("tick")
    # Thread is daemon; join via a tight poll so test stays fast.
    import threading
    import time
    deadline = time.time() + 1.0
    while not calls and time.time() < deadline:
        time.sleep(0.01)
    assert calls, "expected _beep_thread to be invoked by play_sound"
    # The only 'tick' note is (600, 15).
    assert calls[0] == (600, 15)
    # No leaked non-daemon threads.
    for t in threading.enumerate():
        if t is not threading.main_thread():
            assert t.daemon


# ---------- journal and profile safety ----------

def test_damaged_journal_is_kept_for_rescue(tmp_path, monkeypatch):
    path = tmp_path / "decision_journal.json"
    path.write_text('[{"outcome": "YES"}, {"outc', encoding="utf-8")
    monkeypatch.setattr(dd, "JOURNAL_PATH", str(path))
    assert dd.load_journal() == []
    dd.save_journal([{"outcome": "NO"}])
    kept = tmp_path / "decision_journal.json.corrupt"
    assert "YES" in kept.read_text(encoding="utf-8")


def test_saved_weights_are_used(monkeypatch):
    app_class = next(c for c in vars(dd).values()
                     if isinstance(c, type) and "_use_weights" in vars(c))
    app = object.__new__(app_class)
    app.outcomes = [dict(o) for o in dd.DEFAULT_OUTCOMES]
    app.profiles = {"Standard (45/45/5/5)": [10, 20, 30, 40]}
    app._use_weights("Standard (45/45/5/5)")
    assert [o["weight"] for o in app.outcomes] == [10, 20, 30, 40]
    assert dd.DEFAULT_OUTCOMES[0]["weight"] == 45


# ── Own options, best of 3, idle glow ────────────────────────────────

def labels(outcomes):
    return [o["label"] for o in outcomes]


def test_options_are_split_cleaned_and_never_counted_twice():
    found = dd.parse_options(" pizza ,sushi;  Pizza\nice   cream,, ")
    assert labels(found) == ["pizza", "sushi", "ice cream"]
    assert {o["weight"] for o in found} == {1}
    assert labels(dd.parse_options("")) == []
    assert len(dd.parse_options(",".join(map(str, range(30))))) == 30  # more options than colours
    assert len(dd.parse_options("x" * 300)[0]["label"]) == 40


def test_a_series_ends_when_one_side_has_two():
    series = dd.Series(2)
    assert [series.add(roll) for roll in ("YES", "NO", "DEFINITELY YES")] == [False, False, True]
    assert series.score == {"YES": 2, "NO": 1}  # a DEFINITELY YES counts as a YES
    assert series.result() == "Won 2 to 1"
    single = dd.Series(1)
    assert single.add("DEFINITELY NO") and single.result() == ""


@pytest.mark.parametrize("weights", [[45, 45, 5, 5], [55, 25, 15, 5], [35, 55, 5, 5]])
def test_the_chance_of_best_of_3_matches_counting_every_case(weights):
    outcomes = [dict(o, weight=weight) for o, weight in zip(dd.DEFAULT_OUTCOMES, weights)]
    wins = 0.0
    for rolls in itertools.product(outcomes, repeat=3):
        yes = sum(dd.side_of(o["label"]) == "YES" for o in rolls)
        wins += math.prod(o["weight"] / 100 for o in rolls) * (yes >= 2)
    assert dd.chance("YES", outcomes, 2) == pytest.approx(wins)
    assert dd.chance("YES", outcomes, 1) == pytest.approx(weights[0] / 100)


def test_the_chance_of_own_options_is_equal():
    outcomes = dd.parse_options("a, b, c, d")
    assert dd.chance("a", outcomes, 1) == dd.chance("a", outcomes, 2) == 0.25


def test_the_window_state_survives_and_damage_gives_defaults(tmp_path, monkeypatch):
    monkeypatch.setattr(dd, "STATE_PATH", str(tmp_path / "state.json"))
    assert dd.load_state() == {"mode": dd.YES_NO, "options": "", "best_of_3": False, "sound": True}
    state = {"mode": dd.OPTIONS, "options": "a, b", "best_of_3": True, "sound": False}
    dd.save_state(state)
    assert dd.load_state() == state
    (tmp_path / "state.json").write_text('["not a dict"]')
    assert dd.load_state()["mode"] == dd.YES_NO


@pytest.fixture
def app(tmp_path, monkeypatch):
    """The real window, but transparent, off the screen, silent and with its own files."""
    for name in ("STATE_PATH", "JOURNAL_PATH", "PROFILES_PATH"):
        monkeypatch.setattr(dd, name, str(tmp_path / name))
    monkeypatch.setattr(dd, "play_sound", lambda kind: None)
    try:
        root = dd.ctk.CTk()
    except Exception as exc:  # noqa: BLE001 - no screen on this machine
        pytest.skip(f"no window possible: {exc}")
    root.overrideredirect(True)
    root.attributes("-alpha", 0.0)
    window = dd.App(root)
    root.geometry("560x760-9000-9000")
    root.update()
    yield window
    root.destroy()


def until(app, is_true, seconds=8.0):
    end = time.monotonic() + seconds
    while not is_true() and time.monotonic() < end:
        app.update()
        time.sleep(0.005)
    assert is_true()


def test_rolling_in_both_modes_writes_one_entry_per_decision(app, monkeypatch):
    rolls = iter(["YES", "NO", "DEFINITELY YES", "tea", "coffee", "coffee"])
    choose = random.choice

    def loaded_dice(outcomes):
        wanted = next(rolls)
        return [o for o in outcomes if o["label"] == wanted]

    monkeypatch.setattr(dd, "build_pool", loaded_dice)
    monkeypatch.setattr(dd.random, "choice", lambda pool: pool[0] if len(pool) == 1 else choose(pool))
    app._best_of_3.set(True)
    app._roll()
    app._roll()  # a second click while it rolls does nothing
    until(app, lambda: not app.rolling)
    assert [(e["outcome"], e["rolls"]) for e in app.journal] == [("YES", ["YES", "NO", "DEFINITELY YES"])]
    app._on_mode_change(dd.OPTIONS)
    app._roll()
    assert not app.rolling and len(app.journal) == 1  # nothing to choose from yet
    app.question_entry.insert(0, "tea, coffee")
    app._roll()
    until(app, lambda: not app.rolling)
    assert app.journal[-1]["outcome"] == "coffee" and app.journal[-1]["profile"] == dd.OPTIONS
    assert dd.load_state()["options"] == "tea, coffee"
    assert app.outcomes[0]["label"] == "YES"  # the profile weights stay untouched


def test_the_glow_rests_when_nobody_uses_the_window(app, monkeypatch):
    monkeypatch.setattr(app, "focus_displayof", lambda: app)
    monkeypatch.setattr(dd, "GLOW_REST_S", 0.3)  # the window also wakes it by itself, just after it opens
    app._wake_glow()
    assert app._glow_running
    until(app, lambda: not app._glow_running)
    monkeypatch.setattr(dd, "GLOW_REST_S", 60.0)
    app._wake_glow()
    assert app._glow_running
    monkeypatch.setattr(app, "focus_displayof", lambda: None)  # another program is in front
    until(app, lambda: not app._glow_running)
