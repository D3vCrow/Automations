"""The launcher's watcher: every problem once, and no false alarms."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools._common import toast as toast_module, watcher as w  # noqa: E402
from tools._common.security_rules import CannotCheck  # noqa: E402

GB = w.GB
NOON = datetime(2026, 12, 24, 12, 0)


def titles(messages):
    return [m.title for m in messages]


# ---------- Drives ----------

def drive(free_gb, total_gb=931):
    return {"C:": (int(free_gb * GB), int(total_gb * GB))}


def test_a_drive_reports_low_then_urgent_and_each_only_once():
    watch, seen = w.DriveWatch(), []
    for minute, free in enumerate((30, 19, 18, 12, 7.9, 6.8, 3, 1)):
        seen += watch.check(minute * 60, drive(free))
    assert titles(seen) == ["Drive C: is getting full", "Drive C: is almost full"]


def test_the_evening_of_24_december():
    watch = w.DriveWatch()
    assert watch.check(0, drive(23)) == []
    message, = watch.check(50 * 60, drive(6.8))
    assert message.title == "Drive C: is almost full" and message.tool == "folder_size_analyzer.py"
    assert message.text == ("Only 6.8 GB free. It lost 16 GB within the last hour. "
                            "Programs can fail to save their work.")


def test_the_loss_counts_only_the_last_hour():
    watch = w.DriveWatch()
    watch.check(0, drive(200))
    watch.check(3700, drive(21))
    message, = watch.check(3800, drive(19))
    assert message.text == "19 GB free."


def test_a_drive_around_the_limit_does_not_repeat():
    watch, seen = w.DriveWatch(), []
    for i in range(40):
        seen += watch.check(i * 60, drive(19.5 if i % 2 else 20.5))
    assert len(seen) == 1
    seen = []
    for i in range(40, 80):
        seen += watch.check(i * 60, drive(7.5 if i % 2 else 8.5))
    assert titles(seen) == ["Drive C: is almost full"]


def test_a_cleaned_drive_reports_again_later():
    watch = w.DriveWatch()
    watch.check(0, drive(5))
    back, = watch.check(60, drive(146))
    assert back.solved and not back.toast and watch.told == {}
    assert titles(watch.check(120, drive(15))) == ["Drive C: is getting full"]


def test_from_urgent_to_low_and_back_reports_the_second_time():
    watch = w.DriveWatch()
    watch.check(0, drive(5))
    assert watch.check(60, drive(15)) == []
    assert titles(watch.check(120, drive(5))) == ["Drive C: is almost full"]


def test_small_drives_have_smaller_limits_and_recovery_partitions_none():
    watch = w.DriveWatch()
    assert watch.check(0, drive(15, total_gb=60)) == []
    assert titles(watch.check(60, drive(5, total_gb=60))) == ["Drive C: is getting full"]
    assert w.DriveWatch().check(0, drive(0.1, total_gb=0.5)) == []


# ---------- Crashes ----------

def event(number, stamp, **data):
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID Qualifiers='16384'>"
            f"{number}</EventID><TimeCreated SystemTime='{stamp}.6098438Z'/></System><EventData>{fields}</EventData></Event>\n")


def blue_screen(stamp, code="0x00000050"):
    return (event(1001, stamp, param1=f"{code} (0xfffff589a00305f0, 0x2)", param2="C:\\WINDOWS\\MEMORY.DMP")
            + event(41, stamp, BugcheckCode=int(code, 16), PowerButtonTimestamp=0))


def test_one_blue_screen_is_one_crash_with_its_error():
    crash, = w.parse_crashes(blue_screen("2026-12-23T22:08:34"))
    assert crash.code == 0x50
    assert abs(crash.when.astimezone().timestamp() - 1798063714) < 86400  # local time of that moment


def test_the_power_button_is_no_crash_but_a_power_cut_is():
    held = event(41, "2026-12-25T09:01:05", BugcheckCode=0, PowerButtonTimestamp=134426628332279613)
    assert w.parse_crashes(held) == []
    cut, = w.parse_crashes(event(41, "2026-12-25T09:01:05", BugcheckCode=0, PowerButtonTimestamp=0))
    assert cut.code == 0
    message = w.crash_message([cut], "", cut.when + timedelta(hours=1))
    assert message.title == "The PC stopped without a shutdown"


def test_a_crash_is_told_once_and_not_when_old():
    crash = w.Crash(NOON, 0x50)
    message = w.crash_message([crash], "", NOON + timedelta(days=2))
    assert message.text == "It was back on 24 December at 12:00. Error 0x50, often a driver or the memory."
    assert w.crash_message([crash], NOON.isoformat(), NOON + timedelta(days=2)) is None
    assert w.crash_message([crash], "", NOON + timedelta(days=8)) is None
    assert w.crash_message([], "", NOON) is None


def test_a_series_of_crashes_and_an_unknown_error():
    crashes = [w.Crash(NOON - timedelta(days=d), 0xABC) for d in range(3)]
    text = w.crash_message(crashes, "", NOON).text
    assert "Error 0xABC." in text and "number 3 in 30 days" in text


# ---------- Internet ----------

def run(watch, *stretches, step=5.0, start=0.0):
    """Feed (seconds, online) stretches; return the messages and the end time."""
    now, seen = start, []
    for seconds, is_online in stretches:
        for _ in range(int(seconds / step)):
            seen += watch.check(now, NOON + timedelta(seconds=now), is_online)
            now += step
    return seen, now


def test_a_short_drop_is_silent():
    seen, _ = run(w.InternetWatch(), (60, True), (55, False), (60, True), (30, False), (60, True))
    assert seen == []


def test_a_long_drop_is_told_once_and_its_end_too():
    seen, _ = run(w.InternetWatch(), (60, True), (360, False), (60, True))
    assert titles(seen) == ["The internet is gone", "The internet is back"]
    assert seen[0].text == "No answer since 12:01." and seen[0].tool == "network_stability_monitor.py"
    assert seen[1].text == "It was gone for 6 minutes." and seen[1].solved


def test_waking_up_from_sleep_is_no_drop():
    watch = w.InternetWatch()
    run(watch, (60, True))
    assert watch.check(8 * 3600, NOON, False) == []       # first look after the night
    assert watch.check(8 * 3600 + 20, NOON, False) == []  # Wi-Fi still connects
    assert watch.check(8 * 3600 + 30, NOON, True) == []


def test_sleep_during_a_short_drop_starts_the_minute_again():
    watch = w.InternetWatch()
    run(watch, (30, False))
    assert watch.check(5000, NOON, False) == []


def test_a_shaky_line_goes_silent_after_three_messages_in_an_hour():
    watch = w.InternetWatch()
    seen, now = run(watch, *[(90, False), (60, True)] * 8)
    gone = [m for m in seen if not m.solved]
    assert len(gone) == 3 and "third time" in gone[2].text
    assert len([m for m in seen if m.solved]) == 3
    later, _ = run(watch, (4000, True), (90, False), start=now)
    assert titles(later) == ["The internet is gone"]


# ---------- All together ----------

class World:
    """A PC whose state the test sets."""

    def __init__(self):
        self.space, self.online, self.crashes, self.toasts, self.asked = drive(300), True, [], [], 0

    def watcher(self, path):
        def crashes():
            if isinstance(self.crashes, Exception):
                raise self.crashes
            return self.crashes

        def is_online():
            self.asked += 1
            return self.online

        return w.Watcher(path, get_space=lambda: self.space, get_online=is_online, get_crashes=crashes,
                         toast=lambda *words: self.toasts.append(words) or True)


@pytest.fixture
def world():
    return World()


def drain(watcher):
    found = []
    while not watcher.messages.empty():
        found.append(watcher.messages.get())
    return found


def test_a_restart_does_not_repeat_what_was_told(world, tmp_path):
    path = tmp_path / "watcher.json"
    world.space, world.crashes = drive(5), [w.Crash(NOON - timedelta(hours=3), 0x50)]
    first = world.watcher(path)
    first.look(0, NOON)
    assert titles(drain(first)) == ["Drive C: is almost full", "Windows crashed"] and len(world.toasts) == 2
    second = world.watcher(path)
    second.look(0, NOON)
    assert drain(second) == [] and len(world.toasts) == 2
    assert second.status.low_drives == {"C:": "urgent"} and second.status.last_crash == NOON - timedelta(hours=3)


def test_a_switched_off_check_does_nothing_and_stays_off(world, tmp_path):
    path = tmp_path / "watcher.json"
    world.space, world.crashes, world.online = drive(5), [w.Crash(NOON, 0x50)], False
    watcher = world.watcher(path)
    for kind in w.KINDS:
        watcher.switch(kind, False)
    for now in range(0, 300, 20):
        watcher.look(now, NOON)
    assert drain(watcher) == [] and world.asked == 0
    assert watcher.status == w.Status()
    assert not any(world.watcher(path).is_on(kind) for kind in w.KINDS)


def test_switching_on_again_reports_at_the_next_look(world, tmp_path):
    watcher = world.watcher(tmp_path / "watcher.json")
    watcher.switch("drives", False)
    watcher.look(0, NOON)
    world.space = drive(5)
    watcher.switch("drives", True)
    watcher.look(1, NOON)
    assert titles(drain(watcher)) == ["Drive C: is almost full"]


def test_an_unreadable_event_log_or_a_damaged_file_stops_nothing(world, tmp_path):
    path = tmp_path / "watcher.json"
    path.write_text("[1, 2", encoding="utf-8")
    world.crashes, world.space = CannotCheck("no"), drive(5)
    watcher = world.watcher(path)
    assert watcher.look(0, NOON) == watcher.LOOK_S
    assert titles(drain(watcher)) == ["Drive C: is almost full"]
    path.write_text(json.dumps({"on": 3, "drives_told": [1], "crash_told": None}), encoding="utf-8")
    assert all(world.watcher(path).is_on(kind) for kind in w.KINDS)


def test_drives_are_read_once_a_minute_and_a_drop_is_watched_closely(world, tmp_path):
    reads = []
    watcher = world.watcher(tmp_path / "watcher.json")
    watcher._get_space = lambda: reads.append(1) or world.space
    for now in range(0, 121, 20):
        assert watcher.look(now, NOON) == watcher.LOOK_S
    assert len(reads) == 3
    world.online = False
    assert watcher.look(140, NOON) == watcher.LOOK_WHEN_DOWN_S


def test_a_failing_look_does_not_end_the_thread(world, tmp_path, monkeypatch):
    watcher = world.watcher(tmp_path / "watcher.json")
    looks = []

    def broken(_now, _clock):
        looks.append(1)
        if len(looks) == 3:
            watcher.stop()
        raise RuntimeError("broken")

    monkeypatch.setattr(watcher, "look", broken)
    monkeypatch.setattr(watcher, "LOOK_S", 0.001)
    watcher._run()
    assert len(looks) == 3


# ---------- The Windows message ----------

def test_the_words_never_become_part_of_the_command(monkeypatch):
    calls = []
    monkeypatch.setattr(toast_module.os, "name", "nt")
    monkeypatch.setattr(toast_module, "run_text", lambda cmd, **kw: calls.append((cmd, kw)) or (0, "shown\r\n", ""))
    assert toast_module.show_toast("drives", "a';calc;'", "<b>$(calc)</b>")
    command, options = calls[0]
    assert "calc" not in " ".join(command) and options["env"]["TOAST_TEXT"] == "<b>$(calc)</b>"
    monkeypatch.setattr(toast_module, "run_text", lambda cmd, **kw: (1, "", "Access is denied"))
    assert not toast_module.show_toast("drives", "a", "b")


@pytest.mark.skipif(sys.platform != "win32" or bool(os.environ.get("CI")), reason="needs a signed-in Windows desktop")
def test_windows_really_takes_the_message(monkeypatch):
    app = "Automations Toolbox Test"
    monkeypatch.setenv("TOOLBOX_QUIET_TOASTS", "1")  # into the list, without a pop-up
    assert toast_module.show_toast("drives", "Drive C: & <test>", "It's 5 GB", app=app)
    script = ("$null=[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime];"
              "$h=[Windows.UI.Notifications.ToastNotificationManager]::History;"
              f"$h.GetHistory('{app}') | ForEach-Object {{ $_.Content.InnerText }}; $h.Clear('{app}')")
    done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True)
    assert "Drive C: & <test>It's 5 GB" in done.stdout
