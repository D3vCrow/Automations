"""Quiet watch over the PC while the launcher is open.

Three checks, each with its own switch:

* ``drives``: a fixed drive is almost full.
* ``crash``: Windows crashed, or the PC lost power, since the last look.
* ``internet``: no connection for a minute or longer.

The rule for all of them: report a problem once, then stay silent until it is
over. Nothing here knows about windows. The launcher takes the messages from
:attr:`Watcher.messages` and shows them.
"""

from __future__ import annotations

import queue
import re
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Deque, Dict, List, Optional, Tuple

import psutil

from tools._common.atomic_io import atomic_write_json, read_json
from tools._common.logging import get_logger
from tools._common.security_rules import CannotCheck, read_events, within_days
from tools._common.toast import show_toast

log = get_logger("watcher")

GB = 1024 ** 3
KINDS: Tuple[str, ...] = ("drives", "crash", "internet")
FOLDER_SIZE = "folder_size_analyzer.py"
STABILITY = "network_stability_monitor.py"

Space = Dict[str, Tuple[int, int]]  # drive -> (free bytes, all bytes)


@dataclass(frozen=True)
class Message:
    """One thing worth telling. ``solved`` means that the problem is over."""

    kind: str
    title: str
    text: str
    tool: str = ""  # file name of the app that helps
    solved: bool = False
    toast: bool = True


def day_and_time(moment: datetime) -> str:
    """Return for example "24 December at 00:08"."""
    return f"{moment.day} {moment:%B} at {moment:%H:%M}"


def in_words(seconds: float) -> str:
    """Return a length such as "6 minutes" or "2 h 5 min"."""
    minutes = max(1, round(seconds / 60))
    if minutes < 60:
        return "1 minute" if minutes == 1 else f"{minutes} minutes"
    return f"{minutes // 60} h {minutes % 60} min"


# ---------- Drives ----------

def fixed_drives() -> Space:
    """Return the free and total space of every built-in drive."""
    space: Space = {}
    for part in psutil.disk_partitions():
        if "fixed" in part.opts:
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue  # locked or just removed
            space[part.device.rstrip("\\/")] = (usage.free, usage.total)
    return space


class DriveWatch:
    """Tell when a drive gets low, and once more when it is nearly full."""

    LOW = 20 * GB
    URGENT = 8 * GB
    TREND_S = 3600.0
    _RANK = {"": 0, "low": 1, "urgent": 2}

    def __init__(self, told: Optional[Dict[str, str]] = None) -> None:
        self.told: Dict[str, str] = dict(told or {})
        self._history: Dict[str, Deque[Tuple[float, int]]] = {}

    def check(self, now: float, space: Space) -> List[Message]:
        """Compare the drives with the limits.

        Args:
            now: A clock in seconds that only goes forward.
            space: What :func:`fixed_drives` returned.
        """
        messages: List[Message] = []
        for name, (free, total) in space.items():
            lost = self._lost_lately(name, now, free)
            if total < self.LOW:
                continue  # a small recovery partition is always "full"
            low, urgent = min(self.LOW, total // 10), min(self.URGENT, total // 25)
            before = self.told.get(name, "")
            level = "urgent" if free < urgent else "low" if free < low else ""
            # A drive that hovers around a limit must not report again and again.
            if before == "urgent" and level == "low" and free < urgent * 1.5:
                level = "urgent"
            if before and not level and free < low * 1.5:
                level = "low"
            if self._RANK[level] > self._RANK[before]:
                messages.append(self._warning(name, level, free, lost))
            elif before and not level:
                messages.append(Message("drives", f"Drive {name} has space again",
                                        f"{free / GB:.0f} GB free.", solved=True, toast=False))
            if level:
                self.told[name] = level
            else:
                self.told.pop(name, None)
        return messages

    def _lost_lately(self, name: str, now: float, free: int) -> int:
        """Return how many bytes the drive lost within the last hour."""
        seen = self._history.setdefault(name, deque())
        seen.append((now, free))
        while now - seen[0][0] > self.TREND_S:
            seen.popleft()
        return max(value for _when, value in seen) - free

    @staticmethod
    def _warning(name: str, level: str, free: int, lost: int) -> Message:
        amount = f"{free / GB:.1f}" if free < 10 * GB else f"{free / GB:.0f}"
        text = f"{amount} GB free."
        if lost >= 5 * GB:
            text += f" It lost {lost / GB:.0f} GB within the last hour."
        if level == "urgent":
            return Message("drives", f"Drive {name} is almost full",
                           f"Only {text} Programs can fail to save their work.", FOLDER_SIZE)
        return Message("drives", f"Drive {name} is getting full", text, FOLDER_SIZE)


# ---------- Crashes ----------

@dataclass(frozen=True)
class Crash:
    """A stop that Windows did not plan. ``code`` is 0 when it left no error."""

    when: datetime  # when Windows was back, in local time
    code: int


# The error numbers that point somewhere. Others are shown as a number only.
_CAUSES = {
    0x0A: "usually a driver", 0x1A: "often the memory", 0x3B: "usually a driver", 0x50: "often a driver or the memory",
    0x7E: "usually a driver", 0x9F: "a driver that did not wake up", 0xD1: "usually a driver",
    0x116: "the graphics driver", 0x119: "the graphics driver", 0x124: "often the hardware: heat, power or overclocking",
    0x133: "usually a driver or the SSD", 0x154: "often the drive or the memory", 0xEF: "a damaged Windows file or drive",
}
_CRASH_EVENTS = ("((EventID=1001 and Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting']) or "
                 "(EventID=41 and Provider[@Name='Microsoft-Windows-Kernel-Power']))")


def parse_crashes(xml: str) -> List[Crash]:
    """Return the crashes in the event text, newest first.

    One crash leaves two events within a minute or so; they count as one. A PC
    that somebody turned off with the power button is not a crash.
    """
    found: List[Crash] = []
    for event in re.findall(r"<Event .*?</Event>", xml, re.S):
        stamp = re.search(r"SystemTime=['\"](\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", event)
        number = re.search(r"<EventID[^>]*>(\d+)<", event)
        if not stamp or not number:
            continue
        values = dict(re.findall(r"<Data Name=['\"](\w+)['\"]>([^<]*)<", event))
        if number[1] == "1001":
            code = re.match(r"\s*(0x[0-9a-fA-F]+)", values.get("param1", ""))
            error = int(code[1], 16) if code else 0
        else:
            error = int(values.get("BugcheckCode") or 0)
            if not error and values.get("PowerButtonTimestamp", "0") != "0":
                continue
        when = datetime.fromisoformat(stamp[1] + "+00:00").astimezone().replace(tzinfo=None)
        found.append(Crash(when, error))
    merged: List[Crash] = []
    for crash in sorted(found, key=lambda c: c.when, reverse=True):
        if merged and merged[-1].when - crash.when < timedelta(minutes=10):
            merged[-1] = Crash(crash.when, merged[-1].code or crash.code)
        else:
            merged.append(crash)
    return merged


def recent_crashes() -> List[Crash]:
    """Return the crashes of the last 30 days, newest first. Raises CannotCheck."""
    return parse_crashes(read_events("System", f"{_CRASH_EVENTS} and {within_days(30)}", limit=60))


def crash_message(crashes: List[Crash], told: str, now: datetime) -> Optional[Message]:
    """Return a message about the newest crash, unless it is old or already told.

    Args:
        crashes: Newest first.
        told: Time of the newest crash that was reported, as ISO text.
        now: The present local time.
    """
    if not crashes or crashes[0].when.isoformat() <= told or now - crashes[0].when > timedelta(days=7):
        return None
    newest = crashes[0]
    if newest.code:
        cause = _CAUSES.get(newest.code)
        text = f"It was back on {day_and_time(newest.when)}. Error 0x{newest.code:X}" + (f", {cause}." if cause else ".")
        title = "Windows crashed"
    else:
        text = f"It was back on {day_and_time(newest.when)}. Either the power was gone, or the PC froze."
        title = "The PC stopped without a shutdown"
    if len(crashes) > 1:
        text += f" That is number {len(crashes)} in 30 days."
    return Message("crash", title, text)


# ---------- Internet ----------

def online() -> bool:
    """Return True when one of two well-known servers answers."""
    for host in ("1.1.1.1", "8.8.8.8"):
        try:
            socket.create_connection((host, 443), timeout=2.5).close()
            return True
        except OSError:
            continue
    return False


class InternetWatch:
    """Tell about a drop of a minute or longer, and when it is over."""

    AFTER_S = 60.0
    PAUSE_S = 90.0  # a longer gap between two looks means that the PC slept
    MOST_PER_HOUR = 3

    def __init__(self) -> None:
        self.down_since: Optional[datetime] = None
        self._down_at = 0.0
        self._last_look: Optional[float] = None
        self._told = False
        self._told_at: Deque[float] = deque()

    def check(self, now: float, clock: datetime, is_online: bool) -> List[Message]:
        """Take one look into account.

        Args:
            now: A clock in seconds that only goes forward.
            clock: The local time, for the text.
            is_online: The answer of :func:`online`.
        """
        slept = self._last_look is not None and now - self._last_look > self.PAUSE_S
        self._last_look = now
        if is_online:
            return self._back(now)
        if self.down_since is None or (slept and not self._told):
            self.down_since, self._down_at = clock, now
        if self._told or now - self._down_at < self.AFTER_S:
            return []
        while self._told_at and now - self._told_at[0] > 3600:
            self._told_at.popleft()
        if len(self._told_at) >= self.MOST_PER_HOUR:
            return []  # it comes and goes; the launcher still shows the state
        self._told = True
        self._told_at.append(now)
        more = " That is the third time within an hour, so I stay silent for a while." \
            if len(self._told_at) == self.MOST_PER_HOUR else ""
        return [Message("internet", "The internet is gone",
                        f"No answer since {self.down_since:%H:%M}.{more}", STABILITY)]

    def _back(self, now: float) -> List[Message]:
        told, length = self._told, now - self._down_at
        self.down_since, self._told = None, False
        if not told:
            return []
        return [Message("internet", "The internet is back", f"It was gone for {in_words(length)}.", solved=True)]


# ---------- All together ----------

@dataclass(frozen=True)
class Status:
    """What the launcher shows. ``None`` means not known yet, or switched off."""

    space: Optional[Space] = None
    low_drives: Dict[str, str] = field(default_factory=dict)  # drive -> "low" or "urgent"
    is_online: Optional[bool] = None
    down_since: Optional[datetime] = None
    last_crash: Optional[datetime] = None


class Watcher:
    """Run the checks in one background thread.

    Args:
        path: The file that keeps the switches and what was told already.
        get_space, get_online, get_crashes, toast: The outside world; tests replace them.
    """

    LOOK_S = 20.0
    LOOK_WHEN_DOWN_S = 5.0
    DRIVES_S = 60.0

    def __init__(
        self,
        path: Path,
        *,
        get_space: Callable[[], Space] = fixed_drives,
        get_online: Callable[[], bool] = online,
        get_crashes: Callable[[], List[Crash]] = recent_crashes,
        toast: Callable[[str, str, str], bool] = show_toast,
    ) -> None:
        self.messages: "queue.SimpleQueue[Message]" = queue.SimpleQueue()
        self._path = path
        self._get_space, self._get_online, self._get_crashes, self._toast = get_space, get_online, get_crashes, toast
        saved = read_json(path, default=None)
        saved = saved if isinstance(saved, dict) else {}
        switches = saved.get("on") if isinstance(saved.get("on"), dict) else {}
        self._on: Dict[str, bool] = {kind: bool(switches.get(kind, True)) for kind in KINDS}
        self._crash_told = str(saved.get("crash_told") or "")
        told = saved.get("drives_told")
        self._drives = DriveWatch(told if isinstance(told, dict) else None)
        self._internet = InternetWatch()
        self._crash_checked = False
        self._next_drives = 0.0
        self._status = Status()
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = False

    @property
    def status(self) -> Status:
        """Return the newest state."""
        return self._status

    def is_on(self, kind: str) -> bool:
        """Return True when the check *kind* is switched on."""
        return self._on[kind]

    def switch(self, kind: str, on: bool) -> None:
        """Turn one check on or off, and remember it."""
        self._on[kind] = on
        self._save()
        self._next_drives = 0.0
        self._wake.set()

    def start(self) -> None:
        """Begin to watch. The thread ends with the program."""
        threading.Thread(target=self._run, daemon=True, name="watcher").start()

    def stop(self) -> None:
        """Stop watching."""
        self._stop = True
        self._wake.set()

    def _run(self) -> None:
        while not self._stop:
            self._wake.clear()
            try:
                pause = self.look(time.monotonic(), datetime.now())
            except Exception:  # noqa: BLE001 - boundary: one bad look must not end the watch
                log.exception("a look failed")
                pause = self.LOOK_S
            self._wake.wait(pause)

    def look(self, now: float, clock: datetime) -> float:
        """Do every check that is due. Returns the seconds until the next look."""
        found: List[Message] = []
        status = self._status
        space, low, last_crash = status.space, status.low_drives, status.last_crash
        if not self._on["drives"]:
            space, low = None, {}
        elif now >= self._next_drives:
            self._next_drives = now + self.DRIVES_S
            space = self._get_space()
            found += self._drives.check(now, space)
            low = dict(self._drives.told)
        if not self._on["crash"]:
            last_crash, self._crash_checked = None, False
        elif not self._crash_checked:
            self._crash_checked = True  # a crash ends the launcher too, so once per start is enough
            try:
                crashes = self._get_crashes()
            except CannotCheck as exc:
                log.warning("crashes not checked: %s", exc)
                crashes = []
            message = crash_message(crashes, self._crash_told, clock)
            if message:
                found.append(message)
            if crashes:
                last_crash = crashes[0].when
                self._crash_told = max(self._crash_told, last_crash.isoformat())
        is_online: Optional[bool] = None
        if self._on["internet"]:
            is_online = self._get_online()
            found += self._internet.check(now, clock, is_online)
        else:
            self._internet = InternetWatch()
        self._status = Status(space, low, is_online, self._internet.down_since, last_crash)
        if found:
            self._save()
        for message in found:
            log.info("%s: %s %s", message.kind, message.title, message.text)
            self.messages.put(message)
            if message.toast:
                self._toast(message.kind, message.title, message.text)
        return self.LOOK_WHEN_DOWN_S if is_online is False else self.LOOK_S

    def _save(self) -> None:
        with self._lock:
            try:
                atomic_write_json(self._path, {"on": self._on, "drives_told": self._drives.told,
                                               "crash_told": self._crash_told})
            except OSError as exc:
                log.warning("could not save %s: %s", self._path, exc)


__all__ = ["Crash", "DriveWatch", "InternetWatch", "KINDS", "Message", "Status", "Watcher", "crash_message",
           "day_and_time", "fixed_drives", "in_words", "online", "parse_crashes", "recent_crashes"]
