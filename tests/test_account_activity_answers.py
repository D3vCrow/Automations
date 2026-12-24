"""Account Activity Monitor: right names, right times, nothing twice, nothing hidden."""

from __future__ import annotations

import sys
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import account_activity_monitor as aa  # noqa: E402
from tools._common.security_rules import NOT_CHECKED, Account, CannotCheck, Task  # noqa: E402

Proc = namedtuple("Proc", "pid name exe")
SYSTEM = "System"
UPDATES, WHEA = "Microsoft-Windows-WindowsUpdateClient", "Microsoft-Windows-WHEA-Logger"


def _event(event_id, provider, record, time="2026-12-24T10:00:00.1234567Z", data="", user_data=""):
    body = f"<EventData>{data}</EventData>" if not user_data else f"<UserData>{user_data}</UserData>"
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<Provider Name='{provider}'/><EventID>{event_id}</EventID><TimeCreated SystemTime='{time}'/>"
            f"<EventRecordID>{record}</EventRecordID><Computer>PC</Computer></System>{body}</Event>")


@pytest.fixture
def engine():
    made = aa.ActivityMonitorEngine()
    made._admin = True
    return made


def _logs(monkeypatch, answers):
    """Let each log give the text in *answers*; the others are empty."""
    def read(log_name, condition, limit=500, timeout=30):
        answer = answers.get(log_name, "")
        if isinstance(answer, Exception):
            raise answer
        return answer(condition) if callable(answer) else answer
    monkeypatch.setattr(aa, "read_events", read)


# ---------- Events ----------

def test_the_same_number_means_different_things_per_provider(engine, monkeypatch):
    _logs(monkeypatch, {SYSTEM: _event(19, WHEA, 1) + _event(19, UPDATES, 2, data="<Data Name='updateTitle'>KB1</Data>")
                        + _event(19, "Somebody else", 3)})
    events, _problems = engine.query_events()
    assert sorted((e.title, e.severity) for e in events) == [
        ("Hardware error (corrected)", "WARNING"), ("Windows Update installed", "INFO")]


def test_the_search_asks_for_the_provider_too():
    condition = aa.event_condition(aa.EVENTS_BY_LOG[SYSTEM])
    assert f"(Provider[@Name='{UPDATES}'] and (EventID=19))" in condition


def test_times_are_on_this_pcs_clock():
    local = datetime(2026, 7, 1, 12, 0, tzinfo=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    assert aa.fmt_time("2026-07-01T12:00:00.1234567Z") == local
    assert aa.utc_text(datetime(2026, 7, 1, 12, 0, 5, 7000, tzinfo=timezone.utc)) == "2026-07-01T12:00:05.007Z"


def test_a_second_new_service_does_not_hide_behind_the_first(engine, monkeypatch):
    def service(name, record, time):
        return _event(7045, "Service Control Manager", record, time, f"<Data Name='ServiceName'>{name}</Data>")
    _logs(monkeypatch, {SYSTEM: service("Good", 1, "2026-12-24T10:00:00Z") + service("Good", 2, "2026-12-24T10:00:30Z")
                        + service("Evil", 3, "2026-12-24T10:01:00Z")})
    events, _problems = engine.query_events()
    assert [(e.title, e.details) for e in events] == [
        ("Service installed", "Service: Evil"), ("Service installed (2x in 5min)", "Service: Good")]
    assert events[1].parsed_data["ServiceName"] == "Good"


def test_fields_without_a_name_and_named_by_their_tag(engine, monkeypatch):
    _logs(monkeypatch, {
        "Application": _event(11707, "MsiInstaller", 1, data="<Data>Product: Blender -- Installation completed "
                                                              "successfully.</Data><Data>(NULL)</Data>"),
        "Security": _event(1102, "Microsoft-Windows-Eventlog", 2, user_data=(
            "<LogFileCleared xmlns='m'><SubjectUserName>Mallory</SubjectUserName></LogFileCleared>"))})
    details = {e.event_id: e.details for e in engine.query_events()[0]}
    assert details == {11707: "Product: Blender", 1102: "By: Mallory"}


def test_unreadable_and_full_logs_are_named(engine, monkeypatch):
    many = "".join(_event(6005, "EventLog", i, f"2026-12-{1 + i % 24:02d}T10:00:00Z") for i in range(aa.MAX_PER_LOG))
    _logs(monkeypatch, {SYSTEM: many, "Security": CannotCheck("administrators only")})
    _events, problems = engine.query_events()
    assert "Security: administrators only" in problems and "System: only the newest 500 events" in problems


def test_live_shows_every_event_once(engine, monkeypatch):
    log_text = [_event(6005, "EventLog", 1, "2026-12-24T10:00:00Z")]
    monkeypatch.setattr(engine, "_last_seen", {name: "2026-12-24T09:00:00.000Z" for name in aa.EVENTS_BY_LOG})

    def since(condition):
        start = condition.split("SystemTime>='")[1][:19]
        return "".join(e for e in log_text if e.split("SystemTime='")[1][:19] >= start)
    _logs(monkeypatch, {SYSTEM: since})
    assert [e.record_id for e in engine.query_new_events()] == ["1"]
    assert engine.query_new_events() == [] and engine.query_new_events() == []
    log_text += [_event(6006, "EventLog", 2, "2026-12-24T10:00:00Z"),  # in the very same second
                 _event(6005, "EventLog", 3, "2026-12-24T10:05:00Z")]
    assert [e.record_id for e in engine.query_new_events()] == ["3", "2"]
    assert engine.query_new_events() == []


def test_live_does_not_lose_events_while_the_log_is_empty(engine, monkeypatch):
    _logs(monkeypatch, {})
    before = aa.utc_text(datetime.now())
    engine.query_new_events()
    asked = engine._last_seen[SYSTEM]
    assert before <= asked <= aa.utc_text(datetime.now())


# ---------- Camera and microphone ----------

BOOT = datetime(2026, 12, 24, 8, 0)
EXE = r"C:\Apps\Discord.exe"


@pytest.mark.parametrize("start, stop, running, live", [
    (BOOT + timedelta(hours=1), None, {EXE.lower()}, True),
    (BOOT + timedelta(hours=1), None, set(), False),                              # crashed meanwhile
    (BOOT - timedelta(days=900), None, {EXE.lower()}, False),                     # left behind long ago
    (BOOT + timedelta(hours=1), BOOT + timedelta(hours=2), {EXE.lower()}, False),
    (None, None, {EXE.lower()}, False)])                                          # only asked, never used
def test_in_use_now(start, stop, running, live):
    assert aa.use_is_live(aa.DeviceUse("Discord.exe", EXE, start, stop), running, BOOT) is live


def test_store_app_in_use_now():
    use = aa.DeviceUse("Claude_pzs8s", "", BOOT + timedelta(hours=1), None)
    assert aa.use_is_live(use, {r"c:\program files\windowsapps\claude_1.2_x64__pzs8s\app\claude.exe"}, BOOT)
    assert not aa.use_is_live(use, {r"c:\program files\windowsapps\other_1.2_x64__pzs8s\app\x.exe"}, BOOT)


def _filetime(moment):
    return int(moment.timestamp() * 10_000_000) + 116444736000000000


def test_desktop_programs_one_level_deeper_are_found(engine, monkeypatch):
    now = datetime.now()
    tree = {"": ["Teams_8wek", "NonPackaged", "Asked_only"],
            r"\NonPackaged": ["C:#Apps#v1.2#talk.exe", "C:#Apps#v1.3#talk.exe", "C:#Users#x#AppData#Local#Temp#spy.exe"]}
    used = {"Teams_8wek": 9, r"NonPackaged\C:#Apps#v1.2#talk.exe": 5, r"NonPackaged\C:#Apps#v1.3#talk.exe": 2,
            r"NonPackaged\C:#Users#x#AppData#Local#Temp#spy.exe": 3}

    def values(_hive, path):
        for name, days in used.items():
            if path.endswith("microphone\\" + name):
                start = now - timedelta(days=days)
                return [("LastUsedTimeStart", _filetime(start)), ("LastUsedTimeStop", _filetime(start) + 600_000_000)]
        return [("Value", "Allow")]
    monkeypatch.setattr(aa, "registry_subkeys", lambda _hive, path: tree.get(path.split("microphone", 1)[1], []))
    monkeypatch.setattr(aa, "registry_values", values)
    monkeypatch.setattr(aa, "list_processes", lambda: [])
    found = list(engine._check_capability_access("microphone", "Microphone"))
    assert [(f["severity"], f["title"].split()[0]) for f in found] == [
        ("WARNING", "spy.exe"), ("INFO", "talk.exe"), ("INFO", "Teams")]
    assert "v1.3" in found[1]["detail"] and "for 60 s" in found[1]["detail"]


# ---------- Screen lock ----------

@pytest.mark.parametrize("screen, policy, minutes", [
    ({}, {}, 0),
    ({"ScreenSaveTimeOut": "600"}, {}, 0),                                        # a time alone locks nothing
    ({"ScreenSaveTimeOut": "600", "SCRNSAVE.EXE": "x.scr", "ScreenSaveActive": "1"}, {}, 0),   # asks no password
    ({"ScreenSaveTimeOut": "600", "SCRNSAVE.EXE": "x.scr", "ScreenSaveActive": "1", "ScreenSaverIsSecure": "1"}, {}, 10),
    ({}, {"InactivityTimeoutSecs": 300}, 5),
    ({"ScreenSaveTimeOut": "broken"}, {"InactivityTimeoutSecs": 0}, 0)])
def test_lock_minutes(screen, policy, minutes):
    assert aa.lock_minutes(screen, policy) == minutes


# ---------- Spy check as a whole ----------

def test_failed_checks_are_shown_and_never_called_clean(engine, monkeypatch):
    def fail(*_args, **_kwargs):
        raise CannotCheck("no answer")
    for reader in ("registry_values", "registry_subkeys", "local_accounts", "read_events", "run_text",
                   "scheduled_tasks"):
        monkeypatch.setattr(aa, reader, fail)
    monkeypatch.setattr(aa, "list_processes", lambda: [])
    findings = engine.run_spy_check()
    assert {f["severity"] for f in findings} == {NOT_CHECKED}
    text, kind = aa.spy_summary(findings)
    assert kind == NOT_CHECKED and text == f"Nothing bad found, but {len(findings)} checks could not run."


@pytest.mark.parametrize("severities, text, kind", [
    (["INFO"], "✓ Nothing bad found", "INFO"),
    (["WARNING", "INFO"], "⚠ 1 thing to look at.", "WARNING"),
    (["CRITICAL", "WARNING", NOT_CHECKED], "⚠ 1 serious finding.  1 check could not run.", "CRITICAL")])
def test_spy_summary(severities, text, kind):
    assert aa.spy_summary([{"severity": s} for s in severities]) == (text, kind)


def test_an_old_cleared_log_is_no_alarm_for_ever(engine, monkeypatch):
    for days, severity in ((5, "CRITICAL"), (400, "INFO")):
        when = aa.utc_text(datetime.now() - timedelta(days=days))
        _logs(monkeypatch, {"Security": _event(1102, "Microsoft-Windows-Eventlog", 1, when)})
        assert [f["severity"] for f in engine._check_log_cleared()] == [severity]


def test_each_remote_tool_is_reported_once(engine, monkeypatch):
    monkeypatch.setattr(aa, "list_processes", lambda: [Proc(i, "RustDesk.exe", r"C:\RustDesk.exe") for i in range(4)])
    monkeypatch.setattr(aa, "registry_subkeys", lambda _hive, path: ["x"] if "TeamViewer" in path else [])
    monkeypatch.setattr(aa, "registry_values", lambda *_a: [])
    assert [f["title"] for f in engine._check_remote_tools()] == [
        "RustDesk is running", "TeamViewer is installed, but not running"]


def test_unknown_administrator(engine, monkeypatch):
    monkeypatch.setattr(aa, "local_accounts", lambda: ([
        Account("chrpa", True, ("Administrators",)), Account("John Smith", True, ("Users", "Administrators")),
        Account("Old", False, ("Administrators",))], []))
    assert [(f["severity"], f["title"]) for f in engine._check_suspicious_accounts()] == [
        ("CRITICAL", "Unknown administrator account: John Smith")]


def test_execution_policy_is_no_suspicious_task(engine, monkeypatch):
    monkeypatch.setattr(aa, "scheduled_tasks", lambda: [
        Task("\\Mine", "powershell.exe -ExecutionPolicy Bypass -File C:\\tools\\a.ps1", "")])
    assert [f["severity"] for f in engine._check_suspicious_tasks()] == ["INFO"]


# ---------- Accounts ----------

def test_an_unknown_password_date_is_not_shown_as_now(engine, monkeypatch):
    monkeypatch.setattr(aa, "local_accounts", lambda: ([
        Account("Me", True, ("Users",), {"Password last set": "24-Dec-26 8:21:33 PM", "Last logon": "Never"}),
        Account("Kid", True, ("Users",), {})], ["Broken"]))
    monkeypatch.setattr(aa, "run_text", lambda *_a, **_k: (0, (
        '[{"Name":"Me","SID":"S-1-5-21-1-1002","Password":null,"Logon":"2026-12-24 08:31"},'
        '{"Name":"Kid","SID":"S-1-5-21-1-501","Password":"2021-06-09 13:23","Logon":null}]'), ""))
    me, kid, broken = engine.get_user_accounts()
    assert (me["password_last_set_str"], me["last_logon_str"]) == ("Windows gives no date", "2026-12-24 08:31")
    assert kid["password_last_set_str"] == "2021-06-09 13:23" and kid["sid_note"] == "Built-in Guest"
    assert broken["description"] == "Windows gave no details."
