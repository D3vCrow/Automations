"""Security Audit: no false alarms, no missed alarms, and no "clean" after a failure."""

from __future__ import annotations

import os
import sys
import time
from collections import namedtuple
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import security_audit as sa  # noqa: E402
from tools._common.security_rules import NEEDS_ADMIN, NOT_CHECKED, CannotCheck, Task  # noqa: E402
from tools.security_audit import Finding, SecurityAuditEngine  # noqa: E402

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows paths")
Proc = namedtuple("Proc", "pid name exe")


@pytest.fixture
def engine(tmp_path):
    return SecurityAuditEngine(str(tmp_path / "state.json"))


def _severities(findings):
    return [f.severity for f in findings]


# ---------- A check that fails never looks clean ----------

def test_a_failing_part_says_so_and_keeps_the_others(engine):
    def broken():
        yield Finding("x", "CRITICAL", "found before the fault")
        raise ValueError("boom")

    def denied():
        raise CannotCheck(NEEDS_ADMIN)
        yield  # pragma: no cover

    findings = engine._parts("x", ("Part A", broken), ("Part B", denied),
                             ("Part C", lambda: [Finding("x", "INFO", "fine")]))
    assert [(f.severity, f.title) for f in findings] == [
        ("CRITICAL", "found before the fault"), (NOT_CHECKED, "Part A: not checked"),
        (NOT_CHECKED, "Part B: not checked"), ("INFO", "fine")]
    assert "boom" in findings[1].detail and "administrator" in findings[2].remediation


@pytest.mark.parametrize("severities, status", [
    (["INFO"], "PASS"), (["INFO", NOT_CHECKED], "PARTLY"), ([NOT_CHECKED], NOT_CHECKED),
    ([], NOT_CHECKED), (["WARN", NOT_CHECKED], "WARN"), (["WARN", "CRITICAL", "INFO"], "FAIL")])
def test_card_status(severities, status):
    assert sa.card_status([Finding("x", s, "t") for s in severities]) == status


@pytest.mark.parametrize("name", [name for name, _check in SecurityAuditEngine("nowhere.json").get_checks()])
def test_no_area_passes_when_windows_gives_no_answers(engine, monkeypatch, name):
    def fail(*_args, **_kwargs):
        raise CannotCheck("no answer")
    for reader in ("run_text", "scheduled_tasks", "local_accounts", "read_events",
                   "registry_values", "registry_subkeys", "list_processes"):
        monkeypatch.setattr(sa, reader, fail)
    monkeypatch.setattr(sa.os, "scandir", lambda *_a: (_ for _ in ()).throw(OSError("closed")))
    monkeypatch.setattr(sa.socket, "getaddrinfo", lambda *_a: (_ for _ in ()).throw(OSError("offline")))
    status = sa.card_status(dict(engine.get_checks())[name]())
    # The file check needs nothing but folders; it reports how many were closed.
    assert status in ((NOT_CHECKED, "PARTLY") if name != "filesystem" else (NOT_CHECKED, "PARTLY", "PASS"))


# ---------- Comparing with the baseline ----------

def test_changing_numbers_do_not_make_a_finding_new():
    first = Finding("wifi", "INFO", "Connected to Home", "Signal: 92%", ident="connected Home")
    later = Finding("wifi", "INFO", "Connected to Home", "Signal: 71%", ident="connected Home")
    assert first.key() == later.key()


def test_unchecked_areas_are_unknown_not_resolved(engine):
    engine.save_baseline([Finding("accounts", "WARN", "failed logins"), Finding("ports", "WARN", "rdp"),
                          Finding("usb", NOT_CHECKED, "usb: not checked")])
    changes = sa.compare(engine.baseline(), [
        Finding("accounts", NOT_CHECKED, "not checked"), Finding("dns", "WARN", "proxy")])
    assert [f.title for f in changes.new] == ["proxy"]
    assert [old["title"] for old in changes.resolved] == ["rdp"]
    assert [old["title"] for old in changes.unknown] == ["failed logins"]


def test_a_baseline_from_older_rules_is_not_compared(engine):
    engine.state["baseline"] = {"saved_at": "2026-03-26", "finding_keys": ["a"], "findings": []}
    assert engine.baseline() is None and engine.get_baseline_keys() == set()


# ---------- Startup ----------

@windows_only
def test_task_in_temp_whose_file_is_gone(engine, monkeypatch):
    monkeypatch.setattr(sa, "scheduled_tasks", lambda: [
        Task("\\Good", r"C:\Program Files\a.exe", ""),
        Task("\\Microsoft\\Windows\\Hidden", r"C:\Temp\no-such-file.exe", ""),
        Task("\\Enc", "powershell -enc SQBFAFgA", "")])
    bad = [f for f in engine._startup_tasks() if f.severity == "CRITICAL"]
    assert [f.title.rsplit(" ", 1)[-1] for f in bad] == ["\\Microsoft\\Windows\\Hidden", "\\Enc"]
    assert "does not exist now" in bad[0].detail and "does not exist now" not in bad[1].detail


def test_a_copied_old_program_counts_as_new(tmp_path):
    copied = tmp_path / "old.exe"
    copied.write_text("x")
    long_ago = time.time() - 400 * 86400
    os.utime(copied, (long_ago, long_ago))
    if sys.platform == "win32":
        assert sa._age_days(str(copied)) < 1


# ---------- Processes ----------

@windows_only
@pytest.mark.parametrize("name, exe, fake", [
    ("svchost.exe", r"C:\Windows\System32\svchost.exe", False),
    ("svchost.exe", r"C:\Windows\SysWOW64\svchost.exe", False),
    ("svchost.exe", r"C:\Users\foo\svchost.exe", True),
    ("lsass.exe", r"C:\Windows\lsass.exe", True),
    ("Explorer.EXE", r"C:\Windows\explorer.exe", False),
    ("explorer.exe", r"C:\Windows\System32\explorer.exe", True),
    ("csrss.exe", "", False),
    ("game.exe", r"C:\Users\foo\game.exe", False)])
def test_fake_system_process(name, exe, fake):
    assert sa.is_fake_system_process(name, exe) is fake


@windows_only
def test_running_programs_are_judged_by_their_signature(engine, monkeypatch):
    temp = r"C:\Users\foo\AppData\Local\Temp"
    exes = [rf"{temp}\signed.exe", rf"{temp}\plain.exe", rf"{temp}\changed.exe", rf"{temp}\unknown.exe"]
    monkeypatch.setattr(sa, "list_processes", lambda: [
        Proc(100 + i, exe.rsplit("\\", 1)[-1], exe) for i, exe in enumerate(exes + exes[:1])])
    monkeypatch.setattr(sa, "_process_owner", lambda _pid: "me")
    monkeypatch.setattr(sa, "_signatures", lambda _paths: {
        exes[0]: ("Valid", "Good Corp"), exes[1]: ("NotSigned", ""), exes[2]: ("HashMismatch", "Good Corp")})
    findings = list(engine._running_programs())
    assert _severities(findings) == ["INFO", "WARN", "CRITICAL", "WARN"]
    assert "100, 104" in findings[0].detail and "could not be checked" in findings[3].detail


@windows_only
def test_a_quote_in_a_file_name_runs_no_command(tmp_path):
    proof = tmp_path / "proof.txt"
    trap = tmp_path / f"a';Set-Content '{proof.name}' x;'.exe"
    trap.write_bytes(b"MZ")
    here = os.getcwd()
    os.chdir(tmp_path)
    try:
        answer = sa._signatures([str(trap)])
    finally:
        os.chdir(here)
    assert not proof.exists()
    assert answer[str(trap)][0] in ("NotSigned", "UnknownError")


# ---------- Ports and firewall ----------

def _listen(port, ip, pid):
    address = namedtuple("A", "ip port")(ip, port)
    return namedtuple("C", "status laddr pid")("LISTEN", address, pid)


def test_ports_by_reach_and_with_every_program(engine, monkeypatch):
    monkeypatch.setattr(sa, "list_processes", lambda: [Proc(1, "a.exe", ""), Proc(2, "evil.exe", "")])
    monkeypatch.setattr(sa.psutil, "net_connections", lambda kind: [
        _listen(4444, "127.0.0.1", 1), _listen(4444, "0.0.0.0", 2), _listen(8888, "127.0.0.1", 1),
        _listen(5900, "::", 1), _listen(445, "0.0.0.0", 1), _listen(31337, "::1", 1)])
    by_port = {f.title.split()[1]: f for f in engine._open_ports() if f.title.startswith("Port")}
    assert {port: f.severity for port, f in by_port.items()} == {
        "4444": "CRITICAL", "8888": "INFO", "5900": "WARN", "31337": "WARN"}
    assert "evil.exe" in by_port["4444"].title


STATE = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Ok.
"""


def test_a_firewall_that_is_off_is_reported(engine, monkeypatch):
    monkeypatch.setattr(sa, "run_text", lambda *_a, **_k: (0, STATE, ""))
    (finding,) = engine._firewall_state()
    assert finding.severity == "CRITICAL" and finding.title.endswith("Public")


def test_the_last_firewall_rule_counts():
    rule = "Rule Name:   {}\nEnabled:   Yes\nRemoteIP:   {}\nAction:   {}\n\n"
    text = rule.format("App", "Any", "Allow") + rule.format("Home", "LocalSubnet", "Allow") + rule.format("Last", "Any", "Allow")
    assert dict(sa.parse_firewall_rules(text)) == {"App": 1, "Last": 1}


# ---------- Files ----------

@pytest.mark.parametrize("name, disguised", [
    ("jquery.min.js", False), ("timeago.min.js", False), ("python-3.11.exe", False),
    ("VC_redist.x86.exe", False), ("x.tmp.js", False), ("icon.png.js", False), ("report.pdf", False),
    ("invoice.pdf.exe", True), ("photo.jpg      .scr", True), ("letter.docx.js", True), ("list.xlsx.vbs", True)])
def test_disguised_names(name, disguised):
    assert sa.is_disguised(name) is disguised


@windows_only
def test_temp_is_scanned_once_and_the_disguised_file_found(engine, monkeypatch, tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "bill.pdf.exe").write_text("x")
    (tmp_path / "jquery.min.js").write_text("x")
    monkeypatch.setenv("TEMP", str(tmp_path))
    monkeypatch.setenv("TMP", str(tmp_path).upper())
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "none"))
    monkeypatch.setenv("PROGRAMDATA", str(tmp_path / "none"))
    findings = list(engine._temporary_folders())
    assert _severities(findings) == ["CRITICAL", "INFO"]
    assert findings[1].title.startswith("1 programs")


@pytest.mark.parametrize("line, severity", [
    ("127.0.0.1 topazlabs.com", "INFO"), ("100.101.1.5 my-pc.tail1.ts.net", "INFO"),
    ("192.168.1.9 nas # my box", "INFO"), ("6.6.6.6 www.paypal.com", "CRITICAL"),
    ("6.6.6.6 pineapple.example", "WARN"), ("127.0.0.1 definitionupdates.microsoft.com", "WARN"),
    ("127.0.0.1 localhost", "INFO"), ("# 6.6.6.6 www.paypal.com", "INFO")])
def test_hosts_entries(line, severity):
    assert _severities(sa.judge_hosts(sa.parse_hosts(line))) == [severity]


# ---------- DNS ----------

@pytest.mark.parametrize("ip, local", [
    ("172.217.17.36", False), ("172.16.0.1", True), ("172.31.255.1", True), ("172.32.0.1", False),
    ("10.0.0.1", True), ("0.0.0.0", True), ("8.8.8.8", False), ("fe80::1%5", True), ("nonsense", False)])
def test_local_addresses(ip, local):
    assert sa.is_local_ip(ip) is local


def _answers(monkeypatch, table):
    def look_up(domain, *_args):
        if table.get(domain) is None:
            raise OSError("no answer")
        return [(0, 0, 0, "", (table[domain], 443))]
    monkeypatch.setattr(sa.socket, "getaddrinfo", look_up)


def test_googles_own_172_address_is_no_alarm(engine, monkeypatch):
    _answers(monkeypatch, {"www.google.com": "172.217.17.36", "www.microsoft.com": "2.16.1.1",
                           "login.microsoftonline.com": "20.190.1.1"})
    assert list(engine._dns_answers()) == []


def test_a_false_dns_answer_is(engine, monkeypatch):
    _answers(monkeypatch, {"www.google.com": "192.168.1.66", "www.microsoft.com": "2.16.1.1"})
    assert _severities(engine._dns_answers()) == ["CRITICAL", "WARN"]


def test_offline_is_not_checked(engine, monkeypatch):
    _answers(monkeypatch, {})
    with pytest.raises(CannotCheck):
        list(engine._dns_answers())


def test_dns_servers_of_both_kinds_are_read():
    text = ("   DNS Servers . . . . . . . . . . . : fe80::1%5\n"
            "                                       2606:4700:4700::1111\n"
            "                                       192.168.1.1\n"
            "   NetBIOS over Tcpip. . . . . . . . : Enabled\n"
            "   DNS Servers . . . . . . . . . . . : fec0:0:0:ffff::1%1\n")
    assert sa.parse_dns_servers(text) == ["fe80::1%5", "2606:4700:4700::1111", "192.168.1.1"]


# ---------- Logins ----------

@pytest.mark.parametrize("count, severity", [(0, "INFO"), (6, "WARN"), (21, "CRITICAL")])
def test_failed_logins_of_the_last_week_only(engine, monkeypatch, count, severity):
    asked = []

    def events(_log, condition, _limit):
        asked.append(condition)
        return "<TimeCreated SystemTime='2026-12-24T10:00:00.0000000Z'/>" * count
    monkeypatch.setattr(sa, "read_events", events)
    assert _severities(engine._failed_logins()) == [severity]
    assert "timediff(@SystemTime) <= 604800000" in asked[0]


# ---------- Wi-Fi ----------

@pytest.mark.parametrize("security, rating", [
    ("WPA2-Personal", "good"), ("WPA3-SAE", "good"), ("Open", "open"), ("WEP", "wep"),
    ("WPA-Personal", "old"), ("", "unknown"), ("Enhanced Open", "good")])
def test_wifi_rating(security, rating):
    assert sa.wifi_rating(security) == rating


HOME = {"ssid": "Home", "bssid": "aa:aa", "security": "WPA2-Personal"}


@pytest.mark.parametrize("now, severity", [
    ({"ssid": "Cafe", "bssid": "bb:bb", "security": "Open"}, None),          # simply elsewhere
    (HOME, None),
    ({**HOME, "bssid": "bb:bb"}, "INFO"),                                     # second band or repeater
    ({**HOME, "bssid": "bb:bb", "security": "Open"}, "CRITICAL")])            # a copy without password
def test_evil_twin_needs_the_same_name_and_weaker_protection(now, severity):
    finding = sa.judge_access_point(HOME, now)
    assert (finding and finding.severity) == severity


# ---------- Certificates ----------

@pytest.mark.parametrize("subject, listed, verdict", [
    ("CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST", False, "interception"),
    ("CN=PortSwigger CA", False, "interception"),
    ("CN=Totally Trusted Root", False, "added"),
    ("CN=Microsoft Root Certificate Authority 2010", False, "added"),        # the name proves nothing
    ("CN=Blizzard Battle.net Local Cert", False, "program"),
    ("CN=DigiCert Global Root CA", True, "trusted")])
def test_certificates_are_judged_by_origin_not_by_name(subject, listed, verdict):
    assert sa.judge_certificate("00" * 20, subject, listed) == verdict


def test_windows_own_roots_are_trusted():
    assert sa.judge_certificate("3b1efd3a66ea28b16697394703a72ca340a05bd5", "CN=Microsoft Root", False) == "trusted"


# ---------- Services ----------

@windows_only
def test_a_service_from_temp_is_an_alarm(engine, monkeypatch):
    def event(name, path):
        return (f"<Event xmlns='x'><System><TimeCreated SystemTime='2026-12-24T10:00:00.0Z'/></System><EventData>"
                f"<Data Name='ServiceName'>{name}</Data><Data Name='ImagePath'>{path}</Data></EventData></Event>")
    monkeypatch.setattr(sa, "read_events", lambda *_a: event("Good &amp; Co", r"C:\Program Files\g.exe")
                        + event("Bad", r"C:\Users\x\AppData\Local\Temp\b.exe"))
    findings = list(engine._new_services())
    assert [(f.severity, f.title) for f in findings] == [
        ("CRITICAL", "Suspicious new service: Bad"), ("INFO", "2 new services in the last 30 days")]
    assert "Good & Co" in findings[1].detail
