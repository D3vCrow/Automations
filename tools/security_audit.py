"""
Security Audit Tool — Comprehensive device & network security checker.
Scans 10 categories: Startup, Processes, Ports/Firewall, Filesystem,
DNS/Network, Accounts, Wi-Fi, USB/Hardware, Browser, Event Logs.
"""

import hashlib
import ipaddress
import json
import ntpath
import os
import queue
import re
import socket
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple

try:
    import winreg
except ImportError:
    winreg = None

try:
    import psutil
except ImportError:
    psutil = None

try:
    import customtkinter as ctk
    from tkinter import messagebox
    import tkinter as tk
    HAS_CTK = True
except ImportError:
    HAS_CTK = False
    import tkinter as tk
    from tkinter import messagebox

from tools._common import ui_theme as theme
from tools._common.atomic_io import atomic_write_json, read_json
from tools._common.elevate import is_admin, restart_as_admin
from tools._common.exceptions import narrow_excepts
from tools._common.fast_procs import list_processes
from tools._common.logging import get_logger
from tools._common.paths import data_dir
from tools._common.security_rules import (
    NEEDS_ADMIN, NOT_CHECKED, CannotCheck, hides_powershell, local_accounts, read_events,
    registry_subkeys, registry_values, risky_path, run_text, scheduled_tasks, within_days,
)

TOOL_NAME = "Security Audit"
TOOL_PART_OF = "security_and_activity.py"  # the launcher shows that one instead
TOOL_DESCRIPTION = "Checks startup items, ports, accounts, Wi-Fi and more for risks."
log = get_logger(__name__)

# ─────────────────────────── helpers ───────────────────────────

def now_ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@narrow_excepts(OSError, ValueError, default=9999)
def _age_days(path: str) -> float:
    """Return how many days ago the file arrived; 9999 sentinel on stat failure.

    A copied file keeps its old change time, so its creation time counts too.
    """
    st = os.stat(path)
    return (time.time() - max(st.st_mtime, st.st_ctime)) / 86400


def _process_owner(pid: int) -> str:
    """Return the account a process runs under, or '' when Windows does not tell."""
    try:
        return psutil.Process(pid).username()
    except (psutil.Error, OSError):
        return ""


def _is_suspicious_path(p: str) -> bool:
    return bool(risky_path(p))


def _short_list(items: List[str], limit: int = 10) -> str:
    """Return the items as lines, and say how many are left out."""
    lines = [f"  • {item}" for item in items[:limit]]
    if len(items) > limit:
        lines.append(f"  ... and {len(items) - limit} more")
    return "\n".join(lines)


# ─────────────────────────── Finding ───────────────────────────

@dataclass
class Finding:
    category: str
    severity: str          # INFO, WARN, CRITICAL, NOT CHECKED
    title: str
    detail: str = ""
    remediation: str = ""
    raw_data: dict = field(default_factory=dict)
    # What this finding is about, without numbers that differ on every scan
    # (process ids, signal strength, ages). Two scans are compared by it.
    ident: str = ""

    def key(self) -> str:
        data = (f"{self.category}|{self.ident}" if self.ident
                else f"{self.category}|{self.title}|{self.detail[:120]}")
        return hashlib.sha256(data.encode()).hexdigest()[:16]


def not_checked(category: str, what: str, why: str) -> Finding:
    """Return the finding for a check that could not run."""
    return Finding(category, NOT_CHECKED, f"{what}: not checked", why,
                   "Use the \"Run as administrator\" button above to check this too."
                   if why == NEEDS_ADMIN else "Run the audit again. If it stays, the log file has details.",
                   ident=f"not checked {what}")


def card_status(findings: List[Finding]) -> str:
    """Return FAIL, WARN, NOT CHECKED, PARTLY or PASS for one area.

    PASS means that every part of the area was checked and nothing was wrong.
    """
    severities = {f.severity for f in findings}
    if "CRITICAL" in severities:
        return "FAIL"
    if "WARN" in severities:
        return "WARN"
    if NOT_CHECKED in severities:
        return "PARTLY" if severities - {NOT_CHECKED} else NOT_CHECKED
    return "PASS" if findings else NOT_CHECKED


@dataclass
class Changes:
    """What differs between a scan and the saved baseline."""

    new: List[Finding]
    resolved: List[dict]
    unknown: List[dict]  # in the baseline, but its area was not fully checked now


def compare(baseline: dict, findings: List[Finding]) -> Changes:
    """Compare a scan with the baseline.

    A baseline finding that is missing now counts as resolved only when its
    area was fully checked. Otherwise nobody knows whether it is still there.
    """
    old_keys = set(baseline.get("finding_keys", []))
    now_keys = {f.key() for f in findings}
    unsure = {f.category for f in findings if f.severity == NOT_CHECKED}
    gone = [old for key, old in zip(baseline.get("finding_keys", []), baseline.get("findings", []))
            if key not in now_keys and old.get("severity") != NOT_CHECKED]
    return Changes(
        new=[f for f in findings if f.key() not in old_keys and f.severity != NOT_CHECKED],
        resolved=[old for old in gone if old.get("category") not in unsure],
        unknown=[old for old in gone if old.get("category") in unsure])


# ─────────────────────────── Constants ───────────────────────────

CATEGORIES = [
    ("Startup & Persistence", "startup",   "🔄"),
    ("Process Analysis",      "processes", "⚙️"),
    ("Ports & Firewall",      "ports",     "🛡️"),
    ("File System",           "filesystem","📁"),
    ("DNS & Network",         "dns",       "🌐"),
    ("Account Security",      "accounts",  "👤"),
    ("Wi-Fi Security",        "wifi",      "📶"),
    ("USB & Hardware",        "usb",       "🔌"),
    ("Browser Security",      "browser",   "🌍"),
    ("Event Logs",            "eventlogs", "📋"),
]

# Raised when the rules change so much that an older baseline says nothing.
BASELINE_VERSION = 2

# Windows programs that malware likes to be named after -> where they belong.
_SYSTEM32 = ("system32",)
_BOTH_SYSTEM = ("system32", "syswow64")
SYSTEM_PROCESS_FOLDERS = {
    "svchost.exe": _BOTH_SYSTEM, "csrss.exe": _SYSTEM32, "lsass.exe": _SYSTEM32,
    "services.exe": _SYSTEM32, "smss.exe": _SYSTEM32, "wininit.exe": _SYSTEM32,
    "winlogon.exe": _SYSTEM32, "explorer.exe": ("", "syswow64"), "dwm.exe": _SYSTEM32,
    "taskhostw.exe": _SYSTEM32, "runtimebroker.exe": _BOTH_SYSTEM,
    "conhost.exe": _BOTH_SYSTEM, "spoolsv.exe": _SYSTEM32, "dllhost.exe": _BOTH_SYSTEM,
}

KNOWN_DNS = {
    "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",   # Google
    "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",   # Cloudflare
    "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",              # Quad9
    "208.67.222.222", "208.67.220.220",          # OpenDNS
    "76.76.2.0", "76.76.10.0",                   # Control D
    "94.140.14.14", "94.140.15.15",              # AdGuard
}

# Ports of well-known remote-control malware. The second group is also used by
# normal programs (Android tools, IRC, Jupyter, web development).
MALWARE_PORTS = {4444, 31337, 12345, 1337}
SHARED_PORTS = {5555, 6666, 6667, 8888, 9999}

REMOTE_CONTROL_PORTS = {
    3389: "Remote Desktop", 5900: "VNC", 5800: "VNC in the browser",
    22: "SSH", 23: "Telnet",
}
WINDOWS_PORTS = {135: "RPC", 139: "NetBIOS", 445: "file sharing"}

HACKING_USB_KEYWORDS = [
    "rubber ducky", "bash bunny", "flipper", "hak5", "badusb",
    "o.mg", "lan turtle", "wifi pineapple", "usb armory",
    "teensy", "digispark", "attiny85",
]

# Root certificates that come with Windows itself. All others that Microsoft
# trusts are in the AuthRoot store; the rest was added on this PC.
WINDOWS_ROOTS = {
    "CDD4EEAE6000AC7F40C3802C171E30148030C072", "BE36A4562FB2EE05DBB3D32323ADF445084ED656",
    "A43489159A520F0D93D032CCAF37E7FE20A8B419", "92B46C76E13054E104F230517E6E504D43AB10B5",
    "8F43288AD272F3103B6FB1428485EA3014C0BCFE", "7F88CD7223F3C813818C994614A89C99FA3B5247",
    "3B1EFD3A66EA28B16697394703A72CA340A05BD5", "31F9FC8BA3805986B721EA7295C65B3A44534274",
    "245C97DF7514E7CF2DF8BE72AE957B9E04741E85", "18F7C1FCC3090203FD5BAA2F861A754976C8DD25",
    "06F1AA330B927B753A40E68CDF22E34BCBEF3352", "0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8",
}
# Tools that read encrypted traffic, by the name on their certificate.
INTERCEPTION_NAMES = ("fiddler", "do_not_trust", "mitmproxy", "charles proxy", "burp",
                      "portswigger", "superfish", "intercept", "mitm")
# Programs that add a certificate for their own use on this PC.
LOCAL_CERT_PROGRAMS = ("blizzard", "battle.net")

# Domains that matter when the hosts file sends them somewhere else.
_BIG_DOMAINS = re.compile(
    r"(?:^|\.)(?:google|gmail|youtube|microsoft|microsoftonline|live|office|windows|facebook|"
    r"instagram|whatsapp|apple|icloud|amazon|paypal|github)\.[a-z.]{2,6}$|bank", re.I)
_UPDATE_DOMAINS = re.compile(
    r"(?:^|\.)(?:windowsupdate\.com|update\.microsoft\.com|definitionupdates\.microsoft\.com|"
    r"wdcp\.microsoft\.com|avast\.com|avg\.com|avira\.com|bitdefender\.com|eset\.com|"
    r"kaspersky\.com|malwarebytes\.com|mcafee\.com|norton\.com|sophos\.com|virustotal\.com)$", re.I)

# "invoice.pdf.exe": Windows hides the last part, so it looks like a document.
_DISGUISED = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|mp[34]|avi|mov|mkv|zip|rar|7z)"
    r"\s*\.(?:exe|scr|bat|cmd|pif|com|vbs|wsh|ps1|lnk)$"
    r"|\.(?:pdf|docx?|xlsx?|pptx?|rtf)\s*\.js$", re.I)
_PROGRAM_TYPES = {".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".wsh", ".pif", ".com"}

_LOCAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
_SHARED_NETWORK = ipaddress.ip_network("100.64.0.0/10")  # Tailscale and some providers


# ─────────────────────────── Reading what Windows prints ───────────────────────────

def is_local_ip(text: str) -> bool:
    """True for an address inside this PC or the home network."""
    try:
        address = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return False
    return any(address in network for network in _LOCAL_NETWORKS if network.version == address.version)


def is_fake_system_process(name: str, exe: str) -> bool:
    """True when a program has the name of a Windows program but lies elsewhere."""
    folders = SYSTEM_PROCESS_FOLDERS.get(name.lower())
    path = exe.lower().replace("/", "\\")
    if folders is None or path[1:3] != ":\\":  # without a full path nothing is known
        return False
    windows = os.environ.get("SystemRoot", r"C:\Windows").lower()
    return path not in {ntpath.join(windows, folder, name.lower()) for folder in folders}


def is_disguised(filename: str) -> bool:
    """True for a program that is named like a document, such as ``x.pdf.exe``."""
    return bool(_DISGUISED.search(filename))


def parse_dns_servers(ipconfig: str) -> List[str]:
    """Return the DNS servers in the output of ``ipconfig /all``."""
    servers: List[str] = []
    in_dns = False
    for line in ipconfig.splitlines():
        text = line.strip()
        if re.match(r"dns servers?\b", text, re.I):
            in_dns = True
            text = text.split(":", 1)[-1].strip()
        if not in_dns:
            continue
        try:
            address = ipaddress.ip_address(text.split("%")[0])
        except ValueError:
            in_dns = False
            continue
        # fec0:... are placeholders Windows lists when there is no real server.
        if not getattr(address, "is_site_local", False) and text not in servers:
            servers.append(text)
    return servers


def parse_firewall_rules(listing: str) -> Counter:
    """Count, per name, the active rules that let everyone in."""
    rules: List[Dict[str, str]] = []
    for line in listing.splitlines():
        label, colon, value = line.partition(":")
        if not colon:
            continue
        if label.strip() == "Rule Name":
            rules.append({})
        if rules:
            rules[-1].setdefault(label.strip(), value.strip())
    return Counter(r["Rule Name"] for r in rules
                   if r.get("Enabled") == "Yes" and r.get("Action") == "Allow"
                   and r.get("RemoteIP") in ("Any", "*"))


def parse_hosts(content: str) -> List[Tuple[str, str]]:
    """Return ``(address, name)`` for every entry of a hosts file."""
    entries: List[Tuple[str, str]] = []
    for line in content.splitlines():
        words = line.split("#", 1)[0].split()
        entries += [(words[0], name.lower()) for name in words[1:]
                    if name.lower() not in ("localhost", "localhost.localdomain")]
    return entries


def wifi_rating(authentication: str) -> str:
    """Return open, wep, old, good or unknown for an "Authentication" value."""
    text = authentication.lower()
    if "wpa2" in text or "wpa3" in text or "owe" in text or "enhanced open" in text:
        return "good"
    if "wep" in text or text == "shared":
        return "wep"
    if text == "open":
        return "open"
    return "old" if "wpa" in text else "unknown"


def _value(text: str, *labels: str) -> str:
    """Return the first ``label : value`` of netsh output."""
    for label in labels:
        match = re.search(rf"^\s*{label}\s*:\s*(.*?)\s*$", text, re.M)
        if match:
            return match.group(1)
    return ""


def judge_certificate(thumbprint: str, subject: str, in_microsoft_list: bool) -> str:
    """Return trusted, interception, program or added for a root certificate."""
    if in_microsoft_list or thumbprint.upper() in WINDOWS_ROOTS:
        return "trusted"
    name = subject.lower()
    if any(word in name for word in INTERCEPTION_NAMES):
        return "interception"
    return "program" if any(word in name for word in LOCAL_CERT_PROGRAMS) else "added"


def _events(log: str, condition: str, days: int, limit: int = 500) -> Tuple[int, str, str]:
    """Return how many events the last *days* days have, the newest's date, and the XML."""
    xml = read_events(log, f"{condition} and {within_days(days)}", limit)
    times = re.findall(r"SystemTime=['\"]([^'\"]+)", xml)
    newest = ""
    if times:
        moment = datetime.fromisoformat(times[0][:19]).replace(tzinfo=timezone.utc)
        newest = moment.astimezone().strftime("%Y-%m-%d %H:%M")
    return len(times), newest, xml


# ─────────────────────────── Engine ───────────────────────────

class SecurityAuditEngine:
    """Runs the checks. Each area consists of parts that cannot hide each other:

    a part that fails becomes a "not checked" finding, and the others still count.
    """

    def __init__(self, state_path: str):
        self.state_path = state_path
        self.state = self._load_state()

    def _load_state(self) -> dict:
        empty = {"baseline": None, "last_scan": None, "last_findings": []}
        state = read_json(self.state_path, default=None)
        return state if isinstance(state, dict) else empty

    def save_state(self) -> bool:
        """Save baseline and last scan. Returns False when that did not work."""
        try:
            atomic_write_json(self.state_path, self.state)
            return True
        except (OSError, TypeError):
            log.exception("could not save %s", self.state_path)
            return False

    def save_baseline(self, findings: List[Finding]) -> bool:
        self.state["baseline"] = {
            "version": BASELINE_VERSION,
            "saved_at": now_ts(),
            "finding_keys": [f.key() for f in findings],
            "findings": [asdict(f) for f in findings],
        }
        return self.save_state()

    def clear_baseline(self) -> bool:
        self.state["baseline"] = None
        return self.save_state()

    def baseline(self) -> Optional[dict]:
        """Return the saved baseline, unless it was made with older rules."""
        saved = self.state.get("baseline")
        return saved if saved and saved.get("version") == BASELINE_VERSION else None

    def get_baseline_keys(self) -> set:
        return set((self.baseline() or {}).get("finding_keys", []))

    def get_checks(self):
        return [
            ("startup",    self.check_startup),
            ("processes",  self.check_processes),
            ("ports",      self.check_ports_firewall),
            ("filesystem", self.check_filesystem),
            ("dns",        self.check_dns_network),
            ("accounts",   self.check_accounts),
            ("wifi",       self.check_wifi),
            ("usb",        self.check_usb_hardware),
            ("browser",    self.check_browser),
            ("eventlogs",  self.check_event_logs),
        ]

    @staticmethod
    def _parts(category: str, *parts: Tuple[str, Callable[[], Iterable[Finding]]]) -> List[Finding]:
        """Run ``(name, part)`` pairs and collect what they find."""
        findings: List[Finding] = []
        for name, part in parts:
            try:
                for finding in part():
                    findings.append(finding)
            except CannotCheck as exc:
                findings.append(not_checked(category, name, str(exc)))
            except Exception as exc:  # noqa: BLE001 - one broken part must not look like a clean one
                log.exception("%s / %s failed", category, name)
                findings.append(not_checked(category, name, f"{type(exc).__name__}: {exc}"))
        return findings

    # ────────── 1. Startup & Persistence ──────────

    def check_startup(self) -> List[Finding]:
        return self._parts("startup",
                           ("Startup entries in the registry", self._startup_registry),
                           ("Startup folders", self._startup_folders),
                           ("Scheduled tasks", self._startup_tasks))

    def _startup_registry(self) -> Iterator[Finding]:
        run = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        keys = [(hive, path + once, f"{short}\\{'Run' + once}{note}")
                for hive, short, path, note in (
                    (winreg.HKEY_LOCAL_MACHINE, "HKLM", run, ""),
                    (winreg.HKEY_CURRENT_USER, "HKCU", run, ""),
                    (winreg.HKEY_LOCAL_MACHINE, "HKLM", run.replace("SOFTWARE", r"SOFTWARE\WOW6432Node"), " (32-bit)"))
                for once in ("", "Once")]
        fine: List[str] = []
        for hive, path, label in keys:
            for name, command in registry_values(hive, path):
                risky = risky_path(str(command))
                if risky or hides_powershell(str(command)):
                    yield Finding(
                        "startup", "CRITICAL", f"Suspicious startup entry: {name}",
                        f"Location: {label}\nCommand: {command}\n"
                        + (f"It starts a file in a folder every program can write to:\n{risky}" if risky
                           else "It hides its PowerShell script in encoded form."),
                        "Find out which program added it. Remove the entry if you don't know it.",
                        ident=f"run {label} {name} {command}")
                else:
                    fine.append(name)
        yield Finding("startup", "INFO", f"{len(fine)} startup entries, none in a risky folder",
                      "Programs:\n" + _short_list(sorted(fine), 20), ident="run entries")

    def _startup_folders(self) -> Iterator[Finding]:
        below = r"Microsoft\Windows\Start Menu\Programs\Startup"
        items: List[str] = []
        for base in (os.environ.get("APPDATA", ""), os.environ.get("PROGRAMDATA", r"C:\ProgramData")):
            folder = os.path.join(base, below)
            if not os.path.isdir(folder):
                continue
            for name in os.listdir(folder):
                path = os.path.join(folder, name)
                kind = os.path.splitext(name)[1].lower()
                if kind in _PROGRAM_TYPES | {".js"}:
                    age = _age_days(path)
                    if age < 7:
                        yield Finding("startup", "CRITICAL", f"New program in the Startup folder: {name}",
                                      f"Path: {path}\nIt arrived {age:.0f} days ago.",
                                      "Remove it if you did not put it there.", ident=f"startup file {path}")
                        continue
                if name.lower() != "desktop.ini":
                    items.append(name)
        yield Finding("startup", "INFO", f"Startup folder: {len(items)} items",
                      _short_list(sorted(items), 20), ident="startup folder")

    def _startup_tasks(self) -> Iterator[Finding]:
        tasks = scheduled_tasks()
        others = 0
        for task in tasks:
            risky = risky_path(task.command)
            if risky or hides_powershell(task.command):
                gone = bool(risky) and not os.path.exists(risky)
                yield Finding(
                    "startup", "CRITICAL", f"Suspicious scheduled task: {task.name}",
                    f"Command: {task.command}\nAuthor: {task.author or 'unknown'}\n"
                    + ("It starts a file in a folder every program can write to.\n" if risky
                       else "It hides its PowerShell script in encoded form.\n")
                    + ("That file does not exist now. Any program can put its own file there, "
                       "and the task will start it." if gone else ""),
                    "Open Task Scheduler. Delete the task if you don't know it or don't need it.",
                    ident=f"task {task.name} {task.command}")
            elif not task.from_windows:
                others += 1
        yield Finding(
            "startup", "INFO", f"{others} scheduled tasks from other programs, none in a risky folder",
            f"All {len(tasks)} tasks were looked at, also those in the Microsoft folder.\n"
            "Without administrator rights, Windows leaves some tasks out of the list.", ident="tasks")

    # ────────── 2. Process Analysis ──────────

    def check_processes(self) -> List[Finding]:
        return self._parts("processes", ("Running programs", self._running_programs))

    def _running_programs(self) -> Iterator[Finding]:
        risky: Dict[str, List[int]] = {}
        unreadable = 0
        for proc in list_processes():
            if proc.pid <= 4:
                continue
            if not proc.exe:
                unreadable += 1
            elif is_fake_system_process(proc.name, proc.exe):
                yield Finding(
                    "processes", "CRITICAL", f"Fake Windows program: {proc.name}",
                    f"Path: {proc.exe}\nPID: {proc.pid}\nUser: {_process_owner(proc.pid) or 'unknown'}\n"
                    "It has the name of a Windows program, but does not lie where Windows keeps that one.",
                    "Scan this file with your virus scanner now. Malware often hides this way.",
                    ident=f"fake {proc.exe.lower()}")
            elif risky_path(proc.exe):
                risky.setdefault(proc.exe, []).append(proc.pid)

        signatures = _signatures(list(risky)[:60])
        for exe, pids in risky.items():
            status, signer = signatures.get(exe, ("", ""))
            severity, words = {
                "Valid": ("INFO", f"signed by {signer}"),
                "HashMismatch": ("CRITICAL", "its signature does not fit: the file was changed after signing"),
                "NotSigned": ("WARN", "not signed"),
            }.get(status, ("WARN", "its signature could not be checked"))
            yield Finding(
                "processes", severity, f"Runs from a temporary or download folder: {ntpath.basename(exe)}",
                f"Path: {exe}\nSignature: {words}\nPID: {', '.join(map(str, pids[:10]))}\n"
                f"User: {_process_owner(pids[0]) or 'unknown'}",
                "" if severity == "INFO" else "Find out which program started it. Scan the file if you don't know it.",
                ident=f"risky {exe.lower()}")
        if not risky:
            yield Finding("processes", "INFO", "No program runs from a temporary or download folder",
                          f"{unreadable} programs hide their path from this check." if unreadable else "",
                          ident="no risky programs")

    # ────────── 3. Ports & Firewall ──────────

    def check_ports_firewall(self) -> List[Finding]:
        return self._parts("ports",
                           ("Open ports", self._open_ports),
                           ("Remote Desktop", self._remote_desktop),
                           ("Windows Firewall", self._firewall_state),
                           ("Firewall rules", self._firewall_rules))

    def _open_ports(self) -> Iterator[Finding]:
        names = {p.pid: p.name for p in list_processes()}
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied as exc:
            raise CannotCheck(NEEDS_ADMIN) from exc
        ports: Dict[int, List[Tuple[str, str]]] = {}
        for conn in connections:
            if conn.status == "LISTEN":
                owner = names.get(conn.pid, "unknown") + (f" (PID {conn.pid})" if conn.pid else "")
                ports.setdefault(conn.laddr.port, []).append((conn.laddr.ip, owner))

        for port, listeners in sorted(ports.items()):
            only_here = all(ipaddress.ip_address(ip.split("%")[0]).is_loopback for ip, _owner in listeners)
            who = "\n".join(sorted({f"{owner} on {ip}" for ip, owner in listeners}))
            reach = ("Only programs on this PC can reach it." if only_here
                     else "Other devices can reach it when the firewall lets them.")
            programs = ", ".join(sorted({owner.split(" (PID")[0] for _ip, owner in listeners}))
            if port in MALWARE_PORTS | SHARED_PORTS:
                sure = port in MALWARE_PORTS
                severity = ("WARN" if only_here else "CRITICAL") if sure else ("INFO" if only_here else "WARN")
                yield Finding(
                    "ports", severity, f"Port {port} is open, a port that malware uses: {programs}",
                    f"{who}\n{reach}\n" + ("Normal programs rarely use this port." if sure
                                          else "Developer tools use this port too."),
                    "Check that you know this program. If not, scan it.", ident=f"port {port} {programs}")
            elif port in REMOTE_CONTROL_PORTS:
                yield Finding(
                    "ports", "INFO" if only_here else "WARN",
                    f"Port {port} is open for {REMOTE_CONTROL_PORTS[port]}: {programs}",
                    f"{who}\n{reach}\nWith it, somebody can control this PC from outside.",
                    "Turn it off if you don't use it.", ident=f"port {port} {programs}")
        usual = [f"{port} ({name})" for port, name in WINDOWS_PORTS.items() if port in ports]
        yield Finding("ports", "INFO", f"{len(ports)} open ports",
                      (f"Open on almost every Windows PC: {', '.join(usual)}\n" if usual else "")
                      + "The firewall decides which of them other devices can reach.", ident="ports")

    def _remote_desktop(self) -> Iterator[Finding]:
        values = dict(registry_values(winreg.HKEY_LOCAL_MACHINE,
                                       r"SYSTEM\CurrentControlSet\Control\Terminal Server"))
        if "fDenyTSConnections" not in values:
            raise CannotCheck("Windows does not tell whether Remote Desktop is on.")
        if values["fDenyTSConnections"] == 0:
            yield Finding("ports", "WARN", "Remote Desktop is ON",
                          "Somebody who knows your password can control this PC over the network.",
                          "Turn it off if you don't use it: Settings → System → Remote Desktop.",
                          ident="remote desktop on")
        else:
            yield Finding("ports", "INFO", "Remote Desktop is off", ident="remote desktop off")

    def _firewall_state(self) -> Iterator[Finding]:
        _code, text, _errors = run_text(["netsh", "advfirewall", "show", "allprofiles", "state"])
        states = re.findall(r"^(\w+) Profile Settings.*?^State\s+(ON|OFF)", text, re.M | re.S)
        if not states:
            raise CannotCheck("netsh did not tell whether the firewall is on.")
        off = [name for name, state in states if state == "OFF"]
        if off:
            yield Finding("ports", "CRITICAL", f"Windows Firewall is OFF for: {', '.join(off)}",
                          "Other devices in such a network can reach every open port of this PC.",
                          "Turn it on, unless another firewall program does this job: "
                          "Windows Security → Firewall & network protection.", ident=f"firewall off {off}")
        else:
            yield Finding("ports", "INFO", "Windows Firewall is on", ident="firewall on")

    def _firewall_rules(self) -> Iterator[Finding]:
        _code, text, _errors = run_text(["netsh", "advfirewall", "firewall", "show", "rule",
                                        "name=all", "dir=in"], timeout=45)
        if "Rule Name:" not in text:
            raise CannotCheck("netsh gave no list of firewall rules.")
        rules = parse_firewall_rules(text)
        yield Finding("ports", "INFO", f"The firewall lets every device reach {len(rules)} apps",
                      "Most rules (a program gets one when you click \"Allow access\"):\n"
                      + _short_list([f"{name} ({count})" for name, count in rules.most_common()], 15),
                      "Remove apps you no longer use: Windows Security → Firewall → Allow an app.",
                      ident="firewall rules")

    # ────────── 4. File System ──────────

    def check_filesystem(self) -> List[Finding]:
        return self._parts("filesystem",
                           ("Temporary folders", self._temporary_folders),
                           ("Hosts file", self._hosts_file))

    def _temporary_folders(self) -> Iterator[Finding]:
        found: Dict[str, str] = {}  # one spelling per folder: TEMP is often a short name
        for folder in (os.environ.get("TEMP"), os.environ.get("TMP"),
                       os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp"),
                       os.environ.get("PROGRAMDATA", r"C:\ProgramData")):
            if folder and os.path.isdir(folder):
                real = os.path.realpath(folder)
                found.setdefault(os.path.normcase(real), real)

        disguised: List[str] = []
        recent: List[Tuple[float, str]] = []
        closed = 0
        now = time.time()
        for base in found.values():
            pending = [(base, 0)]
            while pending:
                folder, depth = pending.pop()
                try:
                    with os.scandir(folder) as entries:
                        for entry in entries:
                            if entry.is_dir(follow_symlinks=False):
                                if depth < 3:
                                    pending.append((entry.path, depth + 1))
                                continue
                            if is_disguised(entry.name):
                                disguised.append(entry.path)
                            if os.path.splitext(entry.name)[1].lower() in _PROGRAM_TYPES:
                                st = entry.stat(follow_symlinks=False)
                                age = (now - max(st.st_mtime, st.st_ctime)) / 86400
                                if age < 7:
                                    recent.append((age, entry.path))
                except OSError:
                    closed += 1

        for path in disguised[:20]:
            yield Finding("filesystem", "CRITICAL", f"Program disguised as a document: {ntpath.basename(path)}",
                          f"Path: {path}\nWindows hides the last part of the name, so it looks like a document.",
                          "Do not open it. Delete it if you don't know where it comes from.",
                          ident=f"disguised {path.lower()}")
        if len(disguised) > 20:
            yield Finding("filesystem", "CRITICAL", f"{len(disguised) - 20} more disguised programs",
                          _short_list(disguised[20:], 30), ident="more disguised")
        recent.sort()
        yield Finding(
            "filesystem", "INFO", f"{len(recent)} programs arrived in temporary folders in the last 7 days",
            "Installers and updates put them there, so this alone is no alarm. The audit warns "
            "when one of them runs or starts with Windows.\nNewest:\n"
            + _short_list([path for _age, path in recent], 15)
            + (f"\n{closed} folders could not be opened without administrator rights." if closed else ""),
            ident="recent programs")

    def _hosts_file(self) -> Iterator[Finding]:
        path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\drivers\etc\hosts")
        try:
            entries = parse_hosts(Path(path).read_text(encoding="utf-8", errors="replace"))
        except FileNotFoundError:
            entries = []
        except OSError as exc:
            raise CannotCheck(str(exc)) from exc
        yield from judge_hosts(entries)

    # ────────── 5. DNS & Network ──────────

    def check_dns_network(self) -> List[Finding]:
        return self._parts("dns",
                           ("DNS servers", self._dns_servers),
                           ("System proxy", self._system_proxy),
                           ("DNS answers", self._dns_answers))

    def _dns_servers(self) -> Iterator[Finding]:
        _code, text, _errors = run_text(["ipconfig", "/all"], timeout=20)
        servers = parse_dns_servers(text)
        if not servers:
            raise CannotCheck("ipconfig named no DNS server. Is this PC connected?")
        for server in servers:
            if is_local_ip(server):
                yield Finding("dns", "INFO", f"DNS server: {server} (your router or this PC)", ident=f"dns {server}")
            elif server in KNOWN_DNS:
                yield Finding("dns", "INFO", f"DNS server: {server} (known public service)", ident=f"dns {server}")
            else:
                yield Finding("dns", "WARN", f"Unknown DNS server: {server}",
                              "It can be the one of your internet provider or of a VPN. A DNS server that "
                              "somebody else set can send you to false websites.",
                              "Ask your provider, or use a known one such as 1.1.1.1 or 9.9.9.9.",
                              ident=f"dns {server}")

    def _system_proxy(self) -> Iterator[Finding]:
        values = dict(registry_values(winreg.HKEY_CURRENT_USER,
                                       r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
        if values.get("ProxyEnable"):
            server = values.get("ProxyServer", "no address")
            yield Finding("dns", "WARN", f"A system proxy is ON: {server}",
                          "All browser traffic goes through it. Malware sets one to read along.",
                          "Check it if you did not set it: Settings → Network → Proxy.", ident=f"proxy {server}")
        else:
            yield Finding("dns", "INFO", "No system proxy", ident="no proxy")

    def _dns_answers(self) -> Iterator[Finding]:
        failed: List[str] = []
        domains = ("www.google.com", "www.microsoft.com", "login.microsoftonline.com")
        for domain in domains:
            try:
                answers = {r[4][0] for r in socket.getaddrinfo(domain, 443, socket.AF_INET)}
            except OSError:
                failed.append(domain)
                continue
            local = sorted(ip for ip in answers if is_local_ip(ip))
            if local:
                yield Finding("dns", "CRITICAL", f"False DNS answer: {domain} → {local[0]}",
                              "This website cannot be at an address inside a home network. "
                              "Somebody changed the answer, or a filter blocks the site.",
                              "Set a known DNS server (1.1.1.1 or 9.9.9.9) and check your router.",
                              ident=f"false dns {domain}")
        if len(failed) == len(domains):
            raise CannotCheck("No website name could be looked up. Is this PC connected?")
        for domain in failed:
            yield Finding("dns", "WARN", f"No DNS answer for {domain}", "The other names worked.",
                          "Run the audit again. If it stays, something blocks this name.", ident=f"no dns {domain}")

    # ────────── 6. Account Security ──────────

    def check_accounts(self) -> List[Finding]:
        return self._parts("accounts",
                           ("Local accounts", self._local_accounts),
                           ("Failed logins", self._failed_logins))

    def _local_accounts(self) -> Iterator[Finding]:
        accounts, unread = local_accounts()
        for account in accounts:
            sid_name = account.name.lower()
            if sid_name in ("guest", "administrator"):
                if account.active:
                    yield Finding("accounts", "WARN", f"The built-in {account.name} account is ON",
                                  "Attackers try this account first, because every PC has it.",
                                  f"Turn it off if you don't use it: net user {account.name} /active:no",
                                  ident=f"built-in {sid_name}")
            elif account.is_admin and account.active:
                yield Finding("accounts", "INFO", f"Administrator account: {account.name}",
                              "It can change everything on this PC. Do you know it?", ident=f"admin {sid_name}")
        if unread:
            raise CannotCheck(f"Windows gave no details for: {', '.join(unread)}")

    def _failed_logins(self) -> Iterator[Finding]:
        count, newest, _xml = _events("Security", "EventID=4625", days=7)
        if count > 20:
            yield Finding("accounts", "CRITICAL", f"{count}{'+' if count == 500 else ''} failed logins in the last 7 days",
                          f"Newest: {newest}\nSo many can mean that somebody tries passwords.",
                          "Look at the user names and addresses in Event Viewer → Windows Logs → Security.",
                          ident="failed logins")
        elif count > 5:
            yield Finding("accounts", "WARN", f"{count} failed logins in the last 7 days",
                          f"Newest: {newest}\nThis can also be mistyped passwords.",
                          "Look at them in Event Viewer → Windows Logs → Security.", ident="failed logins")
        else:
            yield Finding("accounts", "INFO", f"{count} failed logins in the last 7 days", ident="few failed logins")

    # ────────── 7. Wi-Fi Security ──────────

    def check_wifi(self) -> List[Finding]:
        return self._parts("wifi",
                           ("Saved Wi-Fi networks", self._wifi_saved),
                           ("Current Wi-Fi connection", self._wifi_now))

    def _wifi_saved(self) -> Iterator[Finding]:
        code, text, errors = run_text(["netsh", "wlan", "show", "profiles"], timeout=20)
        if code != 0:
            raise CannotCheck(" ".join((text or errors).split()) or "Windows gave no list of networks.")
        names = [n.strip() for n in re.findall(r"Profile\s*:\s*(.+)", text)]
        good: List[str] = []
        unknown: List[str] = []
        for name in names:
            _code, detail, _errors = run_text(["netsh", "wlan", "show", "profile", f"name={name}"], timeout=15)
            security = _value(detail, "Authentication")
            alone = "automatically" in _value(detail, "Connection mode").lower()
            rating = wifi_rating(security)
            if rating == "good":
                good.append(name)
            elif rating == "unknown":
                unknown.append(name)
            else:
                what = {"open": "has no password", "wep": "uses WEP, which is broken",
                        "old": "uses the old WPA"}[rating]
                yield Finding("wifi", "WARN" if alone else "INFO", f"Saved Wi-Fi network \"{name}\" {what}",
                              f"Security: {security}\n"
                              + ("This PC connects to it by itself. Anybody can set up a network with the same name."
                                 if alone else "This PC connects to it only when you choose it."),
                              "Remove it from the saved networks if you don't need it.", ident=f"saved wifi {name}")
        yield Finding("wifi", "INFO", f"{len(good)} of {len(names)} saved networks use WPA2 or WPA3",
                      _short_list(good, 20), ident="saved wifi")
        if unknown:
            raise CannotCheck(f"The security of these networks is unknown: {', '.join(unknown)}")

    def _wifi_now(self) -> Iterator[Finding]:
        code, text, errors = run_text(["netsh", "wlan", "show", "interfaces"], timeout=20)
        if code != 0:
            raise CannotCheck(" ".join((text or errors).split()) or "Windows did not describe the connection.")
        name = _value(text, "SSID")
        if not name:
            yield Finding("wifi", "INFO", "Not connected to a Wi-Fi network", ident="no wifi")
            return
        now = {"ssid": name, "bssid": _value(text, "BSSID", "AP BSSID").lower(),
               "security": _value(text, "Authentication")}
        rating = wifi_rating(now["security"])
        if rating in ("open", "wep"):
            yield Finding("wifi", "CRITICAL", f"Connected to a network without real protection: {name}",
                          f"Security: {now['security']}\nPeople nearby can read what is not encrypted by the website.",
                          "Use a VPN or your phone's hotspot for anything private.", ident=f"weak wifi {name}")
        yield Finding("wifi", "INFO", f"Connected to {name} ({now['security'] or 'security unknown'})",
                      f"Access point: {now['bssid']}\nSignal: {_value(text, 'Signal')}\nChannel: {_value(text, 'Channel')}",
                      raw_data=now, ident=f"connected {name}")
        for old in (self.baseline() or {}).get("findings", []):
            finding = judge_access_point(old.get("raw_data") or {}, now)
            if finding:
                yield finding

    # ────────── 8. USB & Hardware ──────────

    def check_usb_hardware(self) -> List[Finding]:
        return self._parts("usb",
                           ("USB storage history", self._usb_history),
                           ("Network adapters", self._network_adapters),
                           ("Bluetooth devices", self._bluetooth))

    def _usb_history(self) -> Iterator[Finding]:
        root = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
        devices: List[str] = []
        for model in registry_subkeys(winreg.HKEY_LOCAL_MACHINE, root):
            name = model.replace("&", " ").replace("_", " ")
            for serial in registry_subkeys(winreg.HKEY_LOCAL_MACHINE, f"{root}\\{model}"):
                devices.append(name)
                if any(word in f"{name} {serial}".lower() for word in HACKING_USB_KEYWORDS):
                    yield Finding("usb", "CRITICAL", f"A known hacking device was connected: {name}",
                                  f"Serial number: {serial}\nThis is Windows' history, so it can be long ago.",
                                  "Ask who connected it. Scan this PC if nobody knows.", ident=f"usb {model} {serial}")
        yield Finding("usb", "INFO", f"{len(devices)} USB storage devices in the history",
                      _short_list(devices, 20) or "Windows or a cleaning tool can remove old entries.",
                      ident="usb history")

    def _network_adapters(self) -> Iterator[Finding]:
        _code, text, _errors = run_text(["ipconfig", "/all"], timeout=20)
        names = [n.strip() for n in re.findall(
            r"^(?:Ethernet|Wireless LAN|Wi-Fi|PPP)\s+adapter\s+(.+?):", text, re.I | re.M)]
        if not names:
            raise CannotCheck("ipconfig named no network adapter.")
        virtual_words = ("virtual", "hyper-v", "vmware", "vbox", "loopback", "local area connection*",
                         "bluetooth", "vpn", "tunnel", "wsl", "docker", "vethernet", "tailscale")
        virtual = [n for n in names if any(w in n.lower() for w in virtual_words)]
        real = [n for n in names if n not in virtual]
        odd = [n for n in real if not any(w in n.lower() for w in ("ethernet", "wi-fi", "wifi", "wireless"))]
        detail = f"Real: {', '.join(real) or 'none'}\nVirtual: {', '.join(virtual) or 'none'}"
        if odd:
            yield Finding("usb", "WARN", f"Network adapter with an unusual name: {', '.join(odd)}",
                          detail + "\nIt can be a renamed adapter, a VPN, or a USB network device.",
                          "Look it up in Device Manager.", ident=f"adapters {sorted(odd)}")
        else:
            yield Finding("usb", "INFO", f"{len(real)} real and {len(virtual)} virtual network adapters",
                          detail, ident="adapters")

    def _bluetooth(self) -> Iterator[Finding]:
        devices = registry_subkeys(winreg.HKEY_LOCAL_MACHINE,
                           r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices")
        yield Finding("usb", "INFO", f"Windows remembers {len(devices)} Bluetooth devices",
                      "Also devices that were only nearby. The paired ones are in Settings → Bluetooth.",
                      ident="bluetooth")

    # ────────── 9. Browser Security ──────────

    def check_browser(self) -> List[Finding]:
        return self._parts("browser",
                           ("Root certificates", self._root_certificates),
                           ("Proxy script", self._proxy_script))

    def _root_certificates(self) -> Iterator[Finding]:
        # The user's store includes the one of the whole PC.
        _code, text, _errors = run_text(["powershell", "-NoProfile", "-NonInteractive", "-Command",
            "$m=@{}; Get-ChildItem Cert:\\LocalMachine\\AuthRoot | ForEach-Object { $m[$_.Thumbprint]=1 };"
            "Get-ChildItem Cert:\\CurrentUser\\Root | ForEach-Object {"
            " $_.Thumbprint + '|' + [int]($m.ContainsKey($_.Thumbprint)) + '|' + $_.Subject }"], timeout=45)
        rows = [line.split("|", 2) for line in text.splitlines() if line.count("|") >= 2]
        if not any(row[1] == "1" for row in rows):
            raise CannotCheck("PowerShell gave no usable list of certificates.")
        groups: Dict[str, List[Tuple[str, str]]] = {}
        for thumb, listed, subject in rows:
            groups.setdefault(judge_certificate(thumb, subject, listed == "1"), []).append((thumb, subject))
        for thumb, subject in groups.get("interception", []):
            yield Finding("browser", "CRITICAL", "A certificate can open your encrypted traffic",
                          f"{subject}\nFingerprint: {thumb}\nTools that read https traffic install this kind.",
                          "Remove it with certmgr.msc unless you use such a tool.", ident=f"certificate {thumb}")
        for thumb, subject in groups.get("added", []):
            yield Finding("browser", "WARN", f"Root certificate that does not come from Microsoft: {subject[:60]}",
                          f"{subject}\nFingerprint: {thumb}\nIts owner can vouch for any website. Company "
                          "software, virus scanners and VPNs add one, and malware does too.",
                          "Find out which program added it, or remove it with certmgr.msc.", ident=f"certificate {thumb}")
        for thumb, subject in groups.get("program", []):
            yield Finding("browser", "INFO", f"Root certificate added by a program: {subject[:60]}",
                          f"{subject}\nFingerprint: {thumb}", ident=f"certificate {thumb}")
        yield Finding("browser", "INFO", f"{len(groups.get('trusted', []))} root certificates come from Microsoft",
                      ident="certificates")

    def _proxy_script(self) -> Iterator[Finding]:
        values = dict(registry_values(winreg.HKEY_CURRENT_USER,
                                       r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
        address = values.get("AutoConfigURL")
        if address:
            yield Finding("browser", "WARN", f"A script chooses the proxy: {address}",
                          "It can send your traffic through somebody else's computer.",
                          "Check it if you did not set it: Settings → Network → Proxy.", ident=f"proxy script {address}")
        else:
            yield Finding("browser", "INFO", "No proxy script", ident="no proxy script")

    # ────────── 10. Event Logs ──────────

    def check_event_logs(self) -> List[Finding]:
        return self._parts("eventlogs",
                           ("New Windows services", self._new_services),
                           ("Cleared security log", self._log_cleared),
                           ("New user accounts", self._new_accounts),
                           ("Changed audit policy", self._policy_changes))

    def _new_services(self) -> Iterator[Finding]:
        _count, _newest, xml = _events("System", "Provider[@Name='Service Control Manager'] and EventID=7045", days=30)
        services = {}
        for event in re.findall(r"<Event .*?</Event>", xml, re.S):
            data = {name: unescape(value) for name, value in
                    re.findall(r"<Data Name=['\"](\w+)['\"]>(.*?)</Data>", event, re.S)}
            services[(data.get("ServiceName", "?"), data.get("ImagePath", ""))] = True
        for name, command in services:
            if risky_path(command) or hides_powershell(command):
                yield Finding("eventlogs", "CRITICAL", f"Suspicious new service: {name}",
                              f"Command: {command}\nIt runs a file from a folder every program can write to, "
                              "or hides its script.",
                              "Look it up in services.msc. Scan the file if you don't know it.",
                              ident=f"service {name} {command}")
        yield Finding("eventlogs", "INFO", f"{len(services)} new services in the last 30 days",
                      "Updates and drivers add services, so this is normal.\n"
                      + _short_list(sorted({name for name, _command in services}), 20), ident="services")

    def _log_cleared(self) -> Iterator[Finding]:
        count, newest, _xml = _events("Security", "EventID=1102", days=30)
        if count:
            yield Finding("eventlogs", "CRITICAL", f"The security log was cleared {count} times in the last 30 days",
                          f"Newest: {newest}\nAttackers do this to hide what they did. Cleaning tools do it too, "
                          "for example \"Event Logs\" in System Cleaner.",
                          "Think about who did it at that time.", ident=f"log cleared {newest}")
        else:
            yield Finding("eventlogs", "INFO", "The security log was not cleared in the last 30 days",
                          ident="log not cleared")

    def _new_accounts(self) -> Iterator[Finding]:
        count, newest, xml = _events("Security", "EventID=4720", days=30)
        if count:
            names = sorted(set(re.findall(r"<Data Name=['\"]TargetUserName['\"]>(.*?)</Data>", xml)))
            yield Finding("eventlogs", "WARN", f"{count} user accounts were created in the last 30 days",
                          f"Newest: {newest}\nAccounts: {unescape(', '.join(names))}",
                          "Check that you know them.", ident=f"accounts created {names}")
        else:
            yield Finding("eventlogs", "INFO", "No user account was created in the last 30 days",
                          ident="no accounts created")

    def _policy_changes(self) -> Iterator[Finding]:
        count, newest, _xml = _events("Security", "EventID=4719", days=30)
        if count > 5:
            yield Finding("eventlogs", "WARN", f"The audit policy was changed {count} times in the last 30 days",
                          f"Newest: {newest}\nIt decides what Windows writes to the security log.",
                          "Windows updates change it too. Check it if you see no reason.", ident="policy changes")
        else:
            yield Finding("eventlogs", "INFO", f"{count} changes of the audit policy in the last 30 days",
                          ident="few policy changes")


def _signatures(paths: List[str]) -> Dict[str, Tuple[str, str]]:
    """Return ``path -> (signature status, signer)``; empty when PowerShell fails."""
    if not paths:
        return {}
    try:
        # The paths travel in a variable. In the command text, a file name with
        # a quote in it could run commands.
        _code, text, _errors = run_text(["powershell", "-NoProfile", "-NonInteractive", "-Command",
            "$env:AUDIT_PATHS -split '\\|' | ForEach-Object { $s = Get-AuthenticodeSignature -LiteralPath $_ "
            "-ErrorAction SilentlyContinue; \"$($s.Status)|$($s.SignerCertificate.Subject)\" }"],
            timeout=45, env={"AUDIT_PATHS": "|".join(paths)})
    except CannotCheck as exc:
        log.warning("signatures not checked: %s", exc)
        return {}
    result = {}
    for path, line in zip(paths, text.splitlines()):
        status, _bar, subject = line.partition("|")
        signer = re.search(r'CN="?([^",]+)', subject)
        result[path] = (status.strip(), signer.group(1) if signer else "")
    return result


def judge_hosts(entries: List[Tuple[str, str]]) -> Iterator[Finding]:
    """Judge the entries of the hosts file, which overrule every DNS server."""
    blocked = [name for ip, name in entries if ip in ("127.0.0.1", "0.0.0.0", "::1", "::")]
    sent = [(ip, name) for ip, name in entries if ip not in ("127.0.0.1", "0.0.0.0", "::1", "::")]
    lines = lambda pairs: _short_list([f"{name} → {ip}" for ip, name in pairs], 15)  # noqa: E731

    big = [(ip, name) for ip, name in sent if _BIG_DOMAINS.search(name)]
    if big:
        yield Finding("filesystem", "CRITICAL", "The hosts file sends big websites to another address",
                      lines(big), "Remove these lines, unless you added them for your own work.",
                      ident=f"hosts redirect {sorted(big)}")
    stopped = [name for name in blocked if _UPDATE_DOMAINS.search(name)]
    if stopped:
        yield Finding("filesystem", "WARN", "The hosts file blocks security updates",
                      _short_list(stopped, 15) + "\nMalware does this to stay unnoticed.",
                      "Remove these lines, unless you added them yourself.", ident=f"hosts updates {sorted(stopped)}")
    rest = [pair for pair in sent if pair not in big]
    outside = [(ip, name) for ip, name in rest if not is_local_ip(ip) and not _in_shared_network(ip)]
    if outside:
        yield Finding("filesystem", "WARN", f"The hosts file sends {len(outside)} names to an address of its own",
                      lines(outside), "Check that you know these lines.", ident=f"hosts other {sorted(outside)}")
    inside = [pair for pair in rest if pair not in outside]
    other = [name for name in blocked if name not in stopped]
    if inside or other:
        yield Finding("filesystem", "INFO", f"Hosts file: {len(other)} blocked names, {len(inside)} names in your own network",
                      (_short_list(other, 15) + "\n" if other else "") + (lines(inside) + "\n" if inside else "")
                      + "Ad blockers and license tools add such lines. Remove them if you didn't want this.",
                      ident=f"hosts info {sorted(other)} {sorted(inside)}")
    if not entries:
        yield Finding("filesystem", "INFO", "The hosts file has no entries of its own", ident="hosts empty")


def _in_shared_network(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in _SHARED_NETWORK
    except (ValueError, TypeError):
        return False


def judge_access_point(old: Dict[str, str], now: Dict[str, str]) -> Optional[Finding]:
    """Compare the network of the baseline with today's, if it has the same name."""
    if not old.get("bssid") or old.get("ssid") != now["ssid"]:
        return None  # another network, so nothing can be compared
    rank = {"open": 0, "wep": 1, "old": 2, "good": 3}
    before, after = (rank.get(wifi_rating(x.get("security", "")), -1) for x in (old, now))
    if 0 <= after < before:
        return Finding("wifi", "CRITICAL", f"\"{now['ssid']}\" lost its protection: maybe a copy of your network",
                       f"Baseline: {old['security']}, {old['bssid']}\nNow: {now['security']}, {now['bssid']}\n"
                       "Attackers set up a network with the same name and a weaker protection.",
                       "Disconnect, and check your router.", ident=f"evil twin {now['ssid']}")
    if now["bssid"] and old["bssid"] != now["bssid"]:
        return Finding("wifi", "INFO", f"\"{now['ssid']}\" now uses another access point",
                       f"Baseline: {old['bssid']}\nNow: {now['bssid']}\nRouters with two bands, repeaters and "
                       "a new router do this. The protection is the same as before.",
                       ident=f"access point {now['bssid']}")
    return None


# ─────────────────────────── UI ───────────────────────────

class App(ctk.CTkFrame if HAS_CTK else tk.Frame):
    """The audit's window content.

    Args:
        parent: Where to build it.
        window: The window around *parent*, when this is a part of another app.
            That app then has the title and the administrator button.
    """

    def __init__(self, parent, window=None):
        super().__init__(parent)
        self.parent = window or parent
        self._is_part = window is not None
        if not self._is_part:
            parent.title("Security Audit")
            parent.geometry("1200x750")
            parent.minsize(850, 550)

        state_path = str(data_dir() / "security_audit_state.json")
        self.engine = SecurityAuditEngine(state_path)

        self.running = True
        self.scanning = False
        self.result_q: "queue.Queue" = queue.Queue()
        self.all_findings: List[Finding] = []
        self.scan_progress = 0
        self.filter_cat = "ALL"
        self.filter_sev = {"INFO": True, "WARN": True, "CRITICAL": True}

        self._build_ui()
        self.pack(fill="both", expand=True)
        self.after(200, self._ui_tick)

    def _build_ui(self):
        # ── Top bar ──
        top = ctk.CTkFrame(self)
        top.pack(fill="x", padx=8, pady=(6, 2))

        # Admin badge
        admin = is_admin()
        if not self._is_part:
            badge_color = theme.GOOD if admin else theme.WARN
            badge_text = "ADMIN" if admin else "USER MODE"
            ctk.CTkLabel(top, text=f" {badge_text} ", font=("Segoe UI", 12, "bold"),
                         fg_color=badge_color, text_color=theme.INK, corner_radius=4).pack(side="left", padx=(4, 8))

        self.btn_scan = ctk.CTkButton(top, text="▶  Run Full Audit", fg_color=theme.ACCENT,
                                       hover_color=theme.ACCENT_HOVER, width=140, command=self.start_scan)
        self.btn_scan.pack(side="left", padx=4)

        ctk.CTkButton(top, text="Save Baseline", width=100,
                      command=self.save_baseline).pack(side="left", padx=4)
        ctk.CTkButton(top, text="Export", width=70,
                      command=self.export_report).pack(side="left", padx=4)

        if not admin and not self._is_part:
            ctk.CTkButton(top, text="Run as administrator", width=150,
                          command=self._restart_as_admin).pack(side="left", padx=4)

        # Progress bar & status
        self.progress_bar = ctk.CTkProgressBar(top, width=140)
        self.progress_bar.pack(side="left", padx=(12, 4))
        self.progress_bar.set(0)

        self.status_label = ctk.CTkLabel(top, text="Ready — click Run Full Audit",
                                          font=("Segoe UI", 12))
        self.status_label.pack(side="left", padx=8)

        # ── Tabs ──
        nb = ctk.CTkTabview(self)
        nb.pack(fill="both", expand=True, padx=8, pady=(2, 6))

        self.tab_dashboard = nb.add("Dashboard")
        self.tab_details = nb.add("Details")
        self.tab_baseline = nb.add("Baseline")

        self._build_dashboard()
        self._build_details()
        self._build_baseline()

    def _restart_as_admin(self):
        """Open the audit again with full rights; this window then closes."""
        if self.scanning:
            self.status_label.configure(text="Wait until the audit is done")
        elif restart_as_admin(__file__):
            self.parent.destroy()
        else:
            self.status_label.configure(text="Not started as administrator")

    # ── Dashboard ──

    def _build_dashboard(self):
        f = self.tab_dashboard
        scroll = ctk.CTkScrollableFrame(f)
        scroll.pack(fill="both", expand=True, padx=4, pady=4)

        # Overall threat score
        self.threat_frame = ctk.CTkFrame(scroll, fg_color=theme.SURFACE, corner_radius=10)
        self.threat_frame.pack(fill="x", padx=6, pady=(6, 10))
        self.threat_label = ctk.CTkLabel(self.threat_frame, text="  NOT SCANNED YET  ",
                                          font=("Segoe UI", 18, "bold"),
                                          text_color=theme.TEXT_FAINT)
        self.threat_label.pack(pady=12)

        # Category cards grid (2 columns x 5 rows)
        card_grid = ctk.CTkFrame(scroll, fg_color="transparent")
        card_grid.pack(fill="both", expand=True, padx=4)
        card_grid.columnconfigure((0, 1), weight=1, uniform="card")  # no jumping when a badge grows

        self.dash_cards = {}
        for idx, (name, key, icon) in enumerate(CATEGORIES):
            row = idx // 2
            col = idx % 2

            card = ctk.CTkFrame(card_grid, fg_color=theme.SURFACE, corner_radius=8)
            card.grid(row=row, column=col, padx=6, pady=4, sticky="nsew")
            card_grid.rowconfigure(row, weight=1)

            header = ctk.CTkFrame(card, fg_color="transparent")
            header.pack(fill="x", padx=10, pady=(8, 2))

            ctk.CTkLabel(header, text=f"{icon} {name}",
                         font=("Segoe UI", 12, "bold")).pack(side="left")

            badge = ctk.CTkLabel(header, text=" PENDING ",
                                  font=("Segoe UI", 11, "bold"),
                                  fg_color=theme.CONTROL, text_color=theme.TEXT,
                                  corner_radius=4)
            badge.pack(side="right")

            count_lbl = ctk.CTkLabel(card, text="Not scanned",
                                      font=("Segoe UI", 12), text_color=theme.TEXT_FAINT)
            count_lbl.pack(anchor="w", padx=12, pady=(0, 8))

            self.dash_cards[key] = {"badge": badge, "count": count_lbl, "card": card}

    # ── Details ──

    def _build_details(self):
        f = self.tab_details

        # Top filter bar
        filter_bar = ctk.CTkFrame(f)
        filter_bar.pack(fill="x", padx=6, pady=(6, 2))

        ctk.CTkLabel(filter_bar, text="Category:", font=("Segoe UI", 12)).pack(side="left", padx=(4, 4))

        self.cat_var = tk.StringVar(value="ALL")
        cat_menu = ctk.CTkOptionMenu(filter_bar, variable=self.cat_var,
                                      values=["ALL"] + [c[0] for c in CATEGORIES],
                                      width=180, command=lambda _: self._refresh_details())
        cat_menu.pack(side="left", padx=4)

        ctk.CTkLabel(filter_bar, text="Severity:", font=("Segoe UI", 12)).pack(side="left", padx=(12, 4))

        self.sev_vars = {}
        for sev, color in [("CRITICAL", theme.BAD), ("WARN", theme.WARN),
                           (NOT_CHECKED, theme.TEXT), ("INFO", theme.TEXT_FAINT)]:
            var = tk.BooleanVar(value=True)
            self.sev_vars[sev] = var
            ctk.CTkCheckBox(filter_bar, text=sev, variable=var,
                           text_color=color, font=("Segoe UI", 12),
                           command=self._refresh_details, width=80).pack(side="left", padx=2)

        # Finding count
        self.finding_count_label = ctk.CTkLabel(filter_bar, text="",
                                                 font=("Segoe UI", 12), text_color=theme.TEXT_FAINT)
        self.finding_count_label.pack(side="right", padx=8)

        # Scrollable findings list
        self.details_scroll = ctk.CTkScrollableFrame(f)
        self.details_scroll.pack(fill="both", expand=True, padx=6, pady=4)

        self.details_placeholder = ctk.CTkLabel(self.details_scroll,
            text="Run a scan to see findings here.",
            font=("Segoe UI", 12), text_color=theme.TEXT_FAINT)
        self.details_placeholder.pack(pady=40)

    # ── Baseline ──

    def _build_baseline(self):
        f = self.tab_baseline
        scroll = ctk.CTkScrollableFrame(f)
        scroll.pack(fill="both", expand=True, padx=6, pady=4)

        # Baseline info
        self.bl_info_frame = ctk.CTkFrame(scroll, fg_color=theme.SURFACE, corner_radius=8)
        self.bl_info_frame.pack(fill="x", padx=6, pady=6)

        self.bl_info_label = ctk.CTkLabel(self.bl_info_frame, text=self._baseline_text(),
                                           font=("Segoe UI", 12), justify="left")
        self.bl_info_label.pack(padx=12, pady=10, anchor="w")

        btn_row = ctk.CTkFrame(scroll, fg_color="transparent")
        btn_row.pack(fill="x", padx=6, pady=4)
        ctk.CTkButton(btn_row, text="Save Current as Baseline", width=180,
                      command=self.save_baseline).pack(side="left", padx=4)
        ctk.CTkButton(btn_row, text="Clear Baseline", width=120,
                      fg_color=theme.DANGER, hover_color=theme.DANGER_HOVER,
                      command=self.clear_baseline).pack(side="left", padx=4)

        # Diff view
        ctk.CTkLabel(scroll, text="Changes Since Baseline",
                     font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=8, pady=(12, 4))

        self.diff_scroll = ctk.CTkFrame(scroll, fg_color="transparent")
        self.diff_scroll.pack(fill="x", padx=6, pady=4)

        self.diff_placeholder = ctk.CTkLabel(self.diff_scroll,
            text="Run a scan with a saved baseline to see changes.",
            font=("Segoe UI", 12), text_color=theme.TEXT_FAINT)
        self.diff_placeholder.pack(pady=10)

    def _baseline_text(self) -> str:
        """Describe the saved baseline in words."""
        saved = self.engine.state.get("baseline")
        if not saved:
            return "No baseline yet. Run an audit, then press \"Save Baseline\". Later audits show what changed."
        when = saved.get("saved_at", "an unknown day")
        if self.engine.baseline() is None:
            return (f"The baseline from {when} was made with older rules, so it cannot be compared.\n"
                    "Run an audit and save a new one.")
        return f"Baseline from {when}: {len(saved.get('finding_keys', []))} findings"

    # ── Scanning ──

    def start_scan(self):
        if self.scanning:
            return
        self.scanning = True
        self.all_findings = []
        self.scan_progress = 0
        self.progress_bar.set(0)
        self.btn_scan.configure(state="disabled", text="Scanning...")
        self.status_label.configure(text="Scanning...")

        # Reset dashboard cards
        for key, card_data in self.dash_cards.items():
            card_data["badge"].configure(text=" SCANNING ", fg_color=theme.ACCENT, text_color=theme.TEXT)
            card_data["count"].configure(text="...")

        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self):
        checks = self.engine.get_checks()

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {}
            for cat_key, method in checks:
                futures[pool.submit(self._safe_check, cat_key, method)] = cat_key

            for future in as_completed(futures):
                self.result_q.put(("category_done", futures[future], future.result()))

        self.result_q.put(("scan_complete", None, None))

    @staticmethod
    def _safe_check(cat_key, method):
        try:
            return method()
        except Exception as e:  # noqa: BLE001 - boundary: safe wrapper for worker-thread checks
            log.exception("Safe-check wrapper caught fault in %s", getattr(method, "__qualname__", method))
            return [not_checked(cat_key, "This area", f"{type(e).__name__}: {e}")]

    def _ui_tick(self):
        if not self.running:
            return

        changed = False
        while True:
            try:
                msg_type, cat_key, data = self.result_q.get_nowait()
            except queue.Empty:
                break

            changed = True
            if msg_type == "category_done":
                self.all_findings.extend(data)
                self.scan_progress += 1
                self.progress_bar.set(self.scan_progress / 10)
                self._update_card(cat_key, data)

                # Find category name for status
                cat_name = cat_key
                for name, key, _ in CATEGORIES:
                    if key == cat_key:
                        cat_name = name
                        break
                self.status_label.configure(text=f"Scanned: {cat_name} ({self.scan_progress}/10)")

            elif msg_type == "scan_complete":
                self.scanning = False
                self.progress_bar.set(1.0)
                self.btn_scan.configure(state="normal", text="▶  Run Full Audit")

                # Count severities
                crits = sum(1 for f in self.all_findings if f.severity == "CRITICAL")
                warns = sum(1 for f in self.all_findings if f.severity == "WARN")
                skipped = sum(1 for f in self.all_findings if f.severity == NOT_CHECKED)

                self.status_label.configure(
                    text=f"Done: {crits} critical, {warns} warnings"
                         + (f", {skipped} not checked" if skipped else ""))

                # Update overall threat
                if crits > 0:
                    self.threat_label.configure(text="  ⚠️ ISSUES FOUND — REVIEW CRITICAL FINDINGS  ",
                                                text_color=theme.BAD)
                    self.threat_frame.configure(fg_color=theme.BAD_TINT)
                elif warns > 0:
                    self.threat_label.configure(text="  ⚡ WARNINGS — REVIEW RECOMMENDED  ",
                                                text_color=theme.WARN)
                    self.threat_frame.configure(fg_color=theme.WARN_TINT)
                elif skipped:
                    self.threat_label.configure(
                        text=f"  NOTHING BAD FOUND, BUT {skipped} CHECKS COULD NOT RUN  ",
                        text_color=theme.TEXT)
                    self.threat_frame.configure(fg_color=theme.SURFACE)
                else:
                    self.threat_label.configure(text="  ✅ NOTHING BAD FOUND  ",
                                                text_color=theme.GOOD)
                    self.threat_frame.configure(fg_color=theme.GOOD_TINT)

                # Save scan results
                self.engine.state["last_scan"] = now_ts()
                self.engine.state["last_admin"] = is_admin()
                self.engine.state["last_findings"] = [asdict(f) for f in self.all_findings]
                self.engine.save_state()

                # Refresh details and baseline diff
                self._refresh_details()
                self._refresh_baseline_diff()

        if not changed:
            pass

        self.after(200, self._ui_tick)

    def _update_card(self, cat_key, findings: List[Finding]):
        if cat_key not in self.dash_cards:
            return
        card = self.dash_cards[cat_key]

        crits = sum(1 for f in findings if f.severity == "CRITICAL")
        warns = sum(1 for f in findings if f.severity == "WARN")
        infos = sum(1 for f in findings if f.severity == "INFO")
        skipped = sum(1 for f in findings if f.severity == NOT_CHECKED)

        # Determine status
        status = card_status(findings)
        fill, ink, tint = {
            "FAIL": (theme.DANGER, theme.TEXT, theme.BAD_TINT),
            "WARN": (theme.WARN, theme.INK, theme.WARN_TINT),
            "PASS": (theme.GOOD_FILL, theme.TEXT, theme.GOOD_TINT),
        }.get(status, (theme.CONTROL_HOVER, theme.TEXT, theme.SURFACE))
        words = {"PARTLY": "PARTLY CHECKED"}.get(status, status)
        card["badge"].configure(text=f" {words} ", fg_color=fill, text_color=ink)
        card["card"].configure(fg_color=tint)

        # Count text
        parts = []
        if crits:
            parts.append(f"{crits} critical")
        if warns:
            parts.append(f"{warns} warning{'s' if warns > 1 else ''}")
        if skipped:
            parts.append(f"{skipped} not checked")
        if infos:
            parts.append(f"{infos} info")
        card["count"].configure(text=", ".join(parts))

        # Check for NEW findings vs baseline
        bl_keys = self.engine.get_baseline_keys()
        if bl_keys:
            new_count = sum(1 for f in findings if f.key() not in bl_keys and f.severity != NOT_CHECKED)
            if new_count > 0:
                card["count"].configure(
                    text=card["count"].cget("text") + f"  [NEW: {new_count}]")

    def _refresh_details(self, *_):
        # Clear existing
        for widget in self.details_scroll.winfo_children():
            widget.destroy()

        # Get filters
        cat_filter = self.cat_var.get()
        sev_filter = {s for s, v in self.sev_vars.items() if v.get()}

        bl_keys = self.engine.get_baseline_keys()

        # Filter findings
        filtered = []
        for f in self.all_findings:
            if f.severity not in sev_filter:
                continue
            if cat_filter != "ALL":
                cat_name_match = False
                for name, key, _ in CATEGORIES:
                    if name == cat_filter and key == f.category:
                        cat_name_match = True
                        break
                if not cat_name_match:
                    continue
            filtered.append(f)

        # Sort: CRITICAL first, then WARN, then INFO
        sev_order = {"CRITICAL": 0, "WARN": 1, NOT_CHECKED: 2, "INFO": 3}
        filtered.sort(key=lambda f: sev_order.get(f.severity, 9))

        self.finding_count_label.configure(text=f"{len(filtered)} findings shown")

        if not filtered:
            ctk.CTkLabel(self.details_scroll,
                text="No findings match current filters." if self.all_findings else "Run a scan first.",
                font=("Segoe UI", 12), text_color=theme.TEXT_FAINT).pack(pady=20)
            return

        # Render finding cards
        sev_colors = {"CRITICAL": theme.BAD, "WARN": theme.WARN, "INFO": theme.TEXT_FAINT,
                      NOT_CHECKED: theme.TEXT_MUTED}
        sev_bg = {"CRITICAL": theme.BAD_TINT, "WARN": theme.WARN_TINT, "INFO": theme.SURFACE}

        for f in filtered:
            is_new = bl_keys and f.key() not in bl_keys and f.severity != NOT_CHECKED

            card = ctk.CTkFrame(self.details_scroll,
                                fg_color=sev_bg.get(f.severity, theme.SURFACE),
                                corner_radius=6)
            card.pack(fill="x", padx=4, pady=2)

            # Header row
            header = ctk.CTkFrame(card, fg_color="transparent")
            header.pack(fill="x", padx=8, pady=(6, 0))

            ctk.CTkLabel(header, text=f" {f.severity} ",
                         font=("Segoe UI", 11, "bold"),
                         fg_color=sev_colors.get(f.severity, theme.CONTROL),
                         text_color=theme.INK,
                         corner_radius=3).pack(side="left", padx=(0, 6))

            ctk.CTkLabel(header, text=f.title,
                         font=("Segoe UI", 12, "bold")).pack(side="left")

            if is_new:
                ctk.CTkLabel(header, text=" NEW ",
                             font=("Segoe UI", 11, "bold"),
                             fg_color=theme.ACCENT, text_color=theme.TEXT,
                             corner_radius=3).pack(side="left", padx=6)

            # Detail
            if f.detail:
                ctk.CTkLabel(card, text=f.detail, font=("Segoe UI", 11),
                             text_color=theme.TEXT_MUTED, justify="left", anchor="w",
                             wraplength=880).pack(fill="x", padx=12, pady=(2, 0), anchor="w")

            # Remediation
            if f.remediation:
                ctk.CTkLabel(card, text=f"💡 {f.remediation}",
                             font=("Segoe UI", 11), text_color=theme.INFO,
                             justify="left", anchor="w", wraplength=880).pack(
                                 fill="x", padx=12, pady=(2, 6), anchor="w")
            else:
                # Small bottom padding
                ctk.CTkFrame(card, height=4, fg_color="transparent").pack()

    def _refresh_baseline_diff(self):
        # Clear existing diff
        for widget in self.diff_scroll.winfo_children():
            widget.destroy()

        self.bl_info_label.configure(text=self._baseline_text())
        baseline = self.engine.baseline()
        if baseline is None or not self.all_findings:
            ctk.CTkLabel(self.diff_scroll, text="Nothing to compare yet.",
                         font=("Segoe UI", 12), text_color=theme.TEXT_FAINT).pack(pady=10)
            return

        changes = compare(baseline, self.all_findings)
        if not (changes.new or changes.resolved or changes.unknown):
            ctk.CTkLabel(self.diff_scroll, text="✅ No changes since the baseline.",
                         font=("Segoe UI", 12), text_color=theme.GOOD).pack(pady=10)
            return

        fills = {"CRITICAL": theme.BAD, "WARN": theme.WARN, "INFO": theme.TEXT_FAINT}
        self._diff_group(f"New ({len(changes.new)})", theme.INFO, theme.INFO_TINT,
                         [(f.severity, fills.get(f.severity, theme.TEXT_FAINT), f.title) for f in changes.new])
        self._diff_group(f"No longer there ({len(changes.resolved)})", theme.GOOD, theme.GOOD_TINT,
                         [("GONE", theme.GOOD, old.get("title", "")) for old in changes.resolved])
        self._diff_group(f"Not known, because the check could not run ({len(changes.unknown)})",
                         theme.TEXT_MUTED, theme.SURFACE,
                         [("?", theme.TEXT_FAINT, old.get("title", "")) for old in changes.unknown])

    def _diff_group(self, title: str, color: str, tint: str, rows: List[Tuple[str, str, str]]) -> None:
        """Show one group of changes; nothing when it is empty."""
        if not rows:
            return
        ctk.CTkLabel(self.diff_scroll, text=title, font=("Segoe UI", 12, "bold"),
                     text_color=color).pack(anchor="w", padx=6, pady=(8, 2))
        for word, fill, text in rows:
            row = ctk.CTkFrame(self.diff_scroll, fg_color=tint, corner_radius=4)
            row.pack(fill="x", padx=8, pady=1)
            ctk.CTkLabel(row, text=f" {word} ", font=("Segoe UI", 11, "bold"), fg_color=fill,
                         text_color=theme.INK, corner_radius=2).pack(side="left", padx=(6, 4), pady=3)
            ctk.CTkLabel(row, text=text, font=("Segoe UI", 11)).pack(side="left", pady=3)

    # ── Actions ──

    def save_baseline(self):
        """Remember today's findings as the known state, after a yes when it replaces one."""
        if self.scanning or not self.all_findings:
            self.status_label.configure(text="Wait until the audit is done" if self.scanning
                                        else "Run an audit first")
            return
        old = self.engine.state.get("baseline")
        alarms = sum(1 for f in self.all_findings if f.severity in ("CRITICAL", "WARN"))
        questions = []
        if old:
            questions.append(f"This replaces the baseline from {old.get('saved_at', 'an unknown day')}.")
        if alarms:
            questions.append(f"It includes {alarms} open alarm{'s' if alarms != 1 else ''}. "
                             "Later audits still show them, but no longer mark them as new.")
        if questions and not messagebox.askyesno(
                "Save baseline", "\n\n".join(questions) + "\n\nSave it?",
                default="no", icon="warning", parent=self.parent):
            return
        saved = self.engine.save_baseline(self.all_findings)
        self.status_label.configure(text="Baseline saved" if saved else "The baseline could not be saved")
        self._refresh_baseline_diff()

    def clear_baseline(self):
        """Forget the baseline, after a yes."""
        old = self.engine.state.get("baseline")
        if not old:
            self.status_label.configure(text="There is no baseline")
            return
        if not messagebox.askyesno(
                "Clear baseline", f"Delete the baseline from {old.get('saved_at', 'an unknown day')}?\n\n"
                "Audits then no longer show what is new. This cannot be undone.",
                default="no", icon="warning", parent=self.parent):
            return
        cleared = self.engine.clear_baseline()
        self.status_label.configure(text="Baseline cleared" if cleared else "The baseline could not be cleared")
        self._refresh_baseline_diff()

    def export_report(self):
        if not self.all_findings:
            self.status_label.configure(text="Run a scan first")
            return

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"security_audit_{ts}.json"
        export_dir = str(data_dir() / "exports")
        os.makedirs(export_dir, exist_ok=True)
        filepath = os.path.join(export_dir, filename)

        report = {
            "scan_date": now_ts(),
            "admin_mode": is_admin(),
            "hostname": os.environ.get("COMPUTERNAME", "unknown"),
            "username": os.environ.get("USERNAME", "unknown"),
            "summary": {
                "total": len(self.all_findings),
                "critical": sum(1 for f in self.all_findings if f.severity == "CRITICAL"),
                "warnings": sum(1 for f in self.all_findings if f.severity == "WARN"),
                "not_checked": sum(1 for f in self.all_findings if f.severity == NOT_CHECKED),
                "info": sum(1 for f in self.all_findings if f.severity == "INFO"),
            },
            "findings": [asdict(f) for f in self.all_findings],
        }

        try:
            with open(filepath, "w") as f:
                json.dump(report, f, indent=2, default=str)
            self.status_label.configure(text=f"Exported: {filepath}")
        except (OSError, TypeError, ValueError) as e:
            self.status_label.configure(text=f"Export failed: {e}")

    def destroy(self):
        self.running = False
        super().destroy()


# ─────────────────────────── Entry point ───────────────────────────

def run_tool():
    root = ctk.CTkToplevel()
    App(root)


if __name__ == "__main__":
    theme.apply_app_theme()
    root = ctk.CTk()
    root.title("Security Audit")
    root.geometry("1200x750")
    app = App(root)
    root.mainloop()
