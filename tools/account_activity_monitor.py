"""
Account Activity Monitor — Historical timeline and live monitoring of
Windows account changes, logon activity, device events, system changes,
security policy modifications, and software installations.
"""

import os
import re
import json
import queue
import threading
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Iterator, List, Dict, Tuple, Optional, Set

from tools._common import ui_theme as theme
from tools._common.elevate import is_admin, restart_as_admin
from tools._common.fast_procs import list_processes
from tools._common.logging import get_logger
from tools._common.security_rules import (
    NEEDS_ADMIN, NOT_CHECKED, CannotCheck, hides_powershell, local_accounts, read_events,
    registry_subkeys, registry_values, risky_path, run_text, scheduled_tasks,
)
from tools._common.threadsafe import BoundedDeque
from tools._common.ui_fast import fast_label

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

try:
    import customtkinter as ctk
    HAS_CTK = True
except ImportError:
    HAS_CTK = False

try:
    import winreg
except ImportError:
    winreg = None

try:
    import psutil
except ImportError:
    psutil = None

# ─────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────

TOOL_NAME = "Account Activity Monitor"
TOOL_PART_OF = "security_and_activity.py"  # the launcher shows that one instead
TOOL_DESCRIPTION = "Shows logins, account changes, and camera and microphone use."

log = get_logger(__name__)

# Colors
C_GREEN  = theme.GOOD
C_YELLOW = theme.WARN
C_RED    = theme.BAD
C_CYAN   = theme.INFO
C_ORANGE = theme.WARN
C_GRAY   = theme.TEXT_FAINT
C_WHITE  = theme.TEXT
CARD_BG  = theme.SURFACE
TREE_BG  = theme.SURFACE

# Severity colors
SEV_COLORS = {
    "CRITICAL": C_RED,
    "WARNING": C_ORANGE,
    "INFO": C_WHITE,
    NOT_CHECKED: theme.TEXT_MUTED,
}

# ─────────────────────────────────────────────
# Event Definitions
# ─────────────────────────────────────────────

@dataclass(frozen=True)
class EventDef:
    event_id: int
    log: str
    category: str
    severity: str
    title: str
    description: str = ""
    # Numbers are only unique per provider: 19 is an update from Windows Update,
    # but a hardware error from WHEA. Empty = any provider of that log.
    provider: str = ""

# All tracked events
EVENT_DEFS: List[EventDef] = []

def _reg(eid, log_name, cat, sev, title, desc="", provider=""):
    EVENT_DEFS.append(EventDef(eid, log_name, cat, sev, title, desc, provider))

# ── Account Management ──
_reg(4720, "Security", "Account", "CRITICAL", "User account created")
_reg(4726, "Security", "Account", "CRITICAL", "User account deleted")
_reg(4722, "Security", "Account", "WARNING",  "User account enabled")
_reg(4725, "Security", "Account", "WARNING",  "User account disabled")
_reg(4738, "Security", "Account", "WARNING",  "User account changed")
_reg(4724, "Security", "Account", "WARNING",  "Password reset attempted")
_reg(4723, "Security", "Account", "INFO",     "Password change attempted")
_reg(4732, "Security", "Account", "WARNING",  "Member added to security group")
_reg(4733, "Security", "Account", "WARNING",  "Member removed from security group")
_reg(4781, "Security", "Account", "WARNING",  "Account name changed")

# ── Logon Activity ──
# Note: 4624 (successful logon) excluded — too noisy (hundreds/day from services)
# Note: 4634 (logoff) excluded — pairs with 4624, equally noisy
_reg(4625, "Security", "Logon", "WARNING",  "Failed logon attempt")
_reg(4648, "Security", "Logon", "WARNING",  "Logon using explicit credentials")
_reg(4800, "Security", "Logon", "INFO",     "Workstation locked")
_reg(4801, "Security", "Logon", "INFO",     "Workstation unlocked")
_reg(1149, "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
     "Logon", "WARNING", "RDP connection established")

# ── Device Changes ──
_reg(20001, "System", "Device", "WARNING", "Driver installed",
     provider="Microsoft-Windows-UserPnp")
_reg(20003, "System", "Device", "INFO", "Driver service added",
     provider="Microsoft-Windows-UserPnp")
_reg(6416, "Security", "Device", "WARNING", "New external device recognized")
_reg(400,  "Microsoft-Windows-Kernel-PnP/Configuration", "Device", "INFO", "New device set up")
_reg(420,  "Microsoft-Windows-Kernel-PnP/Configuration", "Device", "INFO", "Device removed from Windows")

# ── System Changes ──
# Note: 6013 (uptime) excluded — fires every 12h, no security value
# Note: 1 (time changed) excluded — NTP sync fires constantly, not suspicious
_reg(6005, "System", "System", "INFO",     "System boot", provider="EventLog")
_reg(6006, "System", "System", "INFO",     "System shutdown", provider="EventLog")
_reg(6008, "System", "System", "WARNING",  "Unexpected shutdown (crash/power loss)", provider="EventLog")
_reg(19,   "System", "System", "INFO",     "Windows Update installed",
     provider="Microsoft-Windows-WindowsUpdateClient")
_CORRECTED = "Windows corrected it. If this comes often, a part can be failing or overclocked too far."
for _id in (17, 19, 47):
    _reg(_id, "System", "System", "WARNING", "Hardware error (corrected)", _CORRECTED,
         provider="Microsoft-Windows-WHEA-Logger")
_reg(18,   "System", "System", "CRITICAL", "Hardware error (serious)",
     "The PC could not correct it. This can cause crashes.", provider="Microsoft-Windows-WHEA-Logger")

# ── Security Policy ──
_reg(4719, "Security", "Security", "CRITICAL", "System audit policy changed")
_reg(1102, "Security", "Security", "CRITICAL", "Audit log cleared")
_reg(4946, "Security", "Security", "WARNING",  "Firewall rule added")
_reg(4947, "Security", "Security", "WARNING",  "Firewall rule modified")
_reg(4948, "Security", "Security", "WARNING",  "Firewall rule deleted")
_reg(5001, "Microsoft-Windows-Windows Defender/Operational",
     "Security", "CRITICAL", "Windows Defender real-time protection disabled")
_reg(5010, "Microsoft-Windows-Windows Defender/Operational",
     "Security", "WARNING",  "Windows Defender scan disabled")
# Note: 5007 (Defender config changed) excluded — fires 50+ times/day from signature updates

# ── Software ──
# Note: 7040 (service start type changed) excluded — BITS service alone generates 20+/day
# Note: 1033/1034 (MSI completed) excluded — duplicates 11707/11724
_reg(7045, "System",      "Software", "WARNING", "Service installed", provider="Service Control Manager")
_reg(11707, "Application", "Software", "INFO",    "Application installed", provider="MsiInstaller")
_reg(11724, "Application", "Software", "WARNING", "Application removed", provider="MsiInstaller")

# Group by log source for efficient querying
EVENTS_BY_LOG: Dict[str, List[EventDef]] = {}
for _def in EVENT_DEFS:
    EVENTS_BY_LOG.setdefault(_def.log, []).append(_def)

MAX_PER_LOG = 500  # newest events read from one log at a time


def find_event_def(log_name: str, event_id: int, provider: str) -> Optional[EventDef]:
    """Return what an event means, or None when this app does not track it."""
    return next((d for d in EVENTS_BY_LOG.get(log_name, ())
                 if d.event_id == event_id and d.provider in ("", provider)), None)


def event_condition(defs: Iterable[EventDef]) -> str:
    """Return the XPath condition that matches exactly these events."""
    by_provider: Dict[str, List[str]] = defaultdict(list)
    for d in defs:
        by_provider[d.provider].append(f"EventID={d.event_id}")
    parts = [f"(Provider[@Name='{name}'] and ({' or '.join(ids)}))" if name else f"({' or '.join(ids)})"
             for name, ids in by_provider.items()]
    return f"({' or '.join(parts)})"

ALL_CATEGORIES = ["Account", "Logon", "Device", "System", "Security", "Software"]

CATEGORY_ICONS = {
    "Account":  "👤",
    "Logon":    "🔑",
    "Device":   "🔌",
    "System":   "⚙️",
    "Security": "🛡️",
    "Software": "📦",
}

# ─────────────────────────────────────────────
# Utilities
# ─────────────────────────────────────────────

def now_ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def fmt_time(utc_text: str) -> str:
    """Return the time of an event on this PC's clock. The log keeps UTC."""
    try:
        moment = datetime.fromisoformat(utc_text[:19]).replace(tzinfo=timezone.utc)
        return moment.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return utc_text[:19]


def utc_text(moment: datetime) -> str:
    """Return a time the way the event log writes it."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


@dataclass(frozen=True)
class DeviceUse:
    """One program's entry in Windows' camera or microphone history."""

    app: str
    path: str                  # "" for a Store app
    start: Optional[datetime]
    stop: Optional[datetime]   # None: Windows never wrote an end


def _duration(seconds: float) -> str:
    """Return a length of time such as ``40 s``, ``12 min`` or ``3.5 h``."""
    if seconds < 90:
        return f"{max(0, seconds):.0f} s"
    return f"{seconds / 60:.0f} min" if seconds < 5400 else f"{seconds / 3600:.1f} h"


def newest_per_program(uses: Iterable[DeviceUse]) -> List[DeviceUse]:
    """Keep the newest use of each program; *uses* must start with the newest.

    Some programs, such as Discord, get a new folder with every update, and
    Windows lists each of them.
    """
    newest: Dict[Tuple[str, str], DeviceUse] = {}
    for use in uses:
        newest.setdefault((use.app.lower(), re.sub(r"[\d.]+", "#", use.path.lower())), use)
    return list(newest.values())


def use_is_live(use: DeviceUse, running: Set[str], booted: datetime) -> bool:
    """True when the program really uses the device now.

    An entry without an end alone proves nothing: a crash or a power cut leaves
    one behind for years. The program must also run, and since the last start.
    """
    if use.start is None or use.stop is not None or use.start < booted:
        return False
    if use.path:
        return use.path.lower() in running
    name, _, publisher = use.app.lower().partition("_")
    return any(f"\\windowsapps\\{name}_" in exe and f"__{publisher}\\" in exe for exe in running)


def lock_minutes(screen: Dict[str, Any], policy: Dict[str, Any]) -> int:
    """Return after how many idle minutes this PC locks itself, 0 for never.

    Windows locks through a screen saver only when one is chosen, switched on
    and asks for the password. A time-out alone does nothing.
    """
    def number(value: Any) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    times = [number(policy.get("InactivityTimeoutSecs"))]
    if (screen.get("SCRNSAVE.EXE") and str(screen.get("ScreenSaveActive")) == "1"
            and str(screen.get("ScreenSaverIsSecure")) == "1"):
        times.append(number(screen.get("ScreenSaveTimeOut")))
    working = [seconds for seconds in times if seconds > 0]
    return max(1, round(min(working) / 60)) if working else 0


def spy_summary(findings: List[Dict]) -> Tuple[str, str]:
    """Return the headline of a spy check and its severity."""
    count = lambda severity: sum(1 for f in findings if f["severity"] == severity)  # noqa: E731
    crits, warns, skipped = count("CRITICAL"), count("WARNING"), count(NOT_CHECKED)
    missing = f"  {skipped} check{'s' if skipped != 1 else ''} could not run." if skipped else ""
    if crits:
        return f"⚠ {crits} serious finding{'s' if crits != 1 else ''}.{missing}", "CRITICAL"
    if warns:
        return f"⚠ {warns} thing{'s' if warns != 1 else ''} to look at.{missing}", "WARNING"
    if skipped:
        return f"Nothing bad found, but{missing.lower()[1:]}", NOT_CHECKED
    return "✓ Nothing bad found", "INFO"


# ─────────────────────────────────────────────
# Parsed Event
# ─────────────────────────────────────────────

@dataclass
class ParsedEvent:
    timestamp: str         # formatted time string
    timestamp_raw: str     # original ISO for sorting
    event_id: int
    category: str
    severity: str
    title: str
    details: str           # extracted meaningful info
    log_source: str
    computer: str = ""
    user: str = ""
    raw_xml: str = ""
    parsed_data: Dict = field(default_factory=dict)  # all extracted key-value pairs
    record_id: str = ""    # the event's number in its log

    def sort_key(self):
        return self.timestamp_raw


# ─────────────────────────────────────────────
# Engine
# ─────────────────────────────────────────────

class ActivityMonitorEngine:
    def __init__(self):
        self._admin = is_admin()
        self._last_seen: Dict[str, str] = {}   # log -> time of the newest live event
        self._shown: Dict[str, Set[str]] = {}  # log -> record numbers of the last live answer

    def query_events(self, hours: int = 24, callback=None) -> Tuple[List[ParsedEvent], List[str]]:
        """Return the events of the last *hours* hours, and what could not be read."""
        since = utc_text(datetime.now() - timedelta(hours=hours))
        all_events: List[ParsedEvent] = []
        problems: List[str] = []
        for log_name, defs in EVENTS_BY_LOG.items():
            if callback:
                callback(f"Reading {log_name.split('/')[0].rsplit('-', 1)[-1]}...")
            try:
                events, full = self._query_log(log_name, defs, since)
            except CannotCheck as exc:
                problems.append(f"{log_name}: {exc}")
                continue
            if full:
                problems.append(f"{log_name}: only the newest {MAX_PER_LOG} events")
            all_events.extend(events)

        all_events.sort(key=lambda e: e.timestamp_raw, reverse=True)
        return self._aggregate_events(all_events), problems

    def query_new_events(self) -> List[ParsedEvent]:
        """Return the events since the last call, each one once. For live monitoring."""
        all_events: List[ParsedEvent] = []
        for log_name, defs in EVENTS_BY_LOG.items():
            if log_name == "Security" and not self._admin:
                continue  # the banner says so
            asked_at = utc_text(datetime.now())
            since = self._last_seen.get(log_name) or utc_text(datetime.now() - timedelta(seconds=60))
            try:
                events, _full = self._query_log(log_name, defs, since)
            except CannotCheck as exc:
                log.warning("live check of %s: %s", log_name, exc)
                continue
            # The answer starts with the newest events of last time, because the
            # search includes their exact time. Record numbers tell them apart.
            shown = self._shown.get(log_name, set())
            all_events.extend(e for e in events if e.record_id not in shown)
            if events:
                self._last_seen[log_name] = max(e.timestamp_raw for e in events)
                self._shown[log_name] = {e.record_id for e in events}
            elif log_name not in self._last_seen:
                self._last_seen[log_name] = asked_at

        all_events.sort(key=lambda e: e.timestamp_raw, reverse=True)
        return all_events

    def _aggregate_events(self, events: List[ParsedEvent]) -> List[ParsedEvent]:
        """Collapse repeats within 5 minutes into one entry.

        Only the same event with the same details counts as a repeat. Otherwise
        a second new service would hide behind the first one.
        """
        if not events:
            return events

        aggregated = []
        i = 0
        while i < len(events):
            e = events[i]
            # Count consecutive events of the same type
            count = 1
            j = i + 1
            while j < len(events):
                other = events[j]
                if (other.event_id, other.title, other.details) != (e.event_id, e.title, e.details):
                    break
                # Check if within 5 minutes
                try:
                    t1 = e.timestamp_raw.rstrip('Z')
                    t2 = other.timestamp_raw.rstrip('Z')
                    if '.' in t1:
                        t1 = t1.split('.')[0]
                    if '.' in t2:
                        t2 = t2.split('.')[0]
                    dt1 = datetime.strptime(t1, "%Y-%m-%dT%H:%M:%S")
                    dt2 = datetime.strptime(t2, "%Y-%m-%dT%H:%M:%S")
                    if abs((dt1 - dt2).total_seconds()) > 300:
                        break
                except (ValueError, AttributeError, TypeError):
                    break
                count += 1
                j += 1

            if count > 1:
                # Create aggregated event
                agg = ParsedEvent(
                    timestamp=e.timestamp,
                    timestamp_raw=e.timestamp_raw,
                    event_id=e.event_id,
                    category=e.category,
                    severity=e.severity,
                    title=f"{e.title} ({count}x in 5min)",
                    details=e.details,
                    log_source=e.log_source,
                    computer=e.computer,
                    user=e.user,
                    raw_xml=e.raw_xml,
                    parsed_data=e.parsed_data,
                    record_id=e.record_id,
                )
                aggregated.append(agg)
            else:
                aggregated.append(e)
            i = j

        return aggregated

    def _query_log(self, log_name: str, defs: Iterable[EventDef],
                   since: str) -> Tuple[List[ParsedEvent], bool]:
        """Return the events of one log since a UTC time, and whether there are more.

        Raises:
            CannotCheck: The log could not be read.
        """
        out = read_events(log_name, f"{event_condition(defs)} and TimeCreated[@SystemTime>='{since}']",
                          limit=MAX_PER_LOG)
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        chunks = re.findall(r"<Event\s.*?</Event>", out, re.S)
        events: List[ParsedEvent] = []
        for chunk in chunks:  # one by one, so a damaged event costs only itself
            try:
                parsed = self._parse_event_xml(ET.fromstring(chunk), ns, log_name)
            except ET.ParseError:
                continue
            if parsed:
                events.append(parsed)
        return events, len(chunks) >= MAX_PER_LOG

    def _parse_event_xml(self, event_elem, ns, log_name: str) -> Optional[ParsedEvent]:
        """Parse a single Event XML element into a ParsedEvent."""
        try:
            sys_elem = event_elem.find("e:System", ns)
            if sys_elem is None:
                return None

            eid_elem = sys_elem.find("e:EventID", ns)
            eid = int(eid_elem.text) if eid_elem is not None and eid_elem.text else 0

            provider = sys_elem.find("e:Provider", ns)
            edef = find_event_def(log_name, eid, provider.get("Name", "") if provider is not None else "")
            if edef is None:
                return None

            # Timestamp
            tc_elem = sys_elem.find("e:TimeCreated", ns)
            ts_raw = tc_elem.get("SystemTime", "") if tc_elem is not None else ""

            # Computer
            comp_elem = sys_elem.find("e:Computer", ns)
            computer = comp_elem.text if comp_elem is not None and comp_elem.text else ""

            # Extract event data
            details, parsed_data = self._extract_details(event_elem, ns, edef)
            record = sys_elem.find("e:EventRecordID", ns)
            user = self._extract_user(event_elem, ns)

            # Raw XML for detail popup
            try:
                raw = ET.tostring(event_elem, encoding="unicode")
            except (TypeError, ValueError):
                raw = ""

            # Filter out known Windows-internal noise
            if self._is_internal_noise(eid, parsed_data):
                return None

            return ParsedEvent(
                timestamp=fmt_time(ts_raw),
                timestamp_raw=ts_raw,
                event_id=eid,
                category=edef.category,
                severity=edef.severity,
                title=edef.title,
                details=details,
                log_source=edef.log,
                computer=computer,
                user=user,
                raw_xml=raw,
                parsed_data=parsed_data,
                record_id=record.text if record is not None and record.text else ts_raw,
            )
        except (AttributeError, ValueError, KeyError):
            return None

    def _is_internal_noise(self, eid: int, data: Dict) -> bool:
        """Filter out Windows-internal events that look scary but are normal."""
        target_user = data.get("TargetUserName", "").lower()
        target_domain = data.get("TargetDomainName", "").lower()
        subject_user = data.get("SubjectUserName", "").lower()
        process = data.get("ProcessName", "").lower()

        # 4648: Explicit credential logons from Windows internals
        if eid == 4648:
            # DWM (Desktop Window Manager) sessions — every boot
            if target_domain == "window manager" or target_user.startswith("dwm-"):
                return True
            # UMFD (User Mode Font Driver) — every boot
            if target_user.startswith("umfd-"):
                return True
            # SYSTEM account logging into localhost services
            if subject_user.endswith("$") and target_user == subject_user:
                return True

        # Restore points show up as new "devices"
        if eid in (400, 420) and "volumesnapshot" in data.get("DeviceInstanceId", "").lower():
            return True

        # 4624/4625: Filter service/system logons (type 5 = service, type 0 = system)
        if eid in (4624, 4625):
            logon_type = data.get("LogonType", "")
            if logon_type in ("0", "5"):  # System and Service logons
                return True
            # SYSTEM, LOCAL SERVICE, NETWORK SERVICE accounts
            if target_user in ("system", "local service", "network service"):
                return True
            # Anonymous logon (Windows internal)
            if target_user == "anonymous logon":
                return True

        # 4634: Logoff from service/system accounts
        if eid == 4634:
            if target_user in ("system", "local service", "network service",
                               "anonymous logon") or target_user.startswith("dwm-") \
                               or target_user.startswith("umfd-"):
                return True

        return False

    def _extract_details(self, event_elem, ns, edef: EventDef) -> Tuple[str, Dict]:
        """Extract meaningful details from event data fields."""
        eid = edef.event_id
        data = {}
        for number, d in enumerate(event_elem.findall(".//e:EventData/e:Data", ns), 1):
            # Older programs write their fields without names.
            if d.text and d.text.strip() and d.text.strip() != "(NULL)":
                data[d.get("Name") or f"Data{number}"] = d.text.strip()
        user_data = event_elem.find("e:UserData", ns)
        if user_data is not None:  # here the tag is the name: cleared logs, remote desktop
            for d in user_data.iter():
                if d.text and d.text.strip():
                    data[d.tag.rsplit("}", 1)[-1]] = d.text.strip()

        # Build meaningful detail string based on event type
        parts = []

        if eid in (4720, 4726, 4722, 4725, 4738, 4781):
            # Account events
            target = data.get("TargetUserName", data.get("NewTargetUserName", ""))
            actor = data.get("SubjectUserName", "")
            if target:
                parts.append(f"Account: {target}")
            if actor and actor != "-":
                parts.append(f"By: {actor}")
            if eid == 4781:
                old = data.get("OldTargetUserName", "")
                new = data.get("NewTargetUserName", "")
                if old and new:
                    parts.append(f"Renamed: {old} → {new}")

        elif eid in (4624, 4625, 4634, 4648):
            # Logon events
            user = data.get("TargetUserName", "")
            domain = data.get("TargetDomainName", "")
            logon_type = data.get("LogonType", "")
            ip = data.get("IpAddress", "")
            if user:
                parts.append(f"User: {domain}\\{user}" if domain and domain != "-" else f"User: {user}")
            if logon_type:
                type_names = {
                    "2": "Interactive", "3": "Network", "4": "Batch",
                    "5": "Service", "7": "Unlock", "8": "NetworkCleartext",
                    "10": "RemoteInteractive", "11": "CachedInteractive",
                }
                parts.append(f"Type: {type_names.get(logon_type, logon_type)}")
            if ip and ip not in ("-", "::1", "127.0.0.1"):
                parts.append(f"IP: {ip}")
            if eid == 4625:
                reason = data.get("FailureReason", data.get("Status", ""))
                if reason:
                    parts.append(f"Reason: {reason}")

        elif eid == 7045:
            # Service installed
            svc = data.get("ServiceName", "")
            path = data.get("ImagePath", "")
            if svc:
                parts.append(f"Service: {svc}")
            if path:
                parts.append(f"Path: {path[:150]}")

        elif eid in (11707, 11724, 1033, 1034):
            # Software install/remove
            message = data.get("Data1", "")  # "Product: Name -- Installation completed successfully."
            if message:
                parts.append(message.split(" -- ")[0])

        elif eid == 1102:
            parts.append(f"By: {data.get('SubjectUserName', 'unknown')}")

        elif edef.provider.endswith("WHEA-Logger"):
            parts.append(edef.description)

        elif eid == 19:
            # Windows Update
            title = data.get("updateTitle", "")
            if title:
                parts.append(f"Update: {title}")

        elif eid in (4946, 4947, 4948):
            # Firewall rules
            rule = data.get("RuleName", "")
            if rule:
                parts.append(f"Rule: {rule}")

        elif eid == 1149:
            # RDP
            user = data.get("Param1", "")
            domain = data.get("Param2", "")
            ip = data.get("Param3", "")
            if user:
                parts.append(f"User: {domain}\\{user}" if domain else f"User: {user}")
            if ip:
                parts.append(f"From: {ip}")

        elif eid in (4732, 4733):
            # Group membership
            member = data.get("MemberName", data.get("MemberSid", ""))
            group = data.get("TargetUserName", "")
            if member:
                parts.append(f"Member: {member}")
            if group:
                parts.append(f"Group: {group}")

        elif eid in (6416, 20001, 20003, 400, 420):
            # Device events
            desc = data.get("DeviceDescription", "")
            class_name = data.get("ClassName", "")
            device_id = data.get("DeviceId") or data.get("DeviceInstanceId") or data.get("DeviceInstanceID") or ""
            if desc:
                parts.append(f"Device: {desc}")
            elif device_id:
                # "USB\\VID_046D&PID_C08B\\6&2f3" - the last part is only a serial number
                parts.append("Device: " + " ".join(device_id.split("\\")[:2]))
            if class_name:
                # Map class names to friendly descriptions
                class_friendly = {
                    "AudioEndpoint": "Audio Device",
                    "Bluetooth": "Bluetooth Device",
                    "USB": "USB Device",
                    "HIDClass": "Input Device (keyboard/mouse)",
                    "DiskDrive": "Disk Drive",
                    "Net": "Network Adapter",
                    "Monitor": "Display/Monitor",
                    "Camera": "Camera/Webcam",
                    "Image": "Scanner/Imaging Device",
                    "Printer": "Printer",
                    "WPD": "Portable Device (phone/tablet)",
                }
                friendly = class_friendly.get(class_name, class_name)
                parts.append(f"Type: {friendly}")
            # Driver info for install events
            driver = data.get("DriverName", data.get("DriverProvider", ""))
            if driver:
                parts.append(f"Driver: {driver}")

        elif eid in (5001, 5010):
            # Defender disabled events
            parts.append("Windows Defender protection was disabled!")

        elif eid == 6008:
            # Unexpected shutdown
            parts.append("System was not shut down cleanly (crash, power loss, or forced)")

        # Fallback: show first few data fields
        if not parts and data:
            for k, v in list(data.items())[:3]:
                if v and v != "-":
                    parts.append(f"{k}: {v[:100]}")

        detail_str = " | ".join(parts) if parts else edef.description
        return detail_str, data

    def _extract_user(self, event_elem, ns) -> str:
        """Extract the user/subject from event."""
        data_elems = event_elem.findall(".//e:EventData/e:Data", ns)
        for d in data_elems:
            name = d.get("Name", "")
            if name in ("TargetUserName", "SubjectUserName") and d.text:
                return d.text.strip()
        return ""

    def get_user_accounts(self) -> List[Dict]:
        """Return all local accounts with their details.

        Raises:
            CannotCheck: The accounts could not be read.
        """
        found, unread = local_accounts()
        extra: Dict[str, Dict] = {}
        try:
            _code, out, _errors = run_text(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                "$f='yyyy-MM-dd HH:mm'; Get-LocalUser | ForEach-Object { [pscustomobject]@{Name=$_.Name; "
                "SID=$_.SID.Value; Description=$_.Description; "
                "Password=$(if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString($f) }); "
                "Logon=$(if ($_.LastLogon) { $_.LastLogon.ToString($f) })} } | ConvertTo-Json"], timeout=30)
            rows = json.loads(out)
            extra = {row["Name"].lower(): row for row in (rows if isinstance(rows, list) else [rows])}
        except (CannotCheck, ValueError, KeyError, TypeError, AttributeError) as exc:
            log.warning("no SIDs and descriptions: %s", exc)

        accounts = []
        for account in found:
            more = extra.get(account.name.lower(), {})
            sid = more.get("SID") or ""
            accounts.append({
                "name": account.name,
                "enabled": account.active,
                "full_name": account.fields.get("Full Name", ""),
                "last_logon_str": more.get("Logon") or account.fields.get("Last logon", ""),
                # "net user" is no source for this: without a known date, as for a
                # Microsoft account, it prints the present time.
                "password_last_set_str": more.get("Password") or "Windows gives no date",
                "expires": account.fields.get("Account expires", ""),
                "groups": list(account.groups),
                "description": more.get("Description") or account.fields.get("Comment", ""),
                "sid": sid,
                "sid_note": self._sid_note(sid),
            })
        accounts += [{"name": name, "enabled": False, "description": "Windows gave no details."} for name in unread]
        return accounts

    @staticmethod
    def _sid_note(sid: str) -> str:
        """Explain the last number of an account's SID."""
        last = sid.rsplit("-", 1)[-1]
        if not last.isdigit():
            return ""
        number = int(last)
        known = {500: "Built-in Administrator", 501: "Built-in Guest",
                 503: "DefaultAccount (system)", 504: "WDAGUtilityAccount (Defender)",
                 1001: "First user created during Windows setup"}
        return known.get(number, "Created after initial setup (added later)" if number > 1001 else "")

    def get_account_events_all_time(self) -> Tuple[List[ParsedEvent], bool]:
        """Return all account events the Security log still holds. Needs admin."""
        defs = [d for d in EVENTS_BY_LOG["Security"] if d.category == "Account"]
        return self._query_log("Security", defs, "2000-01-01T00:00:00.000Z")

    # ── Spy Check ──

    def run_spy_check(self) -> List[Dict]:
        """Run all spy and intrusion checks.

        A check that fails gives a "not checked" entry. It never just goes missing.
        """
        findings: List[Dict] = []
        for category, check in (
                ("Camera", lambda: self._check_capability_access("webcam", "Camera")),
                ("Microphone", lambda: self._check_capability_access("microphone", "Microphone")),
                ("Remote Access", self._check_remote_access),
                ("Remote Access", self._check_remote_tools),
                ("Accounts", self._check_suspicious_accounts),
                ("Profile", self._check_auto_lock),
                ("Log Integrity", self._check_log_cleared),
                ("Log Integrity", self._check_log_sizes),
                ("Scheduled Tasks", self._check_suspicious_tasks)):
            try:
                for finding in check():
                    findings.append({"category": category, **finding})
            except CannotCheck as exc:
                findings.append(self._not_checked(category, str(exc)))
            except Exception as exc:  # noqa: BLE001 - one broken check must not look like a clean one
                log.exception("spy check %s failed", category)
                findings.append(self._not_checked(category, f"{type(exc).__name__}: {exc}"))
        return findings

    @staticmethod
    def _not_checked(category: str, why: str) -> Dict:
        return {"category": category, "severity": NOT_CHECKED, "icon": "?",
                "title": "Not checked", "detail": why}

    @staticmethod
    def _entry(severity: str, title: str, detail: str = "") -> Dict:
        return {"severity": severity, "title": title, "detail": detail,
                "icon": "✓" if severity == "INFO" else "⚠"}

    def _device_uses(self, capability: str) -> List[DeviceUse]:
        """Read Windows' list of programs that used the camera or microphone.

        Store apps are directly below the key. Desktop programs, which are most
        of them, are one level deeper in "NonPackaged".
        """
        base = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{capability}"
        uses: List[DeviceUse] = []
        names = registry_subkeys(winreg.HKEY_CURRENT_USER, base)
        if not names:
            raise CannotCheck("Windows keeps no such list for this user.")
        desktop = registry_subkeys(winreg.HKEY_CURRENT_USER, base + r"\NonPackaged")
        for key, app, path in (
                [(name, name, "") for name in names if name != "NonPackaged"]
                + [("NonPackaged\\" + name, name.rsplit("#", 1)[-1], name.replace("#", "\\")) for name in desktop]):
            values = dict(registry_values(winreg.HKEY_CURRENT_USER, f"{base}\\{key}"))
            start = self._filetime_to_datetime(values.get("LastUsedTimeStart"))
            if start:  # without it, the program asked but never used the device
                uses.append(DeviceUse(app, path, start, self._filetime_to_datetime(values.get("LastUsedTimeStop"))))
        return sorted(uses, key=lambda use: use.start, reverse=True)

    def _check_capability_access(self, capability: str, label: str) -> Iterator[Dict]:
        """Say who uses the camera or microphone now, and who did last."""
        uses = self._device_uses(capability)
        running = {p.exe.lower() for p in list_processes() if p.exe}
        booted = datetime.fromtimestamp(psutil.boot_time())
        device = label.lower()

        def name_of(use: DeviceUse) -> str:
            return use.app if use.path else use.app.split("_")[0] + " (Store app)"

        def when(use: DeviceUse) -> str:
            start = f"{use.start:%Y-%m-%d %H:%M}"
            if use.stop is None:
                return f"Last used: {start}, Windows noted no end"
            return f"Last used: {start}, for {_duration((use.stop - use.start).total_seconds())}"

        rest: List[DeviceUse] = []
        for use in uses:
            if use_is_live(use, running, booted):
                yield {**self._entry("WARNING", f"{name_of(use)} uses your {device} NOW",
                                     f"Since {use.start:%Y-%m-%d %H:%M}\n{use.path}".strip()), "icon": "🔴"}
            elif risky_path(use.path):
                yield self._entry("WARNING", f"{name_of(use)} used your {device} and lies in a temporary folder",
                                  f"{when(use)}\n{use.path}")
            else:
                rest.append(use)
        rest = newest_per_program(rest)
        for use in rest[:10]:
            yield {**self._entry("INFO", name_of(use), f"{when(use)}\n{use.path}".strip()), "icon": "📋"}
        if len(rest) > 10:
            yield {**self._entry("INFO", f"{len(rest) - 10} more programs used the {device} before that",
                                 ", ".join(name_of(use) for use in rest[10:60])
                                 + (" ..." if len(rest) > 60 else "")), "icon": "📋"}
        if not uses:
            yield self._entry("INFO", f"No program has used the {device}",
                              "Windows keeps a list of all programs that did. It is empty for this user.")

    def _filetime_to_datetime(self, ft) -> Optional[datetime]:
        """Convert Windows FILETIME (100ns intervals since 1601) to datetime."""
        if not ft or ft == 0:
            return None
        try:
            # FILETIME epoch is Jan 1, 1601
            EPOCH_DIFF = 116444736000000000  # 100ns intervals between 1601 and 1970
            timestamp = (ft - EPOCH_DIFF) / 10000000  # Convert to seconds
            return datetime.fromtimestamp(timestamp)
        except (ValueError, OSError, OverflowError):
            return None

    def _check_remote_access(self) -> Iterator[Dict]:
        """Check the remote control features of Windows."""
        control = r"SYSTEM\CurrentControlSet\Control"
        deny = dict(registry_values(winreg.HKEY_LOCAL_MACHINE, control + r"\Terminal Server")).get("fDenyTSConnections")
        if deny is None:
            yield self._not_checked("Remote Access", "Windows does not tell whether Remote Desktop is on.")
        elif deny == 0:
            yield self._entry("CRITICAL", "Remote Desktop is ON",
                              "Somebody who knows your password can control this PC over the network.\n"
                              "Turn it off if you don't use it: Settings → System → Remote Desktop.")
        else:
            yield self._entry("INFO", "Remote Desktop is off")
        if dict(registry_values(winreg.HKEY_LOCAL_MACHINE, control + r"\Remote Assistance")).get("fAllowToGetHelp"):
            yield self._entry("INFO", "Remote Assistance is allowed",
                              "This is the normal setting. Somebody can only connect after you invite them.")

    def _check_remote_tools(self) -> Iterator[Dict]:
        """Look for programs made to control a PC from outside, each one once."""
        tools = {"teamviewer": "TeamViewer", "anydesk": "AnyDesk", "rustdesk": "RustDesk",
                 "vnc": "VNC", "ammyy": "Ammyy Admin", "supremo": "Supremo", "logmein": "LogMeIn",
                 "splashtop": "Splashtop", "remotepc": "RemotePC"}
        running: Dict[str, Set[str]] = defaultdict(set)
        for proc in list_processes():
            for word, label in tools.items():
                if word in proc.name.lower():
                    running[label].add(proc.exe or proc.name)
        for label, paths in running.items():
            yield self._entry("WARNING", f"{label} is running",
                              "It lets somebody control this PC from outside. Fine if you use it, "
                              "remove it if you don't know it.\n" + "\n".join(sorted(paths)))
        for key, label in (("TeamViewer", "TeamViewer"), ("AnyDesk", "AnyDesk"),
                           (r"WOW6432Node\TeamViewer", "TeamViewer")):
            path = rf"SOFTWARE\{key}"
            if label not in running and (registry_subkeys(winreg.HKEY_LOCAL_MACHINE, path)
                                         or registry_values(winreg.HKEY_LOCAL_MACHINE, path)):
                running[label].add(path)  # both TeamViewer keys: say it once
                yield self._entry("WARNING", f"{label} is installed, but not running",
                                  "It lets somebody control this PC from outside. Remove it if you don't use it.")

    def _check_suspicious_accounts(self) -> Iterator[Dict]:
        """Look for administrator accounts nobody knows."""
        accounts, unread = local_accounts()
        known = {"christophoros", "chrpa", os.environ.get("USERNAME", "").lower()}
        strange = [a for a in accounts if a.active and a.is_admin and a.name.lower() not in known]
        for account in strange:
            if account.name.lower() == "administrator":
                yield self._entry("WARNING", "The built-in Administrator account is ON",
                                  "Attackers try this account first, because every PC has it.\n"
                                  "Turn it off if you don't use it: net user Administrator /active:no")
            else:
                yield self._entry("CRITICAL", f"Unknown administrator account: {account.name}",
                                  "It can change everything on this PC. An attacker creates one to come back later.\n"
                                  f"Last login: {account.fields.get('Last logon', 'unknown')}")
        if not strange:
            yield self._entry("INFO", "No unknown administrator account",
                              "Active administrators: " + ", ".join(a.name for a in accounts if a.active and a.is_admin))
        if unread:
            raise CannotCheck(f"Windows gave no details for: {', '.join(unread)}")

    def _check_auto_lock(self) -> Iterator[Dict]:
        """Check whether this PC locks itself when nobody uses it."""
        screen = dict(registry_values(winreg.HKEY_CURRENT_USER, r"Control Panel\Desktop"))
        policy = dict(registry_values(winreg.HKEY_LOCAL_MACHINE,
                                      r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"))
        minutes = lock_minutes(screen, policy)
        if minutes == 0:
            yield self._entry("WARNING", "This PC does not lock itself while it is awake",
                              "Everybody can use it when you walk away. Press Win+L, or set a screen saver "
                              "with \"On resume, display logon screen\".")
        elif minutes > 15:
            yield self._entry("WARNING", f"This PC locks itself only after {minutes} minutes",
                              "Five to fifteen minutes is safer.")
        else:
            yield self._entry("INFO", f"This PC locks itself after {minutes} minutes")

    def _check_log_cleared(self) -> Iterator[Dict]:
        """Check whether somebody emptied the security log to hide something."""
        if not self._admin:
            raise CannotCheck("Whether the security log was cleared: " + NEEDS_ADMIN)
        defs = [d for d in EVENTS_BY_LOG["Security"] if d.event_id == 1102]
        events, _full = self._query_log("Security", defs, "2000-01-01T00:00:00.000Z")
        if not events:
            yield self._entry("INFO", "The security log was not cleared", "As far back as the log reaches.")
            return
        last = events[0]
        recent = last.timestamp_raw >= utc_text(datetime.now() - timedelta(days=30))
        yield self._entry(
            "CRITICAL" if recent else "INFO",
            f"The security log was cleared on {last.timestamp[:16]}",
            f"By: {last.parsed_data.get('SubjectUserName', 'unknown')}\n"
            "Attackers do this to hide what they did. Cleaning tools do it too, "
            "for example \"Event Logs\" in System Cleaner."
            + ("" if recent else "\nThis was more than 30 days ago."))

    def _check_log_sizes(self) -> Iterator[Dict]:
        """Check whether the logs are too small to look back far."""
        unread = []
        for name in ("Security", "System", "Application"):
            _code, out, _errors = run_text(["wevtutil", "gl", name], timeout=10)
            size = re.search(r"maxSize:\s*(\d+)", out)
            if not size:
                unread.append(name)
            elif int(size.group(1)) <= 21 * 1024 * 1024:
                yield {**self._entry("WARNING", f"The {name} log is small ({int(size.group(1)) / 1048576:.0f} MB)",
                                     "Windows deletes the oldest events when it is full, so older traces are gone."),
                       "fixable": "log_size", "fix_target": name}
        if unread:
            raise CannotCheck(f"Size of the {', '.join(unread)} log: {NEEDS_ADMIN}")

    def _check_suspicious_tasks(self) -> Iterator[Dict]:
        """Check what the scheduled tasks start."""
        tasks = scheduled_tasks()
        clean = True
        for task in tasks:
            risky = risky_path(task.command)
            if not risky and not hides_powershell(task.command):
                continue
            clean = False
            gone = bool(risky) and not os.path.exists(risky)
            yield self._entry(
                "CRITICAL" if gone else "WARNING", f"Suspicious task: {task.name}",
                f"Command: {task.command[:200]}\n"
                + ("It starts a file in a folder every program can write to." if risky
                   else "It hides its PowerShell script in encoded form.")
                + ("\nThat file does not exist now. Any program can put its own file there, "
                   "and the task will start it." if gone else ""))
        if clean:
            yield self._entry("INFO", f"{len(tasks)} scheduled tasks, none suspicious")

    def export_events(self, events: List[ParsedEvent], path: str):
        """Export events to JSON."""
        data = {
            "exported_at": now_ts(),
            "total_events": len(events),
            "events": [
                {
                    "timestamp": e.timestamp,
                    "event_id": e.event_id,
                    "category": e.category,
                    "severity": e.severity,
                    "title": e.title,
                    "details": e.details,
                    "user": e.user,
                    "computer": e.computer,
                    "log_source": e.log_source,
                }
                for e in events
            ]
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)


# ─────────────────────────────────────────────
# App (UI)
# ─────────────────────────────────────────────

class App(ctk.CTkFrame if HAS_CTK else tk.Frame):
    """The monitor's window content.

    Args:
        parent: Where to build it.
        window: The window around *parent*, when this is a part of another app.
            That app then has the title and the administrator button.
    """

    def __init__(self, parent, window=None):
        super().__init__(parent, corner_radius=10)
        self.parent = window or parent
        self._is_part = window is not None
        if not self._is_part:
            parent.title(TOOL_NAME)
            parent.geometry("1300x750")
            parent.minsize(900, 550)

        self.running = True
        self.engine = ActivityMonitorEngine()

        # Queues
        self.work_q: queue.Queue = queue.Queue()
        self.result_q: queue.Queue = queue.Queue()

        # State
        self._hist_events: List[ParsedEvent] = []
        self._live_events: BoundedDeque = BoundedDeque(maxlen=5000)
        self._live_paused = False
        self._live_counter = 0
        self._poll_interval = 5000  # ms
        self._live_queued = False  # a live check is waiting or running
        self._active_categories: Set[str] = set(ALL_CATEGORIES)
        self._active_severities: Set[str] = {"CRITICAL", "WARNING", "INFO"}
        # Guards _active_categories / _active_severities against UI-toggle
        # writes racing with worker-thread or after()-callback reads.
        self._filter_lock = threading.RLock()
        self._search_text = ""
        self._hist_hours = 24
        # Table -> row id -> the event that row shows.
        self._tree_events: Dict[Any, Dict[str, ParsedEvent]] = {}

        # Build
        self._apply_tree_style()
        self._build_ui()

        # Worker
        t = threading.Thread(target=self._worker_loop, daemon=True)
        t.start()

        # Schedule
        self.after(100, self._process_queue)
        self.after(2000, self._start_live_poll)

    def _apply_tree_style(self):
        theme.apply_dark_treeview_style(self)

    # ── Build UI ──

    def _build_ui(self):
        self.pack(fill="both", expand=True)

        # Admin banner
        if not self.engine._admin:
            banner = ctk.CTkFrame(self, fg_color=theme.WARN_TINT, height=30)
            banner.pack(fill="x", padx=6, pady=(6, 0))
            if not self._is_part:
                ctk.CTkButton(banner, text="Run as administrator", width=150, height=24,
                              command=self._restart_as_admin).pack(side="right", padx=8, pady=4)
            self._admin_label = ctk.CTkLabel(banner,
                text="⚠ Logins, account changes and security settings are hidden, because Windows shows them only to an administrator.",
                font=("Segoe UI", 12), text_color=C_ORANGE)
            self._admin_label.pack(side="left", padx=10, pady=4)

        # Notebook
        self.nb = ctk.CTkTabview(self, command=self._open_tab)
        self.nb.pack(fill="both", expand=True, padx=6, pady=6)

        self.tab_spy = self.nb.add("Spy Check")
        self.tab_accounts = self.nb.add("User Accounts")
        self.tab_historical = self.nb.add("Historical Timeline")
        self.tab_live = self.nb.add("Live Monitor")
        self.tab_settings = self.nb.add("Settings")

        # A tab is built, and its data loaded, when it is opened for the first time.
        self._unbuilt_tabs: Dict[str, Callable[[], None]] = {
            "Spy Check": self._build_spy_check,
            "User Accounts": self._build_accounts,
            "Historical Timeline": self._build_historical,
            "Live Monitor": self._build_live,
            "Settings": self._build_settings,
        }
        self._open_tab()

    def _open_tab(self):
        """Build the open tab if this is its first time."""
        build = self._unbuilt_tabs.pop(self.nb.get(), None)
        if build:
            build()

    def _restart_as_admin(self):
        """Open this app again with full rights; this window then closes."""
        if restart_as_admin(__file__):
            self.force_stop()
        else:
            self._admin_label.configure(text="⚠ Not started as administrator. Logins and account changes stay hidden.")

    # ── Category filter builder (shared) ──

    def _build_category_filters(self, parent, on_change) -> Dict[str, ctk.CTkButton]:
        """Build category toggle buttons. Returns dict of category -> button."""
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.pack(fill="x", padx=6, pady=(4, 2))

        ctk.CTkLabel(frame, text="Filter:", font=("Segoe UI", 12),
                     text_color=C_GRAY).pack(side="left", padx=(0, 6))

        buttons = {}
        for cat in ALL_CATEGORIES:
            icon = CATEGORY_ICONS.get(cat, "")
            btn = ctk.CTkButton(frame, text=f"{icon} {cat}", width=90, height=26,
                fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER,
                font=("Segoe UI", 11),
                command=lambda c=cat: self._toggle_category(c, buttons, on_change))
            btn.pack(side="left", padx=2)
            buttons[cat] = btn

        # Severity filter
        ctk.CTkLabel(frame, text="  Severity:", font=("Segoe UI", 12),
                     text_color=C_GRAY).pack(side="left", padx=(10, 4))

        self._sev_buttons: Dict[str, ctk.CTkButton] = {}
        sev_configs = [
            ("CRITICAL", C_RED),
            ("WARNING", C_ORANGE),
            ("INFO", C_GRAY),
        ]
        for sev, active_color in sev_configs:
            btn = ctk.CTkButton(frame, text=sev, width=70, height=26,
                fg_color=active_color, hover_color=active_color,
                text_color=theme.INK, font=("Segoe UI", 11),
                command=lambda s=sev: self._toggle_severity(s, on_change))
            btn.pack(side="left", padx=2)
            self._sev_buttons[sev] = btn

        return buttons

    def _toggle_category(self, cat: str, buttons: Dict, on_change):
        icon = CATEGORY_ICONS.get(cat, "")
        with self._filter_lock:
            if cat in self._active_categories:
                self._active_categories.discard(cat)
                buttons[cat].configure(fg_color=theme.SURFACE, text=f"[OFF] {cat}",
                                        text_color=theme.TEXT_FAINT, border_width=1,
                                        border_color=theme.BORDER)
            else:
                self._active_categories.add(cat)
                buttons[cat].configure(fg_color=theme.ACCENT, text=f"{icon} {cat}",
                                        text_color=C_WHITE, border_width=0)
        on_change()

    def _toggle_severity(self, sev: str, on_change):
        colors = {"CRITICAL": C_RED, "WARNING": C_ORANGE, "INFO": C_GRAY}
        with self._filter_lock:
            if sev in self._active_severities:
                self._active_severities.discard(sev)
                self._sev_buttons[sev].configure(fg_color=theme.SURFACE, text=f"[OFF] {sev}",
                                                  text_color=theme.TEXT_FAINT, border_width=1,
                                                  border_color=theme.BORDER)
            else:
                self._active_severities.add(sev)
                self._sev_buttons[sev].configure(fg_color=colors[sev], text=sev,
                                                  text_color=theme.INK, border_width=0)
        on_change()

    def _snapshot_filters(self) -> Tuple[frozenset, frozenset]:
        """Return an atomic snapshot of the active category/severity filters.

        Callers iterate or membership-test against the returned frozensets so
        that concurrent toggle writes cannot mutate the sets mid-read.
        """
        with self._filter_lock:
            return frozenset(self._active_categories), frozenset(self._active_severities)

    # ── Historical Timeline Tab ──

    # ── User Accounts Tab ──

    # ── Spy Check Tab ──

    def _build_spy_check(self):
        f = self.tab_spy
        scroll = ctk.CTkScrollableFrame(f)
        scroll.pack(fill="both", expand=True, padx=6, pady=6)

        # Header
        top = ctk.CTkFrame(scroll, fg_color="transparent")
        top.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(top, text="🔍 Spy & Intrusion Check",
                     font=("Segoe UI", 16, "bold")).pack(side="left")
        ctk.CTkButton(top, text="Run Scan", width=100, height=30,
                      fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER,
                      command=self._run_spy_check).pack(side="right")
        self._spy_status = ctk.CTkLabel(top, text="", font=("Segoe UI", 12),
                                         text_color=C_GRAY)
        self._spy_status.pack(side="right", padx=10)

        # Results container
        self._spy_results_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._spy_results_frame.pack(fill="x")

        # Initial message
        ctk.CTkLabel(self._spy_results_frame,
            text="Checking:\n\n"
                 "  • Camera & Microphone access history (which apps, when)\n"
                 "  • Remote access tools (TeamViewer, AnyDesk, RDP)\n"
                 "  • Suspicious user accounts\n"
                 "  • Screen lock settings\n"
                 "  • Event log tampering\n"
                 "  • Suspicious scheduled tasks",
            font=("Segoe UI", 12), text_color=C_GRAY,
            justify="left").pack(pady=30, padx=20, anchor="w")

        self.after(300, self._run_spy_check)

    def _run_spy_check(self):
        self._spy_status.configure(text="Scanning...")
        self.work_q.put_nowait(("spy_check",))

    def _populate_spy_results(self, findings: List[Dict]):
        """Build spy check result cards grouped by category."""
        for w in self._spy_results_frame.winfo_children():
            w.destroy()

        if not findings:
            ctk.CTkLabel(self._spy_results_frame, text="No findings",
                         font=("Segoe UI", 12)).pack(pady=20)
            return

        # Keep the panel off screen while it fills: one layout pass, not hundreds.
        self._spy_results_frame.pack_forget()

        # Count severities
        crits = sum(1 for f in findings if f["severity"] == "CRITICAL")
        warns = sum(1 for f in findings if f["severity"] == "WARNING")
        skipped = sum(1 for f in findings if f["severity"] == NOT_CHECKED)

        # Overall status banner
        banner_text, kind = spy_summary(findings)
        banner_color, text_color = {
            "CRITICAL": (theme.BAD_TINT, C_RED), "WARNING": (theme.WARN_TINT, C_ORANGE),
            NOT_CHECKED: (theme.SURFACE, theme.TEXT), "INFO": (theme.GOOD_TINT, C_GREEN),
        }[kind]

        banner = ctk.CTkFrame(self._spy_results_frame, fg_color=banner_color,
                               corner_radius=8)
        banner.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(banner, text=banner_text, font=("Segoe UI", 13, "bold"),
                     text_color=text_color).pack(padx=12, pady=8)

        # Group by category
        categories = {}
        for f in findings:
            cat = f["category"]
            categories.setdefault(cat, []).append(f)

        # The worst first: a serious finding must not hide at the bottom.
        rank = {"CRITICAL": 0, "WARNING": 1, NOT_CHECKED: 2}
        by_severity = sorted(categories.items(), key=lambda item: min(
            rank.get(f["severity"], 3) for f in item[1]))
        for cat, cat_findings in by_severity:
            # Category header
            cat_frame = ctk.CTkFrame(self._spy_results_frame, fg_color=CARD_BG,
                                      corner_radius=8)
            cat_frame.pack(fill="x", pady=3)

            # Determine category status
            cat_crits = sum(1 for f in cat_findings if f["severity"] == "CRITICAL")
            cat_warns = sum(1 for f in cat_findings if f["severity"] == "WARNING")
            if cat_crits:
                status_icon = "🔴"
            elif cat_warns:
                status_icon = "🟡"
            elif any(f["severity"] == NOT_CHECKED for f in cat_findings):
                status_icon = "⚪"
            else:
                status_icon = "🟢"

            hdr = ctk.CTkFrame(cat_frame, fg_color="transparent")
            hdr.pack(fill="x", padx=10, pady=(6, 2))
            ctk.CTkLabel(hdr, text=f"{status_icon} {cat}",
                         font=("Segoe UI", 12, "bold")).pack(side="left")

            # Findings in this category
            rows = tk.Frame(cat_frame, bg=CARD_BG)
            rows.pack(fill="x", padx=10, pady=2)
            rows.columnconfigure(1, weight=1)
            for i, finding in enumerate(cat_findings):
                sev_color = SEV_COLORS.get(finding["severity"], C_WHITE)
                icon = finding.get("icon", "•")

                fast_label(rows, icon, 12).grid(row=2 * i, column=0, padx=(4, 8), pady=(6, 0))
                fast_label(rows, finding["title"], 12, color=sev_color, bold=True
                           ).grid(row=2 * i, column=1, sticky="w", pady=(6, 0))

                if finding.get("detail"):
                    fast_label(rows, finding["detail"], 11, color=theme.TEXT_MUTED, wraplength=700
                               ).grid(row=2 * i + 1, column=1, sticky="w", padx=(10, 0))

            # Pad bottom
            ctk.CTkLabel(cat_frame, text="", font=("Segoe UI", 2)).pack()

        # Add "Fix Log Sizes" button if any fixable log findings
        fixable_logs = [f for f in findings if f.get("fixable") == "log_size"]
        if fixable_logs:
            fix_frame = ctk.CTkFrame(self._spy_results_frame, fg_color=theme.INFO_TINT,
                                      corner_radius=8)
            fix_frame.pack(fill="x", pady=6)
            ctk.CTkLabel(fix_frame, text="🔧 Quick Fix Available",
                         font=("Segoe UI", 12, "bold"),
                         text_color=C_CYAN).pack(anchor="w", padx=10, pady=(6, 2))
            log_names = [f["fix_target"] for f in fixable_logs]
            ctk.CTkLabel(fix_frame,
                text=f"Make the {', '.join(log_names)} log 200 MB large.\n"
                     "Windows deletes the oldest events when a log is full, so a larger one reaches further back.",
                font=("Segoe UI", 11), text_color=C_GRAY,
                justify="left").pack(anchor="w", padx=10, pady=(0, 4))
            ctk.CTkButton(fix_frame, text="Fix Log Sizes (requires admin)", width=220,
                          height=30, fg_color=theme.CONTROL, hover_color=theme.CONTROL_HOVER,
                          command=lambda logs=log_names: self._fix_log_sizes(logs)
                          ).pack(padx=10, pady=(0, 8))

        self._spy_results_frame.pack(fill="x")
        self._spy_status.configure(
            text=f"Done: {crits} critical, {warns} warnings" + (f", {skipped} not checked" if skipped else ""))

    # ── User Accounts Tab ──

    def _build_accounts(self):
        f = self.tab_accounts
        scroll = ctk.CTkScrollableFrame(f)
        scroll.pack(fill="both", expand=True, padx=6, pady=6)

        # Header
        top = ctk.CTkFrame(scroll, fg_color="transparent")
        top.pack(fill="x", pady=(0, 4))
        ctk.CTkLabel(top, text="👤 Local User Accounts",
                     font=("Segoe UI", 14, "bold")).pack(side="left")
        ctk.CTkButton(top, text="Refresh", width=70, height=26,
                      command=self._load_accounts).pack(side="right")
        ctk.CTkButton(top, text="Scan Account History", width=150, height=26,
                      fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER,
                      command=self._scan_account_history).pack(side="right", padx=4)

        self._accounts_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._accounts_frame.pack(fill="x")

        # Account history section (populated on scan)
        self._acct_hist_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._acct_hist_frame.pack(fill="x", pady=(8, 0))

        self._load_accounts()

    def _load_accounts(self):
        self.work_q.put_nowait(("accounts",))

    def _scan_account_history(self):
        """Scan all account events from Security log (all time, needs admin)."""
        if not self.engine._admin:
            messagebox.showinfo("Administrator needed",
                "Windows shows the history of accounts only to an administrator.\n\n"
                "Use the \"Run as administrator\" button at the top.", parent=self)
            return
        self.work_q.put_nowait(("account_history",))

    def _populate_accounts(self, accounts: List[Dict]):
        """Build account cards."""
        for w in self._accounts_frame.winfo_children():
            w.destroy()
        self._accounts_frame.pack_forget()  # one layout pass when it comes back
        if not accounts:
            ctk.CTkLabel(self._accounts_frame, text="The accounts could not be read. Press Refresh to try again.",
                         font=("Segoe UI", 12), text_color=C_ORANGE).pack(pady=20)

        for acc in accounts:
            # Determine if this is a notable account
            is_system = acc.get("sid_note", "").startswith("Built-in") or \
                        acc.get("sid_note", "").endswith("(system)") or \
                        acc.get("sid_note", "").endswith("(Defender)")
            is_enabled = acc.get("enabled", False)

            if is_system and not is_enabled:
                border_color = theme.BORDER
                dim = True
            elif is_enabled:
                border_color = C_GREEN
                dim = False
            else:
                border_color = C_ORANGE
                dim = False

            card = ctk.CTkFrame(self._accounts_frame, fg_color=CARD_BG,
                                corner_radius=8, border_width=2,
                                border_color=border_color)
            card.pack(fill="x", pady=3)

            # Header row
            hdr = ctk.CTkFrame(card, fg_color="transparent")
            hdr.pack(fill="x", padx=10, pady=(6, 2))

            name_text = acc.get("name", "?")
            full_name = acc.get("full_name", "")
            if full_name and full_name != name_text:
                name_text += f"  ({full_name})"
            text_color = theme.TEXT_FAINT if dim else C_WHITE
            ctk.CTkLabel(hdr, text=name_text, font=("Segoe UI", 12, "bold"),
                         text_color=text_color).pack(side="left")

            status_text = "ACTIVE" if is_enabled else "DISABLED"
            status_color = C_GREEN if is_enabled else theme.TEXT_FAINT
            ctk.CTkLabel(hdr, text=status_text, font=("Segoe UI", 12, "bold"),
                         text_color=status_color).pack(side="right")

            # Details grid
            details = ctk.CTkFrame(card, fg_color="transparent")
            details.pack(fill="x", padx=10, pady=(0, 6))

            fields = []
            fields.append(("SID", acc.get("sid", "")))
            if acc.get("sid_note"):
                fields.append(("SID Note", acc["sid_note"]))
            fields.append(("Last Logon", acc.get("last_logon_str", acc.get("last_logon", "")) or "Never"))
            fields.append(("Password Set", acc.get("password_last_set_str", acc.get("password_set", "")) or "Never"))
            groups = acc.get("groups", [])
            if groups:
                fields.append(("Groups", ", ".join(groups)))
            if acc.get("description"):
                fields.append(("Description", acc["description"]))
            if acc.get("expires"):
                fields.append(("Expires", acc["expires"]))

            for i, (label, value) in enumerate(fields):
                row_idx = i // 2
                col_idx = (i % 2) * 2
                lbl_color = theme.TEXT_FAINT if dim else C_GRAY
                val_color = theme.TEXT_FAINT if dim else C_WHITE
                fast_label(details, f"{label}:", 11, color=lbl_color, bg=CARD_BG, bold=True
                           ).grid(row=row_idx, column=col_idx, padx=(0, 10), pady=4, sticky="w")
                fast_label(details, str(value)[:120], 11, color=val_color, bg=CARD_BG
                           ).grid(row=row_idx, column=col_idx + 1, padx=(0, 20), pady=4, sticky="w")

            for c in range(4):
                details.columnconfigure(c, weight=1 if c % 2 else 0, minsize=0 if c % 2 else 90)

        self._accounts_frame.pack(fill="x", before=self._acct_hist_frame)

    def _populate_account_history(self, answer: Tuple[List[ParsedEvent], bool]):
        """Show account-related events from Security log."""
        events, full = answer
        for w in self._acct_hist_frame.winfo_children():
            w.destroy()

        if not events:
            ctk.CTkLabel(self._acct_hist_frame,
                text="The security log holds no account changes.",
                font=("Segoe UI", 12), text_color=C_GRAY).pack(pady=10)
            return

        header = ctk.CTkFrame(self._acct_hist_frame, fg_color="transparent")
        header.pack(fill="x", pady=(4, 2))
        ctk.CTkLabel(header, text=f"🔍 Account history: {len(events)} events"
                          + (" (only the newest)" if full else "") + ", as far back as the log reaches",
                     font=("Segoe UI", 12, "bold")).pack(side="left")

        # Treeview for account history
        tree_frame = ctk.CTkFrame(self._acct_hist_frame)
        tree_frame.pack(fill="x", pady=4)

        cols = ("time", "severity", "event", "details")
        self._acct_hist_tree = ttk.Treeview(tree_frame, columns=cols,
                                             show="headings", height=12)
        self._acct_hist_tree.heading("time", text="Time")
        self._acct_hist_tree.heading("severity", text="Severity")
        self._acct_hist_tree.heading("event", text="Event")
        self._acct_hist_tree.heading("details", text="Details")
        self._acct_hist_tree.column("time", width=140, stretch=False)
        self._acct_hist_tree.column("severity", width=70, stretch=False)
        self._acct_hist_tree.column("event", width=200, stretch=False)
        self._acct_hist_tree.column("details", width=500, stretch=True)
        self._acct_hist_tree.tag_configure("CRITICAL", foreground=C_RED)
        self._acct_hist_tree.tag_configure("WARNING", foreground=C_ORANGE)
        self._acct_hist_tree.tag_configure("INFO", foreground=theme.TEXT)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical",
                             command=self._acct_hist_tree.yview)
        self._acct_hist_tree.configure(yscrollcommand=vsb.set)
        self._acct_hist_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self._tree_events[self._acct_hist_tree] = {
            self._acct_hist_tree.insert("", "end", values=(
                e.timestamp, e.severity, e.title, e.details[:200]), tags=(e.severity,)): e
            for e in events}
        self._acct_hist_tree.bind("<Double-1>", lambda ev: self._show_event_detail(self._acct_hist_tree))

    # ── Historical Timeline Tab ──

    def _build_historical(self):
        f = self.tab_historical

        # Top bar: time range + search + export
        top = ctk.CTkFrame(f, fg_color="transparent")
        top.pack(fill="x", padx=6, pady=(4, 0))

        ctk.CTkLabel(top, text="Range:", font=("Segoe UI", 12),
                     text_color=C_GRAY).pack(side="left")
        self._range_buttons: Dict[int, ctk.CTkButton] = {}
        for hours, label in [(24, "1d"), (168, "7d"), (720, "30d"), (8760, "1 year")]:
            btn = ctk.CTkButton(top, text=label, width=45, height=26,
                fg_color=theme.ACCENT if hours == 24 else theme.CONTROL,
                hover_color=theme.ACCENT_HOVER, font=("Segoe UI", 11),
                command=lambda h=hours: self._set_range(h))
            btn.pack(side="left", padx=2)
            self._range_buttons[hours] = btn

        self._hist_search = ctk.CTkEntry(top, placeholder_text="Search events...", width=220)
        self._hist_search.pack(side="left", padx=(12, 4))
        self._hist_search.bind("<KeyRelease>", lambda e: self._filter_historical())

        self._hist_count = ctk.CTkLabel(top, text="0 events", font=("Segoe UI", 12),
                                         text_color=C_GRAY)
        self._hist_count.pack(side="left", padx=10)

        self._hist_progress = ctk.CTkLabel(top, text="", font=("Segoe UI", 11),
                                            text_color=C_CYAN)
        self._hist_progress.pack(side="left", padx=4)

        ctk.CTkButton(top, text="Refresh", width=70, height=26,
                      command=self._load_historical).pack(side="right", padx=4)
        ctk.CTkButton(top, text="Export", width=60, height=26,
                      fg_color=theme.CONTROL, hover_color=theme.CONTROL_HOVER,
                      command=self._export_historical).pack(side="right", padx=2)

        # Category filters
        self._hist_cat_buttons = self._build_category_filters(f, self._filter_historical)

        # Treeview
        tree_frame = ctk.CTkFrame(f)
        tree_frame.pack(fill="both", expand=True, padx=6, pady=4)

        cols = ("time", "category", "severity", "event_id", "title", "details")
        headers = ("Time", "Category", "Severity", "ID", "Event", "Details")
        widths = (140, 80, 70, 45, 200, 450)

        self.hist_tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                       selectmode="browse")
        for col, hdr, w in zip(cols, headers, widths):
            self.hist_tree.heading(col, text=hdr)
            self.hist_tree.column(col, width=w, stretch=(col == "details"),
                                  minwidth=35)

        self.hist_tree.tag_configure("CRITICAL", foreground=C_RED)
        self.hist_tree.tag_configure("WARNING", foreground=C_ORANGE)
        self.hist_tree.tag_configure("INFO", foreground=theme.TEXT)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.hist_tree.yview)
        self.hist_tree.configure(yscrollcommand=vsb.set)
        self.hist_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.hist_tree.bind("<Double-1>", lambda _e: self._show_event_detail(self.hist_tree))

        # What could not be read; empty most of the time
        self._hist_problems = ctk.CTkLabel(f, text="", font=("Segoe UI", 11), text_color=C_ORANGE,
                                           anchor="w", justify="left", wraplength=1150)
        self._hist_problems.pack(fill="x", padx=10)
        self._load_historical()

    def _set_range(self, hours: int):
        self._hist_hours = hours
        for h, btn in self._range_buttons.items():
            btn.configure(fg_color=theme.ACCENT if h == hours else theme.CONTROL)
        self._load_historical()

    def _load_historical(self):
        self._hist_progress.configure(text="Loading...")
        # All categories, so that switching one on later has something to show.
        self.work_q.put_nowait(("historical", self._hist_hours))

    def _filter_historical(self):
        """Apply category, severity, and text filters to historical events."""
        self._search_text = self._hist_search.get().lower() if hasattr(self, '_hist_search') else ""
        cats, sevs = self._snapshot_filters()
        self._populate_tree(self.hist_tree, self._hist_events,
                           cats, sevs, self._search_text)

    def _populate_tree(self, tree: ttk.Treeview, events: List[ParsedEvent],
                       categories: Set[str], severities: Set[str],
                       search: str = ""):
        """Populate a treeview with filtered events."""
        tree.delete(*tree.get_children())
        shown = self._tree_events[tree] = {}
        count = 0
        for e in events:
            if e.category not in categories:
                continue
            if e.severity not in severities:
                continue
            if search:
                searchable = f"{e.title} {e.details} {e.user} {e.category}".lower()
                if search not in searchable:
                    continue

            shown[tree.insert("", "end", values=(
                e.timestamp, e.category, e.severity,
                e.event_id, e.title, e.details[:200]
            ), tags=(e.severity,))] = e
            count += 1
            if count >= 5000:
                break

        if tree is getattr(self, "hist_tree", None):
            self._hist_count.configure(text=f"{count} events")

    def _export_historical(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile=f"activity_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        if not path:
            return
        try:
            # Export filtered events
            cats, sevs = self._snapshot_filters()
            filtered = [e for e in self._hist_events
                       if e.category in cats
                       and e.severity in sevs]
            self.engine.export_events(filtered, path)
            messagebox.showinfo("Export", f"Exported {len(filtered)} events to:\n{path}")
        except (OSError, TypeError) as e:
            messagebox.showerror("Export Error", str(e))

    def _show_event_detail(self, tree: ttk.Treeview):
        sel = tree.selection()
        match = self._tree_events.get(tree, {}).get(sel[0]) if sel else None
        if match is None:
            return

        # Detail popup
        popup = ctk.CTkToplevel(self)
        popup.title("Event Detail")
        popup.geometry("700x550")
        theme.attach_popup(popup, self.parent)

        scroll = ctk.CTkScrollableFrame(popup)
        scroll.pack(fill="both", expand=True, padx=10, pady=10)

        # Header with severity badge
        hdr = ctk.CTkFrame(scroll, fg_color=CARD_BG, corner_radius=8)
        hdr.pack(fill="x", pady=(0, 8))
        title_row = ctk.CTkFrame(hdr, fg_color="transparent")
        title_row.pack(fill="x", padx=10, pady=6)
        icon = CATEGORY_ICONS.get(match.category, "")
        ctk.CTkLabel(title_row, text=f"{icon} {match.title}",
                     font=("Segoe UI", 14, "bold")).pack(side="left")
        sev_color = SEV_COLORS.get(match.severity, C_WHITE)
        ctk.CTkLabel(title_row, text=match.severity,
                     font=("Segoe UI", 12, "bold"),
                     text_color=sev_color).pack(side="right")

        # Summary line
        if match.details:
            summary = ctk.CTkFrame(scroll, fg_color=theme.GOOD_TINT if match.severity == "INFO"
                                   else theme.BAD_TINT, corner_radius=8)
            summary.pack(fill="x", pady=(0, 8))
            ctk.CTkLabel(summary, text=match.details,
                         font=("Segoe UI", 12), wraplength=600,
                         justify="left").pack(padx=10, pady=8)

        # Core info
        info = ctk.CTkFrame(scroll, fg_color=CARD_BG, corner_radius=8)
        info.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(info, text="Event Info", font=("Segoe UI", 12, "bold"),
                     text_color=C_CYAN).pack(anchor="w", padx=10, pady=(6, 2))
        core_fields = [
            ("Time", match.timestamp),
            ("Event ID", str(match.event_id)),
            ("Category", match.category),
            ("Log Source", match.log_source),
            ("Computer", match.computer),
        ]
        for label, value in core_fields:
            if not value:
                continue
            row = ctk.CTkFrame(info, fg_color="transparent")
            row.pack(fill="x", padx=10, pady=1)
            ctk.CTkLabel(row, text=f"{label}:", font=("Segoe UI", 12, "bold"),
                         text_color=C_GRAY, width=100, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text=value, font=("Segoe UI", 12),
                         wraplength=500, justify="left").pack(side="left")
        # Pad bottom
        ctk.CTkLabel(info, text="", font=("Segoe UI", 2)).pack()

        # Parsed data fields — the meaningful extracted data
        if match.parsed_data:
            data_frame = ctk.CTkFrame(scroll, fg_color=CARD_BG, corner_radius=8)
            data_frame.pack(fill="x", pady=(0, 8))
            ctk.CTkLabel(data_frame, text="Event Data (Parsed)",
                         font=("Segoe UI", 12, "bold"),
                         text_color=C_CYAN).pack(anchor="w", padx=10, pady=(6, 2))

            # Friendly labels for common field names
            friendly_names = {
                "SubjectUserName": "Acting User",
                "SubjectDomainName": "Acting Domain",
                "SubjectUserSid": "Acting User SID",
                "TargetUserName": "Target Account",
                "TargetDomainName": "Target Domain",
                "TargetUserSid": "Target SID",
                "LogonType": "Logon Type",
                "IpAddress": "Source IP",
                "IpPort": "Source Port",
                "WorkstationName": "Workstation",
                "DeviceDescription": "Device Name",
                "DeviceId": "Device ID",
                "ClassName": "Device Class",
                "ClassId": "Class ID",
                "VendorIds": "Vendor",
                "CompatibleIds": "Compatible IDs",
                "ServiceName": "Service Name",
                "ImagePath": "Executable Path",
                "ServiceType": "Service Type",
                "StartType": "Start Type",
                "AccountName": "Account Name",
                "RuleName": "Firewall Rule",
                "updateTitle": "Update Name",
                "MemberName": "Group Member",
                "MemberSid": "Member SID",
                "OldTargetUserName": "Old Username",
                "NewTargetUserName": "New Username",
                "FailureReason": "Failure Reason",
                "Status": "Status Code",
                "SubStatus": "Sub-Status",
                "DriverName": "Driver Name",
                "DriverProvider": "Driver Provider",
                "LocationInformation": "Location",
            }

            # Skip noisy/technical fields
            skip_fields = {"SubjectLogonId", "Keywords", "PrivilegeList",
                           "RestrictedAdminMode", "VirtualAccount",
                           "TransmittedServices", "LmPackageName",
                           "KeyLength", "ProcessId", "ProcessName",
                           "ElevatedToken", "TargetLinkedLogonId",
                           "TargetOutboundUserName", "TargetOutboundDomainName",
                           "TargetLogonId", "LogonGuid", "LogonProcessName",
                           "AuthenticationPackageName", "ImpersonationLevel"}

            for key, value in match.parsed_data.items():
                if key in skip_fields:
                    continue
                if not value or value == "-":
                    continue
                # Truncate long values
                display_val = value[:300]
                friendly = friendly_names.get(key, key)

                row = ctk.CTkFrame(data_frame, fg_color="transparent")
                row.pack(fill="x", padx=10, pady=1)
                ctk.CTkLabel(row, text=f"{friendly}:", font=("Segoe UI", 12, "bold"),
                             text_color=C_GRAY, width=130, anchor="w").pack(side="left")
                ctk.CTkLabel(row, text=display_val, font=("Segoe UI", 12),
                             wraplength=450, justify="left").pack(side="left", fill="x")

            ctk.CTkLabel(data_frame, text="", font=("Segoe UI", 2)).pack()

        # Raw XML — collapsed by default
        if match.raw_xml:
            xml_frame = ctk.CTkFrame(scroll, fg_color=CARD_BG, corner_radius=8)
            xml_frame.pack(fill="x", pady=(0, 8))

            xml_header = ctk.CTkFrame(xml_frame, fg_color="transparent")
            xml_header.pack(fill="x", padx=10, pady=(6, 2))
            ctk.CTkLabel(xml_header, text="Raw XML",
                         font=("Segoe UI", 12, "bold"),
                         text_color=theme.TEXT_FAINT).pack(side="left")

            xml_container = ctk.CTkFrame(xml_frame, fg_color="transparent")
            xml_visible = [False]

            def toggle_xml():
                if xml_visible[0]:
                    xml_container.pack_forget()
                    show_btn.configure(text="Show XML")
                    xml_visible[0] = False
                else:
                    xml_container.pack(fill="x", padx=10, pady=(0, 8))
                    xml_visible[0] = True
                    show_btn.configure(text="Hide XML")
                    # Lazy-load XML content
                    if not xml_container.winfo_children():
                        xml_text = ctk.CTkTextbox(xml_container, height=150,
                                                   font=("Consolas", 11), fg_color=theme.INSET)
                        xml_text.pack(fill="x")
                        try:
                            from xml.dom.minidom import parseString
                            pretty = parseString(match.raw_xml).toprettyxml(indent="  ")
                            lines = pretty.split("\n")
                            if lines and lines[0].startswith("<?xml"):
                                lines = lines[1:]
                            xml_text.insert("1.0", "\n".join(lines))
                        except Exception:  # noqa: BLE001 - boundary: xml prettifier fallback
                            xml_text.insert("1.0", match.raw_xml)
                        xml_text.configure(state="disabled")

            show_btn = ctk.CTkButton(xml_header, text="Show XML", width=80, height=24,
                                      fg_color=theme.CONTROL, hover_color=theme.CONTROL_HOVER,
                                      font=("Segoe UI", 11), command=toggle_xml)
            show_btn.pack(side="right")

        # Close button
        ctk.CTkButton(scroll, text="Close", width=100,
                      command=popup.destroy).pack(pady=8)

    # ── Live Monitor Tab ──

    def _build_live(self):
        f = self.tab_live

        # Top bar
        top = ctk.CTkFrame(f, fg_color="transparent")
        top.pack(fill="x", padx=6, pady=(4, 0))

        self._live_status = ctk.CTkLabel(top, text="● MONITORING",
            font=("Segoe UI", 12, "bold"), text_color=C_GREEN)
        self._live_status.pack(side="left")

        self._live_count_lbl = ctk.CTkLabel(top, text="0 events captured",
            font=("Segoe UI", 12), text_color=C_GRAY)
        self._live_count_lbl.pack(side="left", padx=15)

        self._pause_btn = ctk.CTkButton(top, text="Pause", width=70, height=26,
            fg_color=theme.CONTROL, hover_color=theme.CONTROL_HOVER,
            command=self._toggle_live_pause)
        self._pause_btn.pack(side="right", padx=4)

        ctk.CTkButton(top, text="Clear", width=60, height=26,
            fg_color=theme.CONTROL, hover_color=theme.CONTROL_HOVER,
            command=self._clear_live).pack(side="right", padx=2)

        ctk.CTkButton(top, text="Export", width=60, height=26,
            fg_color=theme.CONTROL, hover_color=theme.CONTROL_HOVER,
            command=self._export_live).pack(side="right", padx=2)

        self._live_search = ctk.CTkEntry(top, placeholder_text="Filter...", width=180)
        self._live_search.pack(side="right", padx=(0, 8))
        self._live_search.bind("<KeyRelease>", lambda e: self._filter_live())

        # Category filters (reuse builder)
        self._live_cat_buttons = self._build_category_filters(f, self._filter_live)

        # Treeview
        tree_frame = ctk.CTkFrame(f)
        tree_frame.pack(fill="both", expand=True, padx=6, pady=4)

        cols = ("time", "category", "severity", "event_id", "title", "details")
        headers = ("Time", "Category", "Severity", "ID", "Event", "Details")
        widths = (140, 80, 70, 45, 200, 450)

        self.live_tree = ttk.Treeview(tree_frame, columns=cols, show="headings",
                                       selectmode="browse")
        for col, hdr, w in zip(cols, headers, widths):
            self.live_tree.heading(col, text=hdr)
            self.live_tree.column(col, width=w, stretch=(col == "details"),
                                  minwidth=35)

        self.live_tree.tag_configure("CRITICAL", foreground=C_RED)
        self.live_tree.tag_configure("WARNING", foreground=C_ORANGE)
        self.live_tree.tag_configure("INFO", foreground=theme.TEXT)

        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.live_tree.yview)
        self.live_tree.configure(yscrollcommand=vsb.set)
        self.live_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        self.live_tree.bind("<Double-1>", lambda _e: self._show_event_detail(self.live_tree))
        self._live_count_lbl.configure(text=f"{self._live_counter} events captured")
        self._filter_live()  # what came in before this tab was opened

    def _toggle_live_pause(self):
        self._live_paused = not self._live_paused
        if self._live_paused:
            self._pause_btn.configure(text="Resume", fg_color=theme.ACCENT)
            self._live_status.configure(text="⏸ PAUSED", text_color=C_YELLOW)
        else:
            self._pause_btn.configure(text="Pause", fg_color=theme.CONTROL)
            self._live_status.configure(text="● MONITORING", text_color=C_GREEN)

    def _clear_live(self):
        self._live_events.clear()
        self._live_counter = 0
        self.live_tree.delete(*self.live_tree.get_children())
        self._live_count_lbl.configure(text="0 events captured")

    def _filter_live(self):
        search = self._live_search.get().lower() if hasattr(self, '_live_search') else ""
        # Reverse so _populate_tree shows newest events at the top.
        snap = tuple(reversed(self._live_events.snapshot()))
        cats, sevs = self._snapshot_filters()
        self._populate_tree(self.live_tree, snap, cats, sevs, search)

    def _export_live(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile=f"live_activity_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        if not path:
            return
        try:
            snap = self._live_events.snapshot()
            self.engine.export_events(snap, path)
            messagebox.showinfo("Export", f"Exported {len(snap)} events to:\n{path}")
        except (OSError, TypeError) as e:
            messagebox.showerror("Export Error", str(e))

    def _start_live_poll(self):
        if not self.running:
            return
        if not self._live_paused and not self._live_queued:
            self._live_queued = True
            self.work_q.put_nowait(("live",))
        self.after(self._poll_interval, self._start_live_poll)

    # ── Settings Tab ──

    def _build_settings(self):
        f = self.tab_settings
        scroll = ctk.CTkScrollableFrame(f)
        scroll.pack(fill="both", expand=True, padx=6, pady=6)

        # Poll interval
        poll_card = ctk.CTkFrame(scroll, fg_color=CARD_BG, corner_radius=8)
        poll_card.pack(fill="x", pady=4)
        ctk.CTkLabel(poll_card, text="Live Monitor Settings",
                     font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=10, pady=(6, 4))

        row = ctk.CTkFrame(poll_card, fg_color="transparent")
        row.pack(fill="x", padx=10, pady=(0, 8))
        ctk.CTkLabel(row, text="Poll interval:", font=("Segoe UI", 12)).pack(side="left")
        self._poll_lbl = ctk.CTkLabel(row, text="5s", font=("Segoe UI", 12, "bold"),
                                       text_color=C_CYAN)
        self._poll_lbl.pack(side="right", padx=10)
        poll_slider = ctk.CTkSlider(row, from_=3, to=15, number_of_steps=12,
            command=lambda v: (
                self._poll_lbl.configure(text=f"{int(v)}s"),
                setattr(self, '_poll_interval', int(v) * 1000)))
        poll_slider.set(5)
        poll_slider.pack(side="right", padx=10, fill="x", expand=True)

        # Admin status
        admin_card = ctk.CTkFrame(scroll, fg_color=CARD_BG, corner_radius=8)
        admin_card.pack(fill="x", pady=4)
        ctk.CTkLabel(admin_card, text="Admin Status",
                     font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=10, pady=(6, 4))
        status = "✓ Running as Administrator" if self.engine._admin else "⚠ Not Administrator"
        color = C_GREEN if self.engine._admin else C_ORANGE
        ctk.CTkLabel(admin_card, text=status, font=("Segoe UI", 12),
                     text_color=color).pack(anchor="w", padx=10, pady=(0, 4))
        if not self.engine._admin:
            ctk.CTkLabel(admin_card,
                text="Logins, account changes and security settings need administrator rights.\n"
                     "Devices, system and software work without them.",
                font=("Segoe UI", 11), text_color=C_GRAY,
                justify="left").pack(anchor="w", padx=10, pady=(0, 8))

        # Event reference
        ref_card = ctk.CTkFrame(scroll, fg_color=CARD_BG, corner_radius=8)
        ref_card.pack(fill="x", pady=4)
        ctk.CTkLabel(ref_card, text="Monitored Events",
                     font=("Segoe UI", 12, "bold")).pack(anchor="w", padx=10, pady=(6, 4))

        for cat in ALL_CATEGORIES:
            icon = CATEGORY_ICONS.get(cat, "")
            cat_events = [e for e in EVENT_DEFS if e.category == cat]
            events_str = ", ".join(f"{e.event_id} ({e.title})" for e in cat_events)
            row = ctk.CTkFrame(ref_card, fg_color="transparent")
            row.pack(fill="x", padx=10, pady=1)
            ctk.CTkLabel(row, text=f"{icon} {cat}:", font=("Segoe UI", 11, "bold"),
                         text_color=C_CYAN, width=90, anchor="w").pack(side="left", anchor="n")
            ctk.CTkLabel(row, text=events_str, font=("Segoe UI", 11),
                         text_color=C_GRAY, wraplength=800, anchor="w",
                         justify="left").pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(ref_card, text="", font=("Segoe UI", 1)).pack(pady=2)

    # ── Worker ──

    def _worker_loop(self):
        while self.running:
            try:
                job = self.work_q.get(timeout=0.3)
            except queue.Empty:
                continue
            try:
                if job[0] == "historical":
                    def progress_cb(msg):
                        self.result_q.put(("hist_progress", msg))
                    self.result_q.put(("historical", self.engine.query_events(job[1], callback=progress_cb)))
                elif job[0] == "live":
                    try:
                        events = self.engine.query_new_events()
                    finally:
                        self._live_queued = False
                    if events:
                        self.result_q.put(("live", events))
                elif job[0] == "spy_check":
                    findings = self.engine.run_spy_check()
                    self.result_q.put(("spy_check", findings))
                elif job[0] == "accounts":
                    accounts = self.engine.get_user_accounts()
                    self.result_q.put(("accounts", accounts))
                elif job[0] == "account_history":
                    events = self.engine.get_account_events_all_time()
                    self.result_q.put(("account_history", events))
            except CannotCheck as exc:
                self.result_q.put(("failed", job[0], str(exc)))
            except Exception as exc:  # noqa: BLE001 - boundary: _worker_loop daemon
                log.exception("job %s failed", job[0])
                self.result_q.put(("failed", job[0], f"{type(exc).__name__}: {exc}"))

    def _process_queue(self):
        try:
            while True:
                try:
                    msg = self.result_q.get_nowait()
                except queue.Empty:
                    break
                if msg[0] == "spy_check":
                    self._populate_spy_results(msg[1])
                elif msg[0] == "accounts":
                    self._populate_accounts(msg[1])
                elif msg[0] == "account_history":
                    self._populate_account_history(msg[1])
                elif msg[0] == "historical":
                    self._hist_events, problems = msg[1]
                    self._filter_historical()
                    self._hist_progress.configure(text="")
                    self._hist_problems.configure(text="Not complete:  " + "   ".join(problems) if problems else "")
                elif msg[0] == "failed":
                    self._show_failure(msg[1], msg[2])
                elif msg[0] == "hist_progress":
                    self._hist_progress.configure(text=msg[1])
                elif msg[0] == "live":
                    new_events = msg[1]
                    # BoundedDeque enforces the 5000 cap via maxlen; oldest items
                    # are evicted automatically when capacity is exceeded.
                    self._live_events.extend(new_events)
                    self._live_counter += len(new_events)
                    if "Live Monitor" in self._unbuilt_tabs:
                        continue  # the tab shows them when it is opened
                    self._live_count_lbl.configure(
                        text=f"{self._live_counter} events captured")
                    # Insert at top of tree — snapshot filters once so a toggle
                    # firing mid-loop can't mutate the sets during iteration.
                    search = self._live_search.get().lower() if hasattr(self, '_live_search') else ""
                    cats, sevs = self._snapshot_filters()
                    for e in reversed(new_events):
                        if e.category not in cats:
                            continue
                        if e.severity not in sevs:
                            continue
                        if search:
                            searchable = f"{e.title} {e.details} {e.user} {e.category}".lower()
                            if search not in searchable:
                                continue
                        iid = self.live_tree.insert("", 0, values=(
                            e.timestamp, e.category, e.severity,
                            e.event_id, e.title, e.details[:200]
                        ), tags=(e.severity,))
                        self._tree_events[self.live_tree][iid] = e
                    # Trim tree to 5000
                    children = self.live_tree.get_children()
                    if len(children) > 5000:
                        for iid in children[5000:]:
                            self.live_tree.delete(iid)
                            self._tree_events[self.live_tree].pop(iid, None)
        except Exception:  # noqa: BLE001 - boundary: _process_queue UI
            log.exception("showing a result failed")
        if self.running:
            self.after(100, self._process_queue)

    def _show_failure(self, job: str, why: str) -> None:
        """Say that a job did not work, where its result would be."""
        if job == "spy_check":
            self._spy_status.configure(text=f"The check failed: {why}")
        elif job in ("accounts", "account_history"):
            messagebox.showwarning("User accounts", f"This could not be read:\n{why}", parent=self)
        elif job == "historical":
            self._hist_progress.configure(text="")
            self._hist_problems.configure(text=f"The events could not be read: {why}")

    # ── Cleanup ──

    def _fix_log_sizes(self, log_names: List[str]):
        """Make event logs 200 MB large, after a yes."""
        if not is_admin():
            messagebox.showinfo("Administrator needed",
                "Only an administrator can change the size of a log.\n\n"
                "Use the \"Run as administrator\" button at the top.", parent=self)
            return
        if not messagebox.askyesno(
                "Change log sizes", f"Let these logs grow to 200 MB each?\n\n{', '.join(log_names)}\n\n"
                "This is a Windows setting. No event is deleted.", default="no", parent=self):
            return

        results = []
        target_size = 209715200  # 200 MB
        for name in log_names:
            try:
                rc, _, err = run_text(["wevtutil", "sl", name, f"/ms:{target_size}"], timeout=10)
            except CannotCheck as exc:
                rc, err = 1, str(exc)
            results.append(f"  {name}: " + ("now 200 MB" if rc == 0 else f"FAILED, {' '.join(err.split())[:100]}"))

        messagebox.showinfo("Log sizes", "\n".join(results), parent=self)

        # Re-run spy check to update the display
        self._run_spy_check()

    def force_stop(self):
        self.running = False
        try:
            self.parent.destroy()
        except tk.TclError:
            pass


# ─────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────

def run_tool():
    try:
        if tk._default_root is None:
            root = ctk.CTk()
        else:
            root = ctk.CTkToplevel()

        app = App(root)
        root.protocol("WM_DELETE_WINDOW", app.force_stop)

        root.update_idletasks()
        w, h = 1300, 750
        x = (root.winfo_screenwidth() - w) // 2
        y = (root.winfo_screenheight() - h) // 2
        root.geometry(f"{w}x{h}+{x}+{y}")
        root.lift()
        root.focus_force()

        if tk._default_root == root:
            root.mainloop()
    except Exception as e:  # noqa: BLE001 - boundary: run_tool entry point
        messagebox.showerror(TOOL_NAME, f"Startup error:\n{e}")


if __name__ == "__main__":
    theme.apply_app_theme()
    root = ctk.CTk()
    app = App(root)
    root.protocol("WM_DELETE_WINDOW", app.force_stop)
    root.mainloop()
