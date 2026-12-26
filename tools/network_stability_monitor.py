"""
network_stability_monitor_pro.py

NETWORK STABILITY MONITOR PRO - AI Enhanced (Windows 10)

Advanced Features:
- AI-powered root cause analysis (Router/ISP/DNS/Adapter/Suspicious)
- Suspicious behavior detection and security monitoring
- Human-readable explanations with evidence
- AI-friendly export for ChatGPT analysis (under 50KB)
- Intelligent probability-based reasoning

Dependencies:
  pip install psutil customtkinter
"""

import os
import re
import json
import time
import queue
import sqlite3
import threading
import subprocess
import concurrent.futures
from dataclasses import dataclass, asdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any

from tools._common.config import get_bool, get_config
from tools._common.logging import get_logger
from tools._common.threadsafe import BoundedDeque, safe_after
from tools._common.atomic_io import atomic_write_json, read_json, sweep_stale_tmp
from tools._common.paths import data_dir
from tools._common.verdict import (
    Verdict,
    VerdictState,
    arbitrate,
    contrast_text_color,
    enforce_confidence_floor,
)
from tools._common import ui_theme
from tools._common.network_patterns import NetworkPatternAnalyzer
from tools._common.tree_sync import sync_rows
from tools._common.tk_vars import read_int

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

# Handle optional dependencies gracefully
try:
    import customtkinter as ctk
    HAS_CTK = True
except ImportError:
    HAS_CTK = False
    ctk = None

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
    psutil = None

try:
    from tools._common.network_intelligence_engine import (
        NetworkIntelligenceEngine,
        RootCauseProbability,
        SuspiciousIndicators,
        AnomalyFlags
    )
    HAS_INTELLIGENCE = True
except ImportError:
    HAS_INTELLIGENCE = False
    NetworkIntelligenceEngine = None
    RootCauseProbability = None
    SuspiciousIndicators = None
    AnomalyFlags = None

TOOL_NAME = "Network Stability Monitor Pro"
TOOL_DESCRIPTION = "Records every internet drop and shows the patterns."
TOOL_SEARCH_WORDS = "network pattern analyzer, wi-fi, wifi, incidents, ping, latency"

log = get_logger("network_stability_monitor")

# =========================
# Auto Export Configuration
# =========================
# Overridable via env or <repo>/.env — see .env.example.
AUTO_EXPORT_ENABLED = get_bool("AUTOMATIONS_NSM_AUTO_EXPORT", default=True)
AUTO_EXPORT_TIME = get_config("AUTOMATIONS_NSM_EXPORT_TIME", default="23:30")
EXPORT_FOLDER = get_config("AUTOMATIONS_NSM_EXPORT_DIR", default="exports")

# =========================
# Helpers
# =========================

def now_ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def safe_run(cmd: List[str], timeout: int = 10) -> Tuple[int, str, str]:
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout, shell=False,
                            creationflags=subprocess.CREATE_NO_WINDOW)
        return cp.returncode, cp.stdout, cp.stderr
    except (subprocess.SubprocessError, OSError, ValueError) as e:
        return 1, "", str(e)

def parse_ipv4(s: str) -> List[str]:
    return re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", s)

def short(s: str, n: int = 220) -> str:
    s = s.replace("\r", "")
    return s[:n] + ("..." if len(s) > n else "")

def get_default_gateway() -> Optional[str]:
    rc, out, _ = safe_run(["route", "print"], timeout=10)
    if rc == 0:
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("0.0.0.0"):
                parts = re.split(r"\s+", line)
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", gw):
                        return gw
    return None

def get_dns_servers() -> List[str]:
    rc, out, _ = safe_run(["ipconfig", "/all"], timeout=12)
    if rc != 0:
        return []
    servers: List[str] = []
    collecting = False
    for line in out.splitlines():
        if "DNS Servers" in line:
            collecting = True
            servers.extend(parse_ipv4(line))
            continue
        if collecting:
            if line and not line.startswith(" "):
                collecting = False
            else:
                servers.extend(parse_ipv4(line))
    seen = set()
    res = []
    for s in servers:
        if s not in seen:
            seen.add(s)
            res.append(s)
    return res

def get_default_route_interface_ip() -> Tuple[str, str]:
    """
    Returns (local_ip, interface_name_guess)
    Uses: route print 0.0.0.0 -> Interface column (IPv4)
    Then maps that interface IP to a psutil interface name
    """
    rc, out, _ = safe_run(["route", "print", "0.0.0.0"], timeout=10)
    if rc != 0:
        return "", ""

    local_ip = ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("0.0.0.0"):
            parts = re.split(r"\s+", line)
            if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                iface_ip = parts[3]
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", iface_ip):
                    local_ip = iface_ip
                    break

    if not local_ip:
        return "", ""

    if HAS_PSUTIL:
        try:
            addrs = psutil.net_if_addrs()
            for ifname, addr_list in addrs.items():
                for a in addr_list:
                    if str(a.family) == "AddressFamily.AF_INET" or int(getattr(a.family, "value", 0) or 0) == 2:
                        if a.address == local_ip:
                            return local_ip, ifname
        except (AttributeError, OSError):
            pass

    return local_ip, ""

def ping_once(target: str, timeout_ms: int = 800) -> Tuple[bool, Optional[float], str]:
    rc, out, err = safe_run(["ping", "-n", "1", "-w", str(timeout_ms), target], timeout=max(2, int(timeout_ms/200)+2))
    raw = out + ("\n" + err if err else "")
    m = re.search(r"time[=<]\s*(\d+)\s*ms", raw, re.IGNORECASE)
    rtt = float(m.group(1)) if m else None
    success = ("TTL=" in raw) or ("Reply from" in raw and "Destination host unreachable" not in raw)
    return success, rtt, raw

def _has_dns_answer(raw: str) -> bool:
    """Tell whether nslookup got an address back.

    It prints the DNS server's own address first, also when that server is
    dead. The answer comes after the ``Name:`` line.
    """
    _, found, answer = raw.partition("Name:")
    return bool(found) and bool(re.search(r"\d+\.\d+\.\d+\.\d+|[0-9a-f]*:[0-9a-f:]+", answer, re.IGNORECASE))

def nslookup(domain: str, server: Optional[str], timeout_s: int = 4) -> Tuple[str, str]:
    """
    Returns (dns_state, raw)
    dns_state: OK | SLOW | FAIL
    """
    cmd = ["nslookup", domain]
    if server:
        cmd.append(server)
    rc, out, err = safe_run(cmd, timeout=timeout_s)
    raw = out + ("\n" + err if err else "")
    low = raw.lower()

    has_ip = _has_dns_answer(raw)
    has_timeout = "timed out" in low
    has_nxdomain = ("non-existent" in low) or ("can't find" in low)

    if has_nxdomain:
        return "FAIL", raw

    if has_timeout and has_ip:
        return "SLOW", raw
    if has_timeout and not has_ip:
        return "FAIL", raw

    return ("OK" if has_ip else "FAIL"), raw

def netsh_wlan_info() -> Dict[str, str]:
    rc, out, _ = safe_run(["netsh", "wlan", "show", "interfaces"], timeout=6)
    if rc != 0:
        return {}
    def grab(key: str) -> str:
        m = re.search(rf"^\s*{re.escape(key)}\s*:\s*(.+)\s*$", out, re.MULTILINE | re.IGNORECASE)
        return m.group(1).strip() if m else ""
    info = {
        "state": grab("State"),
        "ssid": grab("SSID"),
        "bssid": grab("BSSID"),
        "signal": grab("Signal"),
        "radio": grab("Radio type"),
        "channel": grab("Channel"),
        "rx_rate": grab("Receive rate (Mbps)"),
        "tx_rate": grab("Transmit rate (Mbps)"),
    }
    return {k: v for k, v in info.items() if v}

def _trigger_wifi_scan():
    """Force Windows to perform an active Wi-Fi scan using the native WlanScan API."""
    try:
        import ctypes
        from ctypes import wintypes

        wlanapi = ctypes.windll.wlanapi
        client_handle = wintypes.HANDLE()
        negotiated = wintypes.DWORD()
        ret = wlanapi.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(client_handle))
        if ret != 0:
            return

        class WLAN_INTERFACE_INFO(ctypes.Structure):
            _fields_ = [
                ('InterfaceGuid', ctypes.c_byte * 16),
                ('strInterfaceDescription', ctypes.c_wchar * 256),
                ('isState', ctypes.c_uint),
            ]
        class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
            _fields_ = [
                ('dwNumberOfItems', ctypes.c_uint),
                ('dwIndex', ctypes.c_uint),
                ('InterfaceInfo', WLAN_INTERFACE_INFO * 1),
            ]

        info_list = ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)()
        ret2 = wlanapi.WlanEnumInterfaces(client_handle, None, ctypes.byref(info_list))
        if ret2 == 0 and info_list.contents.dwNumberOfItems > 0:
            guid = info_list.contents.InterfaceInfo[0].InterfaceGuid
            guid_bytes = (ctypes.c_byte * 16)(*guid)
            wlanapi.WlanScan(client_handle, ctypes.byref(guid_bytes), None, None, None)

        wlanapi.WlanCloseHandle(client_handle, None)
    except (OSError, AttributeError, ctypes.ArgumentError):
        pass


def scan_wifi_networks() -> List[Dict]:
    """Trigger an active Wi-Fi scan, wait briefly, then parse results."""
    _trigger_wifi_scan()
    time.sleep(1.5)  # Give the scan time to complete
    rc, out, _ = safe_run(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=10)
    if rc != 0:
        return []
    networks = []
    current: Dict = {}

    def _commit():
        if current.get("ssid") and current.get("channel"):
            networks.append(dict(current))

    for line in out.splitlines():
        line = line.strip()
        if line.startswith("SSID") and "BSSID" not in line and ":" in line:
            _commit()
            current = {"ssid": line.split(":", 1)[1].strip()}
        elif "BSSID" in line and ":" in line:
            # If we already have a BSSID, this is a second AP for same SSID — commit previous
            if current.get("bssid") and current.get("channel"):
                _commit()
                ssid = current.get("ssid", "")
                current = {"ssid": ssid}
            current["bssid"] = line.split(":", 1)[1].strip()
        elif line.startswith("Signal") and ":" in line:
            sig = line.split(":")[1].strip().rstrip("%").strip()
            try:
                current["signal_pct"] = int(sig)
            except ValueError:
                current["signal_pct"] = 0
        elif line.startswith("Channel") and ":" in line:
            try:
                current["channel"] = int(line.split(":")[1].strip())
            except ValueError:
                current["channel"] = 0
        elif line.startswith("Radio type") and ":" in line:
            current["radio"] = line.split(":")[1].strip()
        elif line.startswith("Authentication") and ":" in line:
            current["auth"] = line.split(":")[1].strip()
        elif line.startswith("Encryption") and ":" in line:
            current["encryption"] = line.split(":")[1].strip()

    _commit()  # Don't forget the last network
    return networks


def _strongest_by_channel(networks: List[Dict]) -> Dict[int, Dict]:
    """Map each 2.4 GHz channel (1-13) to its strongest visible network.

    The channel map labels only the dominant network per channel using this, so
    several SSIDs sharing a channel don't stack their names on top of each other.

    Args:
        networks: Visible networks, each a dict with ``channel`` and
            ``signal_pct`` keys.

    Returns:
        ``{channel: network}`` keeping the highest ``signal_pct`` per channel.
        The values are the same dict objects passed in (callers compare by
        identity to decide which bar owns the label).
    """
    best: Dict[int, Dict] = {}
    for net in networks:
        ch = net.get("channel", 0)
        if 1 <= ch <= 13:
            if ch not in best or net.get("signal_pct", 0) > best[ch].get("signal_pct", 0):
                best[ch] = net
    return best


def recommend_channel(networks: List[Dict], my_ssid: str = "") -> Dict:
    """Score channels 1, 6, 11 and recommend the best one.
    Returns {best: int, scores: {1: X, 6: Y, 11: Z}, current: int, reason: str}
    """
    candidates = [1, 6, 11]
    scores = {}
    current_ch = 0

    for candidate in candidates:
        score = 100.0
        for net in networks:
            ch = net.get("channel", 0)
            sig = net.get("signal_pct", 0)
            ssid = net.get("ssid", "")

            # Skip our own network
            if ssid == my_ssid:
                if ch:
                    current_ch = ch
                continue

            # Distance in channels
            dist = abs(ch - candidate)
            if dist == 0:
                # Same channel: full penalty based on signal
                score -= sig * 0.8
            elif dist < 5:
                # Overlapping channel: partial penalty
                overlap_factor = (5 - dist) / 5.0  # 1.0 at dist=0, 0.2 at dist=4
                score -= sig * 0.5 * overlap_factor

        scores[candidate] = max(0, round(score, 1))

    best = max(candidates, key=lambda c: scores[c])
    reason = ""
    if current_ch == best:
        reason = "You're already on the best channel!"
    elif current_ch:
        diff = scores[best] - scores.get(current_ch, 0)
        reason = f"Channel {best} has {diff:.0f} points less interference than your current channel {current_ch}"
    else:
        reason = f"Channel {best} has the least interference"

    return {"best": best, "scores": scores, "current": current_ch, "reason": reason}


def parse_ts(ts: str) -> Optional[datetime]:
    try:
        return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
    except (ValueError, AttributeError, TypeError):
        return None

def duration_str(start_ts: str, end_ts: str) -> str:
    a = parse_ts(start_ts)
    b = parse_ts(end_ts)
    if not a or not b:
        return ""
    sec = int(max(0, (b - a).total_seconds()))
    if sec < 60:
        return f"{sec}s"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m}m {s}s"
    h, m = divmod(m, 60)
    return f"{h}h {m}m"


# =========================
# Data
# =========================

@dataclass
class Sample:
    timestamp: str
    local_ip: str
    iface: str
    gateway_ip: str
    dns_servers: List[str]
    wifi_state: str
    wifi_signal: str
    wifi_ssid: str

    gw_ok: bool
    gw_rtt: Optional[float]
    inet_ok: bool
    inet_rtt: Optional[float]
    inet2_ok: bool
    inet2_rtt: Optional[float]

    dns_state: str  # OK | SLOW | FAIL
    dns_raw_hint: str

    status: str     # OK | DEGRADED | DOWN
    reason: str     # summary
    severity: str = ""   # HIGH | WARN | INFO (from classify)
    category: str = ""   # LINK|GATEWAY|ISP|DNS|DEGRADED (from classify)

    # Wi-Fi details
    wifi_bssid: str = ""
    wifi_channel: str = ""
    wifi_radio: str = ""        # e.g. "802.11ac", "802.11ax"
    wifi_signal_pct: int = -1   # parsed integer signal %

    # Enhanced intelligence fields
    root_cause: Optional[RootCauseProbability] = None
    explanation: str = ""
    suspicion_level: str = "NONE"
    anomaly_flags: Optional[AnomalyFlags] = None

@dataclass
class Event:
    timestamp: str
    severity: str   # INFO|WARN|HIGH
    category: str   # LINK|GATEWAY|ISP|DNS|DEGRADED|CONFIG
    title: str
    details: Dict

@dataclass
class Incident:
    """
    Combined 'problem + recovery' record.
    """
    id: int
    start_time: str
    end_time: str             # empty until recovered
    duration: str             # computed at end
    severity: str             # highest severity seen during incident
    category: str             # primary category at start
    start_status: str         # DEGRADED/DOWN
    end_status: str           # OK
    cause: str                # reason
    details: Dict
    cause_timeline: List[Dict] = None  # New field for tracking cause changes

# =========================
# Plain-language verdict adapter
# =========================
# Maps the NSM classifier (status + category) plus the intelligence engine's
# suspicion signals onto the shared five-state Verdict vocabulary in
# tools._common.verdict. See plans/2026-07-10-network-tools-audit.md §6 and §8.
#
# The classifier answers "what broke" (LINK/GATEWAY/ISP/DNS/DEGRADED); the
# intelligence engine answers "does this look like an attack." arbitrate() lets
# the dangerous reading win when both fire, and enforce_confidence_floor() keeps
# the reassuring BLUE "not your fault" from standing on weak evidence.
#
# Wording mirrors the tone of _get_friendly_explanation (the incident-details
# explainer), condensed to one banner line per slot.

# Normalized possible_malicious_activity probability at/above which we call it a
# possible attack (RED) versus merely worth-a-look (AMBER). RED is mainly driven
# by a HIGH suspicion_level; this threshold is a secondary trigger. Tuned high —
# RED must be earned (plan §8.3).
_MALICIOUS_RED = 0.5
_MALICIOUS_AMBER = 0.25

# BLUE confidence used when the intelligence engine has no probability to offer.
# Deliberately below DEFAULT_CONFIDENCE_FLOOR so a bare "ISP outage" reading with
# no corroboration degrades to AMBER rather than reassuring the user outright.
_ISP_CONFIDENCE_NO_INTEL = 0.5


def _nsm_base_verdict(status: str, category: str, *, isp_confidence: float) -> Verdict:
    """Map the plain classifier reading (status + category) to a base Verdict.

    Covers only the connectivity/performance story; the attack signal is layered
    on separately by :func:`_nsm_security_verdict`.

    Args:
        status: Classifier status — ``OK`` / ``DOWN`` / ``DEGRADED``.
        category: Classifier category — ``LINK`` / ``GATEWAY`` / ``ISP`` /
            ``DNS`` / ``DEGRADED``.
        isp_confidence: 0..1 certainty that a DOWN+ISP reading really is the
            provider; gates the BLUE "not your fault" verdict.

    Returns:
        The base :class:`Verdict` before security arbitration and the confidence
        floor are applied.
    """
    status = (status or "").upper()
    category = (category or "").upper()

    if status == "OK":
        return Verdict(
            state=VerdictState.GREEN,
            headline="Your network looks healthy — nothing needs you.",
            evidence="All connectivity checks are passing.",
        )

    if status == "DOWN":
        if category == "ISP":
            return Verdict(
                state=VerdictState.BLUE,
                headline="Looks like an internet-provider outage — not your fault.",
                evidence="Your router answers, but the internet beyond it does not.",
                action="Nothing to fix on your side — check for a provider outage or wait it out.",
                confidence=isp_confidence,
            )
        if category == "LINK":
            return Verdict(
                state=VerdictState.AMBER,
                headline="Your PC lost its connection to the router or Wi-Fi.",
                evidence="No working link to the local network.",
                action="Check Wi-Fi on your phone, then restart the router (unplug 30s).",
            )
        if category == "GATEWAY":
            return Verdict(
                state=VerdictState.AMBER,
                headline="Your router isn't responding.",
                evidence="The router (gateway) is unreachable and so is the internet.",
                action="Restart the router (unplug 30s) and check that its lights are normal.",
            )
        # Unknown DOWN category — still a real outage, stay benign-first.
        return Verdict(
            state=VerdictState.AMBER,
            headline="Your connection is down.",
            evidence="Connectivity checks are failing.",
            action="Restart the router (unplug 30s).",
        )

    if status == "DEGRADED":
        if category == "DNS":
            return Verdict(
                state=VerdictState.AMBER,
                headline="Website-name lookups are failing or slow.",
                evidence="The internet is reachable but DNS isn't resolving cleanly.",
                action="Usually self-heals; if it lingers, restart the router.",
            )
        return Verdict(
            state=VerdictState.AMBER,
            headline="Internet works, but it's slow or flaky right now.",
            evidence="Elevated latency or packet loss on the internet path.",
            action="Restart the router, or check for a heavy download or stream.",
        )

    # Unknown/blank status — we can't say yet.
    return Verdict(
        state=VerdictState.GRAY,
        headline="Checking your network…",
    )


def _nsm_security_verdict(suspicion_level: str, malicious_prob: float) -> Optional[Verdict]:
    """Build a security-signal Verdict, or ``None`` when nothing looks off.

    A HIGH suspicion level (or a strong malicious-activity probability) is RED —
    a possible attack. A weaker but present signal is AMBER ("worth a look").
    The RED wording mirrors the ``security`` branch of _get_friendly_explanation.

    Args:
        suspicion_level: ``NONE`` / ``LOW`` / ``MEDIUM`` / ``HIGH`` from the
            intelligence engine's :meth:`SuspiciousIndicators.suspicion_level`.
        malicious_prob: 0..1 normalized ``possible_malicious_activity`` from the
            root-cause probabilities.

    Returns:
        A RED or AMBER :class:`Verdict`, or ``None`` when the signal is quiet.
    """
    level = (suspicion_level or "NONE").upper()
    detail = f"Suspicion level {level}; malicious-activity probability {malicious_prob:.0%}."

    if level == "HIGH" or malicious_prob >= _MALICIOUS_RED:
        return Verdict(
            state=VerdictState.RED,
            headline="Something looks like it's impersonating your router — possible attack.",
            evidence="Your gateway or DNS changed in a way a normal network doesn't.",
            action="Disconnect Wi-Fi, switch to mobile data, and verify before trusting this network.",
            detail=detail,
            confidence=1.0,
        )
    if level == "MEDIUM" or malicious_prob >= _MALICIOUS_AMBER:
        return Verdict(
            state=VerdictState.AMBER,
            headline="Your network settings shifted unexpectedly — worth a look.",
            evidence="A gateway, DNS, or subnet change was detected recently.",
            action="Confirm the change was you (a reboot or new router), not someone else.",
            detail=detail,
        )
    return None


def build_nsm_verdict(status: str, category: str, *, severity: str = "",
                      suspicion_level: str = "NONE",
                      isp_confidence: Optional[float] = None,
                      malicious_prob: float = 0.0,
                      capability_note: str = "") -> Verdict:
    """Combine the connectivity reading and the security signal into one Verdict.

    The base connectivity verdict is confidence-floored (a weak BLUE degrades to
    AMBER), then arbitrated against any security signal so a possible attack
    (RED) outranks a reassuring outage (BLUE) — the load-bearing safety rule.

    Args:
        status: Classifier status (``OK`` / ``DOWN`` / ``DEGRADED``).
        category: Classifier category (``LINK`` / ``GATEWAY`` / ``ISP`` /
            ``DNS`` / ``DEGRADED``).
        severity: Classifier severity; accepted for parity, not currently used
            in the mapping.
        suspicion_level: Intelligence-engine suspicion level.
        isp_confidence: 0..1 certainty a DOWN+ISP reading is the provider.
            ``None`` means "no intelligence" and falls back to a below-floor
            value so BLUE degrades to AMBER.
        malicious_prob: 0..1 normalized malicious-activity probability.
        capability_note: What the tool currently can't check; surfaced on the
            winning verdict so GREEN never silently means "blind".

    Returns:
        The single arbitrated :class:`Verdict` for the banner.
    """
    if isp_confidence is None:
        isp_confidence = _ISP_CONFIDENCE_NO_INTEL
    base = enforce_confidence_floor(
        _nsm_base_verdict(status, category, isp_confidence=isp_confidence)
    )
    candidates = [base]
    security = _nsm_security_verdict(suspicion_level, malicious_prob)
    if security is not None:
        candidates.insert(0, security)  # list security first so a tie favors it
    verdict = arbitrate(candidates)
    if capability_note:
        verdict.capability_note = capability_note
    return verdict


def verdict_from_sample(sample: "Sample", *, capability_note: str = "") -> Verdict:
    """Derive a banner :class:`Verdict` from a live :class:`Sample`.

    Pulls the confidence and attack signals from the sample's intelligence
    enrichment when present; degrades gracefully when it's absent.

    Args:
        sample: The most recent :class:`Sample`.
        capability_note: Optional coverage caveat to surface on the verdict.

    Returns:
        The arbitrated :class:`Verdict`.
    """
    rc = sample.root_cause
    isp_confidence = rc.isp_issue if rc is not None else None
    malicious_prob = rc.possible_malicious_activity if rc is not None else 0.0
    return build_nsm_verdict(
        sample.status,
        sample.category,
        severity=sample.severity,
        suspicion_level=sample.suspicion_level or "NONE",
        isp_confidence=isp_confidence,
        malicious_prob=malicious_prob,
        capability_note=capability_note,
    )


# Numbers the user can set: name -> (label, lowest, highest).
SETTING_LIMITS: Dict[str, Tuple[str, int, int]] = {
    "interval_ms": ("Check every", 1500, 30000),
    "ping_timeout_ms": ("Ping timeout", 300, 5000),
    "thresh_elevated": ("Slow from", 20, 1000),
    "thresh_high": ("Very slow from", 50, 2000),
    "auto_export_hour": ("Export hour", 0, 23),
    "auto_export_minute": ("Export minute", 0, 59),
}
SETTING_TEXTS: Tuple[str, ...] = ("target1", "target2", "dns_domain", "export_folder")


def check_settings(typed: Dict[str, Any]) -> Tuple[Dict[str, Any], str]:
    """Check settings that were typed in or read from disk.

    Args:
        typed: Setting name -> value, numbers may still be text. Unknown names
            are ignored.

    Returns:
        The values that are fine, and the first problem in words ("" for none).
    """
    good: Dict[str, Any] = {}
    problems: List[str] = []
    for name, (label, low, high) in SETTING_LIMITS.items():
        if name not in typed:
            continue
        try:
            value = int(str(typed[name]).strip())
        except ValueError:
            problems.append(f'"{label}" must be a whole number.')
            continue
        if low <= value <= high:
            good[name] = value
        else:
            problems.append(f'"{label}" must be from {low} to {high}.')
    if good.get("thresh_elevated", 0) >= good.get("thresh_high", 10**9):
        problems.append('"Very slow from" must be higher than "Slow from".')
        del good["thresh_elevated"], good["thresh_high"]
    for name in SETTING_TEXTS:
        if name in typed:
            value = str(typed[name]).strip()
            if value:
                good[name] = value
            else:
                problems.append("A target, address or folder is empty.")
    if "auto_export_enabled" in typed:
        good["auto_export_enabled"] = bool(typed["auto_export_enabled"])
    return good, problems[0] if problems else ""


class NetworkStabilityEngine:
    def __init__(self, state_path: str):
        self.state_path = state_path
        self.samples: BoundedDeque = BoundedDeque(maxlen=3000)
        self.events: BoundedDeque = BoundedDeque(maxlen=2000)
        self.incidents: BoundedDeque = BoundedDeque(maxlen=1000)

        self.baseline_gateway: str = ""
        self.baseline_dns: List[str] = []

        self.last_status: str = ""
        self.last_reason: str = ""

        self.last_gateway_seen: str = ""
        self.last_dns_seen: List[str] = []

        self._baseline_gw_warn_fired: bool = False
        self._baseline_dns_warn_fired: bool = False
        self._last_diagnostic_event: float = 0.0
        self._start_time: float = time.time()

        # Latency thresholds (can be updated from the App)
        self.thresh_elevated: int = 200
        self.thresh_high: int = 400

        self.flap_window: List[Tuple[float, str]] = []
        self._last_flap_log_at: float = 0.0

        self.roll: Dict[str, List[Tuple[float, bool, Optional[float]]]] = {
            "gw": [],
            "inet1": [],
            "inet2": [],
        }

        # Wi-Fi signal tracking
        self.signal_history: List[Tuple[float, int]] = []  # (timestamp, signal_pct)
        self.baseline_bssid: str = ""
        self.last_bssid_seen: str = ""
        self._bssid_change_warned: bool = False

        # incident tracking
        self._unsaved_id = 0  # counts down: incidents the database refused get -1, -2, ...
        self.active_incidents: Dict[Tuple[str, str], int] = {}  # (category, reason) -> incident_id
        self.last_export_timestamp: Optional[datetime] = None
        self.last_export_minute_key: Optional[str] = None
        
        # Parse export time from AUTO_EXPORT_TIME
        self.export_hour = 23
        self.export_minute = 30
        try:
            h, m = AUTO_EXPORT_TIME.split(":")
            self.export_hour = int(h)
            self.export_minute = int(m)
        except (ValueError, IndexError, AttributeError):
            pass
        
        # Enhanced intelligence engine (if available)
        if HAS_INTELLIGENCE:
            self.intelligence = NetworkIntelligenceEngine()
        else:
            self.intelligence = None

        self.settings: Dict[str, Any] = {}  # as last saved from the settings window
        self._init_db()
        self._load_state()
        # Clear temp files left by an atomic write that crashed mid-rename.
        sweep_stale_tmp(os.path.dirname(self.state_path) or ".")

    def _load_state(self):
        data = read_json(self.state_path, default=None)
        if not data:
            return
        self.baseline_gateway = data.get("baseline_gateway", "") or ""
        self.baseline_dns = data.get("baseline_dns", []) or []
        saved = data.get("settings")
        self.settings = saved if isinstance(saved, dict) else {}

    def save_state(self):
        try:
            data = {
                "baseline_gateway": self.baseline_gateway,
                "baseline_dns": self.baseline_dns,
                "settings": self.settings,
                "saved_at": now_ts(),
            }
            atomic_write_json(self.state_path, data)
        except (OSError, TypeError):
            pass

    # ---------- SQLite incident database ----------

    def _init_db(self):
        """Initialise SQLite database for persistent incident storage."""
        db_dir = os.path.dirname(self.state_path) or "."
        self._db_path = os.path.join(db_dir, "network_incidents.db")
        con = sqlite3.connect(self._db_path)
        con.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id          INTEGER PRIMARY KEY,
                start_time  TEXT NOT NULL,
                end_time    TEXT,
                duration    TEXT,
                severity    TEXT NOT NULL,
                category    TEXT NOT NULL,
                start_status TEXT,
                end_status  TEXT,
                cause       TEXT,
                details     TEXT,
                cause_timeline TEXT
            )
        """)
        con.commit()
        con.close()

    def _db_conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self._db_path)

    def _db_insert_incident(self, inc: 'Incident'):
        """INSERT a new incident; the database gives it its number (``inc.id``)."""
        try:
            con = self._db_conn()
            cur = con.execute(
                "INSERT INTO incidents (start_time, end_time, duration, severity, "
                "category, start_status, end_status, cause, details, cause_timeline) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    inc.start_time, inc.end_time, inc.duration,
                    inc.severity, inc.category, inc.start_status, inc.end_status,
                    inc.cause,
                    json.dumps(inc.details, ensure_ascii=False),
                    json.dumps(inc.cause_timeline, ensure_ascii=False) if inc.cause_timeline else "[]",
                ),
            )
            con.commit()
            con.close()
            inc.id = cur.lastrowid
        except (sqlite3.Error, OSError) as exc:
            log.error("incident from %s not saved: %s", inc.start_time, exc)
            if inc.id >= 0:
                self._unsaved_id -= 1
                inc.id = self._unsaved_id

    def _db_update_incident(self, inc: 'Incident'):
        """UPDATE an existing incident (severity escalation or closure)."""
        if inc.id < 0:
            self._db_insert_incident(inc)  # the first try failed
            return
        try:
            con = self._db_conn()
            con.execute(
                "UPDATE incidents SET end_time=?, duration=?, severity=?, cause=?, "
                "details=?, cause_timeline=? WHERE id=?",
                (
                    inc.end_time, inc.duration, inc.severity, inc.cause,
                    json.dumps(inc.details, ensure_ascii=False),
                    json.dumps(inc.cause_timeline, ensure_ascii=False) if inc.cause_timeline else "[]",
                    inc.id,
                ),
            )
            con.commit()
            con.close()
        except (sqlite3.Error, OSError) as exc:
            log.error("incident %d not updated: %s", inc.id, exc)

    def _db_load_incidents(self, limit: int = 500,
                           severity_filter: str = "ALL",
                           category_filter: str = "ALL") -> List[Dict]:
        """Load incidents from DB with optional filters."""
        try:
            con = self._db_conn()
            con.row_factory = sqlite3.Row
            query = "SELECT * FROM incidents WHERE 1=1"
            params: list = []
            if severity_filter != "ALL":
                query += " AND severity = ?"
                params.append(severity_filter)
            if category_filter != "ALL":
                query += " AND category = ?"
                params.append(category_filter)
            query += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows = con.execute(query, params).fetchall()
            con.close()
            return [dict(r) for r in rows]
        except (sqlite3.Error, OSError):
            return []

    def log_event(self, severity: str, category: str, title: str, details: Dict):
        # BoundedDeque enforces maxlen=2000 automatically.
        self.events.append(Event(now_ts(), severity, category, title, details))

    def add_sample(self, s: Sample):
        # BoundedDeque enforces maxlen=3000 automatically.
        self.samples.append(s)

    def start_baseline(self, gateway: str, dns_servers: List[str], local_ip: str) -> None:
        """Use the saved "known good" router and DNS, or save today's the first time.

        Saving anew on every start would hide a change made while the app was
        closed. "Set Baseline" in the settings accepts a wanted change.
        """
        if self.baseline_gateway or self.baseline_dns:
            if self.intelligence:
                self.intelligence.update_baseline(
                    self.baseline_gateway, self.baseline_dns, local_ip)
        elif gateway or dns_servers:
            self.set_baseline(gateway, dns_servers, local_ip)

    def set_baseline(self, gateway: str, dns_servers: List[str], local_ip: str = ""):
        self.baseline_gateway = gateway
        self.baseline_dns = dns_servers[:]
        if self.intelligence:
            self.intelligence.update_baseline(gateway, dns_servers, local_ip)
        self.save_state()
        self.log_event("INFO", "CONFIG", "Baseline updated", {"gateway": gateway, "dns_servers": dns_servers})

    def _roll_add(self, key: str, ok: bool, rtt: Optional[float]):
        t = time.time()
        self.roll[key].append((t, ok, rtt))
        self.roll[key] = [(ts, o, r) for (ts, o, r) in self.roll[key] if t - ts <= 60]

    def _roll_loss(self, key: str) -> float:
        w = self.roll[key]
        if not w:
            return 0.0
        fails = sum(1 for _, ok, _ in w if not ok)
        return fails / max(1, len(w))

    def _roll_max_rtt(self, key: str) -> Optional[float]:
        rtts = [r for _, ok, r in self.roll[key] if ok and r is not None]
        return max(rtts) if rtts else None

    def classify(self,
                 local_ip: str,
                 wifi: Dict[str, str],
                 gw: str,
                 gw_ok: bool, gw_rtt: Optional[float],
                 inet_ok: bool, inet_rtt: Optional[float],
                 inet2_ok: bool, inet2_rtt: Optional[float],
                 dns_state: str) -> Tuple[str, str, str, str]:
        wifi_state = wifi.get("state", "").lower()
        wifi_connected = ("connected" in wifi_state) if wifi_state else True

        # Signal correlation hint — appended to reason when signal is weak
        sig_hint = ""
        sig_corr = self.signal_correlated_with_issue()
        if sig_corr:
            sig_hint = f" [Wi-Fi: {sig_corr}]"

        if not wifi_connected:
            return "DOWN", "Wi-Fi disconnected (link down)", "HIGH", "LINK"

        if not local_ip:
            # Only report as DOWN if pings also fail — avoids false positives
            # during DHCP renewal or when IPv6 is the primary route
            any_ping = gw_ok or inet_ok or inet2_ok
            if not any_ping:
                return "DOWN", "No local IPv4 on default route (adapter/DHCP issue)", "HIGH", "LINK"
            # else: route table glitch but connectivity works — log as INFO, not DOWN

        if gw and (not gw_ok) and (not inet_ok) and (not inet2_ok):
            return "DOWN", f"Gateway unreachable and internet down (router/Wi-Fi issue){sig_hint}", "HIGH", "GATEWAY"

        if (not inet_ok) and (not inet2_ok) and (gw_ok or not gw):
            return "DOWN", f"Internet unreachable (ISP/WAN outage) while local network seems up{sig_hint}", "HIGH", "ISP"

        if (inet_ok or inet2_ok) and dns_state == "FAIL":
            return "DEGRADED", f"DNS failing while internet reachable (DNS issue){sig_hint}", "WARN", "DNS"
        if (inet_ok or inet2_ok) and dns_state == "SLOW":
            return "DEGRADED", f"DNS slow/timeouts (intermittent DNS issue){sig_hint}", "INFO", "DNS"

        loss1 = self._roll_loss("inet1")
        loss2 = self._roll_loss("inet2")
        if max(loss1, loss2) >= 0.25:
            return "DEGRADED", f"Packet loss detected (internet) ~{max(loss1, loss2)*100:.0f}% (last 60s){sig_hint}", "WARN", "DEGRADED"

        rtts = [r for r in [gw_rtt, inet_rtt, inet2_rtt] if r is not None]
        mx = max(rtts) if rtts else None
        if mx is not None:
            if mx >= self.thresh_high:
                return "DEGRADED", f"High latency detected (max {mx:.0f} ms){sig_hint}", "WARN", "DEGRADED"
            if mx >= self.thresh_elevated:
                return "DEGRADED", f"Latency elevated (max {mx:.0f} ms){sig_hint}", "INFO", "DEGRADED"

        if gw and (not gw_ok) and (inet_ok or inet2_ok):
            return "DEGRADED", f"Gateway ping failing but internet OK (router ICMP blocked/rate-limited){sig_hint}", "INFO", "GATEWAY"

        return "OK", "Stable", "INFO", "DEGRADED"

    def detect_config_changes(self, gateway_ip: str, dns_servers: List[str]):
        if gateway_ip and gateway_ip != self.last_gateway_seen:
            if self.last_gateway_seen:
                self.log_event("WARN", "CONFIG", "Gateway IP changed", {"old": self.last_gateway_seen, "new": gateway_ip})
            self.last_gateway_seen = gateway_ip

        if dns_servers != self.last_dns_seen:
            if self.last_dns_seen:
                self.log_event("WARN", "CONFIG", "DNS servers changed", {"old": self.last_dns_seen, "new": dns_servers})
            self.last_dns_seen = dns_servers[:]

        if self.baseline_gateway and gateway_ip and gateway_ip != self.baseline_gateway:
            if not self._baseline_gw_warn_fired:
                self._baseline_gw_warn_fired = True
                self.log_event("WARN", "CONFIG", "Current gateway differs from baseline", {"baseline": self.baseline_gateway, "current": gateway_ip})
        elif self.baseline_gateway and gateway_ip and gateway_ip == self.baseline_gateway:
            self._baseline_gw_warn_fired = False

        if self.baseline_dns and dns_servers and dns_servers != self.baseline_dns:
            if not self._baseline_dns_warn_fired:
                self._baseline_dns_warn_fired = True
                self.log_event("WARN", "CONFIG", "Current DNS differs from baseline", {"baseline": self.baseline_dns, "current": dns_servers})
        elif self.baseline_dns and dns_servers and dns_servers == self.baseline_dns:
            self._baseline_dns_warn_fired = False

    def detect_flapping(self, status: str):
        t = time.time()
        self.flap_window.append((t, status))
        self.flap_window = [(ts, st) for (ts, st) in self.flap_window if t - ts <= 300]

        transitions = 0
        prev = None
        for _, st in self.flap_window:
            if prev is None:
                prev = st
                continue
            if st != prev:
                transitions += 1
                prev = st

        if transitions >= 6:
            if (t - self._last_flap_log_at) >= 60:
                self._last_flap_log_at = t
                # NOTE: flapping is an event, not an incident
                self.log_event("WARN", "DEGRADED", "Frequent network state changes (flapping)", {"transitions_last_5min": transitions})

    # ---------- Wi-Fi signal & BSSID tracking ----------

    def track_signal(self, signal_pct: int):
        """Track Wi-Fi signal strength over time."""
        if signal_pct < 0:
            return
        t = time.time()
        self.signal_history.append((t, signal_pct))
        # Keep last 5 minutes
        self.signal_history = [(ts, s) for ts, s in self.signal_history if t - ts <= 300]

    def get_signal_avg(self, window_sec: int = 60) -> Optional[float]:
        """Average signal % over last N seconds."""
        t = time.time()
        vals = [s for ts, s in self.signal_history if t - ts <= window_sec]
        return sum(vals) / len(vals) if vals else None

    def get_signal_min(self, window_sec: int = 60) -> Optional[int]:
        """Min signal % over last N seconds."""
        t = time.time()
        vals = [s for ts, s in self.signal_history if t - ts <= window_sec]
        return min(vals) if vals else None

    def signal_correlated_with_issue(self) -> Optional[str]:
        """Check if current issues correlate with weak Wi-Fi signal."""
        avg = self.get_signal_avg(60)
        mn = self.get_signal_min(60)
        if avg is None:
            return None
        if avg < 30:
            return f"Very weak Wi-Fi signal ({avg:.0f}% avg) — likely cause of instability"
        if avg < 50 and mn is not None and mn < 25:
            return f"Weak Wi-Fi signal ({avg:.0f}% avg, dipped to {mn}%) — probable cause"
        if avg < 60:
            return f"Below-average Wi-Fi signal ({avg:.0f}% avg) — may contribute to issues"
        return None

    def detect_bssid_change(self, bssid: str, ssid: str):
        """Detect BSSID changes — potential evil twin AP attack."""
        if not bssid:
            return
        bssid_upper = bssid.upper().strip()

        # Set baseline on first observation
        if not self.baseline_bssid:
            self.baseline_bssid = bssid_upper
            self.last_bssid_seen = bssid_upper
            self.log_event("INFO", "CONFIG", "Wi-Fi BSSID baseline set",
                           {"bssid": bssid_upper, "ssid": ssid})
            return

        if bssid_upper != self.last_bssid_seen:
            old_bssid = self.last_bssid_seen
            self.last_bssid_seen = bssid_upper

            if bssid_upper != self.baseline_bssid:
                # BSSID changed from baseline — possible evil twin or roaming
                self.log_event("HIGH", "SECURITY",
                    "BSSID changed! Possible evil twin AP or Wi-Fi roaming",
                    {"baseline_bssid": self.baseline_bssid,
                     "previous_bssid": old_bssid,
                     "current_bssid": bssid_upper,
                     "ssid": ssid,
                     "warning": "If you have only ONE router, this is suspicious — "
                                "someone may have set up a fake access point with "
                                "the same SSID to intercept your traffic."})
            else:
                # Returned to baseline
                if old_bssid != self.baseline_bssid:
                    self.log_event("INFO", "CONFIG", "BSSID returned to baseline",
                                   {"bssid": bssid_upper, "ssid": ssid})

    # ---------- Incident logic ----------
    def _sev_rank(self, s: str) -> int:
        return {"INFO": 1, "WARN": 2, "HIGH": 3}.get(s, 0)

    def _sev_max(self, a: str, b: str) -> str:
        return a if self._sev_rank(a) >= self._sev_rank(b) else b

    def on_state_update(self, status: str, category: str, severity: str, reason: str, details: Dict):
        """
        Called every sample cycle after classify().
        Creates/updates incidents based on category and reason combinations.
        """
        # Normalize variable reasons so fluctuating values don't create separate incidents
        # Strip Wi-Fi signal hint first
        normalized_reason = reason.split(" [Wi-Fi:")[0] if "[Wi-Fi:" in reason else reason

        # Group all latency issues into ONE incident type (elevated + high share the same root cause)
        if "High latency" in normalized_reason or "Latency elevated" in normalized_reason:
            normalized_reason = "Latency issue"
        elif "Packet loss detected" in normalized_reason:
            normalized_reason = "Packet loss detected"
        elif "Gateway unreachable" in normalized_reason:
            normalized_reason = "Gateway unreachable"
        elif "Internet unreachable" in normalized_reason:
            normalized_reason = "Internet unreachable"
        elif "DNS slow" in normalized_reason or "DNS failing" in normalized_reason:
            normalized_reason = "DNS issue"
        elif "No local IPv4" in normalized_reason:
            normalized_reason = "No network interface"

        key = (category, normalized_reason)
        
        # Start incident when leaving OK — only for WARN and HIGH severity
        if status in ("DEGRADED", "DOWN"):
            if self._sev_rank(severity) < 2:  # Skip INFO-level
                return

            # Create new incident if this (category, reason) combination doesn't exist
            if key not in self.active_incidents:
                inc = Incident(
                    id=0,
                    start_time=now_ts(),
                    end_time="",
                    duration="",
                    severity=severity,
                    category=category,
                    start_status=status,
                    end_status="OK",
                    cause=reason,
                    details={
                        "start_reason": reason,
                        "start_category": category,
                        "start_severity": severity,
                        **(details or {}),
                    },
                    cause_timeline=[{
                        "timestamp": now_ts(),
                        "category": category,
                        "reason": reason
                    }]
                )
                self._db_insert_incident(inc)
                self.active_incidents[key] = inc.id
                self.incidents.append(inc)
            else:
                # Update existing incident with same category/reason
                incident_id = self.active_incidents[key]
                inc = self._find_incident(incident_id)
                if inc:
                    inc.severity = self._sev_max(inc.severity, severity)
                    inc.details["latest_reason"] = reason
                    inc.details["latest_category"] = category
                    inc.details["latest_severity"] = severity
                    inc.cause = reason

                    # Add to cause timeline if reason changed
                    if inc.cause_timeline:
                        last_entry = inc.cause_timeline[-1]
                        if last_entry["reason"] != reason:
                            inc.cause_timeline.append({
                                "timestamp": now_ts(),
                                "category": category,
                                "reason": reason
                            })
                    self._db_update_incident(inc)
                    self.active_incidents[key] = inc.id

        # End incidents on recovery to OK - close ALL active incidents
        if status == "OK":
            incidents_to_close = list(self.active_incidents.items())

            for (cat, rsn), incident_id in incidents_to_close:
                inc = self._find_incident(incident_id)
                if inc and not inc.end_time:
                    inc.end_time = now_ts()
                    inc.duration = duration_str(inc.start_time, inc.end_time)
                    inc.details["end_reason"] = reason
                    self._db_update_incident(inc)
                del self.active_incidents[(cat, rsn)]

    def _find_incident(self, incident_id: int) -> Optional[Incident]:
        for inc in reversed(self.incidents.snapshot()):
            if inc.id == incident_id:
                return inc
        return None

    # ---------- Auto Export Methods ----------
    def auto_export_check(self, enabled_var, hour_var, folder_var):
        """Check if auto export should run and execute if needed"""
        if not enabled_var.get():  # Use UI variable
            return
            
        current_time = datetime.now()
        
        # Check if it's export hour AND minute
        minute_key = current_time.strftime("%Y%m%d_%H%M")
        
        if (
            current_time.hour == self.export_hour and
            current_time.minute == self.export_minute and
            self.last_export_minute_key != minute_key
        ):
            self.last_export_minute_key = minute_key
            self.run_auto_export(folder_var)
                
    def run_auto_export(self, folder_var):
        """Execute automatic export"""
        try:
            # Get export folder from UI variable
            export_folder = folder_var.get()
            
            # Create export folder if it doesn't exist
            os.makedirs(export_folder, exist_ok=True)
            
            # Generate export filename
            current_time = datetime.now()
            filename = f"network_export_{current_time.strftime('%Y%m%d_%H%M')}.json"
            filepath = os.path.join(export_folder, filename)
            
            # Prepare export data
            export_data = self._prepare_export_data(current_time)

            # Write export file (atomic: temp + fsync + os.replace)
            atomic_write_json(filepath, export_data)

            # Update last export timestamp
            self.last_export_timestamp = current_time
            
            # Log export event
            self.log_event("INFO", "EXPORT", "Auto export completed", {
                "filename": filename,
                "incidents_count": len(export_data["incidents"]),
                "events_count": len(export_data["events"])
            })

        except (OSError, TypeError, KeyError) as e:
            self.log_event("HIGH", "EXPORT", "Auto export failed", {"error": str(e)})
            
    def _prepare_export_data(self, current_time: datetime) -> Dict[str, Any]:
        """Prepare data for export"""
        # Filter incidents since last export
        incidents_snap = self.incidents.snapshot()
        incidents_to_export = []
        if self.last_export_timestamp:
            # Only include incidents after last export
            for inc in incidents_snap:
                inc_start = parse_ts(inc.start_time)
                if inc_start and inc_start >= self.last_export_timestamp:
                    incidents_to_export.append(asdict(inc))
        else:
            # Include all incidents if no previous export
            incidents_to_export = [asdict(inc) for inc in incidents_snap]
            
        # Filter events since last export — snapshot once, iterate the copy.
        events_snap = self.events.snapshot()
        events_to_export = []
        if self.last_export_timestamp:
            for event in events_snap:
                event_time = parse_ts(event.timestamp)
                if event_time and event_time >= self.last_export_timestamp:
                    events_to_export.append(asdict(event))
        else:
            events_to_export = [asdict(event) for event in events_snap]
            
        # Calculate statistics
        stats = self._calculate_export_statistics(incidents_to_export)
        
        # Determine period start/end
        period_start = self.last_export_timestamp.strftime("%Y-%m-%d %H:%M:%S") if self.last_export_timestamp else incidents_to_export[0]["start_time"] if incidents_to_export else current_time.strftime("%Y-%m-%d %H:%M:%S")
        period_end = current_time.strftime("%Y-%m-%d %H:%M:%S")
        
        return {
            "export_time": current_time.strftime("%Y-%m-%d %H:%M:%S"),
            "period_start": period_start,
            "period_end": period_end,
            "incidents": incidents_to_export,
            "events": events_to_export,
            "stats": stats
        }
        
    def _calculate_export_statistics(self, incidents: List[Dict]) -> Dict[str, Any]:
        """Calculate statistics for export"""
        if not incidents:
            return {
                "total_incidents": 0,
                "incident_by_category": {},
                "average_duration_seconds": 0.0,
                "incidents_per_hour": {f"{i:02d}": 0 for i in range(24)}
            }
            
        # Count incidents by category
        incident_by_category = {}
        for inc in incidents:
            cat = inc["category"]
            incident_by_category[cat] = incident_by_category.get(cat, 0) + 1
            
        # Calculate average duration
        durations = []
        for inc in incidents:
            if inc["end_time"] and inc["start_time"]:
                start = parse_ts(inc["start_time"])
                end = parse_ts(inc["end_time"])
                if start and end:
                    durations.append((end - start).total_seconds())
                    
        avg_duration = sum(durations) / len(durations) if durations else 0.0
        
        # Count incidents per hour
        incidents_per_hour = {f"{i:02d}": 0 for i in range(24)}
        for inc in incidents:
            start_time = parse_ts(inc["start_time"])
            if start_time:
                hour_key = f"{start_time.hour:02d}"
                incidents_per_hour[hour_key] += 1
                
        return {
            "total_incidents": len(incidents),
            "incident_by_category": incident_by_category,
            "average_duration_seconds": avg_duration,
            "incidents_per_hour": incidents_per_hour
        }

    # ---------- Enhanced Intelligence Methods ----------
    def get_rolling_stats(self) -> Dict[str, Any]:
        """Get comprehensive rolling statistics for intelligence analysis"""
        return {
            'gw_loss_percent': self._roll_loss('gw') * 100,
            'inet1_loss_percent': self._roll_loss('inet1') * 100,
            'inet2_loss_percent': self._roll_loss('inet2') * 100,
            'gw_max_latency': self._roll_max_rtt('gw') or 0,
            'inet1_max_latency': self._roll_max_rtt('inet1') or 0,
            'inet2_max_latency': self._roll_max_rtt('inet2') or 0,
            'max_latency_ms': max([self._roll_max_rtt('gw') or 0, 
                                   self._roll_max_rtt('inet1') or 0, 
                                   self._roll_max_rtt('inet2') or 0]),
            'packet_loss_percent': max(self._roll_loss('inet1'), self._roll_loss('inet2')) * 100,
            'dns_fail_rate': self._get_dns_fail_rate(),
            'state_transitions': len([i for i in range(len(self.flap_window)-1) 
                                    if self.flap_window[i][1] != self.flap_window[i+1][1]])
        }
    
    def _get_dns_fail_rate(self) -> float:
        """Calculate DNS failure rate from recent samples"""
        recent_samples = [s for s in self.samples.snapshot()[-30:] if s.dns_state in ['OK', 'FAIL', 'SLOW']]
        if not recent_samples:
            return 0.0
        fails = sum(1 for s in recent_samples if s.dns_state == 'FAIL')
        return (fails / len(recent_samples)) * 100
    
    def enhance_sample_with_intelligence(self, sample: Sample) -> Sample:
        """Enhance a sample with intelligence analysis"""
        # Convert sample to dict for analysis
        sample_dict = {
            'local_ip': sample.local_ip,
            'gateway_ip': sample.gateway_ip,
            'dns_servers': sample.dns_servers,
            'wifi_state': sample.wifi_state,
            'gw_ok': sample.gw_ok,
            'gw_rtt': sample.gw_rtt,
            'inet_ok': sample.inet_ok,
            'inet_rtt': sample.inet_rtt,
            'inet2_ok': sample.inet2_ok,
            'inet2_rtt': sample.inet2_rtt,
            'dns_state': sample.dns_state,
            'status': sample.status,
            'wifi_signal': sample.wifi_signal,
            'iface': sample.iface
        }
        
        rolling_stats = self.get_rolling_stats()
        
        # Track configuration and state changes
        current_time = time.time()
        self.intelligence.track_configuration(
            sample.gateway_ip, sample.dns_servers, sample.local_ip, current_time
        )
        self.intelligence.track_state_changes(sample.status, current_time)
        
        # Detect anomalies
        anomalies = self.intelligence.detect_anomalies(sample_dict, rolling_stats)
        
        # Calculate root cause probabilities
        root_cause = self.intelligence.calculate_root_cause_probability(
            sample_dict, rolling_stats, anomalies
        )
        
        # Generate explanation
        explanation = self.intelligence.generate_explanation(
            sample_dict, rolling_stats, anomalies, root_cause
        )
        
        # Get suspicion level
        suspicion_level = self.intelligence.detect_suspicious_indicators(current_time).suspicion_level()
        
        # Update sample with intelligence data
        sample.root_cause = root_cause
        sample.explanation = explanation
        sample.suspicion_level = suspicion_level
        sample.anomaly_flags = anomalies
        
        return sample
    
    def generate_ai_export(self) -> Dict[str, Any]:
        """Generate AI-friendly export data"""
        samples_snap = self.samples.snapshot()
        if not samples_snap:
            return {}

        current_sample = samples_snap[-1]
        rolling_stats = self.get_rolling_stats()
        incidents_data = [asdict(inc) for inc in self.incidents.snapshot()]

        # Handle missing intelligence engine gracefully
        if self.intelligence:
            try:
                return self.intelligence.generate_ai_export(
                    asdict(current_sample),
                    rolling_stats,
                    incidents_data,
                    current_sample.anomaly_flags or AnomalyFlags(),
                    current_sample.root_cause or RootCauseProbability()
                )
            except (AttributeError, TypeError, KeyError) as e:
                print(f"Intelligence export failed: {e}")
                # Fall back to basic export
        
        # Basic AI-friendly export without intelligence engine
        return {
            "summary": {
                "timestamp": current_sample.timestamp,
                "status": current_sample.status,
                "reason": current_sample.reason,
                "samples_collected": len(self.samples),
                "incidents_count": len(self.incidents),
                "events_count": len(self.events)
            },
            "current_metrics": {
                "local_ip": current_sample.local_ip,
                "gateway_ip": current_sample.gateway_ip,
                "dns_servers": current_sample.dns_servers,
                "wifi_state": current_sample.wifi_state,
                "wifi_signal": current_sample.wifi_signal,
                "wifi_ssid": current_sample.wifi_ssid,
                "gateway_ping": {"ok": current_sample.gw_ok, "rtt_ms": current_sample.gw_rtt},
                "internet_ping_1": {"ok": current_sample.inet_ok, "rtt_ms": current_sample.inet_rtt},
                "internet_ping_2": {"ok": current_sample.inet2_ok, "rtt_ms": current_sample.inet2_rtt},
                "dns_state": current_sample.dns_state
            },
            "rolling_stats": rolling_stats,
            "recent_incidents": incidents_data[-5:],  # Last 5 incidents
            "baseline": {
                "gateway": self.baseline_gateway,
                "dns_servers": self.baseline_dns
            }
        }
# Base class for App depending on available GUI framework
if HAS_CTK:
    AppBase = ctk.CTkFrame
else:
    AppBase = tk.Frame

class App(AppBase):
    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent
        parent.title("Network Stability Monitor Pro")
        parent.geometry("1280x780")
        parent.minsize(800, 500)
        
        # Remove aggressive focus management to prevent ghost trails
        # Just set window normally without topmost tricks
        
        self.state_path = str(data_dir() / "net_stability_state.json")
        self.engine = NetworkStabilityEngine(self.state_path)

        self.running = True
        self.work_q: "queue.Queue[str]" = queue.Queue()
        self._sampling = False  # a check is waiting or running
        # DNS servers change rarely; ask Windows every 15 s, not on every check.
        self._dns_cache: Tuple[float, List[str]] = (0.0, [])
        # Event table row id -> the event that row shows.
        self._event_rows: Dict[str, Any] = {}

        self.interval_ms = tk.IntVar(value=3000)
        self.ping_timeout_ms = tk.IntVar(value=1500)

        # Auto export configuration
        self.auto_export_enabled = tk.BooleanVar(value=AUTO_EXPORT_ENABLED)
        _h, _m = 23, 30
        try:
            _h, _m = int(AUTO_EXPORT_TIME.split(":")[0]), int(AUTO_EXPORT_TIME.split(":")[1])
        except (ValueError, IndexError, AttributeError):
            pass
        self.auto_export_hour = tk.IntVar(value=_h)
        self.auto_export_minute = tk.IntVar(value=_m)
        self.export_folder = tk.StringVar(value=EXPORT_FOLDER)

        # Latency threshold variables
        self.thresh_elevated = tk.IntVar(value=200)
        self.thresh_high = tk.IntVar(value=400)

        # Filled in by _await_network; asking Windows takes a second or more.
        self.gateway = tk.StringVar(value="")
        self.localip = tk.StringVar(value="")
        self.iface = tk.StringVar(value="")
        self.dns_text = tk.StringVar(value="")
        self._network_facts: Optional[Tuple[str, str, str, List[str]]] = None

        self.target1 = tk.StringVar(value="8.8.8.8")
        self.target2 = tk.StringVar(value="1.1.1.1")
        self.dns_domain = tk.StringVar(value="google.com")
        self._use_settings(check_settings(self.engine.settings)[0])

        self._last_sample: Optional[Sample] = None
        self._last_diag: Dict[str, str] = {}
        self._refresh_counter: int = 0

        # log filter state
        self.filter_category = tk.StringVar(value="ALL")
        self.filter_severity = tk.StringVar(value="ALL")

        self._build_ui()

        threading.Thread(target=self._worker_loop, daemon=True).start()
        # Monitoring starts as soon as the network lookup is back
        threading.Thread(target=self._detect_network, daemon=True).start()
        self.after(50, self._await_network)
        # Wi-Fi analyzer auto-refresh
        self.after(20000, self._wifi_auto_refresh)

    def _detect_network(self):
        """Look up gateway, local IP, interface and DNS (background thread)."""
        gw = get_default_gateway() or ""
        ip, ifname = get_default_route_interface_ip()
        self._network_facts = (gw, ip, ifname, get_dns_servers())

    def _await_network(self):
        """Show the network facts once they are known, then start monitoring."""
        if self._network_facts is None:
            self.after(50, self._await_network)
            return
        gw, ip, ifname, dns = self._network_facts
        for var, value in ((self.gateway, gw), (self.localip, ip),
                           (self.iface, ifname), (self.dns_text, ", ".join(dns))):
            if not var.get().strip():  # keep anything typed in the meantime
                var.set(value)

        self.engine.start_baseline(gw, dns, ip)

        # Log startup event
        self.engine.log_event(
            "INFO",
            "CONFIG",
            "Network Monitor Started",
            {
                "gateway": gw,
                "local_ip": ip,
                "interface": ifname,
                "dns_servers": dns,
                "has_intelligence": self.engine.intelligence is not None,
                "monitoring_interval_ms": read_int(self.interval_ms, 3000)
            }
        )
        self.tick()

    def _build_ui(self):
        # --- Top bar: single compact row with essential info ---
        top = ctk.CTkFrame(self)
        top.pack(fill="x", padx=6, pady=(4, 2))

        # Left side: key network info as compact labels
        info = ctk.CTkFrame(top, fg_color="transparent")
        info.pack(side="left", fill="x", expand=True)
        for lbl, var in [("IP", self.localip), ("GW", self.gateway), ("DNS", self.dns_text)]:
            ctk.CTkLabel(info, text=lbl, font=("Segoe UI", 11), text_color=ui_theme.TEXT_FAINT).pack(side="left", padx=(6,1))
            ctk.CTkEntry(info, textvariable=var, width=100, height=24, font=("Segoe UI", 11)).pack(side="left", padx=(0,4))
        ctk.CTkLabel(info, text="Targets", font=("Segoe UI", 11), text_color=ui_theme.TEXT_FAINT).pack(side="left", padx=(6,1))
        ctk.CTkEntry(info, textvariable=self.target1, width=70, height=24, font=("Segoe UI", 11)).pack(side="left", padx=(0,2))
        ctk.CTkEntry(info, textvariable=self.target2, width=70, height=24, font=("Segoe UI", 11)).pack(side="left", padx=(0,4))

        # Right side: buttons always visible
        btn_frame = ctk.CTkFrame(top, fg_color="transparent")
        btn_frame.pack(side="right")
        ctk.CTkButton(btn_frame, text="Settings", command=self.show_settings, width=70, height=26).pack(side="left", padx=2)
        ctk.CTkButton(btn_frame, text="AI Export", command=self.ai_export, width=70, height=26).pack(side="left", padx=2)
        ctk.CTkButton(btn_frame, text="Export", command=self.export_report, width=60, height=26).pack(side="left", padx=2)

        # --- Plain-language verdict banner (the single top-line answer) ---
        self._build_verdict_banner()

        # Fill a table the moment its tab opens instead of at the next timer tick.
        nb = self.nb = ctk.CTkTabview(self, command=self._on_tab)
        nb.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self.tab_overview = nb.add("Overview")
        self.tab_incidents = nb.add("Incidents (combined)")
        self.tab_events = nb.add("Events (config/meta)")
        self.tab_diagnostics = nb.add("Diagnostics")
        self.tab_patterns = nb.add("Patterns")
        self.tab_wifi = nb.add("Wi-Fi Analyzer")
        self.patterns: Optional[NetworkPatternAnalyzer] = None  # built when its tab opens first

        self._build_overview()
        self._build_incidents()
        self._build_events()
        self._build_diagnostics()
        self._build_wifi_analyzer()

        self.pack(fill="both", expand=True)

    # ---------------------
    # Plain-language verdict banner
    # ---------------------

    def _build_verdict_banner(self):
        """Build the top verdict banner — one colour, one line, always visible."""
        banner = ctk.CTkFrame(self, corner_radius=8)
        banner.pack(fill="x", padx=6, pady=(0, 4))
        self.verdict_banner = banner
        self._verdict_detail_visible = False

        head = ctk.CTkFrame(banner, fg_color="transparent")
        head.pack(fill="x", padx=12, pady=(8, 2))

        self.verdict_state_label = ctk.CTkLabel(
            head, text="…  Checking", font=("Segoe UI", 13, "bold"))
        self.verdict_state_label.pack(side="left")

        self.verdict_detail_btn = ctk.CTkButton(
            head, text="Why?", width=54, height=24,
            command=self._toggle_verdict_detail)
        self.verdict_detail_btn.pack(side="right")

        self.verdict_headline_label = ctk.CTkLabel(
            head, text="Checking your network…", font=("Segoe UI", 13),
            anchor="w", justify="left", wraplength=1000)
        self.verdict_headline_label.pack(side="left", padx=(12, 8))

        self.verdict_action_label = ctk.CTkLabel(
            banner, text="", font=("Segoe UI", 12),
            anchor="w", justify="left", wraplength=1180)
        self.verdict_action_label.pack(fill="x", padx=12, pady=(0, 8))

        # Detail row is packed only while toggled open.
        self.verdict_detail_label = ctk.CTkLabel(
            banner, text="", font=("Segoe UI", 12),
            anchor="w", justify="left", wraplength=1180)

    def _toggle_verdict_detail(self):
        """Show or hide the "why we think this" detail row."""
        if self._verdict_detail_visible:
            self.verdict_detail_label.pack_forget()
            self.verdict_detail_btn.configure(text="Why?")
        else:
            self.verdict_detail_label.pack(fill="x", padx=12, pady=(0, 8))
            self.verdict_detail_btn.configure(text="Hide")
        self._verdict_detail_visible = not self._verdict_detail_visible

    def _update_verdict_banner(self, verdict: Verdict):
        """Repaint the banner from *verdict* (state colour, icon, five slots)."""
        color = verdict.color
        text_color = contrast_text_color(color)
        self.verdict_banner.configure(fg_color=color)

        self.verdict_state_label.configure(
            text=f"{verdict.icon}  {verdict.short_label}", text_color=text_color)
        self.verdict_headline_label.configure(
            text=verdict.headline, text_color=text_color)

        action = verdict.action
        if verdict.capability_note:
            note = f"Note: {verdict.capability_note}"
            action = f"{action}    {note}" if action else note
        self.verdict_action_label.configure(text=action, text_color=text_color)

        detail_bits = [b for b in (verdict.evidence, verdict.detail) if b]
        self.verdict_detail_label.configure(
            text="\n".join(detail_bits), text_color=text_color)

    def _build_overview(self):
        f = self.tab_overview

        # Use scrollable frame for the whole overview
        scroll = ctk.CTkScrollableFrame(f)
        scroll.pack(fill="both", expand=True, padx=5, pady=5)

        # --- Status bar ---
        row = ctk.CTkFrame(scroll)
        row.pack(fill="x", padx=5, pady=(5, 2))

        self.status_label = ctk.CTkLabel(row, text="Status: (initializing)",
                                         font=("Segoe UI", 14, "bold"))
        self.status_label.pack(side="left")

        self.reason_label = ctk.CTkLabel(row, text="", font=("Segoe UI", 12))
        self.reason_label.pack(side="left", padx=15)

        # --- Dashboard cards (6 metric cards, spacious 3x2 grid) ---
        dash_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        dash_frame.pack(fill="x", padx=5, pady=(2, 4))

        self.dash_values = {}
        self.dash_pills = {}
        # Plain-language label first; the technical code name rides underneath
        # so a non-technical reader isn't met with "GW RTT".
        cards = [
            ("Router", "gateway ping", "gw_rtt"),
            ("Internet", "primary link", "inet1_rtt"),
            ("Internet", "backup link", "inet2_rtt"),
            ("Wi-Fi signal", "signal strength", "wifi_sig"),
            ("Lost data", "packet loss", "pkt_loss"),
            ("Address lookups", "DNS", "dns_st"),
        ]
        for i, (title, sub, key) in enumerate(cards):
            r, c = divmod(i, 3)
            card = ctk.CTkFrame(dash_frame, fg_color=ui_theme.SURFACE,
                                corner_radius=10, border_width=1,
                                border_color=ui_theme.BORDER)
            card.grid(row=r, column=c, padx=6, pady=6, sticky="nsew")
            dash_frame.columnconfigure(c, weight=1)

            top = ctk.CTkFrame(card, fg_color="transparent")
            top.pack(fill="x", padx=12, pady=(10, 0))
            names = ctk.CTkFrame(top, fg_color="transparent")
            names.pack(side="left", anchor="w")
            ctk.CTkLabel(names, text=title, anchor="w", text_color=ui_theme.TEXT,
                         font=(ui_theme.FONT_FAMILY, 13, "bold")).pack(anchor="w")
            ctk.CTkLabel(names, text=sub, anchor="w", text_color=ui_theme.TEXT_FAINT,
                         font=(ui_theme.FONT_FAMILY, 11)).pack(anchor="w")
            pill = ctk.CTkLabel(top, text="", width=96, corner_radius=8,
                                fg_color=ui_theme.SURFACE_ALT,
                                text_color=ui_theme.TEXT_FAINT,
                                font=(ui_theme.FONT_FAMILY, 12, "bold"))
            pill.pack(side="right", anchor="e")
            self.dash_pills[key] = pill

            val_lbl = ctk.CTkLabel(card, text="--", anchor="w",
                                   text_color=ui_theme.TEXT_MUTED,
                                   font=(ui_theme.FONT_FAMILY, 26, "bold"))
            val_lbl.pack(anchor="w", padx=12, pady=(2, 12))
            self.dash_values[key] = val_lbl

        # --- Live chart (last 5 minutes) ---
        chart_frame = ctk.CTkFrame(scroll)
        chart_frame.pack(fill="x", padx=5, pady=(2, 4))
        ctk.CTkLabel(chart_frame, text="Live — Last 5 Minutes",
                     font=("Segoe UI", 12, "bold"), text_color=ui_theme.TEXT_FAINT).pack(
                         anchor="w", padx=10, pady=(4, 0))

        self.live_chart_canvas = tk.Canvas(chart_frame, height=180, bg=ui_theme.INSET,
                                           highlightthickness=0)
        self.live_chart_canvas.pack(fill="x", padx=8, pady=(2, 6))
        self._live_chart_width = 0
        self.live_chart_canvas.bind("<Configure>",
            lambda e: setattr(self, '_live_chart_width', e.width))

        # --- Compact info grid (secondary details) ---
        # Quieter than the metric cards on purpose: a darker, borderless panel
        # with palette tokens, so it reads as secondary reference, not a card.
        info_frame = ctk.CTkFrame(scroll, fg_color=ui_theme.SURFACE_ALT,
                                  corner_radius=8)
        info_frame.pack(fill="x", padx=5, pady=(2, 4))

        grid = ctk.CTkFrame(info_frame, fg_color="transparent")
        grid.pack(fill="x", padx=12, pady=8)
        grid.columnconfigure(1, weight=1)
        grid.columnconfigure(3, weight=1)

        self.kv = {}
        # Two-column layout for compact display
        left_fields = [
            ("Wi-Fi", "wifi"), ("SSID", "ssid"), ("BSSID", "bssid"),
            ("Channel / Band", "channel_band"), ("Signal quality", "signal_quality"),
        ]
        right_fields = [
            ("Local IP", "local"), ("Iface", "iface"), ("Gateway", "gw"),
            ("DNS servers", "dns_servers"), ("Suspicion", "suspicion"),
            ("Root cause", "root_cause"),
        ]

        for r, (label, key) in enumerate(left_fields):
            ctk.CTkLabel(grid, text=label, font=(ui_theme.FONT_FAMILY, 12),
                         text_color=ui_theme.TEXT_MUTED).grid(row=r, column=0, sticky="w", padx=(0, 6), pady=1)
            v = ctk.CTkLabel(grid, text="—", font=(ui_theme.FONT_FAMILY, 12),
                             text_color=ui_theme.TEXT)
            v.grid(row=r, column=1, sticky="w", padx=(0, 20), pady=1)
            self.kv[key] = v

        for r, (label, key) in enumerate(right_fields):
            ctk.CTkLabel(grid, text=label, font=(ui_theme.FONT_FAMILY, 12),
                         text_color=ui_theme.TEXT_MUTED).grid(row=r, column=2, sticky="w", padx=(0, 6), pady=1)
            v = ctk.CTkLabel(grid, text="—", font=(ui_theme.FONT_FAMILY, 12),
                             text_color=ui_theme.TEXT)
            v.grid(row=r, column=3, sticky="w", pady=1)
            self.kv[key] = v

        # Hidden KV entries still needed by refresh_overview but not displayed as primary
        for key in ["signal", "gw_ping", "inet1", "inet2", "dns"]:
            self.kv[key] = ctk.CTkLabel(grid, text="")  # hidden, not gridded

    def _build_filter_bar(self, parent, on_change):
        """One row to filter a table by category and severity."""
        bar = ctk.CTkFrame(parent, fg_color="transparent")
        bar.pack(fill="x", padx=10, pady=(10, 0))
        for label, values, var in (
                ("Show", ["ALL", "LINK", "GATEWAY", "ISP", "DNS", "DEGRADED", "CONFIG", "SECURITY"],
                 self.filter_category),
                ("Severity", ["ALL", "WARN", "HIGH"], self.filter_severity)):
            ctk.CTkLabel(bar, text=label, text_color=ui_theme.TEXT_MUTED).pack(side="left", padx=(0, 8))
            ctk.CTkSegmentedButton(bar, values=values, variable=var,
                                   command=lambda _value: on_change()).pack(side="left", padx=(0, 20))

    def _sort_tree(self, tree, col, reverse):
        """Sort a Treeview by column on heading click."""
        data = [(tree.set(k, col), k) for k in tree.get_children("")]
        try:
            data.sort(key=lambda t: t[0], reverse=reverse)
        except (TypeError, ValueError):
            pass
        for idx, (_val, k) in enumerate(data):
            tree.move(k, "", idx)
        tree.heading(col, command=lambda: self._sort_tree(tree, col, not reverse))

    def _build_incidents(self):
        f = self.tab_incidents

        self._build_filter_bar(f, self.refresh_incidents)

        # ttk Treeviews render white on Windows unless the theme is switched to
        # "clam" first (the native vista theme ignores background config). The
        # shared helper does that switch. This styles every Treeview in the app.
        ui_theme.apply_dark_treeview_style(self)

        # Create main container for side-by-side layout
        main_container = ctk.CTkFrame(f)
        main_container.pack(fill="both", expand=True, padx=10, pady=10)

        # Left side - Incident tree
        left_frame = ctk.CTkFrame(main_container)
        left_frame.pack(side="left", fill="both", expand=True, padx=(0, 5))

        cols = ("start", "end", "duration", "severity", "category", "cause")
        tree_frame = tk.Frame(left_frame, bg=ui_theme.SURFACE)
        tree_frame.pack(fill="both", expand=True, padx=5, pady=5)
        self.inc_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", height=20)
        inc_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.inc_tree.yview)
        self.inc_tree.configure(yscrollcommand=inc_scroll.set)
        self.inc_tree.pack(side="left", fill="both", expand=True)
        inc_scroll.pack(side="right", fill="y")
        headings = {
            "start": "START",
            "end": "END",
            "duration": "DURATION",
            "severity": "SEVERITY",
            "category": "CATEGORY",
            "cause": "CAUSE (LATEST)",
        }
        widths = {
            "start": 150,
            "end": 150,
            "duration": 80,
            "severity": 80,
            "category": 100,
            "cause": 200,
        }
        for c in cols:
            self.inc_tree.heading(c, text=headings[c],
                                  command=lambda _c=c: self._sort_tree(self.inc_tree, _c, False))
            self.inc_tree.column(c, width=widths[c], stretch=(c == "cause"))
        self.inc_tree.bind("<<TreeviewSelect>>", lambda _e: self.show_incident_details())

        # Configure row tags for coloring
        self.inc_tree.tag_configure("high", foreground=ui_theme.BAD)
        self.inc_tree.tag_configure("warn", foreground=ui_theme.WARN)
        self.inc_tree.tag_configure("info", foreground=ui_theme.TEXT_MUTED)
        self.inc_tree.tag_configure("security", background=ui_theme.BAD_TINT)
        self.inc_tree.tag_configure("open", background=ui_theme.CONTROL)

        # Right side - Incident details + graph
        right_frame = ctk.CTkFrame(main_container)
        right_frame.pack(side="right", fill="both", expand=True, padx=(5, 0))

        ctk.CTkLabel(right_frame, text="Incident Details", font=("Segoe UI", 12, "bold")).pack(pady=(5, 2))

        # Incident graph canvas
        self.inc_graph_canvas = tk.Canvas(right_frame, height=140, bg=ui_theme.INSET,
                                          highlightthickness=0)
        self.inc_graph_canvas.pack(fill="x", padx=5, pady=(2, 4))

        self.inc_details = ctk.CTkTextbox(
            right_frame, height=10, wrap="word",
            fg_color=ui_theme.SURFACE, text_color=ui_theme.TEXT,
            border_color=ui_theme.BORDER, border_width=1, corner_radius=10,
            font=(ui_theme.FONT_FAMILY, 12),
            scrollbar_button_color=ui_theme.TEXT_FAINT,
            scrollbar_button_hover_color=ui_theme.TEXT_MUTED)
        self.inc_details.pack(fill="both", expand=True, padx=5, pady=(0, 5))
        self.inc_details.configure(state="disabled")

        # Bottom - Clear button
        row = ctk.CTkFrame(f)
        row.pack(fill="x", padx=10, pady=(0, 10))
        ctk.CTkButton(row, text="Clear incidents", command=self.clear_incidents).pack(side="left")

    def _build_events(self):
        f = self.tab_events

        self._build_filter_bar(f, self.refresh_events)

        # Create main container for side-by-side layout (like Incidents)
        main_container = ctk.CTkFrame(f)
        main_container.pack(fill="both", expand=True, padx=10, pady=10)

        # Left side - Event tree with better columns
        left_frame = ctk.CTkFrame(main_container)
        left_frame.pack(side="left", fill="both", expand=True, padx=(0, 5))

        cols = ("time", "severity", "category", "title")
        tree_frame = tk.Frame(left_frame, bg=ui_theme.SURFACE)
        tree_frame.pack(fill="both", expand=True, padx=5, pady=5)
        self.event_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", height=20)
        evt_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.event_tree.yview)
        self.event_tree.configure(yscrollcommand=evt_scroll.set)
        self.event_tree.pack(side="left", fill="both", expand=True)
        evt_scroll.pack(side="right", fill="y")
        headings = {
            "time": "TIME",
            "severity": "SEVERITY",
            "category": "CATEGORY",
            "title": "EVENT",
        }
        widths = {
            "time": 150,
            "severity": 80,
            "category": 100,
            "title": 280,
        }
        for c in cols:
            self.event_tree.heading(c, text=headings[c],
                                     command=lambda _c=c: self._sort_tree(self.event_tree, _c, False))
            self.event_tree.column(c, width=widths[c], stretch=(c == "title"))
        self.event_tree.bind("<<TreeviewSelect>>", lambda _e: self.show_event_details())

        # Configure row tags for coloring
        self.event_tree.tag_configure("high", foreground=ui_theme.BAD)
        self.event_tree.tag_configure("warn", foreground=ui_theme.WARN)
        self.event_tree.tag_configure("info", foreground=ui_theme.TEXT_MUTED)
        self.event_tree.tag_configure("security", background=ui_theme.BAD_TINT)
        
        # Right side - Event details with more space
        right_frame = ctk.CTkFrame(main_container)
        right_frame.pack(side="right", fill="both", expand=True, padx=(5, 0))
        
        ctk.CTkLabel(right_frame, text="Event Details", font=("Segoe UI", 12, "bold")).pack(pady=(5, 5))
        self.event_details = ctk.CTkTextbox(
            right_frame, height=15, wrap="word",
            fg_color=ui_theme.SURFACE, text_color=ui_theme.TEXT,
            border_color=ui_theme.BORDER, border_width=1, corner_radius=10,
            font=(ui_theme.FONT_FAMILY, 12),
            scrollbar_button_color=ui_theme.TEXT_FAINT,
            scrollbar_button_hover_color=ui_theme.TEXT_MUTED)
        self.event_details.pack(fill="both", expand=True, padx=5, pady=5)
        self.event_details.configure(state="disabled")

        # Bottom - Clear button
        row = ctk.CTkFrame(f)
        row.pack(fill="x", padx=10, pady=(0, 10))
        ctk.CTkButton(row, text="Clear events", command=self.clear_events).pack(side="left")

    def _build_diagnostics(self):
        f = self.tab_diagnostics

        # Scrollable container
        outer = ctk.CTkScrollableFrame(f)
        outer.pack(fill="both", expand=True, padx=10, pady=10)

        # --- Wi-Fi panel ---
        wifi_panel = ctk.CTkFrame(outer)
        wifi_panel.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(wifi_panel, text="Wi-Fi Info", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=10, pady=(6, 2))
        self.diag_wifi_grid = ctk.CTkFrame(wifi_panel)
        self.diag_wifi_grid.pack(fill="x", padx=10, pady=(0, 8))
        self.diag_wifi_labels: Dict[str, ctk.CTkLabel] = {}
        wifi_fields = ["state", "ssid", "bssid", "signal", "channel", "radio"]
        for idx, key in enumerate(wifi_fields):
            ctk.CTkLabel(self.diag_wifi_grid, text=key.upper(), font=("Segoe UI", 12, "bold")).grid(row=0, column=idx, padx=6, pady=2, sticky="w")
            lbl = ctk.CTkLabel(self.diag_wifi_grid, text="--", font=("Segoe UI", 12))
            lbl.grid(row=1, column=idx, padx=6, pady=2, sticky="w")
            self.diag_wifi_labels[key] = lbl

        # --- Ping results panel ---
        ping_panel = ctk.CTkFrame(outer)
        ping_panel.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(ping_panel, text="Ping Results", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=10, pady=(6, 2))
        self.diag_ping_grid = ctk.CTkFrame(ping_panel)
        self.diag_ping_grid.pack(fill="x", padx=10, pady=(0, 8))
        self.diag_ping_labels: Dict[str, ctk.CTkLabel] = {}
        ping_cols = ["Gateway", "Target 1", "Target 2"]
        for idx, name in enumerate(ping_cols):
            ctk.CTkLabel(self.diag_ping_grid, text=name, font=("Segoe UI", 12, "bold")).grid(row=0, column=idx, padx=14, pady=2, sticky="w")
            lbl = ctk.CTkLabel(self.diag_ping_grid, text="--", font=("Segoe UI", 12))
            lbl.grid(row=1, column=idx, padx=14, pady=2, sticky="w")
            self.diag_ping_labels[name] = lbl

        # --- Rolling stats panel ---
        roll_panel = ctk.CTkFrame(outer)
        roll_panel.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(roll_panel, text="Rolling Stats (last 60s)", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=10, pady=(6, 2))
        self.diag_roll_grid = ctk.CTkFrame(roll_panel)
        self.diag_roll_grid.pack(fill="x", padx=10, pady=(0, 8))
        self.diag_roll_bars: Dict[str, Tuple[tk.Canvas, ctk.CTkLabel]] = {}
        roll_items = [("GW Loss", "gw"), ("Inet1 Loss", "inet1"), ("Inet2 Loss", "inet2")]
        for idx, (label, key) in enumerate(roll_items):
            ctk.CTkLabel(self.diag_roll_grid, text=label, font=("Segoe UI", 12, "bold")).grid(row=idx, column=0, padx=6, pady=2, sticky="w")
            canvas = tk.Canvas(self.diag_roll_grid, width=160, height=16, bg=ui_theme.SURFACE, highlightthickness=0)
            canvas.grid(row=idx, column=1, padx=6, pady=2)
            val_lbl = ctk.CTkLabel(self.diag_roll_grid, text="0%", font=("Segoe UI", 12))
            val_lbl.grid(row=idx, column=2, padx=6, pady=2, sticky="w")
            self.diag_roll_bars[key] = (canvas, val_lbl)
        # Max RTT labels
        self.diag_rtt_labels: Dict[str, ctk.CTkLabel] = {}
        rtt_items = [("GW max RTT", "gw_rtt"), ("Inet1 max RTT", "inet1_rtt"), ("Inet2 max RTT", "inet2_rtt")]
        for idx, (label, key) in enumerate(rtt_items):
            ctk.CTkLabel(self.diag_roll_grid, text=label, font=("Segoe UI", 12, "bold")).grid(row=idx, column=3, padx=12, pady=2, sticky="w")
            lbl = ctk.CTkLabel(self.diag_roll_grid, text="--", font=("Segoe UI", 12))
            lbl.grid(row=idx, column=4, padx=6, pady=2, sticky="w")
            self.diag_rtt_labels[key] = lbl

        # --- DNS panel ---
        dns_panel = ctk.CTkFrame(outer)
        dns_panel.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(dns_panel, text="DNS", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=10, pady=(6, 2))
        self.diag_dns_frame = ctk.CTkFrame(dns_panel)
        self.diag_dns_frame.pack(fill="x", padx=10, pady=(0, 8))
        self.diag_dns_status = ctk.CTkLabel(self.diag_dns_frame, text="--", font=("Segoe UI", 12))
        self.diag_dns_status.pack(anchor="w", padx=6, pady=2)
        self.diag_dns_summary = ctk.CTkLabel(self.diag_dns_frame, text="", font=("Segoe UI", 11), wraplength=0, justify="left")
        self.diag_dns_summary.pack(anchor="w", padx=6, pady=2)

    # ---------------------
    # Wi-Fi Analyzer Tab
    # ---------------------

    def _build_wifi_analyzer(self):
        f = self.tab_wifi
        scroll = ctk.CTkScrollableFrame(f)
        scroll.pack(fill="both", expand=True, padx=10, pady=10)

        # Header
        top = ctk.CTkFrame(scroll, fg_color="transparent")
        top.pack(fill="x", pady=(0, 4))
        ctk.CTkLabel(top, text="Wi-Fi Channel Analyzer",
                     font=("Segoe UI", 14, "bold")).pack(side="left")
        self._wifi_scan_status = ctk.CTkLabel(top, text="", font=("Segoe UI", 11),
                                               text_color=ui_theme.TEXT_FAINT)
        self._wifi_scan_status.pack(side="left", padx=10)
        ctk.CTkButton(top, text="Scan Now", width=80, height=26,
                      command=self._request_wifi_scan).pack(side="right")

        # Recommendation banner
        self._wifi_rec_frame = ctk.CTkFrame(scroll, fg_color=ui_theme.GOOD_TINT, corner_radius=8)
        self._wifi_rec_frame.pack(fill="x", pady=(0, 6))
        self._wifi_rec_lbl = ctk.CTkLabel(self._wifi_rec_frame, text="Click 'Scan Now' to analyze channels",
            font=("Segoe UI", 12, "bold"), text_color=ui_theme.TEXT_FAINT)
        self._wifi_rec_lbl.pack(padx=12, pady=8)

        # Channel scores row
        self._wifi_scores_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._wifi_scores_frame.pack(fill="x", pady=(0, 6))
        self._wifi_score_labels: Dict[int, ctk.CTkLabel] = {}
        for ch in [1, 6, 11]:
            card = ctk.CTkFrame(self._wifi_scores_frame, fg_color=ui_theme.SURFACE, corner_radius=8)
            card.pack(side="left", fill="x", expand=True, padx=3)
            ctk.CTkLabel(card, text=f"Channel {ch}", font=("Segoe UI", 11),
                         text_color=ui_theme.TEXT_FAINT).pack(pady=(6, 0))
            lbl = ctk.CTkLabel(card, text="--", font=("Segoe UI", 18, "bold"),
                               text_color=ui_theme.TEXT_FAINT)
            lbl.pack(pady=(0, 6))
            self._wifi_score_labels[ch] = lbl

        # Channel map (canvas)
        map_frame = ctk.CTkFrame(scroll, fg_color=ui_theme.SURFACE, corner_radius=8)
        map_frame.pack(fill="x", pady=(0, 6))
        ctk.CTkLabel(map_frame, text="Channel Map — 2.4 GHz",
                     font=("Segoe UI", 12, "bold"),
                     text_color=ui_theme.TEXT_FAINT).pack(anchor="w", padx=10, pady=(6, 0))
        self._wifi_canvas = tk.Canvas(map_frame, height=220, bg=ui_theme.INSET, highlightthickness=0)
        self._wifi_canvas.pack(fill="x", padx=8, pady=(2, 8))
        self._wifi_canvas_width = 700
        self._wifi_canvas.bind("<Configure>", lambda e: setattr(self, '_wifi_canvas_width', e.width))

        # Networks table
        table_frame = ctk.CTkFrame(scroll, fg_color=ui_theme.SURFACE, corner_radius=8)
        table_frame.pack(fill="x", pady=(0, 6))
        ctk.CTkLabel(table_frame, text="Visible Networks",
                     font=("Segoe UI", 12, "bold"),
                     text_color=ui_theme.TEXT_FAINT).pack(anchor="w", padx=10, pady=(6, 2))

        tree_frame = ctk.CTkFrame(table_frame, fg_color="transparent")
        tree_frame.pack(fill="x", padx=8, pady=(0, 8))

        cols = ("ssid", "bssid", "channel", "signal", "radio", "auth", "interference")
        headers = ("SSID", "BSSID", "Channel", "Signal", "Radio", "Security", "Interference")
        widths = (160, 130, 60, 60, 80, 100, 90)

        self._wifi_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", height=8)
        for col, hdr, w in zip(cols, headers, widths):
            self._wifi_tree.heading(col, text=hdr)
            self._wifi_tree.column(col, width=w, stretch=(col == "ssid"))
        self._wifi_tree.tag_configure("mine", foreground=ui_theme.GOOD)
        self._wifi_tree.tag_configure("overlap", foreground=ui_theme.WARN)
        self._wifi_tree.tag_configure("clean", foreground=ui_theme.TEXT)
        self._wifi_tree.tag_configure("stale", foreground=ui_theme.TEXT_FAINT)
        self._wifi_tree.pack(fill="x")

        # Store scan data — accumulate across scans for consistency
        self._wifi_networks: List[Dict] = []
        self._wifi_scan_history: List[Tuple[float, List[Dict]]] = []
        self._wifi_accumulated: Dict[str, Dict] = {}  # bssid -> {network_data, last_seen}

        # Auto-scan on tab switch
        self.after(1500, self._request_wifi_scan)

    def _request_wifi_scan(self):
        self._wifi_scan_status.configure(text="Scanning...")
        # Run in thread to avoid blocking
        def do_scan():
            networks = scan_wifi_networks()
            my_ssid = self.ssid.get() if hasattr(self, 'ssid') else ""
            if not my_ssid:
                # Get from current WiFi info
                wifi = netsh_wlan_info()
                my_ssid = wifi.get("ssid", "")
            rec = recommend_channel(networks, my_ssid)
            safe_after(self, 0, lambda: self._on_wifi_scan(networks, rec, my_ssid))
        threading.Thread(target=do_scan, daemon=True).start()

    def _on_wifi_scan(self, networks: List[Dict], rec: Dict, my_ssid: str):
        now = time.time()

        # Accumulate: update seen networks, keep those seen in last 90 seconds
        for net in networks:
            bssid = net.get("bssid", "")
            if bssid:
                self._wifi_accumulated[bssid] = {**net, "_last_seen": now, "_stale": False}

        # Mark stale networks (not seen in this scan but seen recently)
        current_bssids = {n.get("bssid", "") for n in networks}
        stale_cutoff = now - 90  # 90 seconds
        to_remove = []
        for bssid, data in self._wifi_accumulated.items():
            if bssid not in current_bssids:
                if data["_last_seen"] < stale_cutoff:
                    to_remove.append(bssid)
                else:
                    data["_stale"] = True
        for bssid in to_remove:
            del self._wifi_accumulated[bssid]

        # Build merged network list from accumulated data
        merged = list(self._wifi_accumulated.values())
        self._wifi_networks = merged

        self._wifi_scan_history.append((now, networks))
        if len(self._wifi_scan_history) > 20:
            self._wifi_scan_history = self._wifi_scan_history[-20:]

        # Recalculate recommendation using merged (accumulated) networks
        rec = recommend_channel(merged, my_ssid)

        fresh_count = sum(1 for n in merged if not n.get("_stale"))
        stale_count = sum(1 for n in merged if n.get("_stale"))
        now_str = datetime.now().strftime("%H:%M:%S")
        status = f"Last scan: {now_str} — {fresh_count} active"
        if stale_count:
            status += f", {stale_count} recent"
        self._wifi_scan_status.configure(text=status)

        # Update recommendation
        best = rec.get("best", 0)
        current = rec.get("current", 0)
        scores = rec.get("scores", {})
        reason = rec.get("reason", "")

        if current == best and current > 0:
            self._wifi_rec_frame.configure(fg_color=ui_theme.GOOD_TINT)
            self._wifi_rec_lbl.configure(
                text=f"✓ You're on Channel {current} — the best available channel!",
                text_color=ui_theme.GOOD)
        elif best:
            self._wifi_rec_frame.configure(fg_color=ui_theme.WARN_TINT)
            self._wifi_rec_lbl.configure(
                text=f"⚡ Recommendation: Switch to Channel {best}  |  {reason}",
                text_color=ui_theme.WARN)

        # Update score cards
        for ch, lbl in self._wifi_score_labels.items():
            score = scores.get(ch, 0)
            if score >= 80:
                color = ui_theme.GOOD
            elif score >= 50:
                color = ui_theme.WARN
            else:
                color = ui_theme.BAD
            lbl.configure(text=f"{score:.0f}/100", text_color=color)
            # Highlight best channel
            parent = lbl.master
            if ch == best:
                parent.configure(border_width=2, border_color=color)
            else:
                parent.configure(border_width=0)

        # Draw channel map
        self._draw_channel_map(networks, my_ssid, current)

        # Update networks table using merged (accumulated) data
        self._wifi_tree.delete(*self._wifi_tree.get_children())
        merged = list(self._wifi_accumulated.values())
        sorted_nets = sorted(merged, key=lambda n: (
            0 if n.get("ssid") == my_ssid else 1,
            n.get("_stale", False),  # stale networks last
            -n.get("signal_pct", 0)
        ))

        for net in sorted_nets:
            ssid = net.get("ssid", "?")
            is_mine = ssid == my_ssid
            is_stale = net.get("_stale", False)
            ch = net.get("channel", 0)

            # Calculate interference level
            if is_mine:
                interference = "—"
                tag = "mine"
            elif is_stale:
                interference = "?"
                tag = "stale"
            else:
                # Check if overlaps with my channel
                if current and abs(ch - current) < 5:
                    overlap = (5 - abs(ch - current)) / 5.0
                    interference = f"{'High' if overlap > 0.6 else 'Medium' if overlap > 0.3 else 'Low'}"
                    tag = "overlap"
                else:
                    interference = "None"
                    tag = "clean"

            self._wifi_tree.insert("", "end", values=(
                ssid, net.get("bssid", ""),
                ch, f"{net.get('signal_pct', 0)}%",
                net.get("radio", ""), net.get("auth", ""),
                interference
            ), tags=(tag,))

    def _draw_channel_map(self, networks: List[Dict], my_ssid: str, my_channel: int):
        """Draw visual channel map on canvas."""
        canvas = self._wifi_canvas
        canvas.delete("all")
        w = self._wifi_canvas_width
        h = 220

        if w < 100:
            return

        pad_l, pad_r, pad_t, pad_b = 40, 20, 25, 30
        cw = w - pad_l - pad_r
        ch_h = h - pad_t - pad_b

        # Background grid
        for pct in (0, 25, 50, 75, 100):
            y = pad_t + ch_h - (pct / 100.0) * ch_h
            canvas.create_line(pad_l, y, w - pad_r, y, fill=ui_theme.BORDER, dash=(2, 4))
            canvas.create_text(pad_l - 4, y, text=f"{pct}%", anchor="e",
                               fill=ui_theme.TEXT_FAINT, font=("Segoe UI", 7))

        # Channel labels (1-13)
        num_channels = 13
        ch_width = cw / num_channels
        for ch_num in range(1, num_channels + 1):
            x = pad_l + (ch_num - 0.5) * ch_width
            color = ui_theme.TEXT if ch_num in (1, 6, 11) else ui_theme.TEXT_FAINT
            font_weight = "bold" if ch_num in (1, 6, 11) else ""
            canvas.create_text(x, h - 10, text=str(ch_num), fill=color,
                               font=("Segoe UI", 8, font_weight))

        # Draw overlap zones first (semi-transparent wider bars)
        for net in networks:
            ch = net.get("channel", 0)
            sig = net.get("signal_pct", 0)
            ssid = net.get("ssid", "")
            if ch < 1 or ch > 13:
                continue

            is_mine = ssid == my_ssid

            # Overlap zone: channels ch-2 to ch+2 (2.4GHz 22MHz width)
            for overlap_ch in range(max(1, ch - 2), min(14, ch + 3)):
                if overlap_ch == ch:
                    continue
                x = pad_l + (overlap_ch - 1) * ch_width + 2
                bar_w = ch_width - 4
                # Height proportional to signal, but dimmer for overlap
                bar_h = (sig / 100.0) * ch_h * 0.3
                y = pad_t + ch_h - bar_h
                color = "#1a3a1a" if is_mine else "#3a2a1a"  # dim: only the spill-over
                canvas.create_rectangle(x, y, x + bar_w, pad_t + ch_h,
                                       fill=color, outline="")

        # Draw main bars
        strongest = _strongest_by_channel(networks)
        for net in networks:
            ch = net.get("channel", 0)
            sig = net.get("signal_pct", 0)
            ssid = net.get("ssid", "")
            if ch < 1 or ch > 13:
                continue

            is_mine = ssid == my_ssid
            x = pad_l + (ch - 1) * ch_width + 2
            bar_w = ch_width - 4
            bar_h = (sig / 100.0) * ch_h
            y = pad_t + ch_h - bar_h

            if is_mine:
                fill = "#00CC66"
                outline = "#00FF88"
            elif my_channel and abs(ch - my_channel) < 5:
                fill = "#CC6600"
                outline = "#FF8800"
            else:
                fill = "#4466AA"
                outline = "#6688CC"

            canvas.create_rectangle(x, y, x + bar_w, pad_t + ch_h,
                                   fill=fill, outline=outline, width=1)

            # SSID label: only the strongest network on each channel gets one,
            # so several networks sharing a channel don't stack their names.
            if strongest.get(ch) is net:
                label = (ssid[:10] + "…") if len(ssid) > 11 else (ssid or "?")
                label_y = y - 8 if y > pad_t + 15 else y + 12
                canvas.create_text(x + bar_w / 2, label_y, text=label,
                                   fill=ui_theme.TEXT if is_mine else ui_theme.TEXT_MUTED,
                                   font=("Segoe UI", 8),
                                   anchor="n" if label_y == y - 8 else "s")

            # Signal % inside bar
            if bar_h > 20:
                canvas.create_text(x + bar_w / 2, y + bar_h / 2,
                                   text=f"{sig}%", fill=ui_theme.TEXT,
                                   font=("Segoe UI", 8, "bold"))

        # Legend - a horizontal row in the top margin, above the bars, so it no
        # longer sits on top of the leftmost channels and their labels.
        items = [("Your network", "#00CC66"), ("Overlapping", "#CC6600"),
                 ("Non-overlapping", "#4466AA")]
        lx = pad_l
        for label, color in items:
            canvas.create_rectangle(lx, 6, lx + 10, 14, fill=color, outline="")
            canvas.create_text(lx + 14, 10, text=label, anchor="w",
                               fill=ui_theme.TEXT_MUTED, font=("Segoe UI", 7))
            lx += 14 + len(label) * 5 + 16

    def _wifi_auto_refresh(self):
        """Auto-refresh Wi-Fi scan every 15 seconds when the tab is visible."""
        if not self.running:
            return
        try:
            if self.nb.get() == "Wi-Fi Analyzer":
                self._request_wifi_scan()
        except (tk.TclError, AttributeError):
            pass
        self.after(15000, self._wifi_auto_refresh)

    # ---------------------
    # Actions
    # ---------------------

    def force_stop(self):
        self.running = False
        self._store_settings()  # the two targets can also be edited in the top bar
        try:
            self.parent.destroy()
        except tk.TclError:
            pass

    def set_baseline(self):
        gw = self.gateway.get().strip()
        dns = [x.strip() for x in self.dns_text.get().split(",") if x.strip()]
        local_ip = self.localip.get().strip()
        if not gw:
            messagebox.showerror("Baseline", "Gateway is empty.")
            return
        if not dns:
            dns = get_dns_servers()
        self.engine.set_baseline(gw, dns, local_ip)
        messagebox.showinfo("Baseline", "Baseline saved (gateway + DNS + local IP).")

    # ---------- Settings ----------

    def _current_settings(self) -> Dict[str, Any]:
        """Return the settings in use, as the dictionary that gets saved."""
        now: Dict[str, Any] = {name: read_int(getattr(self, name), low)
                               for name, (_label, low, _high) in SETTING_LIMITS.items()}
        now.update({name: getattr(self, name).get().strip() for name in SETTING_TEXTS})
        now["auto_export_enabled"] = bool(self.auto_export_enabled.get())
        return now

    def _use_settings(self, values: Dict[str, Any]) -> None:
        """Put *values* to work; the next check already uses them."""
        for name, value in values.items():
            getattr(self, name).set(value)

    def _store_settings(self) -> None:
        """Save the settings to disk when they differ from the saved ones."""
        now = self._current_settings()
        if now != self.engine.settings:
            self.engine.settings = now
            self.engine.save_state()

    def show_settings(self):
        """Show the settings window. Nothing changes until "Save" is pressed."""
        win = ctk.CTkToplevel(self.parent)
        win.title("Network Monitor Settings")
        win.geometry("540x640")
        win.minsize(460, 400)
        ui_theme.attach_popup(win, self.parent)
        win.grab_set()

        # What is typed here is a copy; "Cancel" simply drops it.
        now = self._current_settings()
        draft = {name: tk.StringVar(master=win, value=str(now[name]))
                 for name in (*SETTING_LIMITS, *SETTING_TEXTS)}
        export_on = tk.BooleanVar(master=win, value=now["auto_export_enabled"])

        # The buttons go first, so a small window never pushes them out.
        bottom = ctk.CTkFrame(win, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=14, pady=12)
        problem = ctk.CTkLabel(bottom, text="", text_color=ui_theme.BAD,
                               anchor="w", justify="left", wraplength=290)
        problem.pack(side="left", fill="x", expand=True)

        def save(_event=None):
            values, trouble = check_settings(
                {**{name: var.get() for name, var in draft.items()},
                 "auto_export_enabled": export_on.get()})
            if trouble:
                problem.configure(text=trouble)
                return
            self._use_settings(values)
            self._store_settings()
            win.destroy()

        ctk.CTkButton(bottom, text="Save", width=90, fg_color=ui_theme.ACCENT,
                      hover_color=ui_theme.ACCENT_HOVER, command=save).pack(side="right")
        ctk.CTkButton(bottom, text="Cancel", width=80,
                      command=win.destroy).pack(side="right", padx=8)
        win.bind("<Return>", save)
        win.bind("<Escape>", lambda _e: win.destroy())

        page = ctk.CTkScrollableFrame(win, fg_color="transparent")
        page.pack(fill="both", expand=True, padx=8, pady=(8, 0))

        def section(title: str) -> ctk.CTkFrame:
            ctk.CTkLabel(page, text=title, font=(ui_theme.FONT_FAMILY, 14, "bold")
                         ).pack(anchor="w", padx=4, pady=(10, 4))
            card = ctk.CTkFrame(page, fg_color=ui_theme.SURFACE)
            card.pack(fill="x", padx=4)
            card.columnconfigure(1, weight=1)
            return card

        def row(card, line: int, label: str, name: str, hint: str = "", wide: bool = False):
            ctk.CTkLabel(card, text=label, width=130, anchor="w").grid(
                row=line, column=0, sticky="w", padx=(12, 8), pady=4)
            box = ctk.CTkFrame(card, fg_color="transparent")
            box.grid(row=line, column=1, sticky="ew", padx=(0, 12), pady=4)
            ctk.CTkEntry(box, textvariable=draft[name], width=170 if name in SETTING_TEXTS else 70
                         ).pack(side="left", fill="x" if wide else "none", expand=wide)
            if hint:
                ctk.CTkLabel(box, text=hint, text_color=ui_theme.TEXT_FAINT).pack(side="left", padx=8)

        def limits(name: str, unit: str = "ms") -> str:
            _label, low, high = SETTING_LIMITS[name]
            return f"{unit}, {low} to {high}"

        checks = section("Checks")
        row(checks, 0, "Check every", "interval_ms", limits("interval_ms"))
        row(checks, 1, "Ping timeout", "ping_timeout_ms", limits("ping_timeout_ms"))
        row(checks, 2, "First internet target", "target1")
        row(checks, 3, "Second internet target", "target2")
        row(checks, 4, "Address to look up", "dns_domain")

        slow = section("When is it slow?")
        presets = ctk.CTkFrame(slow, fg_color="transparent")
        presets.grid(row=0, column=0, columnspan=2, sticky="w", padx=10, pady=(8, 2))

        def use_preset(elevated: int, high: int) -> None:
            draft["thresh_elevated"].set(str(elevated))
            draft["thresh_high"].set(str(high))

        for name, elevated, high in (("Strict", 80, 150), ("Normal", 120, 250),
                                     ("Relaxed", 200, 400), ("Wi-Fi tolerant", 300, 600)):
            ctk.CTkButton(presets, text=name, width=90, height=26,
                          command=lambda e=elevated, h=high: use_preset(e, h)).pack(side="left", padx=2)
        row(slow, 1, "Slow from", "thresh_elevated", limits("thresh_elevated"))
        row(slow, 2, "Very slow from", "thresh_high", limits("thresh_high"))

        export = section("Daily export")
        ctk.CTkCheckBox(export, text="Save a report file every day", variable=export_on).grid(
            row=0, column=0, columnspan=2, sticky="w", padx=12, pady=(10, 4))
        ctk.CTkLabel(export, text="Time", width=130, anchor="w").grid(
            row=1, column=0, sticky="w", padx=(12, 8), pady=4)
        clock = ctk.CTkFrame(export, fg_color="transparent")
        clock.grid(row=1, column=1, sticky="w", pady=4)
        ctk.CTkEntry(clock, textvariable=draft["auto_export_hour"], width=40).pack(side="left")
        ctk.CTkLabel(clock, text=":").pack(side="left", padx=4)
        ctk.CTkEntry(clock, textvariable=draft["auto_export_minute"], width=40).pack(side="left")
        ctk.CTkLabel(clock, text="24-hour clock", text_color=ui_theme.TEXT_FAINT).pack(side="left", padx=8)
        row(export, 2, "Folder", "export_folder", wide=True)

        router = section("Known good network")
        ctk.CTkLabel(router, justify="left", anchor="w", wraplength=440, text_color=ui_theme.TEXT_MUTED,
                     text=f"Now: router {self.gateway.get() or 'not found'}, "
                          f"DNS {self.dns_text.get() or 'not found'}.\n"
                          "The app warns you when these change. Did you change them yourself? "
                          "Then mark today's as known good.").pack(anchor="w", padx=12, pady=(8, 4))
        ctk.CTkButton(router, text="Mark as known good", width=150,
                      command=self.set_baseline).pack(anchor="w", padx=12, pady=(0, 10))

    # ---------- Clearing the lists ----------

    def clear_events(self):
        """Empty the event list, after a yes."""
        count = len(self.engine.events)
        if not count or not messagebox.askyesno(
                "Clear events", f"Clear {count} event(s) from the list?\n\n"
                "Events since the last export are saved nowhere else.",
                default="no", icon="warning"):
            return
        self.engine.events.clear()
        self.refresh_events()

    def clear_incidents(self):
        """Take finished incidents off the list, after a yes; open ones stay."""
        still_open = set(self.engine.active_incidents.values())
        everything = self.engine.incidents.snapshot()
        keep = [inc for inc in everything if inc.id in still_open]
        count = len(everything) - len(keep)
        if not count or not messagebox.askyesno(
                "Clear incidents", f"Clear {count} finished incident(s) from the list?\n\n"
                "The history database keeps them, but the next export will not have them.",
                default="no", icon="warning"):
            return
        self.engine.incidents.clear()
        self.engine.incidents.extend(keep)
        self.refresh_incidents()

    def ai_export(self):
        """Quick AI-friendly export"""
        try:
            # Check if we have any data
            if not self.engine.samples:
                messagebox.showwarning("AI Export", "No data to export yet. Please wait for monitoring to collect some samples.")
                return
            
            path = filedialog.asksaveasfilename(
                defaultextension=".json",
                filetypes=[("AI export", "*.json")],
                title="Save AI-friendly lightweight export"
            )
            if not path:
                return

            ai_export = self.engine.generate_ai_export()
            
            if not ai_export:
                messagebox.showwarning("AI Export", "No data available for export.")
                return
            
            with open(path, "w", encoding="utf-8") as f:
                json.dump(ai_export, f, indent=2, ensure_ascii=False)
            
            size_kb = len(str(ai_export))/1024
            messagebox.showinfo("AI Export", f"AI-friendly export saved:\n{path}\n\nSize: {size_kb:.1f} KB\n\nPerfect for ChatGPT analysis!")
        except (OSError, json.JSONDecodeError) as e:
            messagebox.showerror("Export failed", f"AI Export failed:\n{str(e)}")

    def export_report(self):
        # Ask user what type of export they want
        choice = messagebox.askyesnocancel(
            "Export Type", 
            "Choose export type:\n\nYES = Full detailed report\nNO = AI-friendly lightweight export\nCANCEL = Abort",
            icon='question'
        )
        
        if choice is None:  # CANCEL
            return
        
        if choice:  # YES - Full report
            path = filedialog.asksaveasfilename(
                defaultextension=".json",
                filetypes=[("JSON report", "*.json")],
                title="Save full network stability report"
            )
            if not path:
                return

            report = {
                "generated_at": now_ts(),
                "settings": {
                    "interval_ms": read_int(self.interval_ms, 3000),
                    "ping_timeout_ms": read_int(self.ping_timeout_ms, 1500),
                    "target1": self.target1.get().strip(),
                    "target2": self.target2.get().strip(),
                    "dns_domain": self.dns_domain.get().strip(),
                },
                "baseline": {
                    "gateway": self.engine.baseline_gateway,
                    "dns_servers": self.engine.baseline_dns,
                },
                "last_sample": asdict(self._last_sample) if self._last_sample else None,
                "incidents": [asdict(i) for i in self.engine.incidents.snapshot()],
                "events": [asdict(e) for e in self.engine.events.snapshot()],
                "samples_tail": [asdict(s) for s in self.engine.samples.snapshot()[-500:]],
            }

            try:
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(report, f, indent=2, ensure_ascii=False)
                messagebox.showinfo("Export", f"Full report saved:\n{path}")
            except (OSError, json.JSONDecodeError, TypeError) as e:
                messagebox.showerror("Export failed", str(e))
        
        else:  # NO - AI-friendly export
            path = filedialog.asksaveasfilename(
                defaultextension=".json",
                filetypes=[("AI export", "*.json")],
                title="Save AI-friendly lightweight export"
            )
            if not path:
                return

            try:
                ai_export = self.engine.generate_ai_export()
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(ai_export, f, indent=2, ensure_ascii=False)
                messagebox.showinfo("Export", f"AI-friendly export saved:\n{path}\n\nSize: {len(str(ai_export))/1024:.1f} KB")
            except (OSError, json.JSONDecodeError, TypeError, AttributeError) as e:
                messagebox.showerror("Export failed", str(e))

    def tick(self):
        if not self.running:
            return

        # Snapshot StringVar values on the main thread before passing to worker
        sample_params = {
            "gateway": self.gateway.get().strip(),
            "target1": self.target1.get().strip() or "8.8.8.8",
            "target2": self.target2.get().strip() or "1.1.1.1",
            "dns_domain": self.dns_domain.get().strip() or "google.com",
            "ping_timeout_ms": read_int(self.ping_timeout_ms, 1500),
        }

        # A check can take longer than the timer (during an outage), so never
        # queue a second one: old checks would pile up and report late.
        if not self._sampling:
            self._sampling = True
            self.work_q.put_nowait(("sample", sample_params))

        # Sync latency thresholds to engine
        self.engine.thresh_elevated = read_int(self.thresh_elevated, 200)
        self.engine.thresh_high = read_int(self.thresh_high, 400)

        # Sync export hour/minute to engine and check for auto export
        self.engine.export_hour = read_int(self.auto_export_hour, 23)
        self.engine.export_minute = read_int(self.auto_export_minute, 30)
        self.engine.auto_export_check(self.auto_export_enabled, self.auto_export_hour, self.export_folder)

        # Reduce refresh frequency to improve performance
        self.refresh_overview()
        # Only refresh incidents and events every 5th tick (further reduced)
        self._refresh_counter += 1
        
        if self._refresh_counter % 5 == 0:
            self._refresh_open_table()
        if self._refresh_counter % 10 == 0:
            self.refresh_diagnostics()

        # Dynamic interval: faster polling during active incidents
        base_ms = read_int(self.interval_ms, 3000)
        status = self.engine.last_status
        # A copy: the worker adds and removes incidents while this runs.
        active = [self.engine._find_incident(iid)
                  for iid in list(self.engine.active_incidents.values())]
        has_active = bool(active)

        if status == "DOWN" or any(
                inc is not None and self.engine._sev_rank(inc.severity) >= 3
                for inc in active):
            # Critical/DOWN: poll every 1.5s for precise timing
            interval = max(1500, base_ms // 3)
        elif status == "DEGRADED" or has_active:
            # Active incident: poll every 2s
            interval = max(2000, base_ms // 2)
        else:
            # Stable: use configured interval (default 3s)
            interval = max(1500, base_ms)

        self.after(interval, self.tick)

    def _on_tab(self) -> None:
        """Fill the tab that was just opened."""
        self._refresh_open_table()
        if self.nb.get() == "Patterns":
            if self.patterns is None:
                self.patterns = NetworkPatternAnalyzer(self.tab_patterns, Path(self.engine._db_path))
            else:
                self.patterns.refresh()

    def _refresh_open_table(self):
        """Refresh the incidents or events table, whichever is on screen."""
        tab = self.nb.get()
        if tab.startswith("Incidents"):
            self.refresh_incidents()
        elif tab.startswith("Events"):
            self.refresh_events()

    def _dns_servers(self) -> List[str]:
        """Return the DNS servers, asking Windows at most every 15 s (worker thread)."""
        checked, servers = self._dns_cache
        if not servers or time.monotonic() - checked > 15:
            servers = get_dns_servers()
            self._dns_cache = (time.monotonic(), servers)
        return servers

    def _worker_loop(self):
        while self.running:
            try:
                job = self.work_q.get(timeout=0.2)
            except queue.Empty:
                continue

            if isinstance(job, tuple) and job[0] == "sample":
                try:
                    self._do_sample(job[1])
                except (OSError, ValueError, KeyError, AttributeError) as e:
                    self.engine.log_event("WARN", "DEGRADED", "Sampling error", {"error": str(e)})
                finally:
                    self._sampling = False

    def _do_sample(self, params: Dict[str, Any]):
        local_ip, ifname = get_default_route_interface_ip()
        gw = get_default_gateway() or params["gateway"]

        dns = self._dns_servers()
        dns_server_for_test = dns[0] if dns else (gw if gw else None)

        wifi = netsh_wlan_info()
        wifi_state = wifi.get("state", "")
        wifi_signal = wifi.get("signal", "")
        wifi_ssid = wifi.get("ssid", "")
        wifi_bssid = wifi.get("bssid", "")
        wifi_channel = wifi.get("channel", "")
        wifi_radio = wifi.get("radio", "")

        # Parse signal % as integer for tracking
        wifi_signal_pct = -1
        if wifi_signal:
            m = re.search(r"(\d+)", wifi_signal)
            if m:
                wifi_signal_pct = int(m.group(1))

        # Feed signal and BSSID to engine for tracking
        self.engine.track_signal(wifi_signal_pct)
        self.engine.detect_bssid_change(wifi_bssid, wifi_ssid)

        timeout_ms = params["ping_timeout_ms"]
        t1 = params["target1"]
        t2 = params["target2"]

        # Run ping calls concurrently
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            gw_future = pool.submit(ping_once, gw, timeout_ms) if gw else None
            inet_future = pool.submit(ping_once, t1, timeout_ms)
            inet2_future = pool.submit(ping_once, t2, timeout_ms)

        gw_ok, gw_rtt, gw_raw = gw_future.result() if gw_future else (True, None, "")
        inet_ok, inet_rtt, inet_raw = inet_future.result()
        inet2_ok, inet2_rtt, inet2_raw = inet2_future.result()

        self.engine._roll_add("gw", gw_ok, gw_rtt)
        self.engine._roll_add("inet1", inet_ok, inet_rtt)
        self.engine._roll_add("inet2", inet2_ok, inet2_rtt)

        domain = params["dns_domain"]
        dns_state, dns_raw = nslookup(domain, dns_server_for_test, timeout_s=4)

        status, reason, sev, cat = self.engine.classify(
            local_ip, wifi, gw,
            gw_ok, gw_rtt,
            inet_ok, inet_rtt,
            inet2_ok, inet2_rtt,
            dns_state
        )

        # Combined incident handling (problem + recovery)
        self.engine.on_state_update(
            status=status,
            category=cat,
            severity=sev,
            reason=reason,
            details={
                "local_ip": local_ip,
                "iface": ifname,
                "gateway": gw,
                "dns_state": dns_state,
                "wifi_signal": wifi_signal,
                "wifi_signal_pct": wifi_signal_pct,
                "wifi_bssid": wifi_bssid,
                "wifi_channel": wifi_channel,
                "wifi_radio": wifi_radio,
            },
        )

        self.engine.last_status = status
        self.engine.last_reason = reason

        self.engine.detect_config_changes(gw, dns)
        self.engine.detect_flapping(status)

        # Add periodic diagnostic events to show tool is working
        current_time = time.time()
        if current_time - self.engine._last_diagnostic_event >= 300:  # Every 5 minutes
            self.engine._last_diagnostic_event = current_time
            sample_count = len(self.engine.samples)
            incident_count = len(self.engine.incidents)
            event_count = len(self.engine.events)
            
            # Log a diagnostic event
            self.engine.log_event(
                "INFO", 
                "DIAGNOSTIC", 
                "Monitoring Status Update",
                {
                    "samples_collected": sample_count,
                    "active_incidents": len([i for i in self.engine.incidents.snapshot() if not i.end_time]),
                    "total_incidents": incident_count,
                    "total_events": event_count,
                    "current_status": status,
                    "uptime_minutes": int((current_time - self.engine._start_time) / 60)
                }
            )

        s = Sample(
            timestamp=now_ts(),
            local_ip=local_ip,
            iface=ifname,
            gateway_ip=gw,
            dns_servers=dns,
            wifi_state=wifi_state,
            wifi_signal=wifi_signal,
            wifi_ssid=wifi_ssid,
            gw_ok=gw_ok,
            gw_rtt=gw_rtt,
            inet_ok=inet_ok,
            inet_rtt=inet_rtt,
            inet2_ok=inet2_ok,
            inet2_rtt=inet2_rtt,
            dns_state=dns_state,
            dns_raw_hint=short(dns_raw, 260),
            status=status,
            reason=reason,
            severity=sev,
            category=cat,
            wifi_bssid=wifi_bssid,
            wifi_channel=wifi_channel,
            wifi_radio=wifi_radio,
            wifi_signal_pct=wifi_signal_pct,
        )
        
        # Enhance with intelligence analysis
        if self.engine.intelligence:
            try:
                s = self.engine.enhance_sample_with_intelligence(s)
            except (AttributeError, TypeError, KeyError) as e:
                # If intelligence fails, continue with basic analysis
                print(f"Intelligence analysis failed: {e}")
        self.engine.add_sample(s)
        self._last_sample = s

        self._last_diag = {
            "wifi": json.dumps(wifi, indent=2, ensure_ascii=False) if wifi else "(netsh wlan info unavailable)",
            "ping_gateway": short(gw_raw, 400) if gw else "(no gateway)",
            "ping_target1": short(inet_raw, 400),
            "ping_target2": short(inet2_raw, 400),
            "dns": short(dns_raw, 500),
            "roll": json.dumps({
                "loss_gw_last60s": round(self.engine._roll_loss("gw") * 100, 1),
                "loss_inet1_last60s": round(self.engine._roll_loss("inet1") * 100, 1),
                "loss_inet2_last60s": round(self.engine._roll_loss("inet2") * 100, 1),
                "max_rtt_gw_last60s": self.engine._roll_max_rtt("gw"),
                "max_rtt_inet1_last60s": self.engine._roll_max_rtt("inet1"),
                "max_rtt_inet2_last60s": self.engine._roll_max_rtt("inet2"),
            }, indent=2)
        }

        if local_ip:
            self.localip.set(local_ip)
        if ifname:
            self.iface.set(ifname)
        if gw:
            self.gateway.set(gw)
        if dns:
            self.dns_text.set(", ".join(dns))

    # ---------------------
    # UI refresh
    # ---------------------

    def refresh_overview(self):
        s = self._last_sample
        if not s:
            self.status_label.configure(text="Status: (initializing)")
            return

        self.status_label.configure(text=f"Status: {s.status}")
        self.reason_label.configure(text=s.reason)

        # Repaint the top plain-language verdict banner from this sample.
        self._update_verdict_banner(verdict_from_sample(s))

        self.kv["wifi"].configure(text=s.wifi_state or "(unknown)")
        self.kv["signal"].configure(text=s.wifi_signal or "—")
        self.kv["ssid"].configure(text=s.wifi_ssid or "—")
        self.kv["bssid"].configure(text=s.wifi_bssid or "—")

        # Channel + band display
        ch_text = s.wifi_channel or "—"
        if s.wifi_radio:
            ch_text += f"  ({s.wifi_radio})"
        if s.wifi_channel:
            try:
                ch_num = int(s.wifi_channel)
                band = "2.4 GHz" if ch_num <= 14 else "5 GHz"
                ch_text = f"Ch {ch_num} — {band}"
                if s.wifi_radio:
                    ch_text += f"  ({s.wifi_radio})"
            except ValueError:
                pass
        self.kv["channel_band"].configure(text=ch_text)

        # Signal quality assessment
        sig_q = "—"
        if s.wifi_signal_pct >= 0:
            pct = s.wifi_signal_pct
            avg = self.engine.get_signal_avg(60)
            mn = self.engine.get_signal_min(60)
            if pct >= 80:
                sig_q = f"Excellent ({pct}%)"
            elif pct >= 60:
                sig_q = f"Good ({pct}%)"
            elif pct >= 40:
                sig_q = f"Fair ({pct}%)"
            elif pct >= 20:
                sig_q = f"Weak ({pct}%) — may cause issues"
            else:
                sig_q = f"Very weak ({pct}%) — likely causing problems"
            if avg is not None and mn is not None:
                sig_q += f"  [avg {avg:.0f}%, min {mn}% last 60s]"
        self.kv["signal_quality"].configure(text=sig_q)

        self.kv["gw_ping"].configure(text=("OK" if s.gw_ok else "FAIL") + (f" ({s.gw_rtt:.0f} ms)" if s.gw_rtt is not None else ""))
        self.kv["inet1"].configure(text=("OK" if s.inet_ok else "FAIL") + (f" ({s.inet_rtt:.0f} ms)" if s.inet_rtt is not None else ""))
        self.kv["inet2"].configure(text=("OK" if s.inet2_ok else "FAIL") + (f" ({s.inet2_rtt:.0f} ms)" if s.inet2_rtt is not None else ""))

        self.kv["dns"].configure(text=s.dns_state)
        self.kv["local"].configure(text=s.local_ip or "—")
        self.kv["iface"].configure(text=s.iface or "—")
        self.kv["gw"].configure(text=s.gateway_ip or "—")
        self.kv["dns_servers"].configure(text=", ".join(s.dns_servers) if s.dns_servers else "—")

        # Show intelligence information
        self.kv["suspicion"].configure(text=s.suspicion_level)
        if s.root_cause:
            max_prob = max([s.root_cause.router_issue, s.root_cause.isp_issue, s.root_cause.dns_issue,
                           s.root_cause.local_adapter_issue, s.root_cause.possible_malicious_activity])
            if max_prob > 0.3:
                if s.root_cause.router_issue == max_prob:
                    cause_text = f"Router ({max_prob:.2f})"
                elif s.root_cause.isp_issue == max_prob:
                    cause_text = f"ISP ({max_prob:.2f})"
                elif s.root_cause.dns_issue == max_prob:
                    cause_text = f"DNS ({max_prob:.2f})"
                elif s.root_cause.local_adapter_issue == max_prob:
                    cause_text = f"Adapter ({max_prob:.2f})"
                elif s.root_cause.possible_malicious_activity == max_prob:
                    cause_text = f"Suspicious ({max_prob:.2f})"
                else:
                    cause_text = "Unknown"
                self.kv["root_cause"].configure(text=cause_text)
            else:
                self.kv["root_cause"].configure(text="Stable")

        # --- Dashboard cards ---
        # Router (gateway RTT)
        if s.gw_ok and s.gw_rtt is not None:
            self._paint_card("gw_rtt", f"{s.gw_rtt:.0f} ms",
                             self._rtt_status(s.gw_rtt))
        elif not s.gw_ok:
            self._paint_card("gw_rtt", "FAIL", VerdictState.RED)
        else:
            self._paint_card("gw_rtt", "--", VerdictState.GRAY)

        # Internet — primary link
        if s.inet_ok and s.inet_rtt is not None:
            self._paint_card("inet1_rtt", f"{s.inet_rtt:.0f} ms",
                             self._rtt_status(s.inet_rtt))
        elif not s.inet_ok:
            self._paint_card("inet1_rtt", "FAIL", VerdictState.RED)
        else:
            self._paint_card("inet1_rtt", "--", VerdictState.GRAY)

        # Internet — backup link
        if s.inet2_ok and s.inet2_rtt is not None:
            self._paint_card("inet2_rtt", f"{s.inet2_rtt:.0f} ms",
                             self._rtt_status(s.inet2_rtt))
        elif not s.inet2_ok:
            self._paint_card("inet2_rtt", "FAIL", VerdictState.RED)
        else:
            self._paint_card("inet2_rtt", "--", VerdictState.GRAY)

        # Wi-Fi signal
        if s.wifi_signal_pct >= 0:
            self._paint_card("wifi_sig", f"{s.wifi_signal_pct}%",
                             self._signal_status(s.wifi_signal_pct))
        else:
            self._paint_card("wifi_sig", "N/A", VerdictState.GRAY)

        # Lost data (packet loss, max across all targets)
        loss_pct = max(self.engine._roll_loss("gw"),
                       self.engine._roll_loss("inet1"),
                       self.engine._roll_loss("inet2")) * 100
        self._paint_card("pkt_loss", f"{loss_pct:.1f}%",
                         self._loss_status(loss_pct))

        # Address lookups (DNS)
        self._paint_card("dns_st", s.dns_state, self._dns_status(s.dns_state))

        # --- Live chart ---
        self._update_live_chart()

    def refresh_incidents(self):
        fc = self.filter_category.get()
        fs = self.filter_severity.get()
        incidents = list(self.engine.incidents.snapshot())

        # newest first
        incidents.reverse()

        rows = []
        for inc in incidents[:1200]:
            if fc != "ALL" and inc.category != fc:
                continue
            if fs != "ALL" and inc.severity != fs:
                continue

            end = inc.end_time if inc.end_time else "(open)"
            dur = inc.duration if inc.duration else ""

            tags = []
            sev_lower = inc.severity.upper()
            if sev_lower == "HIGH":
                tags.append("high")
            elif sev_lower == "WARN":
                tags.append("warn")
            else:
                tags.append("info")
            if inc.category == "SECURITY":
                tags.append("security")
            if not inc.end_time:
                tags.append("open")

            rows.append((
                f"inc-{inc.id}",
                (inc.start_time, end, dur, inc.severity, inc.category, inc.cause),
                tags,
            ))
        sync_rows(self.inc_tree, rows)

    def show_incident_details(self):
        sel = self.inc_tree.selection()
        if not sel:
            return
        iid = sel[0]
        try:
            inc_id = int(iid.split("-")[1])
        except (ValueError, IndexError, AttributeError):
            return

        inc = None
        for x in self.engine.incidents.snapshot():
            if x.id == inc_id:
                inc = x
                break
        if not inc:
            return

        # Draw incident graph
        self._draw_incident_graph(inc)

        # Create human-friendly explanation
        friendly_explanation = self._get_friendly_explanation(inc)

        text = json.dumps(asdict(inc), indent=2, ensure_ascii=False)
        friendly_text = f"{friendly_explanation}\n\n--- Technical Details ---\n{text}"

        self.inc_details.configure(state="normal")
        self.inc_details.delete("1.0", "end")
        self.inc_details.insert("1.0", friendly_text)
        self.inc_details.configure(state="disabled")

    def _get_friendly_explanation(self, inc) -> str:
        """Generate human-friendly explanation for non-technical users"""
        category = inc.category.lower()
        severity = inc.severity.lower()
        cause = inc.cause.lower() if inc.cause else ""
        
        explanations = {
            "link": {
                "title": "🔌 Connection Problem (Your PC/Router)",
                "what_happened": "Your computer lost connection to the router or Wi-Fi network.",
                "who_fixes": "You or your family can fix this:",
                "steps": [
                    "✓ Check if Wi-Fi is working on your phone",
                    "✓ Restart your router (unplug for 30 seconds, plug back in)",
                    "✓ Check if network cable is connected properly",
                    "✓ Move closer to the router if using Wi-Fi"
                ],
                "not_hacker": "This is NOT a hacker - just a connection issue"
            },
            "gateway": {
                "title": "🏠 Router Problem (Your Network Equipment)",
                "what_happened": "Your router is not responding properly to connections.",
                "who_fixes": "You can usually fix this:",
                "steps": [
                    "✓ Restart the router (unplug for 30 seconds)",
                    "✓ Check if router lights are normal",
                    "✓ Too many devices connected? Disconnect some",
                    "✓ Router might be overheating - give it space"
                ],
                "not_hacker": "This is NOT hacking - router needs restart"
            },
            "isp": {
                "title": "🌐 Internet Provider Problem (External)",
                "what_happened": "Your internet service provider is having issues.",
                "who_fixes": "Only your internet provider can fix this:",
                "steps": [
                    "✓ Check if neighbors have same issue",
                    "✓ Call your internet provider's support number",
                    "✓ Check provider's website for outage reports",
                    "✓ Wait - provider is already working on it"
                ],
                "not_hacker": "This is NOT hacking - provider maintenance/outage"
            },
            "dns": {
                "title": "🔍 Address Lookup Problem (Internet Directory)",
                "what_happened": "Your computer can't translate website names to addresses.",
                "who_fixes": "Usually fixes itself, but you can try:",
                "steps": [
                    "✓ Wait 5-10 minutes (often fixes itself)",
                    "✓ Restart your computer",
                    "✓ Change DNS to Google (8.8.8.8) in router settings",
                    "✓ Restart router if problem continues"
                ],
                "not_hacker": "This is NOT hacking - just internet directory issues"
            },
            "degraded": {
                "title": "⚠ Slow Internet (Performance Issue)",
                "what_happened": "Internet is working but much slower than normal.",
                "who_fixes": "You can try these fixes:",
                "steps": [
                    "✓ Restart router",
                    "✓ Close unnecessary programs/tabs",
                    "✓ Check if someone is downloading/streaming heavily",
                    "✓ Try connecting with cable instead of Wi-Fi"
                ],
                "not_hacker": "This is NOT hacking - just temporary slowness"
            },
            "security": {
                "title": "🔴 Security Alert (Possible Attack)",
                "what_happened": "A suspicious change was detected on your network.",
                "who_fixes": "Investigate immediately:",
                "steps": [
                    "✓ Check the BSSID — did your router's MAC address change?",
                    "✓ If you have only ONE router, a BSSID change is suspicious",
                    "✓ Someone may have set up a fake Wi-Fi access point (evil twin)",
                    "✓ Disconnect from Wi-Fi and use mobile data until verified"
                ],
                "not_hacker": "This COULD be an attack — investigate before dismissing!"
            }
        }

        # Get the appropriate explanation
        base_explanation = explanations.get(category, explanations["degraded"])

        # Add severity context
        severity_info = ""
        if severity == "high":
            severity_info = "\n🚨 This is a serious problem - internet barely works!"
        elif severity == "warn":
            severity_info = "\n⚠️ This is annoying but internet still works partially."
        else:
            severity_info = "\n✅ This is a minor issue or just informational."

        # Add Wi-Fi signal context from incident details
        signal_info = ""
        details = inc.details or {}
        sig_pct = details.get("wifi_signal_pct", -1)
        if isinstance(sig_pct, int) and sig_pct >= 0:
            if sig_pct < 30:
                signal_info = f"\n📶 Wi-Fi signal was VERY WEAK ({sig_pct}%) when this started — likely the cause!"
            elif sig_pct < 50:
                signal_info = f"\n📶 Wi-Fi signal was weak ({sig_pct}%) — probably contributing to the problem."
            elif sig_pct < 70:
                signal_info = f"\n📶 Wi-Fi signal was fair ({sig_pct}%) — signal alone unlikely to be the cause."
            else:
                signal_info = f"\n📶 Wi-Fi signal was strong ({sig_pct}%) — signal is NOT the problem."

        wifi_detail = ""
        ch = details.get("wifi_channel", "")
        radio = details.get("wifi_radio", "")
        bssid = details.get("wifi_bssid", "")
        if ch or radio or bssid:
            parts = []
            if ch:
                try:
                    ch_num = int(ch)
                    band = "2.4 GHz" if ch_num <= 14 else "5 GHz"
                    parts.append(f"Channel {ch} ({band})")
                except ValueError:
                    parts.append(f"Channel {ch}")
            if radio:
                parts.append(radio)
            if bssid:
                parts.append(f"BSSID {bssid}")
            wifi_detail = "\n🔗 " + " | ".join(parts)

        # Build friendly explanation
        friendly = f"""
{base_explanation['title']}

What happened:
{base_explanation['what_happened']}

{severity_info}
{signal_info}
{wifi_detail}

{base_explanation['who_fixes']}
{chr(10).join(base_explanation['steps'])}

{base_explanation['not_hacker']}

Time started: {inc.start_time}
Duration: {inc.duration or 'Still ongoing'}
"""

        return friendly

    def refresh_events(self):
        fc = self.filter_category.get()
        fs = self.filter_severity.get()
        events = list(self.engine.events.snapshot())
        events.reverse()

        rows = []
        self._event_rows = {}
        for e in events[:1200]:
            if fc != "ALL" and e.category != fc:
                continue
            if fs != "ALL" and e.severity != fs:
                continue
            tags = []
            if e.severity == "HIGH":
                tags.append("high")
            elif e.severity == "WARN":
                tags.append("warn")
            else:
                tags.append("info")
            if e.category == "SECURITY":
                tags.append("security")
            iid = f"e-{id(e)}"  # the live event object: same event, same id
            self._event_rows[iid] = e
            rows.append((iid, (e.timestamp, e.severity, e.category, e.title), tags))
        sync_rows(self.event_tree, rows)

    def show_event_details(self):
        sel = self.event_tree.selection()
        if not sel:
            return
        e = self._event_rows.get(sel[0])
        if e is None:
            return
        text = json.dumps(asdict(e), indent=2, ensure_ascii=False)
        self.event_details.configure(state="normal")
        self.event_details.delete("1.0", "end")
        self.event_details.insert("1.0", text)
        self.event_details.configure(state="disabled")

    def _paint_card(self, key: str, value_text: str, state: VerdictState) -> None:
        """Paint one Overview metric card from a single verdict state.

        Sets the big value's colour and the status pill's word + fill, so the
        card shows its state as colour AND text (never colour alone) and reads
        from the one shared palette the plain-language banner uses.

        Args:
            key: Dashboard card key (e.g. ``"gw_rtt"``).
            value_text: The value string to display (e.g. ``"12 ms"``).
            state: The metric's verdict state, from one of the ``_*_status``
                helpers.
        """
        style = ui_theme.status_style(state)
        self.dash_values[key].configure(text=value_text, text_color=style.text)
        self.dash_pills[key].configure(
            text=f"{style.icon} {ui_theme.card_word(state)}",
            fg_color=style.fill, text_color=style.ink)

    def _loss_status(self, pct: float) -> VerdictState:
        """Packet-loss % -> verdict state (green <5, amber <25, red otherwise)."""
        if pct < 5:
            return VerdictState.GREEN
        if pct < 25:
            return VerdictState.AMBER
        return VerdictState.RED

    def _signal_status(self, pct: int) -> VerdictState:
        """Wi-Fi signal % -> verdict state (green >=70, amber >=40, red below)."""
        if pct >= 70:
            return VerdictState.GREEN
        if pct >= 40:
            return VerdictState.AMBER
        return VerdictState.RED

    def _rtt_status(self, rtt_ms: Optional[float], ok: bool = True) -> VerdictState:
        """Round-trip ms -> verdict state (green <60, amber <200, else red)."""
        if not ok or rtt_ms is None:
            return VerdictState.RED
        if rtt_ms < 60:
            return VerdictState.GREEN
        if rtt_ms < 200:
            return VerdictState.AMBER
        return VerdictState.RED

    def _dns_status(self, state: str) -> VerdictState:
        """DNS state string -> verdict state (OK green, SLOW amber, else red)."""
        if state == "OK":
            return VerdictState.GREEN
        if state == "SLOW":
            return VerdictState.AMBER
        return VerdictState.RED

    # Back-compat colour shims: the Diagnostics tab still calls these. They now
    # resolve through the one shared palette (via the _*_status helpers), so the
    # Diagnostics surfaces agree with the Overview cards and the banner.
    def _signal_color(self, pct: int) -> str:
        return ui_theme.status_style(self._signal_status(pct)).text

    def _loss_bar_color(self, pct: float) -> str:
        return ui_theme.status_style(self._loss_status(pct)).text

    # ---- Reusable Canvas line chart ----

    @staticmethod
    def _axis_ceiling(vals, threshold=None):
        """Upper bound for a chart axis.

        Thin wrapper over :func:`tools._common.ui_theme.axis_ceiling`, kept as a
        staticmethod so existing call sites and ``test_nsm_overview_cards`` reach
        it unchanged after the painter moved to the shared module.
        """
        return ui_theme.axis_ceiling(vals, threshold)

    def _draw_line_chart(self, canvas, series_list, width, height,
                         show_legend=True, threshold=None):
        """Draw the Overview live chart.

        Thin wrapper over :func:`tools._common.ui_theme.draw_line_chart` (the
        painter now lives in the shared module so NID reaches the same code).
        NSM's chart keeps the ms/% dual-axis defaults.
        """
        ui_theme.draw_line_chart(canvas, series_list, width, height,
                                 show_legend=show_legend, threshold=threshold)

    def _samples_to_ts(self, samples):
        """Convert sample timestamps to float timestamps once."""
        result = []
        for s in samples:
            dt = parse_ts(s.timestamp)
            if dt:
                result.append((dt.timestamp(), s))
        return result

    def _update_live_chart(self):
        """Redraw the live scrolling chart with last 5 minutes of data."""
        canvas = self.live_chart_canvas
        w = canvas.winfo_width()
        h = canvas.winfo_height()
        if w < 100 or h < 40:
            return

        cutoff = time.time() - 300
        recent = self._samples_to_ts(self.engine.samples.snapshot())
        recent = [(t, s) for t, s in recent if t >= cutoff]

        series = [
            {"label": "GW RTT", "color": ui_theme.INFO, "axis": "left",
             "points": [(t, s.gw_rtt) for t, s in recent]},
            {"label": "Inet 1", "color": ui_theme.WARN, "axis": "left",
             "points": [(t, s.inet_rtt) for t, s in recent]},
            {"label": "Inet 2", "color": ui_theme.BAD, "axis": "left",
             "points": [(t, s.inet2_rtt) for t, s in recent]},
            {"label": "Signal %", "color": ui_theme.GOOD, "axis": "right",
             "points": [(t, s.wifi_signal_pct if s.wifi_signal_pct >= 0 else None)
                        for t, s in recent]},
        ]
        thresh = getattr(self.engine, "thresh_elevated", 200)
        self._draw_line_chart(canvas, series, w, h, threshold={
            "axis": "left", "value": float(thresh),
            "label": f"slow above {thresh:.0f} ms"})

    def _draw_incident_graph(self, inc):
        """Draw a graph of metrics during an incident's lifetime."""
        canvas = self.inc_graph_canvas
        w = canvas.winfo_width()
        h = canvas.winfo_height()
        if w < 80 or h < 30:
            canvas.delete("all")
            return

        start_dt = parse_ts(inc.start_time)
        end_dt = parse_ts(inc.end_time) if inc.end_time else datetime.now()
        if not start_dt:
            canvas.delete("all")
            canvas.create_text(w // 2, h // 2, text="No timestamp",
                               fill=ui_theme.TEXT_FAINT, font=("Segoe UI", 9))
            return

        # Add 30s buffer on each side
        start_f = start_dt.timestamp() - 30
        end_f = end_dt.timestamp() + 30

        all_ts = self._samples_to_ts(self.engine.samples.snapshot())
        incident_data = [(t, s) for t, s in all_ts if start_f <= t <= end_f]

        if not incident_data:
            canvas.delete("all")
            canvas.create_text(w // 2, h // 2,
                               text="No sample data for this incident\n(data may have been pruned)",
                               fill=ui_theme.TEXT_FAINT, font=("Segoe UI", 9), justify="center")
            return

        series = [
            {"label": "GW RTT", "color": ui_theme.INFO, "axis": "left",
             "points": [(t, s.gw_rtt) for t, s in incident_data]},
            {"label": "Inet 1", "color": ui_theme.WARN, "axis": "left",
             "points": [(t, s.inet_rtt) for t, s in incident_data]},
            {"label": "Inet 2", "color": ui_theme.BAD, "axis": "left",
             "points": [(t, s.inet2_rtt) for t, s in incident_data]},
        ]
        self._draw_line_chart(canvas, series, w, h, show_legend=True)

        # Draw incident start/end markers
        if incident_data:
            t_min_d = min(t for t, _ in incident_data)
            t_max_d = max(t for t, _ in incident_data)
            span = t_max_d - t_min_d
            if span < 1:
                span = 1
            ml, mr, mt_m, mb_m = 50, 50, 18, 22
            dw = w - ml - mr

            def mx(t):
                return ml + (t - t_min_d) / span * dw

            # Start marker (red dashed)
            sx = mx(start_dt.timestamp())
            if ml <= sx <= ml + dw:
                canvas.create_line(sx, mt_m, sx, h - mb_m, fill=ui_theme.BAD, dash=(4, 3), width=1)
                canvas.create_text(sx, h - mb_m + 8, text="START", fill=ui_theme.BAD,
                                   font=("Segoe UI", 6))

            # End marker (green dashed)
            if inc.end_time:
                ex = mx(end_dt.timestamp())
                if ml <= ex <= ml + dw:
                    canvas.create_line(ex, mt_m, ex, h - mb_m, fill=ui_theme.GOOD, dash=(4, 3), width=1)
                    canvas.create_text(ex, h - mb_m + 8, text="END", fill=ui_theme.GOOD,
                                       font=("Segoe UI", 6))

    def refresh_diagnostics(self):
        s = self._last_sample
        d = self._last_diag
        if not d and not s:
            return

        # --- Wi-Fi panel ---
        if s:
            wifi_data = {
                "state": s.wifi_state or "--",
                "ssid": s.wifi_ssid or "--",
                "bssid": s.wifi_bssid or "--",
                "signal": s.wifi_signal or "--",
                "channel": s.wifi_channel or "--",
                "radio": s.wifi_radio or "--",
            }
            for key, val in wifi_data.items():
                lbl = self.diag_wifi_labels.get(key)
                if lbl:
                    lbl.configure(text=val)
                    if key == "signal" and s.wifi_signal_pct >= 0:
                        lbl.configure(text_color=self._signal_color(s.wifi_signal_pct))
                    elif key == "state":
                        st = (VerdictState.GREEN if "connected" in val.lower()
                              else VerdictState.RED)
                        lbl.configure(text_color=ui_theme.status_style(st).text)

        # --- Ping panel ---
        if s:
            def ping_text(ok, rtt):
                st = "OK" if ok else "FAIL"
                rt = f" ({rtt:.0f} ms)" if rtt is not None else ""
                return st + rt
            def ping_color(ok):
                st = VerdictState.GREEN if ok else VerdictState.RED
                return ui_theme.status_style(st).text
            mapping = [
                ("Gateway", s.gw_ok, s.gw_rtt),
                ("Target 1", s.inet_ok, s.inet_rtt),
                ("Target 2", s.inet2_ok, s.inet2_rtt),
            ]
            for name, ok, rtt in mapping:
                lbl = self.diag_ping_labels.get(name)
                if lbl:
                    lbl.configure(text=ping_text(ok, rtt), text_color=ping_color(ok))

        # --- Rolling stats bars ---
        loss_map = {
            "gw": self.engine._roll_loss("gw") * 100,
            "inet1": self.engine._roll_loss("inet1") * 100,
            "inet2": self.engine._roll_loss("inet2") * 100,
        }
        for key, pct in loss_map.items():
            canvas, val_lbl = self.diag_roll_bars[key]
            canvas.delete("all")
            bar_w = min(int(pct / 100 * 160), 160)
            color = self._loss_bar_color(pct)
            if bar_w > 0:
                canvas.create_rectangle(0, 0, bar_w, 16, fill=color, outline="")
            val_lbl.configure(text=f"{pct:.1f}%", text_color=color)

        rtt_map = {
            "gw_rtt": self.engine._roll_max_rtt("gw"),
            "inet1_rtt": self.engine._roll_max_rtt("inet1"),
            "inet2_rtt": self.engine._roll_max_rtt("inet2"),
        }
        for key, val in rtt_map.items():
            lbl = self.diag_rtt_labels.get(key)
            if lbl:
                lbl.configure(text=f"{val:.0f} ms" if val is not None else "--")

        # --- DNS panel ---
        if s:
            dns_st = s.dns_state
            dns_clr = ui_theme.status_style(self._dns_status(dns_st)).text
            self.diag_dns_status.configure(text=f"DNS: {dns_st}", text_color=dns_clr)
            hint = s.dns_raw_hint or ""
            self.diag_dns_summary.configure(text=hint[:300])

# Toolbox entrypoint
# =========================

def run_tool():
    if HAS_CTK:
        # Pin the toolbox dark palette. Launched via the toolbox these are set
        # globally (Main.py / _runner.py); launched standalone they are not, so
        # without this the un-tinted CTk frames fall back to the system light
        # theme and render white around the explicitly-dark cards and boxes.
        ui_theme.apply_app_theme()
    try:
        if tk._default_root is None:
            if HAS_CTK:
                root = ctk.CTkToplevel()
            else:
                root = tk.Toplevel()
            app = App(root)
            root.protocol("WM_DELETE_WINDOW", app.force_stop)
            root.mainloop()
        else:
            if HAS_CTK:
                win = ctk.CTkToplevel()
            else:
                win = tk.Toplevel()
            app = App(win)
            win.protocol("WM_DELETE_WINDOW", app.force_stop)
    except Exception as e:  # noqa: BLE001 - boundary: run_tool entry point
        messagebox.showerror("Network Stability Monitor Pro", f"Startup error:\n{e}")


if __name__ == "__main__":
    run_tool()
