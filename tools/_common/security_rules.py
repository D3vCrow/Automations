"""Rules and readers shared by Security Audit and Account Activity Monitor.

Both apps look at the same things (scheduled tasks, local accounts, the event
log), so they must judge them the same way. A reader that cannot do its job
raises :class:`CannotCheck`. An app then says "not checked"; it never treats
silence as a clean result.
"""

from __future__ import annotations

import csv
import io
import os
import re
from subprocess import TimeoutExpired
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from tools._common.subprocess import run_hidden

try:
    import winreg
except ImportError:  # not Windows; the readers below are never called there
    winreg = None

NOT_CHECKED = "NOT CHECKED"
NEEDS_ADMIN = "Windows shows this only to an administrator."


class CannotCheck(Exception):
    """A check could not run, so nothing is known about its subject."""


def run_text(
    cmd: List[str],
    timeout: float = 30,
    env: Optional[Dict[str, str]] = None,
    encoding: str = "oem",
) -> Tuple[int, str, str]:
    """Run a Windows command-line tool and return ``(exit code, output, errors)``.

    Args:
        cmd: Program and arguments; no shell is involved.
        timeout: Seconds before the program is stopped.
        env: Extra environment variables. The safe way to hand a file name to
            PowerShell, because the name never becomes part of the command.
        encoding: How the tool writes text. Console tools use the OEM code page.

    Raises:
        CannotCheck: The tool is missing or did not finish in time.
    """
    codec = encoding if os.name == "nt" or encoding != "oem" else "utf-8"
    # Started from PowerShell 7, the app inherits its module folders, and Windows
    # PowerShell 5.1 then fails to load its own commands. Without the variable it
    # finds its own folders again.
    clean = {name: value for name, value in os.environ.items() if name.upper() != "PSMODULEPATH"}
    try:
        done = run_hidden(cmd, capture_output=True, timeout=timeout, env={**clean, **(env or {})})
    except TimeoutExpired as exc:
        raise CannotCheck(f"{cmd[0]} did not answer within {timeout:.0f} seconds.") from exc
    except OSError as exc:
        raise CannotCheck(f"{cmd[0]} could not be started: {exc}") from exc
    # wevtutil also writes some of its errors as UTF-16; every other byte is 0 then.
    error_codec = "utf-16-le" if b"\0" in done.stderr else "oem" if os.name == "nt" else "utf-8"
    return done.returncode, done.stdout.decode(codec, "replace"), done.stderr.decode(error_codec, "replace")


# ---------- Registry ----------

def registry_values(hive: int, path: str) -> List[Tuple[str, Any]]:
    """Return the values of a key; none when the key does not exist."""
    values: List[Tuple[str, Any]] = []
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
            for index in range(winreg.QueryInfoKey(key)[1]):
                name, value, _kind = winreg.EnumValue(key, index)
                values.append((name, value))
    except FileNotFoundError:
        pass
    except PermissionError as exc:
        raise CannotCheck(NEEDS_ADMIN) from exc
    return values


def registry_subkeys(hive: int, path: str) -> List[str]:
    """Return the names below a key; none when the key does not exist."""
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
            return [winreg.EnumKey(key, index) for index in range(winreg.QueryInfoKey(key)[0])]
    except FileNotFoundError:
        return []
    except PermissionError as exc:
        raise CannotCheck(NEEDS_ADMIN) from exc


# ---------- Programs in folders that every program can write to ----------

_RISKY_FOLDERS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\")
_ONE_PATH = re.compile(r'[a-z]:\\.*?(?=\s+"?[a-z]:\\|"|\'|$)')


def _protected_folders() -> Tuple[str, ...]:
    """Folders where only an administrator can put a file."""
    windows = os.environ.get("SystemRoot", r"C:\Windows")
    found = [os.path.join(windows, "System32"), os.path.join(windows, "SysWOW64")]
    for name, usual in (("ProgramFiles", r"C:\Program Files"),
                        ("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        found += [os.environ.get(name, usual), usual]
    return tuple(folder.lower().rstrip("\\") + "\\" for folder in found)


def risky_path(command: str) -> str:
    """Return the first path in *command* that lies in a risky folder, or "".

    Every path counts, not only the program: ``rundll32.exe C:\\Temp\\x.dll``
    runs the file in TEMP, although rundll32 itself is part of Windows.

    Args:
        command: A path, or a full command line with arguments.
    """
    text = os.path.expandvars(command or "").replace("/", "\\").lower()
    for match in _ONE_PATH.finditer(text):
        # normpath, so that "C:\Program Files\..\Temp" does not pass as safe.
        path = os.path.normpath(match.group().strip())
        if path.startswith(_protected_folders()):
            continue
        if any(folder in path for folder in _RISKY_FOLDERS):
            return path
    return ""


def hides_powershell(command: str) -> bool:
    """True when *command* gives PowerShell its script in encoded form.

    ``-ExecutionPolicy`` also starts with ``-e`` and is normal, so the option
    is matched as a whole word.
    """
    return bool(re.search(r"(?:powershell|pwsh)\b.*\s[-/](?:e|ec|en|enc|enco\w*)\s+\S", command or "", re.I))


# ---------- Scheduled tasks ----------

@dataclass(frozen=True)
class Task:
    """One scheduled task and what it runs."""

    name: str
    command: str
    author: str

    @property
    def from_windows(self) -> bool:
        """The task lives in the Microsoft folder. That alone proves nothing."""
        return self.name.lower().startswith("\\microsoft\\")


def parse_tasks(listing: str) -> List[Task]:
    """Read the output of ``schtasks /query /fo CSV /v``, each action once."""
    tasks: Dict[Tuple[str, str], Task] = {}
    for row in csv.DictReader(io.StringIO(listing)):
        name = (row.get("TaskName") or "").strip()
        command = (row.get("Task To Run") or "").strip()
        # The header line is repeated in the listing for every task folder.
        if name and name != "TaskName":
            tasks.setdefault((name, command), Task(name, command, (row.get("Author") or "").strip()))
    return list(tasks.values())


def scheduled_tasks() -> List[Task]:
    """Return the tasks this user may see.

    Raises:
        CannotCheck: Windows gave no readable list.
    """
    code, listing, errors = run_text(["schtasks", "/query", "/fo", "CSV", "/v"], timeout=45)
    tasks = parse_tasks(listing)
    if not tasks:
        raise CannotCheck(errors.strip() or f"schtasks gave no list of tasks (code {code}).")
    return tasks


# ---------- Local accounts ----------

@dataclass(frozen=True)
class Account:
    """A local account, as ``net user`` describes it."""

    name: str
    active: bool
    groups: Tuple[str, ...] = ()
    fields: Dict[str, str] = field(default_factory=dict)

    @property
    def is_admin(self) -> bool:
        return "administrators" in (group.lower() for group in self.groups)


def parse_account_names(listing: str) -> List[str]:
    """Read ``net user``: three columns of 25 characters. Names may hold spaces."""
    names: List[str] = []
    in_list = False
    for line in listing.splitlines():
        if line.startswith("---"):
            in_list = True
        elif in_list and line.strip():
            if line.lower().startswith("the command"):
                break
            names += [line[at:at + 25].strip() for at in range(0, len(line), 25)]
    return [name for name in names if name]


def parse_account(name: str, detail: str) -> Account:
    """Read ``net user <name>``."""
    fields: Dict[str, str] = {}
    last = ""
    for line in detail.splitlines():
        label, value = line[:29].strip(), line[29:].strip()
        if label:
            last = label
            fields.setdefault(label, value)
        elif value and last:  # a long list goes on in the next line
            fields[last] += " " + value
    groups = tuple(group.strip() for group in fields.get("Local Group Memberships", "").split("*")
                   if group.strip() and group.strip().lower() != "none")
    return Account(name, fields.get("Account active", "").lower() == "yes", groups, fields)


def local_accounts() -> Tuple[List[Account], List[str]]:
    """Return the local accounts, and the names Windows gave no details for.

    Raises:
        CannotCheck: The list of accounts itself could not be read.
    """
    code, listing, errors = run_text(["net", "user"], timeout=20)
    names = parse_account_names(listing)
    if code != 0 or not names:
        raise CannotCheck(errors.strip() or "net user gave no list of accounts.")
    accounts, unread = [], []
    for name in names:
        try:
            code, detail, _errors = run_text(["net", "user", name], timeout=15)
        except CannotCheck:
            code, detail = 1, ""
        account = parse_account(name, detail)
        if code == 0 and "Account active" in account.fields:
            accounts.append(account)
        else:
            unread.append(name)
    return accounts, unread


# ---------- Windows event log ----------

def read_events(log: str, condition: str, limit: int = 500, timeout: float = 30) -> str:
    """Return matching events as XML, newest first ("" when there are none).

    Args:
        log: Name of the event log.
        condition: XPath on the System part, for example ``EventID=4625``.
        limit: Read at most this many events.
        timeout: Seconds before giving up.

    Raises:
        CannotCheck: The log could not be read.
    """
    # /uni:true: as UTF-16, or names with Greek letters would be lost.
    code, xml, errors = run_text(
        ["wevtutil", "qe", log, f"/q:*[System[{condition}]]", f"/c:{limit}",
         "/rd:true", "/f:xml", "/uni:true"], timeout=timeout, encoding="utf-16")
    if code != 0:
        if "denied" in errors.lower() or code == 5:
            raise CannotCheck(NEEDS_ADMIN)
        raise CannotCheck(" ".join(errors.split()) or f"wevtutil stopped with code {code}.")
    return xml.lstrip("\ufeff").strip()


def within_days(days: float) -> str:
    """Return the XPath condition for events of the last *days* days."""
    return f"TimeCreated[timediff(@SystemTime) <= {int(days * 86_400_000)}]"


__all__ = [
    "Account", "CannotCheck", "NEEDS_ADMIN", "NOT_CHECKED", "Task",
    "hides_powershell", "local_accounts", "parse_account", "parse_account_names",
    "parse_tasks", "read_events", "registry_subkeys", "registry_values", "risky_path",
    "run_text", "scheduled_tasks", "within_days",
]
