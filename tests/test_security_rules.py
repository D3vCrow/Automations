"""The rules Security Audit and Account Activity Monitor share."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools._common import elevate, security_rules as rules  # noqa: E402

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows paths and tools")


# ---------- risky_path ----------

@windows_only
@pytest.mark.parametrize("command", [
    r"C:\Users\foo\AppData\Local\Temp\x.exe",
    r'"C:\Windows\System32\rundll32.exe" C:\Users\foo\AppData\Local\Temp\x.dll,Start',
    r"C:\Windows\System32\cmd.exe /c C:\Temp\evil.bat",
    r'cmd.exe /c "C:\Users\Public\run me.bat"',
    r"C:\Temp\windows\system32\svchost.exe",          # only looks like System32
    r"C:\Users\foo\AppData\Local\Temp\Microsoft\x.exe",
    r"C:\Program Files\..\Temp\x.exe",
    "C:/Users/foo/Downloads/setup.exe",
])
def test_risky_commands_are_found(command):
    assert rules.risky_path(command)


@windows_only
@pytest.mark.parametrize("command", [
    "", "explorer.exe",
    r"C:\Program Files\Foo\temp\foo.exe",             # only an administrator writes there
    r"C:\Windows\System32\TempSomething\thing.exe",
    r'"C:\Program Files (x86)\Bar\bar.exe" /tray',
    r"C:\Users\foo\AppData\Local\Discord\Update.exe --processStart Discord.exe",
])
def test_normal_commands_are_not(command):
    assert rules.risky_path(command) == ""


@windows_only
def test_variables_in_a_command_are_filled_in(monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\foo\AppData\Local")
    assert rules.risky_path(r"%LOCALAPPDATA%\Temp\x.exe").endswith(r"\temp\x.exe")


@pytest.mark.parametrize("command, hidden", [
    ("powershell.exe -ExecutionPolicy Bypass -File C:\\x.ps1", False),
    ("powershell.exe -e SQBFAFgA", True),
    ("powershell -NoP -enc SQBFAFgA", True),
    ("pwsh.exe -EncodedCommand SQBFAFgA", True),
    ("notepad.exe -e file.txt", False),
])
def test_encoded_powershell(command, hidden):
    assert rules.hides_powershell(command) is hidden


# ---------- run_text ----------

def test_a_slow_tool_is_not_a_clean_answer():
    with pytest.raises(rules.CannotCheck, match="did not answer"):
        rules.run_text([sys.executable, "-c", "import time; time.sleep(20)"], timeout=0.5)


def test_a_missing_tool_is_not_a_clean_answer():
    with pytest.raises(rules.CannotCheck, match="could not be started"):
        rules.run_text(["no-such-program-here"])


def test_run_text_gives_code_output_errors_and_variables():
    code, out, err = rules.run_text(
        [sys.executable, "-c", "import os,sys; print(os.environ['A_PATH']); sys.stderr.write('oops'); sys.exit(3)"],
        env={"A_PATH": "it's $(here)"})
    assert (code, out.strip(), err) == (3, "it's $(here)", "oops")


# ---------- scheduled tasks ----------

TASKS = '''"HostName","TaskName","Next Run Time","Author","Task To Run"
"PC","\\Backup","N/A","Me","C:\\tools\\backup.exe"
"PC","\\Backup","N/A","Me","C:\\tools\\backup.exe"
"HostName","TaskName","Next Run Time","Author","Task To Run"
"PC","\\Microsoft\\Windows\\Defrag\\X","N/A","","C:\\Temp\\x.exe"
'''


def test_tasks_are_listed_once_and_without_repeated_titles():
    tasks = rules.parse_tasks(TASKS)
    assert [(t.name, t.author) for t in tasks] == [("\\Backup", "Me"), ("\\Microsoft\\Windows\\Defrag\\X", "")]
    assert [t.from_windows for t in tasks] == [False, True]


def test_an_empty_task_list_means_not_checked(monkeypatch):
    monkeypatch.setattr(rules, "run_text", lambda *_a, **_k: (1, "", "ERROR: no access"))
    with pytest.raises(rules.CannotCheck, match="no access"):
        rules.scheduled_tasks()


# ---------- accounts ----------

NET_USER = """
User accounts for \\\\PC

-------------------------------------------------------------------------------
Administrator            John Smith               chrpa
Guest
The command completed successfully.
"""
DETAIL = """User name                    John Smith
Full Name                    John A. Smith
Account active               Yes
Local Group Memberships      *Performance Log Users*Hyper-V Administrators
                             *Administrators
Global Group memberships     *None
The command completed successfully.
"""


def test_account_names_with_a_space_stay_whole():
    assert rules.parse_account_names(NET_USER) == ["Administrator", "John Smith", "chrpa", "Guest"]


def test_the_last_group_on_the_next_line_counts():
    account = rules.parse_account("John Smith", DETAIL)
    assert account.active and account.is_admin
    assert account.groups == ("Performance Log Users", "Hyper-V Administrators", "Administrators")
    assert account.fields["Full Name"] == "John A. Smith"


def test_hyper_v_administrators_is_not_administrators():
    text = DETAIL.replace("                             *Administrators\n", "")
    assert not rules.parse_account("x", text).is_admin


def test_accounts_without_details_are_named(monkeypatch):
    def fake(cmd, timeout=30):
        if cmd == ["net", "user"]:
            return 0, NET_USER, ""
        return (0, DETAIL, "") if cmd[2] == "John Smith" else (2, "", "The user name could not be found.")
    monkeypatch.setattr(rules, "run_text", fake)
    accounts, unread = rules.local_accounts()
    assert [a.name for a in accounts] == ["John Smith"] and unread == ["Administrator", "chrpa", "Guest"]


# ---------- event log ----------

def test_a_closed_log_asks_for_an_administrator(monkeypatch):
    monkeypatch.setattr(rules, "run_text", lambda *_a, **_k: (5, "", "Access is denied."))
    with pytest.raises(rules.CannotCheck) as caught:
        rules.read_events("Security", "EventID=4625")
    assert str(caught.value) == rules.NEEDS_ADMIN


def test_no_events_is_an_answer(monkeypatch):
    monkeypatch.setattr(rules, "run_text", lambda *_a, **_k: (0, "\ufeff\r\n", ""))
    assert rules.read_events("System", "EventID=1") == ""
    assert rules.within_days(7) == "TimeCreated[timediff(@SystemTime) <= 604800000]"


# ---------- restart as administrator ----------

@windows_only
def test_restart_opens_this_tool_through_the_runner(tmp_path):
    tool = PROJECT_ROOT / "tools" / "security_audit.py"
    program, arguments = elevate.restart_command(str(tool))
    assert Path(program).name.lower() in ("pythonw.exe", "python.exe")
    assert str(tool) in arguments and "tools._runner" in arguments
    # The same start with an argument the runner refuses: proves that it is found.
    bad = arguments.replace(str(tool), str(tmp_path / "missing.py"))
    done = subprocess.run(f'"{sys.executable}" {bad}', capture_output=True, text=True, timeout=60, cwd=tmp_path)
    assert done.returncode == 3 and "missing.py" in done.stderr


@windows_only
def test_windows_powershell_works_when_powershell_7_started_the_app(tmp_path, monkeypatch):
    # PowerShell 7 puts its own module folders first. Windows PowerShell 5.1
    # cannot load them, so its signature and certificate commands were gone.
    module = tmp_path / "Microsoft.PowerShell.Security"
    module.mkdir()
    (module / "Microsoft.PowerShell.Security.psd1").write_text(
        "@{ ModuleVersion='7.0.0.0'; GUID='A94C8C7E-9810-47C0-B8AF-65089C13A35A'; PowerShellVersion='7.0';"
        " CompatiblePSEditions=@('Core'); CmdletsToExport='Get-AuthenticodeSignature' }", encoding="ascii")
    monkeypatch.setenv("PSModulePath", f"{tmp_path};{os.environ.get('PSModulePath', '')}")
    _code, text, errors = rules.run_text(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command",
         "(Get-AuthenticodeSignature -LiteralPath $env:SystemRoot\\System32\\notepad.exe).Status"])
    assert text.strip() == "Valid", errors
