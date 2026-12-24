"""Start a tool again with administrator rights."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
_SW_SHOWNORMAL = 1


def is_admin() -> bool:
    """Return True when this app runs with administrator rights."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except (AttributeError, OSError):
        return False


def restart_command(tool_file: str) -> tuple[str, str]:
    """Return the program and the arguments that open *tool_file* again."""
    if getattr(sys, "frozen", False):  # a portable EXE holds only this tool
        return sys.executable, ""
    program = Path(sys.executable)
    windowed = program.with_name("pythonw.exe")  # no console window beside the app
    # An elevated program can start in System32, so the folder is set in code.
    code = ("import os,runpy,sys;p=sys.argv.pop(1);os.chdir(p);sys.path.insert(0,p);"
            "runpy.run_module('tools._runner',run_name='__main__',alter_sys=True)")
    arguments = ["-c", code, str(PROJECT_DIR), str(Path(tool_file).resolve())]
    return (str(windowed if windowed.exists() else program),
            subprocess.list2cmdline(arguments))


def restart_as_admin(tool_file: str) -> bool:
    """Ask Windows to open the tool as administrator; the user gets the usual question.

    Args:
        tool_file: The tool's ``__file__``.

    Returns:
        True when the new copy started, so this one can close.
    """
    if os.name != "nt":
        return False
    program, arguments = restart_command(tool_file)
    shell = ctypes.windll.shell32.ShellExecuteW
    shell.restype = ctypes.c_void_p
    # Windows answers with a number above 32 when it worked.
    return (shell(None, "runas", program, arguments, str(PROJECT_DIR), _SW_SHOWNORMAL) or 0) > 32


__all__ = ["is_admin", "restart_as_admin", "restart_command"]
