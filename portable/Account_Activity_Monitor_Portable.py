"""
Account Activity Monitor — Portable / Standalone Launcher
-----------------------------------------------------------
Run this file directly:  python Account_Activity_Monitor_Portable.py

Requirements (pip install):  customtkinter  psutil
"""

import sys
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_HERE)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

_missing = []
try:
    import customtkinter as ctk
except ImportError:
    _missing.append("customtkinter")
try:
    import psutil  # noqa: F401
except ImportError:
    _missing.append("psutil")

if _missing:
    import tkinter as tk
    from tkinter import messagebox
    _root = tk.Tk()
    _root.withdraw()
    messagebox.showerror(
        "Missing Dependencies",
        "Please install the required packages:\n\n"
        f"  pip install {' '.join(_missing)}\n\n"
        "Then re-run this script."
    )
    sys.exit(1)

try:
    from tools.account_activity_monitor import App
    from tools._common.paths import data_dir
    from tools._common.ui_theme import apply_app_theme
except ImportError as e:
    import tkinter as tk
    from tkinter import messagebox
    _root = tk.Tk()
    _root.withdraw()
    messagebox.showerror(
        "Import Error",
        f"Could not load tools.account_activity_monitor\n\n"
        f"Make sure the repo's tools/ directory is present at {_REPO_ROOT}\n\nError: {e}"
    )
    sys.exit(1)

if __name__ == "__main__":
    apply_app_theme()
    if getattr(sys, "frozen", False):
        os.chdir(data_dir())  # relative folders, such as "exports", belong there

    root = ctk.CTk()
    app = App(root)
    app.pack(fill="both", expand=True)
    root.protocol("WM_DELETE_WINDOW", app.force_stop)
    root.mainloop()
