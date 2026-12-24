"""
Network Intrusion Detector Pro — Portable / Standalone Launcher
----------------------------------------------------------------
Run this file directly:  python Network_Intrusion_Detector_Portable.py
Or double-click:         run_intrusion_detector.bat

Requirements (pip install):  customtkinter  psutil  requests
Optional (for passive sniff): scapy  +  Npcap driver  (run as Admin)
"""

import sys
import os

# Make sure the tools/ package can be found when this file is run from any location
_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_HERE)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

# Dependency check with friendly error messages
_missing = []
try:
    import customtkinter as ctk
except ImportError:
    _missing.append("customtkinter")
try:
    import psutil  # noqa: F401
except ImportError:
    _missing.append("psutil")
try:
    import requests  # noqa: F401
except ImportError:
    _missing.append("requests")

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

# Import the tool's App class from the canonical tools/ package
try:
    from tools.network_intrusion_detector_pro import App
    from tools._common.paths import data_dir
    from tools._common.ui_theme import apply_app_theme
except ImportError as e:
    import tkinter as tk
    from tkinter import messagebox
    _root = tk.Tk()
    _root.withdraw()
    messagebox.showerror(
        "Import Error",
        f"Could not load tools.network_intrusion_detector_pro\n\n"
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
