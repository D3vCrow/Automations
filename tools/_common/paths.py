"""Repository-layout path constants.

Every helper module that needs to know where the repo root, the tools
package, or the tests live imports from here instead of re-deriving the
path from ``Path(__file__)``. Keeping the derivation in one place means
a layout change only has to be reflected once.

Typical use::

    from tools._common.paths import TOOLS_DIR, REPO_ROOT
    settings_file = REPO_ROOT / "config" / "settings.json"
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# This file lives at ``<repo>/tools/_common/paths.py``; climbing three
# parents gets us the repo root.
_THIS = Path(__file__).resolve()

REPO_ROOT: Path = _THIS.parent.parent.parent
TOOLS_DIR: Path = REPO_ROOT / "tools"
COMMON_DIR: Path = TOOLS_DIR / "_common"
TESTS_DIR: Path = REPO_ROOT / "tests"
PLANS_DIR: Path = REPO_ROOT / "plans"
AUDITS_DIR: Path = REPO_ROOT / "audits"
PORTABLE_DIR: Path = REPO_ROOT / "portable"

PORTABLE_DATA_NAME = "toolbox_data"


def data_dir() -> Path:
    """Return the folder where the tools keep their saved files.

    In the repo that is ``tools/``. A portable EXE unpacks itself into a
    temporary folder and deletes it at the end, so files saved beside the source
    would be lost. An EXE therefore uses ``toolbox_data`` next to itself, or the
    user's local app data when that place is read-only (a locked USB stick,
    ``Program Files``).
    """
    if not getattr(sys, "frozen", False):
        return TOOLS_DIR
    local = Path(os.environ.get("LOCALAPPDATA") or Path.home())
    fallback = local / "toolbox" / "data"
    beside = Path(sys.executable).resolve().parent / PORTABLE_DATA_NAME
    try:
        beside.mkdir(exist_ok=True)
        probe = beside / f".write_test_{os.getpid()}"
        probe.write_bytes(b"")
        probe.unlink()
        return beside
    except OSError:
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback

__all__ = [
    "AUDITS_DIR",
    "COMMON_DIR",
    "PLANS_DIR",
    "PORTABLE_DIR",
    "REPO_ROOT",
    "TESTS_DIR",
    "TOOLS_DIR",
    "data_dir",
]
