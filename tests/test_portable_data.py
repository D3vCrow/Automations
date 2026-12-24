"""A portable EXE must keep its saved files after it closes."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools._common import paths  # noqa: E402

PORTABLE_TOOLS = ("account_activity_monitor", "network_intrusion_detector_pro",
                  "network_stability_monitor", "security_audit")


@pytest.fixture
def exe(tmp_path, monkeypatch):
    """Pretend to run as an EXE in its own folder."""
    folder = tmp_path / "stick"
    folder.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(folder / "Tool.exe"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    return folder


def test_in_the_repo_files_stay_in_tools():
    assert paths.data_dir() == PROJECT_ROOT / "tools"


def test_an_exe_saves_beside_itself_and_leaves_no_probe(exe):
    assert paths.data_dir() == exe / "toolbox_data"
    assert list((exe / "toolbox_data").iterdir()) == []


def test_an_exe_in_a_read_only_place_saves_in_the_user_folder(exe, tmp_path):
    (exe / "toolbox_data").write_text("a file blocks the folder", encoding="ascii")
    assert paths.data_dir() == tmp_path / "local" / "toolbox" / "data"
    assert paths.data_dir().is_dir()


@pytest.mark.parametrize("tool", PORTABLE_TOOLS)
def test_no_portable_tool_saves_beside_its_source(tool):
    source = (PROJECT_ROOT / "tools" / f"{tool}.py").read_text(encoding="utf-8")
    # The one other use names the tool itself, to open it again as administrator.
    uses = [line for line in re.findall(r".*__file__.*", source) if "restart_as_admin(__file__)" not in line]
    assert uses == []


@pytest.mark.parametrize("launcher", sorted((PROJECT_ROOT / "portable").glob("*_Portable.py")), ids=lambda p: p.stem)
def test_every_launcher_uses_the_shared_look_and_data_folder(launcher):
    source = launcher.read_text(encoding="utf-8")
    assert "apply_app_theme()" in source and "os.chdir(data_dir())" in source
