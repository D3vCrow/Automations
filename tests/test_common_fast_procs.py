"""Tests for ``_common.fast_procs``: the one-question process list."""

from __future__ import annotations

import os
import subprocess
import sys

import psutil
import pytest

from tools._common import fast_procs
from tools._common.fast_procs import CpuMeter, ProcessInfo, list_processes


def _find(procs, pid):
    return next(p for p in procs if p.pid == pid)


def test_list_has_this_process_with_its_real_data():
    me = _find(list_processes(), os.getpid())
    real = psutil.Process()
    assert me.name == real.name()
    assert os.path.normcase(me.exe) == os.path.normcase(real.exe())
    assert me.rss == pytest.approx(real.memory_info().rss, rel=0.3)
    assert me.cpu_seconds == pytest.approx(sum(real.cpu_times()[:2]), abs=2)
    assert not me.suspended


def test_list_covers_the_pids_psutil_sees():
    before = set(psutil.pids())
    listed = {p.pid for p in list_processes()}
    after = set(psutil.pids())
    # Processes start and stop all the time; what ran before and after ran during.
    assert (before & after) - listed == set()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows process states")
def test_suspended_process_is_reported():
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    try:
        psutil.Process(child.pid).suspend()
        assert _find(list_processes(), child.pid).suspended
    finally:
        child.kill()
        child.wait()


def test_falls_back_to_psutil_when_windows_refuses(monkeypatch):
    def refuse():
        raise OSError("refused")

    marker = [ProcessInfo(1, "x", "", 0.0, 0, False)]
    monkeypatch.setattr(fast_procs, "_native_available", lambda: True)
    monkeypatch.setattr(fast_procs, "_list_native", refuse)
    monkeypatch.setattr(fast_procs, "_list_psutil", lambda: marker)
    assert list_processes() == marker


def _proc(pid, cpu):
    return ProcessInfo(pid, "x", "", cpu, 0, False)


def test_cpu_meter_measures_between_two_looks():
    meter = CpuMeter()
    assert meter.update([_proc(1, 10.0)], now=100.0) == {1: 0.0}
    used = meter.update([_proc(1, 11.0), _proc(2, 50.0)], now=102.0)
    assert used == {1: pytest.approx(50.0), 2: 0.0}


def test_cpu_meter_survives_a_reused_pid():
    meter = CpuMeter()
    meter.update([_proc(1, 500.0)], now=100.0)
    assert meter.update([_proc(1, 0.1)], now=101.0) == {1: 0.0}
