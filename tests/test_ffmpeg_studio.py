"""Tests for tools/ffmpeg_studio.py — pure encoder/label helpers (Plan B / B4).

Covers the subprocess-free helpers:
    * _crf_label: CRF → quality-band label (incl. out-of-range fallback).
    * _guess_ratio: common aspect-ratio detection + h=0 guard + custom fallback.
    * _gpu_key_from_label / _codec_key_from_label / _chroma_depth_keys.
    * _pix_fmt: chroma × depth × GPU dispatch incl. NVENC 444+10-bit quirk.
    * _probe_hardware / _can_encode: only modes that work are offered.
    * _run_conversion, _free_name, _time_left: the Convert tab.
    * _build_video_codec_args: encoder selection + preset + pix-fmt tail.

Skipped here (need subprocess/FFmpeg mocking — out of scope for B4 smoke):
    _test_encoder, _probe_hardware, _detect_audio_devices.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import psutil
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import ffmpeg_studio as fs  # noqa: E402


# ── _crf_label ───────────────────────────────────────────────────────

@pytest.mark.parametrize("val,expected", [
    (0,  "Near-Lossless  (huge files)"),
    (10, "Near-Lossless  (huge files)"),
    (11, "Excellent"),
    (18, "Excellent"),
    (19, "Good  \u2190 sweet spot"),
    (23, "Good  \u2190 sweet spot"),
    (26, "Balanced"),
    (33, "Balanced"),
    (34, "Small File"),
    (42, "Small File"),
    (43, "Low Quality"),
    (51, "Low Quality"),
])
def test_crf_label_bucket_boundaries(val, expected):
    assert fs._crf_label(val) == expected


def test_crf_label_out_of_range_returns_empty():
    assert fs._crf_label(-1) == ""
    assert fs._crf_label(52) == ""
    assert fs._crf_label(999) == ""


# ── _guess_ratio ─────────────────────────────────────────────────────

def test_guess_ratio_zero_height_is_safe():
    assert fs._guess_ratio(1920, 0) == "?"


@pytest.mark.parametrize("w,h,expected", [
    (1920, 1080, "16:9"),
    (3840, 2160, "16:9"),
    (1080, 1920, "9:16"),
    (1024, 768,  "4:3"),
    (600,  800,  "3:4"),
    (1000, 1000, "1:1"),
    (2560, 1080, "21:9"),
    (1080, 1350, "4:5"),
    (1500, 1200, "5:4"),
    (1500, 1000, "3:2"),
    (1000, 1500, "2:3"),
])
def test_guess_ratio_known_ratios(w, h, expected):
    assert fs._guess_ratio(w, h) == expected


def test_guess_ratio_uncommon_falls_back_to_custom():
    # 1234×456 ≈ 2.706 — not within 0.04 of any listed ratio.
    assert fs._guess_ratio(1234, 456) == "custom"


# ── _gpu_key_from_label ──────────────────────────────────────────────

@pytest.mark.parametrize("label,expected", [
    ("NVIDIA GPU  (NVENC)  — H.264 + H.265", "nvidia"),
    ("AMD GPU  (AMF)  — H.264 + H.265",      "amd"),
    ("Intel GPU  (QSV)",                     "intel"),
    ("CPU  (software)  — most compatible",   "cpu"),
    ("Some unknown label",                   "cpu"),
])
def test_gpu_key_from_label(label, expected):
    assert fs._gpu_key_from_label(label) == expected


# ── _codec_key_from_label ────────────────────────────────────────────

@pytest.mark.parametrize("label,expected", [
    ("H.264  (most compatible)",                   "h264"),
    ("H.265 / HEVC  (better quality, smaller files)", "h265"),
    ("AV1  (newest, smallest)",                    "av1"),
    ("Anything else",                              "h264"),
])
def test_codec_key_from_label(label, expected):
    assert fs._codec_key_from_label(label) == expected


# ── _chroma_depth_keys ───────────────────────────────────────────────

@pytest.mark.parametrize("chroma_label,depth_label,expected", [
    ("4:2:0  (standard — widest compatibility)", "8-bit",  ("420", "8")),
    ("4:2:2",                                     "10-bit", ("422", "10")),
    ("4:4:4",                                     "8-bit",  ("444", "8")),
    ("4:4:4",                                     "10-bit", ("444", "10")),
    # Numeric-only shorthand also recognized.
    ("422 sampling",                              "8",      ("422", "8")),
])
def test_chroma_depth_keys(chroma_label, depth_label, expected):
    assert fs._chroma_depth_keys(chroma_label, depth_label) == expected


# ── _pix_fmt ─────────────────────────────────────────────────────────

def test_pix_fmt_420_8bit_all_gpus():
    for gpu in ("nvidia", "amd", "intel", "cpu"):
        assert fs._pix_fmt("4:2:0", "8-bit", gpu) == "yuv420p"


def test_pix_fmt_420_10bit_gpus_use_p010():
    assert fs._pix_fmt("4:2:0", "10-bit", "nvidia") == "p010le"
    assert fs._pix_fmt("4:2:0", "10-bit", "amd") == "p010le"
    assert fs._pix_fmt("4:2:0", "10-bit", "intel") == "p010le"
    # CPU uses the sw fmt.
    assert fs._pix_fmt("4:2:0", "10-bit", "cpu") == "yuv420p10le"


def test_pix_fmt_444_10bit_nvenc_uses_16le_quirk():
    """NVENC HEVC 444+10-bit requires yuv444p16le, not yuv444p10le."""
    assert fs._pix_fmt("4:4:4", "10-bit", "nvidia") == "yuv444p16le"
    # AMD AMF falls back to p010le for 444+10-bit per the map.
    assert fs._pix_fmt("4:4:4", "10-bit", "amd") == "p010le"
    assert fs._pix_fmt("4:4:4", "10-bit", "cpu") == "yuv444p10le"


def test_pix_fmt_unknown_combo_falls_back_to_yuv420p():
    # Unknown depth → tuple defaults to ("yuv420p",)*4.
    assert fs._pix_fmt("4:2:0", "12-bit", "nvidia") == "yuv420p"


# ── What this PC can encode ─────────────────────────────────────────

def test_can_encode_with_and_without_details():
    modes = {("nvidia", "h265", "444", "10"), ("cpu", "h264", "422", "8")}
    assert fs._can_encode(modes, "nvidia", "h265")
    assert fs._can_encode(modes, "nvidia", "h265", "444", "10")
    assert not fs._can_encode(modes, "nvidia", "h265", "420")
    assert not fs._can_encode(modes, "nvidia", "av1")


def _fake_ffmpeg(monkeypatch, listed, works):
    """Pretend FFmpeg lists *listed* and that only the *works* pairs encode."""
    monkeypatch.setattr(fs.subprocess, "run", lambda *_a, **_k: type(
        "Done", (), {"stdout": " ".join(listed), "stderr": ""})())
    tried = []

    def test_encoder(encoder, fmt="yuv420p"):
        tried.append((encoder, fmt))
        return (encoder, fmt) in works

    monkeypatch.setattr(fs, "_test_encoder", test_encoder)
    return tried


def test_probe_offers_only_what_works(monkeypatch):
    tried = _fake_ffmpeg(
        monkeypatch, ["h264_nvenc", "hevc_nvenc", "av1_nvenc", "h264_amf", "libx264"],
        {("h264_nvenc", "yuv420p"), ("hevc_nvenc", "yuv420p"), ("hevc_nvenc", "p010le"),
         ("libx264", "yuv420p"), ("libx264", "yuv422p")})
    options, keys, modes, best = fs._probe_hardware()
    assert best == "nvidia" and list(keys.values()) == ["nvidia", "cpu"]
    assert "H.264 + H.265" in options[0] and "AV1" not in options[0]
    assert ("nvidia", "h265", "420", "10") in modes and ("cpu", "h264", "422", "8") in modes
    assert not any(codec == "av1" for _gpu, codec, _c, _d in modes)
    # No AMD card here: one try is enough.
    assert [e for e, _f in tried].count("h264_amf") == 1


def test_probe_without_ffmpeg_still_gives_a_choice(monkeypatch):
    _fake_ffmpeg(monkeypatch, [], set())
    options, keys, modes, best = fs._probe_hardware()
    assert len(options) == 1 and best == "cpu" and modes == set()


# ---------- Convert ----------

def test_every_format_has_a_codec_that_fits():
    assert fs.FORMAT_CODECS["webm"] == ("libvpx-vp9",)
    assert "libvpx-vp9" not in fs.FORMAT_CODECS["mov"]


def test_free_name_never_overwrites(tmp_path):
    target = tmp_path / "clip_web.mp4"
    assert fs._free_name(str(target)) == str(target)
    target.write_text("x")
    (tmp_path / "clip_web (2).mp4").write_text("x")
    assert Path(fs._free_name(str(target))).name == "clip_web (3).mp4"


@pytest.mark.parametrize("fraction, elapsed, words", [
    (0.0, 10, ""), (0.5, 1, ""), (0.5, 30, "about 30 s left"), (0.1, 60, "about 9 min left")])
def test_time_left(fraction, elapsed, words):
    assert fs._time_left(fraction, elapsed) == words


def test_run_conversion_reads_progress_and_the_last_lines(monkeypatch):
    script = ("import sys\n"
              "print('  Duration: 00:00:10.00, start: 0.0')\n"
              "print('out_time_us=N/A')\nprint('out_time_us=2500000')\nprint('speed=1.2x')\n"
              "print('out_time_us=12000000')\nprint('Something went wrong')\nsys.exit(3)")
    real = subprocess.Popen
    monkeypatch.setattr(fs.subprocess, "Popen",
                        lambda _cmd, **kw: real([sys.executable, "-c", script], **kw))
    seen, started = [], []
    code, output = fs._run_conversion(["ffmpeg"], started.append, seen.append)
    assert code == 3 and seen == [0.25, 1.0] and len(started) == 1
    assert output.splitlines()[-1] == "Something went wrong" and "speed" not in output


# ── _build_video_codec_args ──────────────────────────────────────────

def test_build_cpu_h264_uses_libx264_with_crf_and_preset():
    args = fs._build_video_codec_args(
        codec_key="h264", gpu_key="cpu", crf=23,
        speed_label="Fast", fmt="yuv420p",
    )
    assert args[:2] == ["-vcodec", "libx264"]
    assert "-crf" in args and args[args.index("-crf") + 1] == "23"
    assert "-preset" in args and args[args.index("-preset") + 1] == "fast"
    assert args[-2:] == ["-pix_fmt", "yuv420p"]


def test_build_cpu_av1_uses_libsvtav1_crf_only_no_preset():
    args = fs._build_video_codec_args(
        codec_key="av1", gpu_key="cpu", crf=30,
        speed_label="Medium", fmt="yuv420p",
    )
    assert args[:2] == ["-vcodec", "libsvtav1"]
    assert "-crf" in args
    # AV1 SVT path explicitly skips -preset.
    assert "-preset" not in args


def test_build_nvidia_h264_uses_vbr_cq_and_nvenc_preset():
    args = fs._build_video_codec_args(
        codec_key="h264", gpu_key="nvidia", crf=20,
        speed_label="Ultrafast", fmt="yuv420p",
    )
    assert args[:2] == ["-vcodec", "h264_nvenc"]
    assert "-rc:v" in args and args[args.index("-rc:v") + 1] == "vbr"
    assert "-cq:v" in args and args[args.index("-cq:v") + 1] == "20"
    # Ultrafast → NVENC preset p1.
    assert "-preset" in args and args[args.index("-preset") + 1] == "p1"


def test_build_amd_clamps_qp_to_0_51_and_uses_amf_quality():
    args = fs._build_video_codec_args(
        codec_key="h265", gpu_key="amd", crf=999,  # must clamp to 51
        speed_label="Medium", fmt="p010le",
    )
    assert args[:2] == ["-vcodec", "hevc_amf"]
    assert "-quality" in args and args[args.index("-quality") + 1] == "quality"
    assert args[args.index("-qp_i") + 1] == "51"
    assert args[args.index("-qp_p") + 1] == "51"


def test_build_intel_qsv_uses_global_quality():
    args = fs._build_video_codec_args(
        codec_key="h264", gpu_key="intel", crf=25,
        speed_label="Fast", fmt="yuv420p",
    )
    assert args[:2] == ["-vcodec", "h264_qsv"]
    assert args[args.index("-global_quality") + 1] == "25"
    # Fast → QSV preset 'fast'.
    assert args[args.index("-preset") + 1] == "fast"


def test_build_unknown_speed_falls_back_to_ultrafast_family():
    args = fs._build_video_codec_args(
        codec_key="h264", gpu_key="cpu", crf=23,
        speed_label="Turbo-Mystery", fmt="yuv420p",
    )
    # Unknown speed → SPEED_OPTIONS["Ultrafast"] → libx264 preset 'ultrafast'.
    assert args[args.index("-preset") + 1] == "ultrafast"


def test_build_unknown_gpu_falls_back_to_cpu_encoder():
    """ENCODER_MAP.get(codec_key, ...).get(gpu_key, cpu_encoder) fallback."""
    args = fs._build_video_codec_args(
        codec_key="h264", gpu_key="unknown-gpu", crf=23,
        speed_label="Fast", fmt="yuv420p",
    )
    # Unknown gpu falls through to the final 'else' (qsv branch in the
    # current implementation), but the encoder lookup returns libx264.
    assert args[1] == "libx264"
    assert args[-2:] == ["-pix_fmt", "yuv420p"]


# ---------- microphone list ----------

NEW_LISTING = '''[in#0 @ 1] "OBS Virtual Camera" (video)
[in#0 @ 1]   Alternative name "@device_sw_{860BB310}"
[in#0 @ 1] "Microphone (2- High Definition Audio Device)" (audio)
[in#0 @ 1]   Alternative name "@device_cm_{33D9A762}"
[in#0 @ 1] "Capture Card" (audio, video)
Error opening input file dummy.
'''

OLD_LISTING = '''[dshow @ 1] DirectShow video devices (some may be both video and audio devices)
[dshow @ 1]  "Integrated Camera"
[dshow @ 1] DirectShow audio devices
[dshow @ 1]  "Microphone (Realtek Audio)"
[dshow @ 1]     Alternative name "@device_cm_{33D9A762}"
'''


def test_audio_devices_from_current_ffmpeg():
    assert fs._parse_audio_devices(NEW_LISTING) == [
        "Microphone (2- High Definition Audio Device)", "Capture Card"]


def test_audio_devices_from_older_ffmpeg():
    assert fs._parse_audio_devices(OLD_LISTING) == ["Microphone (Realtek Audio)"]


def test_no_audio_devices():
    assert fs._parse_audio_devices("Error opening input file dummy.") == []


# ---------- what really happened to a recording ----------

def _child(code: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE)


def test_finish_recording_good_file(tmp_path):
    out = tmp_path / "v.mp4"
    out.write_bytes(b"video")
    proc = _child("import sys; assert sys.stdin.read(1) == 'q'")
    assert fs._finish_recording(proc, str(out)) == (True, "")


def test_finish_recording_reports_an_error_code(tmp_path):
    out = tmp_path / "v.mp4"
    out.write_bytes(b"video")
    ok, problem = fs._finish_recording(_child("raise SystemExit(3)"), str(out))
    assert not ok and "code 3" in problem


def test_finish_recording_reports_an_empty_file(tmp_path):
    ok, problem = fs._finish_recording(_child("pass"), str(tmp_path / "missing.mp4"))
    assert not ok and "no video" in problem


def test_finish_recording_stops_a_stuck_ffmpeg(tmp_path):
    proc = _child("import time; time.sleep(60)")
    ok, problem = fs._finish_recording(proc, str(tmp_path / "v.mp4"), timeout=0.5)
    assert not ok and "did not finish in time" in problem
    assert proc.poll() is not None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows job objects")
def test_helper_program_ends_with_the_app_that_started_it():
    """Kill a parent the hard way; its tied child must be gone too."""
    parent = subprocess.Popen(
        [sys.executable, "-c",
         "import subprocess, sys, time\n"
         "from tools._common.child_job import end_with_this_app\n"
         "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
         "print(p.pid, end_with_this_app(p), flush=True)\n"
         "time.sleep(60)\n"],
        cwd=PROJECT_ROOT, stdout=subprocess.PIPE, text=True)
    pid, tied = parent.stdout.readline().split()
    assert tied == "True"
    child = psutil.Process(int(pid))
    parent.kill()
    parent.wait()
    child.wait(timeout=5)
