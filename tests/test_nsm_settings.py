"""The Stability Monitor's settings: checked when typed, kept between runs."""
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from tools import network_stability_monitor as nsm  # noqa: E402

FINE = {
    "interval_ms": "5000", "ping_timeout_ms": "900", "thresh_elevated": "120",
    "thresh_high": "250", "auto_export_hour": "7", "auto_export_minute": "05",
    "target1": " 9.9.9.9 ", "target2": "1.1.1.1", "dns_domain": "example.com",
    "export_folder": "exports", "auto_export_enabled": False,
}


def test_typed_text_becomes_numbers():
    values, problem = nsm.check_settings(FINE)
    assert problem == ""
    assert values["interval_ms"] == 5000 and values["auto_export_minute"] == 5
    assert values["target1"] == "9.9.9.9"
    assert values["auto_export_enabled"] is False


def test_each_problem_is_named_and_left_out():
    for change, words in (
            ({"interval_ms": "fast"}, '"Check every" must be a whole number.'),
            ({"interval_ms": ""}, '"Check every" must be a whole number.'),
            ({"auto_export_hour": "24"}, '"Export hour" must be from 0 to 23.'),
            ({"thresh_elevated": "300"}, '"Very slow from" must be higher than "Slow from".'),
            ({"target2": "  "}, "A target, address or folder is empty.")):
        values, problem = nsm.check_settings({**FINE, **change})
        assert problem == words
        assert not set(change) & set(values)


def test_a_damaged_file_leaves_the_standard_values():
    assert nsm.check_settings({}) == ({}, "")
    values, _problem = nsm.check_settings({"interval_ms": None, "unknown": 1, "thresh_high": 600})
    assert values == {"thresh_high": 600}


def test_settings_and_baseline_share_the_file(tmp_path):
    path = tmp_path / "state.json"
    engine = nsm.NetworkStabilityEngine(str(path))
    assert engine.settings == {}
    engine.settings = {"interval_ms": 5000}
    engine.set_baseline("192.168.1.1", ["1.1.1.1"])

    again = nsm.NetworkStabilityEngine(str(path))
    assert again.settings == {"interval_ms": 5000}
    assert again.baseline_gateway == "192.168.1.1"


def test_a_file_from_an_older_version_still_loads(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"baseline_gateway": "10.0.0.1", "baseline_dns": []}))
    engine = nsm.NetworkStabilityEngine(str(path))
    assert engine.settings == {} and engine.baseline_gateway == "10.0.0.1"
