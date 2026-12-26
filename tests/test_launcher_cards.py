"""Every card of the launcher has room for its text: two lines at the start size."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from Main import discover_tools, matches_search  # noqa: E402

LONGEST_TEXT = 62  # letters that still fit in two lines at 900 x 700


def test_no_card_text_is_cut_off():
    tools, failures = discover_tools(PROJECT_ROOT / "tools")
    assert tools and not failures
    too_long = {t["name"]: len(t["description"]) for t in tools if len(t["description"]) > LONGEST_TEXT}
    assert not too_long


@pytest.mark.parametrize("typed, found", [
    ("security audit", "security_and_activity.py"),
    ("account", "security_and_activity.py"),
    ("camera", "security_and_activity.py"),
    ("pattern", "network_stability_monitor.py"),
    ("journal", "decision_dice.py"),
])
def test_the_search_finds_joined_apps_by_their_old_names(typed, found):
    tools, _ = discover_tools(PROJECT_ROOT / "tools")
    assert found in {t["filename"] for t in tools if matches_search(t, typed)}


def test_an_empty_search_shows_every_tool_and_nonsense_none():
    tools, _ = discover_tools(PROJECT_ROOT / "tools")
    assert all(matches_search(t, "") for t in tools)
    assert not any(matches_search(t, "qwxz") for t in tools)
