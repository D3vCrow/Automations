# -*- coding: utf-8 -*-
"""Tests for the estimated 5-hour block engine (tools/archived/claude_usage_limits.py)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from tools.archived.claude_usage_limits import (
    PLAN_BLOCK_TOKEN_BUDGETS,
    UsageBlock,
    active_block,
    blocks_from_sessions,
    compute_burn_rate,
    hourly_burn_rate,
    identify_blocks,
)

UTC = timezone.utc


def _dt(hour: int, minute: int = 0, day: int = 14) -> datetime:
    """Fixed 2026-07-<day> UTC timestamp helper."""
    return datetime(2026, 7, day, hour, minute, tzinfo=UTC)


# --------------------------------------------------------------------------- #
# identify_blocks — happy paths
# --------------------------------------------------------------------------- #
def test_empty_returns_no_blocks() -> None:
    assert identify_blocks([]) == []


def test_single_block_sums_tokens_and_cost() -> None:
    entries = [
        (_dt(10, 5), 1_000, 0.10),
        (_dt(11, 0), 2_000, 0.20),
        (_dt(12, 30), 3_000, 0.30),
    ]
    blocks = identify_blocks(entries)

    assert len(blocks) == 1
    block = blocks[0]
    assert block.total_tokens == 6_000
    assert block.total_cost == pytest.approx(0.60)
    assert block.entry_count == 3
    # Start floored to the hour of the first entry.
    assert block.start == _dt(10, 0)
    assert block.end == _dt(10, 0) + timedelta(hours=5)
    assert block.last_activity == _dt(12, 30)
    assert block.is_gap is False


def test_new_block_opens_after_5h_since_start() -> None:
    # Continuous activity, no long idle, but the third entry is exactly 5h
    # after the (floored) block start -> it belongs to a fresh window.
    entries = [
        (_dt(10, 0), 1_000, 0.01),
        (_dt(12, 0), 1_000, 0.01),
        (_dt(15, 0), 1_000, 0.01),  # 5h after 10:00 start
    ]
    blocks = identify_blocks(entries)

    assert len(blocks) == 2
    assert all(not b.is_gap for b in blocks)
    assert blocks[0].total_tokens == 2_000
    assert blocks[1].total_tokens == 1_000


def test_idle_gap_inserts_synthetic_block() -> None:
    entries = [
        (_dt(10, 0), 1_000, 0.01),
        (_dt(16, 30), 2_000, 0.02),  # 6h30m idle -> gap + new block
    ]
    blocks = identify_blocks(entries)

    assert len(blocks) == 3
    real_block, gap, next_block = blocks
    assert real_block.is_gap is False and real_block.total_tokens == 1_000
    assert gap.is_gap is True
    assert gap.start == _dt(15, 0)  # prev_entry (10:00) + 5h window
    assert gap.end == _dt(16, 30)
    assert next_block.is_gap is False and next_block.total_tokens == 2_000
    # A gap is never the active window.
    assert gap.is_active(_dt(16, 0)) is False


def test_entries_sorted_internally() -> None:
    # Reverse-ordered input must yield the same single block.
    entries = [
        (_dt(12, 0), 3_000, 0.03),
        (_dt(10, 0), 1_000, 0.01),
        (_dt(11, 0), 2_000, 0.02),
    ]
    blocks = identify_blocks(entries)
    assert len(blocks) == 1
    assert blocks[0].total_tokens == 6_000
    assert blocks[0].start == _dt(10, 0)


# --------------------------------------------------------------------------- #
# active_block + UsageBlock helpers
# --------------------------------------------------------------------------- #
def test_active_block_detected_and_expired() -> None:
    now = _dt(14, 0)
    live = identify_blocks([(_dt(13, 0), 500, 0.0)])  # window 13:00-18:00
    assert active_block(live, now=now) is live[0]

    old = identify_blocks([(_dt(1, 0), 500, 0.0)])  # window 01:00-06:00
    assert active_block(old, now=now) is None


def test_used_fraction_and_remaining() -> None:
    block = UsageBlock(start=_dt(10), end=_dt(15), last_activity=_dt(11), total_tokens=50_000)
    assert block.used_fraction(88_000) == pytest.approx(50_000 / 88_000)
    assert block.tokens_remaining(88_000) == 38_000
    # Over-limit clamps.
    over = UsageBlock(start=_dt(10), end=_dt(15), last_activity=_dt(11), total_tokens=120_000)
    assert over.used_fraction(88_000) == 1.0
    assert over.tokens_remaining(88_000) == 0
    # Guard against a zero/invalid limit.
    assert block.used_fraction(0) == 0.0


def test_seconds_to_reset_never_negative() -> None:
    block = UsageBlock(start=_dt(10), end=_dt(15), last_activity=_dt(11))
    assert block.seconds_to_reset(now=_dt(14)) == pytest.approx(3600.0)
    assert block.seconds_to_reset(now=_dt(16)) == 0.0  # past reset -> clamped


def test_plan_budgets_present() -> None:
    assert PLAN_BLOCK_TOKEN_BUDGETS["Max 5x"] == 88_000
    assert set(PLAN_BLOCK_TOKEN_BUDGETS) == {"Pro", "Max 5x", "Max 20x"}


# --------------------------------------------------------------------------- #
# Error / edge cases
# --------------------------------------------------------------------------- #
def test_naive_datetime_coerced_to_utc() -> None:
    naive = datetime(2026, 7, 14, 10, 0)  # no tzinfo
    blocks = identify_blocks([(naive, 100, 0.0)])
    assert len(blocks) == 1
    assert blocks[0].start.tzinfo is not None


def test_blocks_from_sessions_parses_turn_costs() -> None:
    sessions = [
        {
            "turn_costs": [
                # (ts_str, cost, inp, out, cache_read, cache_write, model)
                ("2026-07-14T10:00:00Z", 0.10, 100, 200, 300, 400, "claude-opus-4-6"),
                ("2026-07-14T11:00:00Z", 0.20, 10, 20, 30, 40, "claude-opus-4-6"),
            ]
        }
    ]
    blocks = blocks_from_sessions(sessions)
    assert len(blocks) == 1
    # tokens = inp+out+cache_read+cache_write summed across both turns.
    assert blocks[0].total_tokens == (100 + 200 + 300 + 400) + (10 + 20 + 30 + 40)
    assert blocks[0].total_cost == pytest.approx(0.30)


def test_blocks_from_sessions_skips_malformed_rows() -> None:
    sessions = [
        {
            "turn_costs": [
                ("2026-07-14T10:00:00Z", 0.10, 100, 200, 300, 400, "m"),  # good
                ("not-a-timestamp", 0.10, 1, 1, 1, 1, "m"),               # bad ts
                ("2026-07-14T10:05:00Z", 0.10, 5),                        # short tuple
                (),                                                        # empty
            ]
        },
        {"no_turn_costs_key": True},  # missing key entirely
    ]
    blocks = blocks_from_sessions(sessions)
    assert len(blocks) == 1
    assert blocks[0].total_tokens == 1_000  # only the one good row counted


# --------------------------------------------------------------------------- #
# Burn-rate analytics
# --------------------------------------------------------------------------- #
def test_burn_rate_basic_projection_and_eta() -> None:
    now = _dt(14, 0)
    blocks = identify_blocks(
        [
            (_dt(13, 0), 2_000, 0.10),
            (_dt(13, 30), 2_000, 0.10),
            (_dt(14, 0), 2_000, 0.10),
        ]
    )  # active window 13:00-18:00, 6_000 tokens over the trailing hour
    br = compute_burn_rate(blocks, now=now, limit=PLAN_BLOCK_TOKEN_BUDGETS["Pro"])

    assert br.tokens_per_minute == pytest.approx(100.0)   # 6_000 / 60
    assert br.cost_per_hour == pytest.approx(0.30)
    assert br.active is blocks[0]
    # 4h (240 min) left in the window: 6_000 + 100*240.
    assert br.projected_total == 30_000
    # (19_000 - 6_000) / 100 tokens-per-min.
    assert br.minutes_to_limit == pytest.approx(130.0)


def test_burn_rate_no_active_window() -> None:
    now = _dt(14, 0)
    blocks = identify_blocks([(_dt(1, 0), 5_000, 0.05)])  # window 01:00-06:00, long past
    br = compute_burn_rate(blocks, now=now, limit=19_000)

    assert br.tokens_per_minute == 0.0
    assert br.active is None
    assert br.projected_total is None
    assert br.minutes_to_limit is None


def test_burn_rate_zero_when_limit_already_exceeded() -> None:
    now = _dt(14, 0)
    blocks = identify_blocks([(_dt(13, 0), 10_000, 0.1), (_dt(14, 0), 10_000, 0.1)])
    br = compute_burn_rate(blocks, now=now, limit=19_000)  # 20_000 already used

    assert br.minutes_to_limit == 0.0


def test_hourly_burn_rate_ignores_gap_blocks() -> None:
    now = _dt(14, 0)
    gap = UsageBlock(
        start=_dt(13, 0), end=_dt(14, 0), last_activity=_dt(13, 30),
        total_tokens=9_999, is_gap=True,
    )
    tokens_per_min, cost_per_min = hourly_burn_rate([gap], now=now)
    assert tokens_per_min == 0.0
    assert cost_per_min == 0.0
