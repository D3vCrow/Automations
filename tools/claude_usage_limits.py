# -*- coding: utf-8 -*-
"""
claude_usage_limits.py
──────────────────────
Pure engine for **estimated** 5-hour billing-window ("block") accounting used
by the Claude Usage Monitor.

Claude Code meters usage against a rolling 5-hour window (and a weekly cap).
When the official rate-limit feed is unavailable (see the ``rate_limits`` JSON
that Claude Code pipes to a ``statusLine`` command — Pro/Max only, and only
after at least one response), the monitor falls back to *estimating* the
current window from the local session logs. This module is that estimator,
and it also derives burn-rate (tokens/minute) and projects when the active
window will exhaust its budget.

It re-implements the public "session blocks" algorithm popularised by ccusage
(MIT): the first entry opens a block whose start is floored to the UTC hour; a
new block opens when either 5 h have elapsed since the block start **or** more
than 5 h of inactivity separates two entries; long idle stretches are recorded
as synthetic ``is_gap`` blocks.

Deliberately UI-free and dependency-free (stdlib only) so it can be unit-tested
in isolation and, later, lifted into a clean engine/UI split of the monitor
(B8). The live tool feeds it via :func:`blocks_from_sessions`.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

# Anthropic's rolling usage window. Kept as a module constant so the UI and the
# tests reference the same figure.
SESSION_WINDOW_HOURS: float = 5.0
_WINDOW: timedelta = timedelta(hours=SESSION_WINDOW_HOURS)

# Standard per-window token budgets by plan, for the estimated progress bar.
# Sourced from the community monitors (Maciek-roboblog); used only as a default
# when the official feed is absent and the user has not set a custom limit.
PLAN_BLOCK_TOKEN_BUDGETS: dict[str, int] = {
    "Pro": 19_000,
    "Max 5x": 88_000,
    "Max 20x": 220_000,
}


@dataclass
class UsageBlock:
    """A single 5-hour usage window.

    Attributes:
        start: Block start, floored to the UTC hour.
        end: Nominal reset (``start + 5h``).
        last_activity: Timestamp of the most recent real entry in the block.
        total_tokens: Sum of input + output + cache-read + cache-write tokens.
        total_cost: Sum of per-turn USD cost.
        entry_count: Number of real entries (0 for a synthetic gap).
        is_gap: True when this is a synthetic idle span, not real usage.
    """

    start: datetime
    end: datetime
    last_activity: datetime
    total_tokens: int = 0
    total_cost: float = 0.0
    entry_count: int = 0
    is_gap: bool = False

    def is_active(self, now: Optional[datetime] = None) -> bool:
        """Return True if ``now`` falls inside this live (non-gap) window.

        Args:
            now: Reference time (timezone-aware). Defaults to current UTC.
        """
        if self.is_gap:
            return False
        now = now or datetime.now(timezone.utc)
        return now < self.end and (now - self.last_activity) < _WINDOW

    def tokens_remaining(self, limit: int) -> int:
        """Tokens left before ``limit`` (never negative)."""
        return max(0, limit - self.total_tokens)

    def used_fraction(self, limit: int) -> float:
        """Fraction of ``limit`` consumed, clamped to ``[0.0, 1.0]``."""
        if limit <= 0:
            return 0.0
        return min(1.0, self.total_tokens / limit)

    def seconds_to_reset(self, now: Optional[datetime] = None) -> float:
        """Seconds until this window's nominal reset (never negative)."""
        now = now or datetime.now(timezone.utc)
        return max(0.0, (self.end - now).total_seconds())


def _floor_to_hour(ts: datetime) -> datetime:
    """Floor a timestamp to the top of its hour (keeps tzinfo)."""
    return ts.replace(minute=0, second=0, microsecond=0)


def _coerce_utc(ts: datetime) -> datetime:
    """Attach UTC to a naive datetime; leave aware datetimes untouched."""
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts


def identify_blocks(
    entries: Iterable[tuple[datetime, int, float]],
) -> list[UsageBlock]:
    """Bucket timestamped usage entries into 5-hour billing blocks.

    Args:
        entries: Iterable of ``(timestamp, tokens, cost)``. ``timestamp`` is a
            datetime (naive is assumed UTC); ``tokens`` an int; ``cost`` a
            float. Order is irrelevant — entries are sorted internally.

    Returns:
        Chronologically ordered blocks, including synthetic ``is_gap`` blocks
        that span idle periods longer than the 5-hour window. Empty input
        yields an empty list.
    """
    rows = sorted(
        ((_coerce_utc(ts), int(tok), float(cost)) for ts, tok, cost in entries),
        key=lambda e: e[0],
    )

    blocks: list[UsageBlock] = []
    current: Optional[UsageBlock] = None
    prev_ts: Optional[datetime] = None

    for ts, tokens, cost in rows:
        if current is None:
            start = _floor_to_hour(ts)
            current = UsageBlock(start=start, end=start + _WINDOW, last_activity=ts)
        elif (ts - current.start) >= _WINDOW or (ts - prev_ts) >= _WINDOW:
            blocks.append(current)
            # Record a synthetic gap for long idle stretches (per ccusage:
            # from prev_entry + window up to the next entry).
            if (ts - prev_ts) >= _WINDOW:
                gap_start = prev_ts + _WINDOW
                blocks.append(
                    UsageBlock(start=gap_start, end=ts, last_activity=prev_ts, is_gap=True)
                )
            start = _floor_to_hour(ts)
            current = UsageBlock(start=start, end=start + _WINDOW, last_activity=ts)

        current.total_tokens += tokens
        current.total_cost += cost
        current.entry_count += 1
        current.last_activity = ts
        prev_ts = ts

    if current is not None:
        blocks.append(current)
    return blocks


def active_block(
    blocks: Iterable[UsageBlock], now: Optional[datetime] = None
) -> Optional[UsageBlock]:
    """Return the current live block from ``blocks``, or None if none is active.

    Args:
        blocks: Blocks from :func:`identify_blocks`.
        now: Reference time (timezone-aware). Defaults to current UTC.
    """
    now = now or datetime.now(timezone.utc)
    for block in blocks:
        if block.is_active(now):
            return block
    return None


# --------------------------------------------------------------------------- #
# Burn-rate analytics
# --------------------------------------------------------------------------- #
@dataclass
class BurnRate:
    """Consumption velocity for the active 5-hour window.

    Attributes:
        tokens_per_minute: Smoothed token rate over the trailing hour.
        cost_per_hour: Smoothed USD spend rate.
        projected_total: Estimated tokens by the active window's reset, or
            None when no window is active.
        minutes_to_limit: Minutes until ``limit`` is reached at the current
            rate. None when no limit is given or the rate is zero; 0.0 when the
            limit is already exceeded.
        active: The active :class:`UsageBlock`, or None.
    """

    tokens_per_minute: float
    cost_per_hour: float
    projected_total: Optional[int]
    minutes_to_limit: Optional[float]
    active: Optional[UsageBlock]


def hourly_burn_rate(
    blocks: Iterable[UsageBlock], now: Optional[datetime] = None
) -> tuple[float, float]:
    """Smoothed ``(tokens_per_minute, cost_per_minute)`` over the trailing hour.

    Each (non-gap) block's totals are spread evenly across its active span, and
    the portion overlapping the last 60 minutes is counted — time-weighted
    proration, no exponential smoothing, matching the community real-time
    monitors.

    Args:
        blocks: Blocks from :func:`identify_blocks`.
        now: Reference time (timezone-aware). Defaults to current UTC.

    Returns:
        ``(tokens_per_minute, cost_per_minute)``; both 0.0 when there was no
        activity in the trailing hour.
    """
    now = now or datetime.now(timezone.utc)
    window_start = now - timedelta(hours=1)
    tokens = 0.0
    cost = 0.0
    for block in blocks:
        if block.is_gap:
            continue
        span_end = min(block.last_activity, now)
        overlap_start = max(block.start, window_start)
        overlap_end = min(span_end, now)
        if overlap_end <= overlap_start:
            continue
        span_minutes = (span_end - block.start).total_seconds() / 60.0
        if span_minutes <= 0:
            continue
        fraction = ((overlap_end - overlap_start).total_seconds() / 60.0) / span_minutes
        tokens += block.total_tokens * fraction
        cost += block.total_cost * fraction
    return tokens / 60.0, cost / 60.0


def compute_burn_rate(
    blocks: Iterable[UsageBlock],
    now: Optional[datetime] = None,
    limit: Optional[int] = None,
) -> BurnRate:
    """Bundle burn-rate, projection, and time-to-limit for the active window.

    Args:
        blocks: Blocks from :func:`identify_blocks`.
        now: Reference time (timezone-aware). Defaults to current UTC.
        limit: Token budget for the active window (e.g. from
            :data:`PLAN_BLOCK_TOKEN_BUDGETS`). Enables ``minutes_to_limit``.

    Returns:
        A :class:`BurnRate`. Projection and ETA fields are None when no window
        is active or the rate is zero.
    """
    blocks = list(blocks)
    now = now or datetime.now(timezone.utc)
    tokens_per_minute, cost_per_minute = hourly_burn_rate(blocks, now)

    active = active_block(blocks, now)
    projected: Optional[int] = None
    minutes_to_limit: Optional[float] = None

    if active is not None:
        remaining_minutes = active.seconds_to_reset(now) / 60.0
        projected = int(active.total_tokens + tokens_per_minute * remaining_minutes)
        if limit and tokens_per_minute > 0:
            remaining_tokens = limit - active.total_tokens
            minutes_to_limit = (
                remaining_tokens / tokens_per_minute if remaining_tokens > 0 else 0.0
            )

    return BurnRate(
        tokens_per_minute=tokens_per_minute,
        cost_per_hour=cost_per_minute * 60.0,
        projected_total=projected,
        minutes_to_limit=minutes_to_limit,
        active=active,
    )


def _parse_iso(ts_str: object) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp (``...Z`` accepted) into an aware datetime.

    Mirrors the monitor's own ``_parse_timestamp`` but stays local so this
    engine imports no UI dependencies. Returns None on any malformed input.
    """
    if not ts_str:
        return None
    try:
        ts = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    return _coerce_utc(ts)


def blocks_from_sessions(sessions: Iterable[dict]) -> list[UsageBlock]:
    """Build 5-hour blocks from Usage Monitor session dicts.

    Reads each session's ``turn_costs`` rows —
    ``(ts_str, cost, inp, out, cache_read, cache_write, model)`` — and counts
    ``inp + out + cache_read + cache_write`` as the window's token total (the
    figure Anthropic meters against the 5-hour cap).

    Args:
        sessions: Session dicts as produced by the monitor's parser. Missing
            or malformed rows are skipped rather than raising.

    Returns:
        Blocks from :func:`identify_blocks` across all sessions combined.
    """
    entries: list[tuple[datetime, int, float]] = []
    for session in sessions:
        for row in session.get("turn_costs", ()):
            if not row or len(row) < 6:
                continue
            ts = _parse_iso(row[0])
            if ts is None:
                continue
            cost = float(row[1] or 0.0)
            tokens = int(row[2] or 0) + int(row[3] or 0) + int(row[4] or 0) + int(row[5] or 0)
            entries.append((ts, tokens, cost))
    return identify_blocks(entries)
