"""Unit tests for WBS 2.3-1: active_hours_utc, off-hours insider bias, and burst clustering."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from archsim.models import ActorCategory, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_text
from archsim.simulator import _is_hour_in_range, _sample_timestamp, simulate_telemetry


def test_is_hour_in_range_normal_and_wrap_around():
    assert _is_hour_in_range(0, 0, 10) is True
    assert _is_hour_in_range(10, 0, 10) is True
    assert _is_hour_in_range(11, 0, 10) is False

    assert _is_hour_in_range(23, 0, 23) is True
    assert _is_hour_in_range(0, 0, 23) is True

    # Midnight wrap-around (22:00 - 04:59)
    assert _is_hour_in_range(23, 22, 4) is True
    assert _is_hour_in_range(3, 22, 4) is True
    assert _is_hour_in_range(12, 22, 4) is False


def test_diurnal_concentration_and_bounds_in_24h_simulation():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: ws\n    type: workstation\n"
        "  - id: edr\n    type: edr\n"
        "  - id: idp\n    type: idp_sso\n",
        fmt="topology",
    )
    start = datetime(2026, 12, 8, 0, 0, tzinfo=timezone.utc)
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=30,
        threat_ratio=0.0,
        category_overrides={ActorCategory.INTERNAL_EMPLOYEE: 30},
        duration_minutes=1440,
        events_per_actor=12.0,
        start_time=start,
        seed=77,
    )
    sim1 = simulate_telemetry(spec, cfg)
    sim2 = simulate_telemetry(spec, cfg)

    emp_events = [e for e in sim1.events if e.actor_category == ActorCategory.INTERNAL_EMPLOYEE]
    assert len(emp_events) > 200
    in_active = sum(1 for e in emp_events if 0 <= e.timestamp.hour <= 10)
    assert in_active / len(emp_events) > 0.75

    timestamps = [e.timestamp for e in sim1.events]
    assert timestamps == sorted(timestamps)
    assert all(start <= ts <= start + timedelta(minutes=1450) for ts in timestamps)
    # Deterministic timestamps for identical seed
    assert [e.timestamp for e in sim1.events] == [e.timestamp for e in sim2.events]


def test_prefer_off_hours_and_burst_clustering():
    start = datetime(2026, 12, 8, 0, 0, tzinfo=timezone.utc)
    window_sec = 24 * 3600
    rng = random.Random(99)

    off_hours_samples = [
        _sample_timestamp(rng, start, window_sec, (0, 10), prefer_off_hours=True)
        for _ in range(300)
    ]
    outside_count = sum(1 for ts in off_hours_samples if not _is_hour_in_range(ts.hour, 0, 10))
    assert outside_count / len(off_hours_samples) > 0.75

    anchor_offset = 12 * 3600
    burst_samples = [
        _sample_timestamp(rng, start, window_sec, (0, 23), burst_anchor_offset=anchor_offset)
        for _ in range(50)
    ]
    anchor_dt = start + timedelta(seconds=anchor_offset)
    assert all(abs((ts - anchor_dt).total_seconds()) <= 300 for ts in burst_samples)
