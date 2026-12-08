"""Tests for WBS 2.3-3: stateful baseline session sequences."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from archsim.models import ActorCategory, LogSourceType, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_path
from archsim.simulator import simulate_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_stateful_sessions_generated_and_ordered_for_enterprise_saas():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    start = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)
    end = start + timedelta(minutes=60)

    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.SMALL,
            total_actors=100,
            threat_ratio=0.05,
            duration_minutes=60,
            events_per_actor=6.0,
            start_time=start,
            seed=42,
        ),
    )

    actor_map = {a.actor_id: a for a in sim.prediction.actors}
    sessions: dict[str, list] = defaultdict(list)
    for ev in sim.events:
        if ev.correlation_id and ev.correlation_id.startswith("sess-"):
            sessions[ev.correlation_id].append(ev)

    assert len(sessions) > 10
    seen_categories = {evs[0].actor_category for evs in sessions.values()}
    assert {
        ActorCategory.INTERNAL_EMPLOYEE,
        ActorCategory.INTERNAL_DEVELOPER,
        ActorCategory.EXTERNAL_CUSTOMER,
        ActorCategory.SERVICE_ACCOUNT,
    }.issubset(seen_categories)

    idp_retries_seen = 0
    for corr_id, evs in sessions.items():
        evs.sort(key=lambda e: e.details["session_step"])
        steps = [e.details["session_step"] for e in evs]
        assert steps == list(range(1, len(evs) + 1))

        timestamps = [e.timestamp for e in evs]
        assert timestamps == sorted(timestamps)
        assert all(start <= ts <= end for ts in timestamps)

        actor = actor_map[evs[0].actor_id]
        for ev in evs:
            assert ev.log_source in actor.log_sources
            if ev.log_source == LogSourceType.VPN_AUTH:
                assert ev.action == "vpn_connect"

        idp_steps = [e for e in evs if e.log_source == LogSourceType.IDP_AUTH]
        if len(idp_steps) >= 2 and idp_steps[0].outcome == "failure":
            idp_retries_seen += 1
            assert idp_steps[1].outcome == "success"

    assert idp_retries_seen >= 1
