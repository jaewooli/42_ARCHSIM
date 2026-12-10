"""Time-series security telemetry simulation engine."""

from __future__ import annotations

import random
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from archsim.llm import LLMClient
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    LogSourceType,
    PredictionResult,
    ScaleConfig,
    SecurityEvent,
    SimulationResult,
    SimulationSummary,
)
from archsim.simulator.baseline import generate_baseline_event, select_weighted_log_source
from archsim.simulator.context import TopologyContext
from archsim.simulator.sessions import generate_baseline_session
from archsim.simulator.threats import generate_threat_chain

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan
    from archsim.simulator.dsl import CustomAttackScenario

_ENDPOINT_BG_SOURCES: frozenset[LogSourceType] = frozenset(
    {
        LogSourceType.EDR_PROCESS,
        LogSourceType.EDR_DNS,
        LogSourceType.EDR_FILE,
        LogSourceType.EDR_NETWORK,
        LogSourceType.EMAIL_SECURITY,
        LogSourceType.IDP_AUTH,
        LogSourceType.VPN_AUTH,
    }
)


def _is_hour_in_range(hour: int, start_hour: int, end_hour: int) -> bool:
    """Check whether a UTC hour falls inside [start_hour, end_hour], supporting midnight wrap-around."""
    if start_hour <= end_hour:
        return start_hour <= hour <= end_hour
    return hour >= start_hour or hour <= end_hour


def _sample_timestamp(
    rng: random.Random,
    start_dt: datetime,
    window_sec: int,
    active_hours_utc: tuple[int, int],
    prefer_off_hours: bool = False,
    burst_anchor_offset: int | None = None,
) -> datetime:
    """Sample a timestamp weighted by active_hours_utc, off-hours anomaly, or burst clustering."""
    if window_sec <= 0:
        return start_dt

    if burst_anchor_offset is not None:
        jitter = min(300, max(30, window_sec // 10))
        clamped_anchor = min(window_sec, max(0, burst_anchor_offset))
        lo = max(0, clamped_anchor - jitter)
        hi = min(window_sec, clamped_anchor + jitter)
        return start_dt + timedelta(seconds=rng.randint(lo, hi))

    if active_hours_utc == (0, 23) and not prefer_off_hours:
        return start_dt + timedelta(seconds=rng.randint(0, window_sec))

    slots: list[tuple[int, int, int]] = []
    cursor = 0
    while cursor <= window_sec:
        cur_dt = start_dt + timedelta(seconds=cursor)
        secs_to_next_hour = 3600 - (cur_dt.minute * 60 + cur_dt.second)
        slot_end = min(window_sec, cursor + secs_to_next_hour - 1)
        slots.append((cursor, slot_end, cur_dt.hour))
        cursor = slot_end + 1

    weights = [
        (slot_end - slot_start + 1)
        * (
            8.0
            if (
                (not _is_hour_in_range(slot_hour, active_hours_utc[0], active_hours_utc[1]))
                if prefer_off_hours
                else _is_hour_in_range(slot_hour, active_hours_utc[0], active_hours_utc[1])
            )
            else 1.0
        )
        for slot_start, slot_end, slot_hour in slots
    ]
    slot_start, slot_end, _ = rng.choices(slots, weights=weights, k=1)[0]
    return start_dt + timedelta(seconds=rng.randint(slot_start, slot_end))


def simulate_telemetry(
    spec: ArchitectureSpec,
    scale: ScaleConfig | None = None,
    prediction: PredictionResult | None = None,
    telemetry_plan: TelemetryPlan | None = None,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> SimulationResult:
    from archsim.llm_content import generate_telemetry_plan
    from archsim.predictor import predict_actors

    cfg = scale or (prediction.scale_config if prediction else ScaleConfig())
    plan = telemetry_plan or generate_telemetry_plan(
        spec,
        llm_client=llm_client,
        use_llm=use_llm,
        allow_fallback=allow_fallback,
    )
    pred = prediction or predict_actors(
        spec,
        cfg,
        domain_context=plan.domain,
        custom_scenarios=custom_scenarios,
    )
    rng = random.Random(cfg.seed + 1000)
    ctx = TopologyContext(spec, corporate_domain=plan.domain.corporate_domain)

    start_dt = cfg.start_time or datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=cfg.duration_minutes)
    if start_dt.tzinfo is None:
        start_dt = start_dt.replace(tzinfo=timezone.utc)
    window_sec = max(60, cfg.duration_minutes * 60)
    end_dt = start_dt + timedelta(seconds=window_sec)

    events: list[SecurityEvent] = []
    activity_mult = {"low": 0.6, "medium": 1.0, "high": 1.6, "burst": 1.2}
    fallback_sources = spec.detected_log_sources or [LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH]

    for actor in pred.actors:
        sources = actor.log_sources or fallback_sources
        actor_source_set = set(sources)
        if actor.is_threat:
            # Generate 1-2 background normal events for compromised/insider actors to blend in
            if actor.endpoint is not None:
                bg_sources = [s for s in sources if s in _ENDPOINT_BG_SOURCES]
                if not bg_sources:
                    bg_sources = [s for s in spec.detected_log_sources if s in _ENDPOINT_BG_SOURCES] or sources
                bg_window = max(1, window_sec // 3)
                for seq in range(2):
                    ts = _sample_timestamp(rng, start_dt, bg_window, actor.behavior.active_hours_utc)
                    events.append(
                        generate_baseline_event(
                            rng, spec, actor, rng.choice(bg_sources), ts, seq, ctx=ctx, telemetry_plan=plan
                        )
                    )
            # Generate correlated multi-step attack chain
            chain_window = max(1, window_sec - min(360, window_sec // 2))
            prefer_off_hours = actor.category == ActorCategory.INSIDER_THREAT
            chain_ts = _sample_timestamp(
                rng,
                start_dt,
                chain_window,
                actor.behavior.active_hours_utc,
                prefer_off_hours=prefer_off_hours,
            )
            chain_events = generate_threat_chain(
                rng,
                spec,
                actor,
                chain_ts,
                ctx=ctx,
                telemetry_plan=plan,
                custom_scenarios=custom_scenarios,
            )
            if chain_events and chain_events[-1].timestamp > end_dt:
                anchor = start_dt if chain_ts >= end_dt else chain_ts
                available_sec = max(1, int((end_dt - anchor).total_seconds()))
                span_sec = max(1.0, (chain_events[-1].timestamp - chain_events[0].timestamp).total_seconds())
                base_ts = chain_events[0].timestamp
                for cev in chain_events:
                    rel = (cev.timestamp - base_ts).total_seconds()
                    scaled_sec = min(available_sec, int(round((rel / span_sec) * available_sec)))
                    cev.timestamp = anchor + timedelta(seconds=scaled_sec)
            events.extend(chain_events)
        else:
            mult = activity_mult.get(actor.behavior.activity_level, 1.0)
            mean_count = max(1.0, cfg.events_per_actor * mult)
            # Poisson-like discrete draw around mean_count
            low = max(1, int(mean_count * 0.5))
            high = max(low + 1, int(mean_count * 1.5))
            num_events = rng.randint(low, high)
            burst_anchor: int | None = None
            if actor.behavior.activity_level == "burst":
                anchor_dt = _sample_timestamp(rng, start_dt, window_sec, actor.behavior.active_hours_utc)
                burst_anchor = int((anchor_dt - start_dt).total_seconds())

            remaining_events = num_events
            if num_events >= 2:
                sess_budget = max(2, num_events - 1) if num_events >= 3 else num_events
                sess_start = _sample_timestamp(
                    rng,
                    start_dt,
                    max(1, window_sec - 120),
                    actor.behavior.active_hours_utc,
                    burst_anchor_offset=burst_anchor,
                )
                sess_events = generate_baseline_session(
                    rng,
                    spec,
                    actor,
                    sess_start,
                    end_dt,
                    ctx=ctx,
                    max_steps=sess_budget,
                    session_idx=1,
                    telemetry_plan=plan,
                )
                events.extend(sess_events)
                remaining_events = max(0, num_events - len(sess_events))

            for seq in range(remaining_events):
                ts = _sample_timestamp(
                    rng,
                    start_dt,
                    window_sec,
                    actor.behavior.active_hours_utc,
                    burst_anchor_offset=burst_anchor,
                )
                src = select_weighted_log_source(rng, actor, sources)
                ev = generate_baseline_event(rng, spec, actor, src, ts, seq, ctx=ctx, telemetry_plan=plan)
                events.append(ev)

                # Emit correlated downstream hop when component has an outgoing edge and actor is authorized for target log sources
                if seq % 2 == 0 and ev.dst_component in ctx.by_id:
                    hop = ctx.next_hop_edge(ev.dst_component, rng)
                    if hop is not None:
                        edge, target_comp = hop
                        eligible_sources = [s for s in target_comp.log_sources if s in actor_source_set]
                        if eligible_sources:
                            corr_id = f"flow-{actor.actor_id}-{seq}"
                            ev.correlation_id = corr_id
                            hop_source = rng.choice(eligible_sources)
                            hop_ts = min(end_dt, ts + timedelta(seconds=rng.randint(1, 3)))
                            upstream_ip = ctx.by_id[ev.dst_component].ip_address or actor.source_ip
                            hop_ev = generate_baseline_event(
                                rng,
                                spec,
                                actor,
                                hop_source,
                                hop_ts,
                                seq * 100 + 1,
                                ctx=ctx,
                                correlation_id=corr_id,
                                override_target=target_comp,
                                src_ip_override=upstream_ip,
                                telemetry_plan=plan,
                            )
                            hop_ev.details["upstream_component"] = ev.dst_component
                            hop_ev.details["edge_protocol"] = edge.protocol
                            events.append(hop_ev)

    events.sort(key=lambda e: e.timestamp)

    by_source = Counter(e.log_source.value for e in events)
    by_cat = Counter(e.actor_category.value for e in events)
    by_sev = Counter(e.severity.value for e in events)
    mitre_counts = Counter(
        e.labels["mitre_technique"]
        for e in events
        if e.labels.get("is_malicious") and e.labels.get("mitre_technique")
    )
    malicious_count = sum(1 for e in events if e.labels.get("is_malicious"))

    summary = SimulationSummary(
        architecture_name=spec.name,
        total_actors=pred.total_actors,
        threat_actors=pred.threat_actors,
        total_events=len(events),
        malicious_events=malicious_count,
        benign_events=len(events) - malicious_count,
        events_by_log_source=dict(sorted(by_source.items())),
        events_by_actor_category=dict(sorted(by_cat.items())),
        events_by_severity=dict(sorted(by_sev.items())),
        mitre_technique_counts=dict(sorted(mitre_counts.items())),
        time_range_start=events[0].timestamp if events else start_dt,
        time_range_end=events[-1].timestamp if events else start_dt,
    )

    return SimulationResult(prediction=pred, summary=summary, events=events)
