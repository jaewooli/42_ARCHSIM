"""Time-series security telemetry simulation engine."""

from __future__ import annotations

import heapq
import random
import tempfile
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from archsim.llm import LLMClient
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    LogSourceType,
    MockActor,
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

_ACTIVITY_MULT: dict[str, float] = {"low": 0.6, "medium": 1.0, "high": 1.6, "burst": 1.2}
_MAX_MERGE_WAY = 64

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


class StreamingSummaryTracker:
    """Incremental O(1)-memory accumulator for SimulationSummary metrics."""

    def __init__(self) -> None:
        self.total_events: int = 0
        self.malicious_events: int = 0
        self.by_source: Counter[str] = Counter()
        self.by_category: Counter[str] = Counter()
        self.by_severity: Counter[str] = Counter()
        self.mitre_counts: Counter[str] = Counter()
        self.min_ts: datetime | None = None
        self.max_ts: datetime | None = None

    def record(self, ev: SecurityEvent) -> None:
        self.total_events += 1
        self.by_source[ev.log_source.value] += 1
        self.by_category[ev.actor_category.value] += 1
        self.by_severity[ev.severity.value] += 1
        if ev.labels.get("is_malicious"):
            self.malicious_events += 1
            tech = ev.labels.get("mitre_technique")
            if tech:
                self.mitre_counts[str(tech)] += 1
        if self.min_ts is None or ev.timestamp < self.min_ts:
            self.min_ts = ev.timestamp
        if self.max_ts is None or ev.timestamp > self.max_ts:
            self.max_ts = ev.timestamp

    def build(
        self,
        architecture_name: str,
        prediction: PredictionResult,
        fallback_start_dt: datetime,
    ) -> SimulationSummary:
        return SimulationSummary(
            architecture_name=architecture_name,
            total_actors=prediction.total_actors,
            threat_actors=prediction.threat_actors,
            total_events=self.total_events,
            malicious_events=self.malicious_events,
            benign_events=self.total_events - self.malicious_events,
            events_by_log_source=dict(sorted(self.by_source.items())),
            events_by_actor_category=dict(sorted(self.by_category.items())),
            events_by_severity=dict(sorted(self.by_severity.items())),
            mitre_technique_counts=dict(sorted(self.mitre_counts.items())),
            time_range_start=self.min_ts or fallback_start_dt,
            time_range_end=self.max_ts or fallback_start_dt,
        )


def _prepare_simulation_context(
    spec: ArchitectureSpec,
    scale: ScaleConfig | None,
    prediction: PredictionResult | None,
    telemetry_plan: TelemetryPlan | None,
    llm_client: LLMClient | None,
    use_llm: bool,
    allow_fallback: bool,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None,
) -> tuple[ScaleConfig, TelemetryPlan, PredictionResult, random.Random, TopologyContext, datetime, int, datetime]:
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
    return cfg, plan, pred, rng, ctx, start_dt, window_sec, end_dt


def _generate_actor_events(
    rng: random.Random,
    spec: ArchitectureSpec,
    actor: MockActor,
    cfg: ScaleConfig,
    ctx: TopologyContext,
    plan: TelemetryPlan,
    start_dt: datetime,
    window_sec: int,
    end_dt: datetime,
    fallback_sources: list[LogSourceType],
    custom_scenarios: Mapping[str, CustomAttackScenario] | None,
) -> list[SecurityEvent]:
    """Generate baseline or threat events for a single MockActor in memory."""
    actor_events: list[SecurityEvent] = []
    sources = actor.log_sources or fallback_sources
    actor_source_set = set(sources)

    if actor.is_threat:
        if actor.endpoint is not None:
            bg_sources = [s for s in sources if s in _ENDPOINT_BG_SOURCES]
            if not bg_sources:
                bg_sources = [s for s in spec.detected_log_sources if s in _ENDPOINT_BG_SOURCES] or sources
            bg_window = max(1, window_sec // 3)
            for seq in range(2):
                ts = _sample_timestamp(rng, start_dt, bg_window, actor.behavior.active_hours_utc)
                actor_events.append(
                    generate_baseline_event(
                        rng, spec, actor, rng.choice(bg_sources), ts, seq, ctx=ctx, telemetry_plan=plan
                    )
                )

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
        actor_events.extend(chain_events)
        return actor_events

    mult = _ACTIVITY_MULT.get(actor.behavior.activity_level, 1.0)
    mean_count = max(1.0, cfg.events_per_actor * mult)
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
        actor_events.extend(sess_events)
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
        actor_events.append(ev)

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
                    actor_events.append(hop_ev)

    return actor_events


def _write_spill_chunk(spill_path: Path, items: list[tuple[datetime, int, SecurityEvent]]) -> None:
    items.sort(key=lambda item: (item[0], item[1]))
    with spill_path.open("w", encoding="utf-8") as fh:
        for _, seq_idx, ev in items:
            fh.write(f"{seq_idx}\t{ev.model_dump_json()}\n")


def _iter_spill_file(fh: Iterable[str]) -> Iterator[tuple[datetime, int, SecurityEvent]]:
    for line in fh:
        seq_str, payload = line.rstrip("\n").split("\t", 1)
        ev = SecurityEvent.model_validate_json(payload)
        yield (ev.timestamp, int(seq_str), ev)


def _merge_spill_paths(spill_paths: list[Path], tmp_root: Path) -> Iterator[SecurityEvent]:
    """Bounded fan-in K-way merge over sorted spill files with guaranteed handle/file cleanup."""
    active_paths = list(spill_paths)
    pass_idx = 0
    while len(active_paths) > _MAX_MERGE_WAY:
        pass_idx += 1
        next_paths: list[Path] = []
        for group_idx in range(0, len(active_paths), _MAX_MERGE_WAY):
            group = active_paths[group_idx : group_idx + _MAX_MERGE_WAY]
            if len(group) == 1:
                next_paths.append(group[0])
                continue
            merged_path = tmp_root / f"merge_p{pass_idx}_{group_idx}.ndjson"
            with ExitStack() as stack:
                readers = [_iter_spill_file(stack.enter_context(p.open("r", encoding="utf-8"))) for p in group]
                with merged_path.open("w", encoding="utf-8") as out_fh:
                    for _, seq_idx, ev in heapq.merge(*readers, key=lambda item: (item[0], item[1])):
                        out_fh.write(f"{seq_idx}\t{ev.model_dump_json()}\n")
            for p in group:
                p.unlink(missing_ok=True)
            next_paths.append(merged_path)
        active_paths = next_paths

    with ExitStack() as stack:
        readers = [_iter_spill_file(stack.enter_context(p.open("r", encoding="utf-8"))) for p in active_paths]
        for _, _, ev in heapq.merge(*readers, key=lambda item: (item[0], item[1])):
            yield ev


class TelemetryStream(Iterable[SecurityEvent]):
    """Single-pass streaming telemetry iterator with bounded-memory external chronological merge."""

    def __init__(
        self,
        spec: ArchitectureSpec,
        cfg: ScaleConfig,
        plan: TelemetryPlan,
        prediction: PredictionResult,
        rng: random.Random,
        ctx: TopologyContext,
        start_dt: datetime,
        window_sec: int,
        end_dt: datetime,
        custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
        *,
        sort_events: bool = True,
        chunk_size: int = 10_000,
    ) -> None:
        if chunk_size < 1:
            raise ValueError("chunk_size must be >= 1.")
        self.spec = spec
        self.cfg = cfg
        self.telemetry_plan = plan
        self.prediction = prediction
        self._rng = rng
        self._ctx = ctx
        self._start_dt = start_dt
        self._window_sec = window_sec
        self._end_dt = end_dt
        self._custom_scenarios = custom_scenarios
        self.sort_events = sort_events
        self.chunk_size = chunk_size
        self._tracker = StreamingSummaryTracker()
        self._consumed = False
        self.summary: SimulationSummary | None = None

    def current_summary(self) -> SimulationSummary:
        """Return incremental SimulationSummary for events yielded so far."""
        return self._tracker.build(self.spec.name, self.prediction, self._start_dt)

    def _finalize_summary(self) -> SimulationSummary:
        self.summary = self._tracker.build(self.spec.name, self.prediction, self._start_dt)
        return self.summary

    def __iter__(self) -> Iterator[SecurityEvent]:
        if self._consumed:
            raise RuntimeError("TelemetryStream is single-pass and has already been consumed.")
        self._consumed = True

        fallback_sources = self.spec.detected_log_sources or [LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH]

        if not self.sort_events:
            try:
                for actor in self.prediction.actors:
                    batch = _generate_actor_events(
                        self._rng,
                        self.spec,
                        actor,
                        self.cfg,
                        self._ctx,
                        self.telemetry_plan,
                        self._start_dt,
                        self._window_sec,
                        self._end_dt,
                        fallback_sources,
                        self._custom_scenarios,
                    )
                    for ev in batch:
                        self._tracker.record(ev)
                        yield ev
            finally:
                self._finalize_summary()
            return

        spill_dir: tempfile.TemporaryDirectory[str] | None = None
        tmp_root: Path | None = None
        spill_paths: list[Path] = []
        buffer: list[tuple[datetime, int, SecurityEvent]] = []
        seq_idx = 0

        try:
            for actor in self.prediction.actors:
                batch = _generate_actor_events(
                    self._rng,
                    self.spec,
                    actor,
                    self.cfg,
                    self._ctx,
                    self.telemetry_plan,
                    self._start_dt,
                    self._window_sec,
                    self._end_dt,
                    fallback_sources,
                    self._custom_scenarios,
                )
                for ev in batch:
                    buffer.append((ev.timestamp, seq_idx, ev))
                    seq_idx += 1
                    if len(buffer) >= self.chunk_size:
                        if spill_dir is None:
                            spill_dir = tempfile.TemporaryDirectory(prefix="archsim_stream_")
                            tmp_root = Path(spill_dir.name)
                        assert tmp_root is not None
                        spill_path = tmp_root / f"chunk_{len(spill_paths):05d}.ndjson"
                        _write_spill_chunk(spill_path, buffer)
                        spill_paths.append(spill_path)
                        buffer.clear()

            if not spill_paths:
                buffer.sort(key=lambda item: (item[0], item[1]))
                for _, _, ev in buffer:
                    self._tracker.record(ev)
                    yield ev
                buffer.clear()
            else:
                assert tmp_root is not None
                if buffer:
                    spill_path = tmp_root / f"chunk_{len(spill_paths):05d}.ndjson"
                    _write_spill_chunk(spill_path, buffer)
                    spill_paths.append(spill_path)
                    buffer.clear()

                for ev in _merge_spill_paths(spill_paths, tmp_root):
                    self._tracker.record(ev)
                    yield ev
        finally:
            self._finalize_summary()
            if spill_dir is not None:
                spill_dir.cleanup()


def stream_telemetry(
    spec: ArchitectureSpec,
    scale: ScaleConfig | None = None,
    prediction: PredictionResult | None = None,
    telemetry_plan: TelemetryPlan | None = None,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
    *,
    sort_events: bool = True,
    chunk_size: int = 10_000,
) -> TelemetryStream:
    """Create a bounded-memory streaming telemetry generator (O(chunk_size) RAM)."""
    if chunk_size < 1:
        raise ValueError("chunk_size must be >= 1.")
    cfg, plan, pred, rng, ctx, start_dt, window_sec, end_dt = _prepare_simulation_context(
        spec, scale, prediction, telemetry_plan, llm_client, use_llm, allow_fallback, custom_scenarios
    )
    return TelemetryStream(
        spec=spec,
        cfg=cfg,
        plan=plan,
        prediction=pred,
        rng=rng,
        ctx=ctx,
        start_dt=start_dt,
        window_sec=window_sec,
        end_dt=end_dt,
        custom_scenarios=custom_scenarios,
        sort_events=sort_events,
        chunk_size=chunk_size,
    )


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
    """Run telemetry simulation and return all events materialized in memory."""
    cfg, plan, pred, rng, ctx, start_dt, window_sec, end_dt = _prepare_simulation_context(
        spec, scale, prediction, telemetry_plan, llm_client, use_llm, allow_fallback, custom_scenarios
    )
    fallback_sources = spec.detected_log_sources or [LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH]
    events: list[SecurityEvent] = []
    for actor in pred.actors:
        events.extend(
            _generate_actor_events(
                rng,
                spec,
                actor,
                cfg,
                ctx,
                plan,
                start_dt,
                window_sec,
                end_dt,
                fallback_sources,
                custom_scenarios,
            )
        )

    events.sort(key=lambda e: e.timestamp)
    tracker = StreamingSummaryTracker()
    for ev in events:
        tracker.record(ev)
    summary = tracker.build(spec.name, pred, start_dt)
    return SimulationResult(prediction=pred, summary=summary, events=events)
