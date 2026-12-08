"""Public entry point for security actor prediction and mock persona generation."""

from __future__ import annotations

from collections import Counter

from archsim.models import ArchitectureSpec, PredictionResult, ScaleConfig
from archsim.predictor.factory import materialize_actors
from archsim.predictor.rules import predict_cohorts


def predict_actors(spec: ArchitectureSpec, scale: ScaleConfig | None = None) -> PredictionResult:
    cfg = scale or ScaleConfig()
    cohorts = predict_cohorts(spec, cfg)
    actors = materialize_actors(spec, cohorts, seed=cfg.seed)

    log_source_coverage: Counter[str] = Counter()
    for actor in actors:
        for src in actor.log_sources:
            log_source_coverage[src.value] += 1

    threat_actors = sum(1 for a in actors if a.is_threat)
    baseline_actors = len(actors) - threat_actors

    return PredictionResult(
        architecture_name=spec.name,
        scale_config=cfg,
        total_actors=len(actors),
        baseline_actors=baseline_actors,
        threat_actors=threat_actors,
        cohorts=cohorts,
        actors=actors,
        log_source_coverage=dict(sorted(log_source_coverage.items())),
    )
