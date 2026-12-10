"""Public entry point for security actor prediction and mock persona generation."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from typing import TYPE_CHECKING

from archsim.llm import LLMClient
from archsim.llm_content import DomainContext, build_fallback_telemetry_plan, generate_telemetry_plan
from archsim.models import ArchitectureSpec, PredictionResult, ScaleConfig
from archsim.predictor.factory import materialize_actors
from archsim.predictor.rules import predict_cohorts

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario


def predict_actors(
    spec: ArchitectureSpec,
    scale: ScaleConfig | None = None,
    domain_context: DomainContext | None = None,
    llm_client: LLMClient | None = None,
    use_llm: bool = False,
    allow_fallback: bool = True,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> PredictionResult:
    cfg = scale or ScaleConfig()
    cohorts = predict_cohorts(spec, cfg, custom_scenarios=custom_scenarios)
    resolved_domain = domain_context
    if resolved_domain is None:
        if use_llm or llm_client is not None:
            resolved_domain = generate_telemetry_plan(
                spec,
                llm_client=llm_client,
                use_llm=use_llm,
                allow_fallback=allow_fallback,
            ).domain
        else:
            resolved_domain = build_fallback_telemetry_plan(spec).domain
    actors = materialize_actors(
        spec,
        cohorts,
        seed=cfg.seed,
        domain_context=resolved_domain,
        custom_scenarios=custom_scenarios,
    )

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
