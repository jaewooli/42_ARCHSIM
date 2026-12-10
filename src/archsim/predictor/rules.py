"""Rule engine that predicts security actor cohorts and scales them from an ArchitectureSpec."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario

from archsim.catalog import (
    ACTOR_DISPLAY_NAMES,
    ATTACK_SCENARIOS,
    SCALE_PRESET_TOTALS,
    AttackScenarioSpec,
)
from archsim.models import (
    ActorCategory,
    ActorCohortPrediction,
    ArchitectureSpec,
    AssetType,
    LogSourceType,
    ScaleConfig,
)


@dataclass(frozen=True)
class BaselineCohortRule:
    category: ActorCategory
    base_weight: float
    trigger_assets: tuple[AssetType, ...]
    preferred_log_sources: tuple[LogSourceType, ...]
    rationale_template: str


BASELINE_RULES: tuple[BaselineCohortRule, ...] = (
    BaselineCohortRule(
        category=ActorCategory.EXTERNAL_CUSTOMER,
        base_weight=42.0,
        trigger_assets=(
            AssetType.WEB_APP,
            AssetType.LOAD_BALANCER,
            AssetType.API_GATEWAY,
            AssetType.CDN,
            AssetType.WAF,
        ),
        preferred_log_sources=(LogSourceType.WAF, LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH),
        rationale_template="Public-facing edge/application components ({components}) serve authenticated external customers.",
    ),
    BaselineCohortRule(
        category=ActorCategory.EXTERNAL_ANONYMOUS,
        base_weight=18.0,
        trigger_assets=(
            AssetType.WAF,
            AssetType.CDN,
            AssetType.LOAD_BALANCER,
            AssetType.WEB_APP,
            AssetType.FIREWALL,
            AssetType.DNS,
        ),
        preferred_log_sources=(LogSourceType.WAF, LogSourceType.HTTP_ACCESS, LogSourceType.FIREWALL, LogSourceType.DNS_QUERY),
        rationale_template="Internet-exposed perimeter assets ({components}) receive unauthenticated visitors, bots, and crawlers.",
    ),
    BaselineCohortRule(
        category=ActorCategory.INTERNAL_EMPLOYEE,
        base_weight=22.0,
        trigger_assets=(
            AssetType.WORKSTATION,
            AssetType.EDR,
            AssetType.ACTIVE_DIRECTORY,
            AssetType.IDP_SSO,
            AssetType.VPN,
            AssetType.EMAIL_GATEWAY,
            AssetType.DLP,
        ),
        preferred_log_sources=(
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_NETWORK,
            LogSourceType.EDR_FILE,
            LogSourceType.EDR_DNS,
            LogSourceType.IDP_AUTH,
            LogSourceType.VPN_AUTH,
            LogSourceType.EMAIL_SECURITY,
        ),
        rationale_template="Corporate endpoint, identity, and collaboration stack ({components}) generates employee EDR/SSO/VPN/email telemetry.",
    ),
    BaselineCohortRule(
        category=ActorCategory.INTERNAL_DEVELOPER,
        base_weight=9.0,
        trigger_assets=(
            AssetType.KUBERNETES,
            AssetType.MICROSERVICE,
            AssetType.GIT_REPO,
            AssetType.CICD,
            AssetType.VM_SERVER,
            AssetType.SERVERLESS,
            AssetType.DATABASE,
            AssetType.BASTION,
        ),
        preferred_log_sources=(
            LogSourceType.EDR_PROCESS,
            LogSourceType.IDP_AUTH,
            LogSourceType.SSH_AUTH,
            LogSourceType.K8S_AUDIT,
            LogSourceType.CICD_AUDIT,
            LogSourceType.VPN_AUTH,
        ),
        rationale_template="Engineering and runtime platforms ({components}) require developers accessing Git, CI/CD, K8s, and dev tools on EDR hosts.",
    ),
    BaselineCohortRule(
        category=ActorCategory.PRIVILEGED_ADMIN,
        base_weight=3.0,
        trigger_assets=(
            AssetType.IAM,
            AssetType.BASTION,
            AssetType.KUBERNETES,
            AssetType.DATABASE,
            AssetType.ACTIVE_DIRECTORY,
            AssetType.SECRETS_MANAGER,
            AssetType.FIREWALL,
            AssetType.SIEM,
            AssetType.EDR,
        ),
        preferred_log_sources=(
            LogSourceType.IAM_AUDIT,
            LogSourceType.CLOUD_AUDIT,
            LogSourceType.SSH_AUTH,
            LogSourceType.K8S_AUDIT,
            LogSourceType.DB_AUDIT,
            LogSourceType.IDP_AUTH,
        ),
        rationale_template="Privileged control-plane and infrastructure assets ({components}) require SRE, IAM, and DB administrators.",
    ),
    BaselineCohortRule(
        category=ActorCategory.SERVICE_ACCOUNT,
        base_weight=8.0,
        trigger_assets=(
            AssetType.MICROSERVICE,
            AssetType.KUBERNETES,
            AssetType.SERVERLESS,
            AssetType.DATABASE,
            AssetType.OBJECT_STORAGE,
            AssetType.CACHE,
            AssetType.SECRETS_MANAGER,
            AssetType.DATA_WAREHOUSE,
        ),
        preferred_log_sources=(
            LogSourceType.K8S_AUDIT,
            LogSourceType.DB_AUDIT,
            LogSourceType.STORAGE_ACCESS,
            LogSourceType.CLOUD_AUDIT,
            LogSourceType.IAM_AUDIT,
            LogSourceType.HTTP_ACCESS,
        ),
        rationale_template="Backend workloads and data stores ({components}) communicate via machine identities and service accounts.",
    ),
    BaselineCohortRule(
        category=ActorCategory.CICD_AUTOMATION,
        base_weight=3.0,
        trigger_assets=(AssetType.CICD, AssetType.GIT_REPO, AssetType.CONTAINER_REGISTRY),
        preferred_log_sources=(LogSourceType.CICD_AUDIT, LogSourceType.CLOUD_AUDIT, LogSourceType.K8S_AUDIT, LogSourceType.IAM_AUDIT),
        rationale_template="Delivery pipeline components ({components}) run automated build, push, and infrastructure deployment runners.",
    ),
    BaselineCohortRule(
        category=ActorCategory.SECURITY_AGENT,
        base_weight=2.5,
        trigger_assets=(
            AssetType.EDR,
            AssetType.SIEM,
            AssetType.WAF,
            AssetType.FIREWALL,
            AssetType.KUBERNETES,
            AssetType.VM_SERVER,
            AssetType.IAM,
        ),
        preferred_log_sources=(
            LogSourceType.EDR_PROCESS,
            LogSourceType.CLOUD_AUDIT,
            LogSourceType.HTTP_ACCESS,
            LogSourceType.FIREWALL,
        ),
        rationale_template="Security monitoring and compliance plane ({components}) emits vulnerability scanner, CSPM, and EDR sensor telemetry.",
    ),
    BaselineCohortRule(
        category=ActorCategory.THIRD_PARTY_PARTNER,
        base_weight=3.5,
        trigger_assets=(AssetType.API_GATEWAY, AssetType.DATA_WAREHOUSE, AssetType.OBJECT_STORAGE),
        preferred_log_sources=(LogSourceType.HTTP_ACCESS, LogSourceType.IAM_AUDIT, LogSourceType.STORAGE_ACCESS),
        rationale_template="API and data integration boundaries ({components}) attract B2B partner API clients and external webhook callers.",
    ),
)


def _apportion_counts(weights: dict[ActorCategory, float], total: int) -> dict[ActorCategory, int]:
    if total <= 0 or not weights:
        return {k: 0 for k in weights}

    weight_sum = sum(weights.values())
    if weight_sum <= 0:
        return {k: 0 for k in weights}

    raw = {k: (w / weight_sum) * total for k, w in weights.items()}
    counts = {k: int(v) for k, v in raw.items()}

    # Ensure every active cohort gets at least 1 actor when total allows it
    if total >= len(weights):
        for k in counts:
            if counts[k] == 0:
                counts[k] = 1

    # Adjust difference using largest remainders
    diff = total - sum(counts.values())
    if diff > 0:
        remainders = sorted(weights.keys(), key=lambda k: raw[k] - int(raw[k]), reverse=True)
        for idx in range(diff):
            counts[remainders[idx % len(remainders)]] += 1
    elif diff < 0:
        # Trim from the largest cohorts while keeping >= 1 where possible
        for _ in range(-diff):
            candidate = max(counts.keys(), key=lambda k: counts[k])
            if counts[candidate] > 1:
                counts[candidate] -= 1
    return counts


def _merged_scenario_catalog(
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> dict[str, AttackScenarioSpec]:
    if not custom_scenarios:
        return ATTACK_SCENARIOS
    merged = dict(ATTACK_SCENARIOS)
    for sc_id, custom in custom_scenarios.items():
        merged[sc_id] = custom.to_attack_scenario_spec()
    return merged


def select_attack_scenarios(
    spec: ArchitectureSpec,
    scale: ScaleConfig,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> list[AttackScenarioSpec]:
    catalog = _merged_scenario_catalog(custom_scenarios)
    present_types = {c.type for c in spec.components}
    if scale.attack_scenarios:
        unknown = [sc_id for sc_id in scale.attack_scenarios if sc_id not in catalog]
        if unknown:
            raise ValueError(
                f"Unknown attack scenario(s): {', '.join(unknown)}. "
                f"Available: {', '.join(sorted(catalog))}"
            )
        return [catalog[sc_id] for sc_id in scale.attack_scenarios]

    matched: list[AttackScenarioSpec] = []
    if custom_scenarios:
        for sc_id in custom_scenarios:
            matched.append(catalog[sc_id])
    for scenario in ATTACK_SCENARIOS.values():
        if any(a in present_types for a in scenario.required_any_assets):
            matched.append(scenario)
    return matched


def predict_cohorts(
    spec: ArchitectureSpec,
    scale: ScaleConfig,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> list[ActorCohortPrediction]:
    catalog = _merged_scenario_catalog(custom_scenarios)
    present_log_sources = set(spec.detected_log_sources)
    by_type: dict[AssetType, list[str]] = {}
    for comp in spec.components:
        by_type.setdefault(comp.type, []).append(comp.id)

    # 1. Match baseline cohorts
    rule_by_category = {rule.category: rule for rule in BASELINE_RULES}
    matched_baseline: dict[ActorCategory, tuple[BaselineCohortRule, list[str]]] = {}
    for rule in BASELINE_RULES:
        triggers: list[str] = []
        for asset in rule.trigger_assets:
            triggers.extend(by_type.get(asset, []))
        if triggers:
            matched_baseline[rule.category] = (rule, triggers)

    # Ensure explicit overrides for baseline categories not auto-matched are still materialized
    for cat, override_count in scale.category_overrides.items():
        if override_count > 0 and cat in rule_by_category and cat not in matched_baseline:
            matched_baseline[cat] = (rule_by_category[cat], ["explicit_override"])

    # Fallback if architecture was very minimal/empty
    if not matched_baseline:
        fallback_rule = BASELINE_RULES[2]  # internal_employee
        matched_baseline[fallback_rule.category] = (fallback_rule, [c.id for c in spec.components] or ["default"])

    # 2. Match threat cohorts (preserving multiple scenarios per category)
    active_scenarios = select_attack_scenarios(spec, scale, custom_scenarios=custom_scenarios) if scale.threat_ratio > 0 else []
    threat_by_category: dict[ActorCategory, list[AttackScenarioSpec]] = {}
    for sc in active_scenarios:
        bucket = threat_by_category.setdefault(sc.actor_category, [])
        if sc not in bucket:
            bucket.append(sc)

    # Also allow explicit threat category overrides even when threat_ratio == 0
    for cat, override_count in scale.category_overrides.items():
        if override_count > 0 and ACTOR_DISPLAY_NAMES[cat][1].value == "threat":
            if cat not in threat_by_category:
                explicit_matches = [
                    catalog[sc_id]
                    for sc_id in scale.attack_scenarios
                    if sc_id in catalog and catalog[sc_id].actor_category == cat
                ]
                if explicit_matches:
                    threat_by_category[cat] = explicit_matches
                else:
                    for sc in catalog.values():
                        if sc.actor_category == cat:
                            threat_by_category[cat] = [sc]
                            break

    # 3. Determine total scale with exact total_actors conservation
    base_total = scale.total_actors if scale.total_actors is not None else SCALE_PRESET_TOTALS[scale.preset]
    scaled_total = max(1, int(round(base_total * scale.scale_multiplier)))

    overrides = dict(scale.category_overrides)
    fixed_baseline = sum(v for k, v in overrides.items() if k in matched_baseline)
    fixed_threat = sum(v for k, v in overrides.items() if k in threat_by_category)
    if fixed_baseline + fixed_threat > scaled_total:
        raise ValueError(
            f"Sum of category_overrides ({fixed_baseline + fixed_threat}) exceeds total_actors ({scaled_total})."
        )
    dynamic_total = max(0, scaled_total - fixed_baseline - fixed_threat)

    baseline_weights = {
        cat: rule.base_weight
        for cat, (rule, _) in matched_baseline.items()
        if cat not in overrides
    }
    threat_weights = {
        cat: 1.0
        for cat in threat_by_category
        if cat not in overrides
    }

    if threat_weights and scale.threat_ratio > 0 and dynamic_total > 0:
        target_threat_total = int(round(scaled_total * scale.threat_ratio))
        remaining_threat = max(0, target_threat_total - fixed_threat)
        if remaining_threat == 0 and fixed_threat == 0:
            remaining_threat = 1
        reserve_for_baseline = 1 if (baseline_weights and fixed_baseline == 0 and dynamic_total > 1) else 0
        max_threat = dynamic_total - reserve_for_baseline
        remaining_threat = min(remaining_threat, max_threat)
    else:
        remaining_threat = 0

    remaining_baseline = max(0, dynamic_total - remaining_threat) if baseline_weights else 0

    baseline_counts = _apportion_counts(baseline_weights, remaining_baseline)
    for cat in matched_baseline:
        if cat in overrides:
            baseline_counts[cat] = overrides[cat]

    threat_counts = _apportion_counts(threat_weights, remaining_threat)
    for cat in threat_by_category:
        if cat in overrides:
            threat_counts[cat] = overrides[cat]

    # Build final cohort list
    grand_total = sum(v for v in baseline_counts.values() if v > 0) + sum(
        v for v in threat_counts.values() if v > 0
    )
    grand_total = max(1, grand_total)

    cohorts: list[ActorCohortPrediction] = []
    for cat, (rule, triggers) in matched_baseline.items():
        count = baseline_counts.get(cat, 0)
        if count <= 0:
            continue
        display_name, nature = ACTOR_DISPLAY_NAMES[cat]
        expected_sources = [s for s in rule.preferred_log_sources if s in present_log_sources]
        if not expected_sources:
            expected_sources = list(rule.preferred_log_sources[:2])
        cohorts.append(
            ActorCohortPrediction(
                category=cat,
                nature=nature,
                display_name=display_name,
                count=count,
                ratio=round(count / grand_total, 4),
                rationale=rule.rationale_template.format(components=", ".join(triggers[:5])),
                triggering_components=triggers,
                expected_log_sources=expected_sources,
                is_threat=False,
            )
        )

    for cat, scenarios in threat_by_category.items():
        count = threat_counts.get(cat, 0)
        if count <= 0:
            continue
        display_name, nature = ACTOR_DISPLAY_NAMES[cat]
        req_assets = {a for sc in scenarios for a in sc.required_any_assets}
        triggers = [c.id for c in spec.components if c.type in req_assets]

        all_req_sources: list[LogSourceType] = []
        for sc in scenarios:
            for s in sc.required_log_sources:
                if s not in all_req_sources:
                    all_req_sources.append(s)
        expected_sources = [s for s in all_req_sources if s in present_log_sources]
        if not expected_sources:
            expected_sources = list(all_req_sources)

        mitre_list: list[str] = []
        for sc in scenarios:
            for tech in sc.mitre_techniques:
                if tech not in mitre_list:
                    mitre_list.append(tech)

        scenario_names = ", ".join(sc.name for sc in scenarios[:3])
        if len(scenarios) > 3:
            scenario_names += f" (+{len(scenarios) - 3} more)"

        cohorts.append(
            ActorCohortPrediction(
                category=cat,
                nature=nature,
                display_name=display_name,
                count=count,
                ratio=round(count / grand_total, 4),
                rationale=f"Attack scenarios [{scenario_names}] apply to assets ({', '.join(triggers[:5]) or 'architecture'}).",
                triggering_components=triggers,
                expected_log_sources=expected_sources,
                is_threat=True,
                assigned_scenarios=[sc.id for sc in scenarios],
                mitre_techniques=mitre_list,
            )
        )

    return cohorts
