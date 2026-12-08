"""Semantic-realism invariant tests ensuring zero label leakage, accurate target matching, and consistent subnets."""

from __future__ import annotations

from pathlib import Path

from archsim.models import ActorCategory, AssetType, LogSourceType, NetworkZone, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.parsers.base import ZONE_SUBNET_PREFIX
from archsim.simulator import simulate_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_no_threat_label_leakage_in_usernames_or_hostnames():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.SMALL, total_actors=100, threat_ratio=0.15, seed=42),
    )
    leaked_markers = ("_comp", "ins_", "-hijacked-", "threat_ext_", "-INS-")
    for actor in sim.prediction.actors:
        for marker in leaked_markers:
            assert marker not in actor.username
            if actor.endpoint:
                assert marker not in actor.endpoint.hostname


def test_email_security_events_always_have_external_sender_ip():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.SMALL, total_actors=80, threat_ratio=0.15, events_per_actor=6.0, seed=7),
    )
    email_events = [e for e in sim.events if e.log_source == LogSourceType.EMAIL_SECURITY]
    assert len(email_events) > 0
    for ev in email_events:
        assert not ev.src_ip.startswith("10.")


def test_threat_secrets_and_cloud_audit_match_target_asset_type():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    by_id = {c.id: c for c in spec.components}
    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.SMALL, total_actors=100, threat_ratio=0.15, events_per_actor=6.0, seed=42),
    )

    secret_dumps = [
        e for e in sim.events
        if e.labels.get("is_malicious") and e.action == "secretsmanager:GetSecretValue"
    ]
    assert len(secret_dumps) > 0
    for ev in secret_dumps:
        assert ev.dst_component == "vault_secrets"
        assert by_id[ev.dst_component].type == AssetType.SECRETS_MANAGER

    cloud_events = [e for e in sim.events if e.log_source == LogSourceType.CLOUD_AUDIT and e.dst_component in by_id]
    assert len(cloud_events) > 0
    for ev in cloud_events:
        comp_type = by_id[ev.dst_component].type
        op = ev.details["api_operation"] if "api_operation" in ev.details else ev.action
        if comp_type == AssetType.CICD:
            assert not op.startswith("s3:") and not op.startswith("secretsmanager:")
        elif comp_type == AssetType.KUBERNETES:
            assert not op.startswith("s3:") and not op.startswith("secretsmanager:")
        elif comp_type == AssetType.OBJECT_STORAGE:
            assert op.startswith("s3:")


def test_cache_db_audit_emits_redis_and_all_internal_actors_match_zone_subnets():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: app_cache\n    type: cache\n"
        "  - id: k8s\n    type: kubernetes\n"
        "  - id: edr\n    type: edr\n"
        "  - id: bastion\n    type: bastion\n"
        "  - id: cicd\n    type: cicd\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.SMALL, total_actors=80, threat_ratio=0.1, events_per_actor=6.0, seed=11),
    )
    cache_events = [e for e in sim.events if e.log_source == LogSourceType.DB_AUDIT and e.dst_component == "app_cache"]
    assert len(cache_events) > 0
    for ev in cache_events:
        assert ev.details.get("cache_engine") == "redis"
        assert "sql_statement" not in ev.details

    corp_prefix = f"{ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE]}."
    app_prefix = f"{ZONE_SUBNET_PREFIX[NetworkZone.PRIVATE_APP]}."
    mgmt_prefix = f"{ZONE_SUBNET_PREFIX[NetworkZone.MANAGEMENT]}."
    for actor in sim.prediction.actors:
        if actor.category in (
            ActorCategory.INTERNAL_EMPLOYEE,
            ActorCategory.INTERNAL_DEVELOPER,
            ActorCategory.COMPROMISED_ENDPOINT,
            ActorCategory.INSIDER_THREAT,
        ):
            assert actor.source_ip.startswith(corp_prefix)
        elif actor.category in (ActorCategory.SERVICE_ACCOUNT, ActorCategory.COMPROMISED_SERVICE):
            assert actor.source_ip.startswith(app_prefix)
        elif actor.category in (
            ActorCategory.PRIVILEGED_ADMIN,
            ActorCategory.CICD_AUTOMATION,
            ActorCategory.SECURITY_AGENT,
        ):
            assert actor.source_ip.startswith(mgmt_prefix)
