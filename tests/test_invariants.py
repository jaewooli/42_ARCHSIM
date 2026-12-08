"""Domain-invariant regression tests covering logical consistency across predictors, simulator, exporters, and LLM config."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from archsim.exporters.syslog_cef import to_syslog_line
from archsim.llm import LLMConfig
from archsim.models import ActorCategory, LogSourceType, NetworkZone, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_text
from archsim.parsers.base import ZONE_SUBNET_PREFIX
from archsim.predictor import predict_actors
from archsim.simulator import simulate_telemetry


def test_insider_threat_attack_chain_concentrates_off_hours():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: idp\n    type: idp_sso\n"
        "  - id: iam\n    type: iam\n"
        "  - id: db\n    type: database\n"
        "  - id: edr\n    type: edr\n",
        fmt="topology",
    )
    start = datetime(2026, 12, 8, 0, 0, tzinfo=timezone.utc)
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=60,
        threat_ratio=0.0,
        category_overrides={ActorCategory.INSIDER_THREAT: 60},
        attack_scenarios=["insider_data_exfiltration"],
        duration_minutes=1440,
        start_time=start,
        seed=55,
    )
    sim = simulate_telemetry(spec, cfg)
    chain_starts = [
        e
        for e in sim.events
        if e.labels.get("is_malicious") and e.labels.get("kill_chain_step") == 1
    ]
    assert len(chain_starts) == 60
    off_hours = sum(1 for e in chain_starts if not (0 <= e.timestamp.hour <= 10))
    assert off_hours / len(chain_starts) > 0.75


def test_multihop_events_never_emit_unauthorized_log_sources():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: edge_waf\n    type: waf\n"
        "  - id: app_k8s\n    type: kubernetes\n"
        "  - id: core_db\n    type: database\n"
        "edges:\n"
        "  - source: edge_waf\n    target: app_k8s\n"
        "  - source: app_k8s\n    target: core_db\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.CUSTOM, total_actors=60, threat_ratio=0.0, events_per_actor=6.0, seed=19),
    )
    actor_map = {a.actor_id: a for a in sim.prediction.actors}

    for ev in sim.events:
        actor = actor_map[ev.actor_id]
        if actor.log_sources:
            assert ev.log_source in actor.log_sources
        if actor.category == ActorCategory.EXTERNAL_CUSTOMER:
            assert ev.log_source not in (LogSourceType.K8S_AUDIT, LogSourceType.CLOUD_AUDIT, LogSourceType.DB_AUDIT)


def test_syslog_preserves_security_fields_ahead_of_metadata():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: edge_waf\n    type: waf\n    tags:\n      env: prod\n      owner: secops\n"
        "  - id: db\n    type: database\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.CUSTOM, total_actors=20, threat_ratio=0.2, events_per_actor=4.0, seed=7),
    )
    http_events = [e for e in sim.events if e.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)]
    assert len(http_events) > 0
    for ev in http_events[:5]:
        line = to_syslog_line(ev)
        assert "uri_path=" in line
        assert "http_method=" in line


def test_workload_actors_use_private_app_subnet_prefix():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: k8s\n    type: kubernetes\n"
        "  - id: db\n    type: database\n",
        fmt="topology",
    )
    pred = predict_actors(
        spec,
        ScaleConfig(preset=ScalePreset.CUSTOM, total_actors=40, threat_ratio=0.1, seed=13),
    )
    expected_prefix = f"{ZONE_SUBNET_PREFIX[NetworkZone.PRIVATE_APP]}."
    workloads = [
        a for a in pred.actors
        if a.category in (ActorCategory.SERVICE_ACCOUNT, ActorCategory.COMPROMISED_SERVICE)
    ]
    assert len(workloads) > 0
    assert all(a.source_ip.startswith(expected_prefix) for a in workloads)


def test_dotenv_loading_does_not_mutate_os_environ(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.delenv("ARCHSIM_LLM_DISABLED", raising=False)
    monkeypatch.delenv("ARCHSIM_LLM_API_KEY", raising=False)
    monkeypatch.delenv("ARCHSIM_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("ARCHSIM_LLM_MODEL", raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "ARCHSIM_LLM_API_KEY=isolated-secret\n"
        "ARCHSIM_LLM_BASE_URL=https://isolated.local/v1\n"
        "ARCHSIM_LLM_MODEL=isolated-model\n",
        encoding="utf-8",
    )
    cfg = LLMConfig.from_env(dotenv_path=env_file)
    assert cfg is not None
    assert cfg.model == "isolated-model"
    assert "ARCHSIM_LLM_API_KEY" not in os.environ
    assert "ARCHSIM_LLM_BASE_URL" not in os.environ
    assert "ARCHSIM_LLM_MODEL" not in os.environ


def test_short_one_minute_window_clamps_all_events_within_bounds():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: idp\n    type: idp_sso\n"
        "  - id: iam\n    type: iam\n"
        "  - id: db\n    type: database\n"
        "  - id: s3\n    type: object_storage\n"
        "  - id: edr\n    type: edr\n"
        "edges:\n"
        "  - source: idp\n    target: db\n",
        fmt="topology",
    )
    start = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    end = start + timedelta(minutes=1)
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=25,
            threat_ratio=0.2,
            duration_minutes=1,
            events_per_actor=3.0,
            start_time=start,
            seed=21,
        ),
    )
    assert sim.summary.malicious_events > 0
    assert all(start <= e.timestamp <= end for e in sim.events)


def test_customer_session_never_checks_out_before_login():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: waf\n    type: waf\n"
        "  - id: idp\n    type: idp_sso\n"
        "  - id: app\n    type: web_app\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=50,
            threat_ratio=0.0,
            category_overrides={ActorCategory.EXTERNAL_CUSTOMER: 50},
            events_per_actor=6.0,
            seed=88,
        ),
    )
    sessions: dict[str, list] = {}
    for ev in sim.events:
        if ev.correlation_id and ev.correlation_id.startswith("sess-"):
            sessions.setdefault(ev.correlation_id, []).append(ev)

    assert len(sessions) > 0
    for evs in sessions.values():
        evs.sort(key=lambda e: e.details["session_step"])
        seen_login = False
        for ev in evs:
            if ev.log_source == LogSourceType.IDP_AUTH and ev.outcome == "success":
                seen_login = True
            elif ev.log_source in (LogSourceType.WAF, LogSourceType.HTTP_ACCESS) and not seen_login:
                assert ev.details.get("uri_path") != "/api/v1/orders"


def test_iam_audit_only_emits_identity_operations():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: iam\n    type: iam\n"
        "  - id: k8s\n    type: kubernetes\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=30,
            threat_ratio=0.0,
            category_overrides={ActorCategory.PRIVILEGED_ADMIN: 30},
            events_per_actor=8.0,
            seed=91,
        ),
    )
    iam_events = [e for e in sim.events if e.log_source == LogSourceType.IAM_AUDIT]
    assert len(iam_events) > 0
    for ev in iam_events:
        assert ev.details["api_operation"] not in (
            "ec2:DescribeInstances",
            "s3:GetObject",
            "ecr:GetAuthorizationToken",
            "kms:Decrypt",
        )


def test_event_ids_unique_in_short_burst_simulation():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: k8s\n    type: kubernetes\n"
        "  - id: cicd\n    type: cicd\n"
        "  - id: db\n    type: database\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=20,
            threat_ratio=0.0,
            category_overrides={ActorCategory.CICD_AUTOMATION: 20},
            duration_minutes=1,
            events_per_actor=12.0,
            seed=33,
        ),
    )
    ids = [e.event_id for e in sim.events]
    assert len(set(ids)) == len(ids)
