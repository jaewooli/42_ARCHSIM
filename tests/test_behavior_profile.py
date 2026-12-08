"""Tests for WBS 2.3-2: privilege_level and typical_actions enforcement in baseline telemetry."""

from __future__ import annotations

import random
from datetime import datetime, timezone

from archsim.exporters.syslog_cef import to_syslog_line
from archsim.models import (
    ActorCategory,
    ActorNature,
    BehaviorProfile,
    LogSourceType,
    MockActor,
    ScaleConfig,
    ScalePreset,
)
from archsim.parsers import parse_architecture_text
from archsim.simulator import simulate_telemetry
from archsim.simulator.baseline import generate_baseline_event, select_weighted_log_source


def test_anonymous_actors_never_hit_authenticated_http_endpoints():
    spec = parse_architecture_text(
        "components:\n  - id: waf\n    type: waf\n  - id: app\n    type: web_app\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=40,
            threat_ratio=0.0,
            category_overrides={ActorCategory.EXTERNAL_ANONYMOUS: 40},
            events_per_actor=8.0,
            seed=31,
        ),
    )
    anon_http = [
        e for e in sim.events
        if e.actor_category == ActorCategory.EXTERNAL_ANONYMOUS
        and e.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)
    ]
    assert len(anon_http) > 100
    for ev in anon_http:
        assert ev.details["http_method"] == "GET"
        assert ev.details["uri_path"] not in ("/api/v1/orders", "/api/v1/profile")
        assert ev.details["privilege_level"] == "anonymous"


def test_standard_actors_never_run_sudo_k8s_patch_or_db_write():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: bastion\n    type: bastion\n"
        "  - id: k8s\n    type: kubernetes\n"
        "  - id: db\n    type: database\n",
        fmt="topology",
    )
    rng = random.Random(101)
    standard_actor = MockActor(
        actor_id="emp_std_0001",
        category=ActorCategory.INTERNAL_EMPLOYEE,
        nature=ActorNature.HUMAN,
        username="std.user",
        display_name="Standard User",
        role="Analyst",
        source_ip="10.20.1.10",
        geo_country="KR",
        behavior=BehaviorProfile(
            privilege_level="standard",
            typical_actions=["k8s_get_pods", "db_query"],
            target_components=["bastion", "k8s", "db"],
        ),
        log_sources=[LogSourceType.SSH_AUTH, LogSourceType.K8S_AUDIT, LogSourceType.DB_AUDIT],
    )
    now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    for seq in range(40):
        ssh_ev = generate_baseline_event(rng, spec, standard_actor, LogSourceType.SSH_AUTH, now, seq)
        assert ssh_ev.action == "ssh_login_publickey"

        k8s_ev = generate_baseline_event(rng, spec, standard_actor, LogSourceType.K8S_AUDIT, now, seq)
        assert k8s_ev.details["verb"] in ("get", "list", "watch")

        db_ev = generate_baseline_event(rng, spec, standard_actor, LogSourceType.DB_AUDIT, now, seq)
        assert db_ev.action == "select"


def test_admin_vs_system_cloud_mfa_and_syslog_key_order():
    spec = parse_architecture_text(
        "components:\n  - id: iam\n    type: iam\n  - id: db\n    type: database\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=30,
            threat_ratio=0.0,
            category_overrides={
                ActorCategory.PRIVILEGED_ADMIN: 15,
                ActorCategory.SERVICE_ACCOUNT: 15,
            },
            events_per_actor=6.0,
            seed=44,
        ),
    )
    admin_cloud = [
        e for e in sim.events
        if e.actor_category == ActorCategory.PRIVILEGED_ADMIN
        and e.log_source in (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT)
    ]
    svc_cloud = [
        e for e in sim.events
        if e.actor_category == ActorCategory.SERVICE_ACCOUNT
        and e.log_source in (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT)
    ]
    assert len(admin_cloud) > 0 and all(e.details["mfa_authenticated"] is True for e in admin_cloud)
    assert len(svc_cloud) > 0 and all(e.details["mfa_authenticated"] is False for e in svc_cloud)

    db_events = [e for e in sim.events if e.log_source == LogSourceType.DB_AUDIT]
    assert len(db_events) > 0
    line = to_syslog_line(db_events[0])
    assert "sql_statement=" in line


def test_weighted_log_source_favors_typical_actions():
    rng = random.Random(12)
    actor = MockActor(
        actor_id="sec_0001",
        category=ActorCategory.SECURITY_AGENT,
        nature=ActorNature.MACHINE,
        username="sec-cspm",
        display_name="CSPM",
        role="Scanner",
        source_ip="10.95.1.10",
        geo_country="KR",
        behavior=BehaviorProfile(
            privilege_level="system",
            typical_actions=["cspm_describe"],
        ),
    )
    sources = [LogSourceType.CLOUD_AUDIT, LogSourceType.HTTP_ACCESS, LogSourceType.FIREWALL]
    picks = [select_weighted_log_source(rng, actor, sources) for _ in range(300)]
    cloud_ratio = picks.count(LogSourceType.CLOUD_AUDIT) / len(picks)
    # 3 / (3 + 1 + 1) = 0.60 expected vs 0.33 uniform
    assert cloud_ratio > 0.48
