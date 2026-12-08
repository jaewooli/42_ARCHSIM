"""Tests for WBS 2.4-3: OS-aware benign anomalies (false-positive noise) in baseline telemetry."""

from __future__ import annotations

from datetime import datetime, timezone
import random

from archsim.exporters import export_events
from archsim.models import (
    ActorCategory,
    ActorNature,
    BehaviorProfile,
    EndpointProfile,
    LogSourceType,
    MockActor,
    ScaleConfig,
    ScalePreset,
)
from archsim.parsers import parse_architecture_text
from archsim.simulator import simulate_telemetry
from archsim.simulator.baseline import generate_baseline_event


def test_benign_anomalies_occur_with_strict_ground_truth_and_os_invariants():
    spec = parse_architecture_text(
        "components:\n"
        "  - id: waf\n    type: waf\n"
        "  - id: edr\n    type: edr\n"
        "  - id: k8s\n    type: kubernetes\n"
        "  - id: db\n    type: database\n",
        fmt="topology",
    )
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=100,
            threat_ratio=0.0,
            category_overrides={
                ActorCategory.PRIVILEGED_ADMIN: 25,
                ActorCategory.INTERNAL_DEVELOPER: 25,
                ActorCategory.SECURITY_AGENT: 25,
                ActorCategory.INTERNAL_EMPLOYEE: 25,
            },
            events_per_actor=12.0,
            seed=108,
        ),
    )

    assert sim.summary.malicious_events == 0
    anomalies = [e for e in sim.events if e.labels.get("is_benign_anomaly")]
    assert len(anomalies) > 0

    seen_reasons = {e.labels.get("anomaly_reason") for e in anomalies}
    assert {
        "scheduled_admin_report",
        "legitimate_dev_diagnostics",
        "authorized_vuln_scan",
    }.issubset(seen_reasons)

    actor_map = {a.actor_id: a for a in sim.prediction.actors}
    for ev in anomalies:
        assert ev.labels["is_malicious"] is False
        assert ev.actor_category in (
            ActorCategory.PRIVILEGED_ADMIN,
            ActorCategory.INTERNAL_DEVELOPER,
            ActorCategory.SECURITY_AGENT,
        )
        actor = actor_map[ev.actor_id]
        if ev.log_source == LogSourceType.EDR_PROCESS and actor.endpoint:
            if actor.endpoint.os_type in ("macos", "linux"):
                assert ".exe" not in ev.details["process_name"].lower()
                assert "C:\\" not in ev.details["command_line"]

    # Non-privileged employees and anonymous visitors must never emit benign anomalies
    non_priv = [
        e for e in sim.events
        if e.actor_category in (ActorCategory.INTERNAL_EMPLOYEE, ActorCategory.EXTERNAL_ANONYMOUS)
    ]
    assert all(not e.labels.get("is_benign_anomaly") for e in non_priv)

    # strip_labels=True strips benign anomaly ground truth in both OCSF and NDJSON
    ocsf_stripped = export_events(anomalies[:3], fmt="ocsf", strip_labels=True)
    ndjson_stripped = export_events(anomalies[:3], fmt="ndjson", strip_labels=True)
    assert "is_benign_anomaly" not in ocsf_stripped
    assert "is_benign_anomaly" not in ndjson_stripped


def test_privileged_admin_edr_benign_anomaly_is_os_aware():
    spec = parse_architecture_text("components:\n  - id: edr\n    type: edr\n", fmt="topology")
    now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    for os_type, os_ver in (("windows", "Windows 11 23H2"), ("macos", "macOS 14.6"), ("linux", "Ubuntu 24.04 LTS")):
        admin = MockActor(
            actor_id=f"adm_{os_type}",
            category=ActorCategory.PRIVILEGED_ADMIN,
            nature=ActorNature.HUMAN,
            username=f"adm.{os_type}",
            display_name="Admin",
            role="Principal CloudSRE Admin",
            source_ip="10.90.1.5",
            geo_country="KR",
            endpoint=EndpointProfile(
                hostname=f"ADM-{os_type.upper()}-001",
                os_type=os_type,  # type: ignore[arg-type]
                os_version=os_ver,
                edr_vendor="crowdstrike_falcon",
                edr_agent_id=f"aid-adm-{os_type}",
                local_ip="10.90.1.5",
                mac_address="aa:bb:cc:dd:ee:99",
            ),
            behavior=BehaviorProfile(privilege_level="admin", target_components=["edr"]),
            log_sources=[LogSourceType.EDR_PROCESS],
        )
        rng = random.Random(42)
        admin_anomalies = [
            generate_baseline_event(rng, spec, admin, LogSourceType.EDR_PROCESS, now, seq)
            for seq in range(60)
        ]
        flagged = [e for e in admin_anomalies if e.labels.get("is_benign_anomaly")]
        assert len(flagged) >= 1
        for ev in flagged:
            assert ev.labels["anomaly_reason"] == "legitimate_admin_script"
            assert ev.labels["is_malicious"] is False
            if os_type in ("macos", "linux"):
                assert ".exe" not in ev.details["process_name"].lower()
                assert "C:\\" not in ev.details["command_line"]
            else:
                assert ev.details["process_name"] == "powershell.exe"
