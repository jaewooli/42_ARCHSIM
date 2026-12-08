"""Comprehensive tests for archsim parsers, predictor, simulator, exporters, and FastAPI."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.exporters import export_events
from archsim.models import ActorCategory, AssetType, LogSourceType, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.predictor import predict_actors
from archsim.simulator import simulate_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_parse_yaml_topology_and_edr_inference():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    types = {c.type for c in spec.components}
    assert AssetType.WAF in types
    assert AssetType.KUBERNETES in types
    assert AssetType.EDR in types
    # Workstation fleet should be inferred from EDR presence
    assert AssetType.WORKSTATION in types
    assert LogSourceType.EDR_PROCESS in spec.detected_log_sources
    assert LogSourceType.K8S_AUDIT in spec.detected_log_sources


def test_parse_terraform_file():
    spec = parse_architecture_path(EXAMPLES / "aws_infra.tf")
    assert spec.source_format == "terraform"
    types = {c.type for c in spec.components}
    assert {AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.KUBERNETES, AssetType.DATABASE, AssetType.BASTION, AssetType.EDR}.issubset(types)
    assert len(spec.edges) >= 1


def test_parse_kubernetes_manifests():
    spec = parse_architecture_path(EXAMPLES / "k8s_workloads.yaml")
    assert spec.source_format == "kubernetes"
    types = {c.type for c in spec.components}
    assert AssetType.KUBERNETES in types
    assert AssetType.LOAD_BALANCER in types
    assert AssetType.DATABASE in types
    assert AssetType.EDR in types
    assert AssetType.SECRETS_MANAGER in types


def test_parse_korean_natural_language():
    spec = parse_architecture_path(EXAMPLES / "korean_nl.txt")
    assert spec.source_format == "natural_language"
    types = {c.type for c in spec.components}
    assert {AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.KUBERNETES, AssetType.DATABASE, AssetType.EDR, AssetType.IDP_SSO, AssetType.VPN, AssetType.BASTION, AssetType.CICD}.issubset(types)


def test_actor_prediction_scaling_and_overrides():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=120,
        threat_ratio=0.1,
        category_overrides={ActorCategory.INTERNAL_EMPLOYEE: 40},
        seed=123,
    )
    pred1 = predict_actors(spec, cfg)
    pred2 = predict_actors(spec, cfg)

    # Deterministic output with identical seed
    assert [a.actor_id for a in pred1.actors] == [a.actor_id for a in pred2.actors]
    assert pred1.threat_actors >= 4
    emp_actors = [a for a in pred1.actors if a.category == ActorCategory.INTERNAL_EMPLOYEE]
    assert len(emp_actors) == 40
    # Every corporate employee should have an EDR endpoint profile
    assert all(a.endpoint is not None and a.endpoint.edr_vendor == "crowdstrike_falcon" for a in emp_actors)


def test_actor_prediction_zero_threat_ratio():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    pred = predict_actors(spec, ScaleConfig(total_actors=50, threat_ratio=0.0))
    assert pred.threat_actors == 0
    assert pred.baseline_actors == pred.total_actors


def test_telemetry_simulation_and_all_exporters():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    sim = simulate_telemetry(spec, ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.15, duration_minutes=30, events_per_actor=4.0, seed=7))

    assert sim.summary.total_events == len(sim.events)
    assert sim.summary.malicious_events > 0
    assert sim.summary.benign_events > 0
    # Events must be sorted chronologically
    timestamps = [e.timestamp for e in sim.events]
    assert timestamps == sorted(timestamps)

    # Correlated MITRE attack chains exist
    malicious_events = [e for e in sim.events if e.labels.get("is_malicious")]
    assert any(e.log_source == LogSourceType.EDR_PROCESS and e.labels.get("mitre_technique") == "T1059.001" for e in malicious_events)
    assert all(e.correlation_id is not None for e in malicious_events)

    # Export OCSF and verify schema
    ocsf_text = export_events(sim.events[:10], fmt="ocsf", strip_labels=False)
    first_ocsf = json.loads(ocsf_text.splitlines()[0])
    assert "class_uid" in first_ocsf and "metadata" in first_ocsf and "actor" in first_ocsf

    # Export with strip_labels removes ground-truth enrichment
    ocsf_stripped = export_events(malicious_events[:3], fmt="ocsf", strip_labels=True)
    assert "archsim_ground_truth" not in ocsf_stripped

    # Export Syslog & CEF
    syslog_text = export_events(sim.events[:5], fmt="syslog")
    assert all(line.startswith("<") and "[archsim@32473 " in line for line in syslog_text.splitlines())

    cef_text = export_events(sim.events[:5], fmt="cef")
    assert all(line.startswith("CEF:0|ArchSim|") for line in cef_text.splitlines())


def test_fastapi_endpoints():
    client = TestClient(app)

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_cat = client.get("/api/v1/catalog")
    assert r_cat.status_code == 200
    assert "phishing_edr_c2" in r_cat.json()["attack_scenarios"]

    nl_text = (EXAMPLES / "korean_nl.txt").read_text(encoding="utf-8")
    r_parse = client.post("/api/v1/parse", json={"content": nl_text, "format": "auto"})
    assert r_parse.status_code == 200
    assert len(r_parse.json()["components"]) >= 8

    r_predict = client.post(
        "/api/v1/predict",
        json={"content": nl_text, "scale": {"total_actors": 40, "threat_ratio": 0.1}},
    )
    assert r_predict.status_code == 200
    assert r_predict.json()["total_actors"] >= 40

    r_sim = client.post(
        "/api/v1/simulate",
        json={
            "content": nl_text,
            "scale": {"total_actors": 30, "threat_ratio": 0.15, "events_per_actor": 3},
            "export_format": "ocsf",
        },
    )
    assert r_sim.status_code == 200
    body = r_sim.json()
    assert body["summary"]["malicious_events"] > 0
    assert len(body["events"]) > 0
    assert "class_uid" in body["events"][0]
