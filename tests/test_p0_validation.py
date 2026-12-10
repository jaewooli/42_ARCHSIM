"""P0 validation tests for WBS 2.1: overrides, total_actors conservation, parser edge cases, and API 422 errors."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.exporters.syslog_cef import to_syslog_line
from archsim.models import ActorCategory, AssetType, LogSourceType, ScaleConfig, ScalePreset, SecurityEvent, Severity
from archsim.parsers import parse_architecture_text
from archsim.predictor import predict_actors


def test_non_matched_baseline_override_is_honored():
    # Architecture only has workstation + edr; third_party_partner would not auto-match
    spec = parse_architecture_text("components:\n  - id: ws\n    type: workstation\n  - id: edr\n    type: edr\n", fmt="topology")
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=30,
        threat_ratio=0.0,
        category_overrides={ActorCategory.THIRD_PARTY_PARTNER: 5},
    )
    pred = predict_actors(spec, cfg)
    partner_cohorts = [c for c in pred.cohorts if c.category == ActorCategory.THIRD_PARTY_PARTNER]
    assert len(partner_cohorts) == 1
    assert partner_cohorts[0].count == 5
    assert pred.total_actors == 30


def test_zero_override_excludes_category():
    spec = parse_architecture_text(
        "components:\n  - id: waf\n    type: waf\n  - id: app\n    type: web_app\n",
        fmt="topology",
    )
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=40,
        threat_ratio=0.0,
        category_overrides={ActorCategory.EXTERNAL_ANONYMOUS: 0},
    )
    pred = predict_actors(spec, cfg)
    assert all(c.category != ActorCategory.EXTERNAL_ANONYMOUS for c in pred.cohorts)
    assert pred.total_actors == 40


@pytest.mark.parametrize("total", [10, 40, 120])
@pytest.mark.parametrize("threat_ratio", [0.0, 0.1, 0.15])
def test_total_actors_exact_conservation(total: int, threat_ratio: float):
    spec = parse_architecture_text(
        "components:\n"
        "  - id: waf\n    type: waf\n"
        "  - id: k8s\n    type: kubernetes\n"
        "  - id: db\n    type: database\n"
        "  - id: edr\n    type: edr\n",
        fmt="topology",
    )
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=total,
        threat_ratio=threat_ratio,
        category_overrides={ActorCategory.INTERNAL_EMPLOYEE: 2} if total >= 10 else {},
    )
    pred = predict_actors(spec, cfg)
    assert pred.total_actors == total
    assert sum(c.count for c in pred.cohorts) == total
    assert len(pred.actors) == total


def test_unknown_attack_scenario_raises_and_returns_422():
    spec = parse_architecture_text("WAF and EKS cluster", fmt="natural_language")
    with pytest.raises(ValueError, match="Unknown attack scenario"):
        predict_actors(spec, ScaleConfig(total_actors=20, threat_ratio=0.1, attack_scenarios=["nonexistent_scenario"]))

    client = TestClient(app)
    r_pred = client.post(
        "/api/v1/predict",
        json={
            "content": "WAF and EKS cluster",
            "scale": {"total_actors": 20, "threat_ratio": 0.1, "attack_scenarios": ["nonexistent_scenario"]},
        },
    )
    assert r_pred.status_code == 422

    r_sim = client.post(
        "/api/v1/simulate",
        json={
            "content": "WAF and EKS cluster",
            "scale": {"total_actors": 20, "threat_ratio": 0.1, "attack_scenarios": ["nonexistent_scenario"]},
        },
    )
    assert r_sim.status_code == 422


def test_korean_waf_does_not_false_trigger_firewall():
    waf_only = parse_architecture_text("웹 방화벽과 EKS만 사용", fmt="natural_language")
    types_waf_only = {c.type for c in waf_only.components}
    assert AssetType.WAF in types_waf_only
    assert AssetType.KUBERNETES in types_waf_only
    assert AssetType.FIREWALL not in types_waf_only

    with_fw = parse_architecture_text("네트워크 방화벽과 VPN 사용", fmt="natural_language")
    types_fw = {c.type for c in with_fw.components}
    assert AssetType.FIREWALL in types_fw
    assert AssetType.VPN in types_fw


def test_topology_invalid_edges_and_missing_component_type():
    bad_edges_yaml = (
        "name: EdgeTest\n"
        "components:\n"
        "  - id: web\n    type: web_app\n"
        "  - id: db\n    type: database\n"
        "edges:\n"
        "  - source: web\n    target: db\n"
        "  - source: web\n"
        "  - source: web\n    target: ghost_node\n"
    )
    spec = parse_architecture_text(bad_edges_yaml, fmt="topology")
    assert len(spec.edges) == 1
    assert spec.edges[0].source == "web" and spec.edges[0].target == "db"
    assert len(spec.warnings) == 2

    missing_type_yaml = "components:\n  - id: broken\n    name: NoType\n"
    with pytest.raises(ValueError, match="type"):
        parse_architecture_text(missing_type_yaml, fmt="topology")

    client = TestClient(app)
    for endpoint in ("/api/v1/parse", "/api/v1/predict", "/api/v1/simulate"):
        resp = client.post(endpoint, json={"content": missing_type_yaml, "format": "topology"})
        assert resp.status_code == 422


def test_api_broken_yaml_returns_422_and_raw_architecture_is_enriched():
    client = TestClient(app, raise_server_exceptions=False)
    broken_yaml = "components: [1, 2]\n  bad: indent"
    for endpoint in ("/api/v1/parse", "/api/v1/predict", "/api/v1/simulate"):
        resp = client.post(endpoint, json={"content": broken_yaml, "format": "topology"})
        assert resp.status_code == 422

    # Un-enriched architecture passed directly to /api/v1/predict and /api/v1/simulate must still be enriched
    raw_arch = {
        "name": "RawAPI",
        "components": [{"id": "edge_waf", "name": "WAF", "type": "waf", "zone": "dmz"}],
    }
    r_pred = client.post("/api/v1/predict", json={"architecture": raw_arch, "scale": {"total_actors": 12}})
    assert r_pred.status_code == 200
    all_expected = {ls for c in r_pred.json()["cohorts"] for ls in c["expected_log_sources"]}
    assert "edr_process" not in all_expected

    r_sim = client.post(
        "/api/v1/simulate",
        json={"architecture": raw_arch, "scale": {"total_actors": 12, "threat_ratio": 0.0, "events_per_actor": 2}},
    )
    assert r_sim.status_code == 200
    events = r_sim.json()["events"]
    assert len(events) > 0
    for ev in events:
        if ev["dst_component"] == "edge_waf":
            assert ev["dst_ip"].startswith("10.10.")
            assert ev["details"]["dst_fqdn"] is not None


def test_syslog_rfc5424_header_and_sd_param_escaping():
    ev = SecurityEvent(
        event_id="evt-1",
        timestamp=datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc),
        log_source=LogSourceType.HTTP_ACCESS,
        vendor="custom vendor",
        event_type="http_request",
        severity=Severity.LOW,
        actor_id="act-1",
        actor_category=ActorCategory.EXTERNAL_CUSTOMER,
        username='alice "test"]\\name',
        hostname="web host 01",
        src_ip="198.51.100.5",
        dst_ip="10.10.1.5",
        dst_component="edge waf",
        action="get",
        outcome="success",
    )
    line = to_syslog_line(ev)
    header_part, sd_rest = line.split(" [archsim@32473 ", 1)
    header_tokens = header_part.split(" ")
    # Header must have 7 space-delimited RFC5424 fields: PRI+VER TS HOST APP PROCID MSGID
    assert len(header_tokens) == 6
    assert header_tokens[2] == "web_host_01"
    assert header_tokens[3] == "custom_vendor"
    assert r'user="alice \"test\"\]\\name"' in sd_rest


def test_cli_unknown_scenario_whitespace_input_and_override_sum_exceeded():
    from typer.testing import CliRunner
    from archsim.cli import app as cli_app

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        ["generate", "examples/enterprise_saas.yaml", "--no-llm", "--scenario", "nonexistent_sc"],
    )
    assert res.exit_code == 1
    assert res.exception is None or isinstance(res.exception, SystemExit)
    assert "Input Error" in res.output

    with pytest.raises(ValueError, match="must not be empty"):
        parse_architecture_text("   \n\t  ", fmt="auto")

    spec = parse_architecture_text("WAF and EKS cluster", fmt="natural_language")
    with pytest.raises(ValueError, match="exceeds total_actors"):
        predict_actors(
            spec,
            ScaleConfig(
                preset=ScalePreset.CUSTOM,
                total_actors=10,
                threat_ratio=0.2,
                category_overrides={ActorCategory.EXTERNAL_ATTACKER: 15},
            ),
        )

    client = TestClient(app)
    r_parse = client.post("/api/v1/parse", json={"content": "   ", "use_llm": False})
    assert r_parse.status_code == 422

    r_pred = client.post(
        "/api/v1/predict",
        json={
            "content": "WAF and EKS cluster",
            "scale": {"preset": "custom", "total_actors": 10, "category_overrides": {"external_attacker": 15}},
            "use_llm": False,
        },
    )
    assert r_pred.status_code == 422
