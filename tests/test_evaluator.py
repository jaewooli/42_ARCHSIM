"""Tests for WBS 4.3: Detection Benchmark Evaluator & Safe Sigma Rule Engine."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.catalog import ATTACK_SCENARIOS
from archsim.cli import app as cli_app
from archsim.evaluator import (
    DetectionAlert,
    SigmaRule,
    evaluate_detections,
    evaluate_sigma_rules,
    load_sigma_rules_path,
    load_sigma_rules_yaml,
    match_sigma_rule,
)
from archsim.exporters import write_events_stream
from archsim.models import (
    ActorCategory,
    LogSourceType,
    ScaleConfig,
    ScalePreset,
    SecurityEvent,
    Severity,
)
from archsim.parsers import parse_architecture_path
from archsim.simulator import stream_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_BASE_TS = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)


def _make_event(
    event_id: str,
    offset_sec: int,
    *,
    is_malicious: bool = False,
    log_source: LogSourceType = LogSourceType.EDR_PROCESS,
    vendor: str = "crowdstrike_falcon",
    action: str = "process_start",
    details: dict | None = None,
    correlation_id: str | None = None,
    scenario_id: str | None = None,
    technique: str | None = None,
    tactic: str | None = None,
    step: int | None = None,
) -> SecurityEvent:
    labels: dict = {"is_malicious": is_malicious}
    if is_malicious:
        if scenario_id:
            labels["scenario_id"] = scenario_id
        if technique:
            labels["mitre_technique"] = technique
        if tactic:
            labels["mitre_tactic"] = tactic
        if step is not None:
            labels["kill_chain_step"] = step
    return SecurityEvent(
        event_id=event_id,
        timestamp=_BASE_TS + timedelta(seconds=offset_sec),
        log_source=log_source,
        vendor=vendor,
        event_type="synthetic_event",
        action=action,
        outcome="success",
        severity=Severity.HIGH if is_malicious else Severity.INFO,
        actor_id="actor_1",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT if is_malicious else ActorCategory.INTERNAL_EMPLOYEE,
        username="alice",
        src_ip="10.10.1.5",
        dst_component="workstation-1",
        details=details or {},
        correlation_id=correlation_id,
        labels=labels,
    )


def test_exact_benchmark_metrics_mttd_kill_chain_and_mitre_coverage():
    # 2 campaigns (4 malicious events) + 4 benign events = 8 total events
    events = [
        # Campaign 1 (3 steps: T+0s, T+30s, T+90s) -> detected at step 2 (T+30s) -> ttd=30.0s, NOT early (limit=max(1, 3//2)=1)
        _make_event("m1", 0, is_malicious=True, correlation_id="camp-1", scenario_id="ransom", technique="T1059.001", tactic="Execution", step=1),
        _make_event("m2", 30, is_malicious=True, correlation_id="camp-1", scenario_id="ransom", technique="T1490", tactic="Impact", step=2),
        _make_event("m3", 90, is_malicious=True, correlation_id="camp-1", scenario_id="ransom", technique="T1486", tactic="Impact", step=3),
        # Campaign 2 (2 steps: T+100s, T+150s) -> detected at step 1 via alert at T+110s -> ttd=10.0s, early=True
        _make_event("m4", 100, is_malicious=True, correlation_id="camp-2", scenario_id="ssrf", technique="T1190", tactic="Initial Access", step=1),
        _make_event("m5", 150, is_malicious=True, correlation_id="camp-2", scenario_id="ssrf", technique="T1552.005", tactic="Credential Access", step=2),
        # 5 Benign events
        _make_event("b1", 5),
        _make_event("b2", 15),
        _make_event("b3", 25),
        _make_event("b4", 35),
        _make_event("b5", 45),
    ]

    alerts = [
        # Two different rules hit m2 + duplicate rule alert on m2 + external earlier timestamp on m4
        DetectionAlert(rule_id="r1", rule_title="Rule 1", event_id="m2", detected_at=_BASE_TS + timedelta(seconds=30)),
        DetectionAlert(rule_id="r2", rule_title="Rule 2", event_id="m2", detected_at=_BASE_TS + timedelta(seconds=35)),
        DetectionAlert(rule_id="r1", rule_title="Rule 1", event_id="m2", detected_at=_BASE_TS + timedelta(seconds=40)),
        DetectionAlert(rule_id="r1", rule_title="Rule 1", event_id="m4", detected_at=_BASE_TS + timedelta(seconds=110)),
        # False positive on b1 + unmatched external alert
        DetectionAlert(rule_id="r2", rule_title="Rule 2", event_id="b1", detected_at=_BASE_TS + timedelta(seconds=5)),
        DetectionAlert(rule_id="r2", rule_title="Rule 2", event_id="nonexistent-ev"),
    ]

    rep = evaluate_detections(events, alerts)

    assert rep.total_events == 10
    assert rep.malicious_events == 5
    assert rep.benign_events == 5
    # Unique malicious detected: {m2, m4} -> TP=2, FN=3; unique benign alerted: {b1} -> FP=1, TN=4
    assert rep.true_positives == 2
    assert rep.false_positives == 1
    assert rep.false_negatives == 3
    assert rep.true_negatives == 4
    assert rep.total_alerts == 5  # unmatched alert excluded from event-stream hits, listed in unmatched_alert_ids
    assert rep.unmatched_alert_ids == ["nonexistent-ev"]
    assert rep.alert_duplication_ratio == round(5 / 3, 4)

    assert rep.precision == round(2 / 3, 4)
    assert rep.recall == round(2 / 5, 4)
    p = 2 / 3
    r = 2 / 5
    assert rep.f1_score == round(2 * p * r / (p + r), 4)
    assert rep.false_positive_rate == round(1 / 5, 4)

    # MTTD: camp-1=30.0s, camp-2=10.0s -> mean=20.0, median=20.0
    assert rep.total_campaigns == 2
    assert rep.detected_campaigns == 2
    assert rep.campaign_detection_rate == 1.0
    assert rep.mttd_seconds == 20.0
    assert rep.median_ttd_seconds == 20.0
    assert rep.kill_chains[0].early_detection is False
    assert rep.kill_chains[1].early_detection is True
    # camp-1: 1/3 steps, camp-2: 1/2 steps -> mean = (0.3333 + 0.5) / 2 = 0.4167
    assert rep.mean_kill_chain_coverage == round((round(1 / 3, 4) + 0.5) / 2, 4)

    assert rep.mitre_techniques_total == 5
    assert rep.mitre_techniques_covered == 2
    assert rep.mitre_technique_coverage_rate == 0.4
    assert rep.mitre_technique_coverage["T1490"].triggered_rules == ["r1", "r2"]
    assert rep.mitre_tactic_coverage["Impact"].detected_events == 1
    assert rep.mitre_tactic_coverage["Impact"].total_events == 2


def test_sigma_operators_condition_ast_and_logsource_matching():
    yaml_rules = """
title: Complex EDR Process & DNS Check
id: complex-sigma-test
level: high
logsource:
  category: process_creation
tags:
  - attack.execution
  - attack.t1059.001
detection:
  sel_cmd:
    CommandLine|contains|all:
      - powershell
      - -enc
    Image|endswith: pwsh*.exe
  sel_alt:
    - process_name|startswith: cscript
    - pid|gte: 5000
      signed|exists: true
  filter_benign:
    username|cased: AdminIgnore
  kw_block:
    - "*bypass*"
  condition: (sel_cmd or 1 of sel_alt) and not filter_benign and (kw_block or all of sel_*)
---
title: Unrecognized Vendor Logsource Should Not Wildcard
id: unknown-product-rule
level: low
logsource:
  product: custom_nonexistent_edr
detection:
  sel:
    action: process_start
  condition: sel
---
title: Numeric Entropy Comparison & AWS Service Match
id: dns-entropy-and-aws
level: medium
logsource:
  product: aws
  service: s3
detection:
  sel_get:
    eventName|re: '^(Get|List)Object$'
    bytes_transferred|gt: 1000000
  condition: sel_get
"""
    rules = load_sigma_rules_yaml(yaml_rules)
    assert len(rules) == 3
    assert rules[0].mitre_techniques == ["T1059.001"]

    ev_hit = _make_event(
        "e1",
        0,
        log_source=LogSourceType.EDR_PROCESS,
        details={
            "process_name": "pwsh7.exe",
            "command_line": "PowerShell.EXE -NoP -enc SQBFAFgA bypass",
            "pid": 200,
        },
    )
    ev_filtered = ev_hit.model_copy(update={"username": "AdminIgnore"})
    ev_wrong_case = ev_hit.model_copy(update={"username": "adminignore"})
    ev_wrong_src = ev_hit.model_copy(update={"log_source": LogSourceType.DNS_QUERY})

    assert match_sigma_rule(rules[0], ev_hit) is True
    assert match_sigma_rule(rules[0], ev_filtered) is False
    assert match_sigma_rule(rules[0], ev_wrong_case) is True  # cased didn't match lowercase adminignore
    assert match_sigma_rule(rules[0], ev_wrong_src) is False
    # Unknown product never wildcard-matches
    assert match_sigma_rule(rules[1], ev_hit) is False

    s3_hit = _make_event(
        "e2",
        10,
        log_source=LogSourceType.STORAGE_ACCESS,
        vendor="aws_s3",
        action="GetObject",
        details={"bytes_transferred": 5_000_000},
    )
    iam_miss = s3_hit.model_copy(update={"log_source": LogSourceType.IAM_AUDIT, "action": "GetObject"})
    assert match_sigma_rule(rules[2], s3_hit) is True
    assert match_sigma_rule(rules[2], iam_miss) is False


def test_sigma_anti_cheating_validation_and_edge_cases():
    # Anti-cheating: attempting to target event.labels MUST be rejected at compile/load time,
    # and keyword searches MUST NOT inspect event.labels!
    cheat_yaml = """
title: Cheat Selector
detection:
  sel:
    labels.is_malicious: true
  condition: sel
"""
    with pytest.raises(ValueError, match="restricted"):
        load_sigma_rules_yaml(cheat_yaml)

    kw_cheat_rule = SigmaRule(
        id="kw-cheat",
        title="Keyword Search Must Ignore Labels",
        detection={"kw": ["T1611", "container_escape_host_takeover"], "condition": "kw"},
    )
    mal_ev = _make_event(
        "m1",
        0,
        is_malicious=True,
        scenario_id="container_escape_host_takeover",
        technique="T1611",
        details={"process_name": "ls"},
    )
    assert match_sigma_rule(kw_cheat_rule, mal_ev) is False

    # Bad YAML, duplicate IDs, unknown modifiers, bad regex, broken condition, empty selections
    for bad_yaml in (
        "",
        "not_a_dict",
        "title: No Detection",
        "title: A\ndetection:\n  sel:\n    a|badmod: 1\n  condition: sel",
        "title: B\ndetection:\n  sel:\n    a|re: '[unclosed'\n  condition: sel",
        "title: C\ndetection:\n  sel:\n    a: 1\n  condition: missing_sel",
        "title: D\ndetection:\n  sel:\n    a: 1\n  condition: (sel",
        "title: E\ndetection:\n  sel:\n    a: 1\n  condition: 1 of nomatch_*",
        "title: F\nid: dup\ndetection:\n  sel:\n    a: 1\n  condition: sel\n---\ntitle: G\nid: dup\ndetection:\n  sel:\n    a: 2\n  condition: sel",
    ):
        with pytest.raises(ValueError):
            load_sigma_rules_yaml(bad_yaml)

    # Empty event stream & benign-only stream edge cases
    rep_empty = evaluate_sigma_rules([], [kw_cheat_rule])
    assert rep_empty.total_events == 0 and rep_empty.mttd_seconds is None and rep_empty.warnings

    benign_only = evaluate_sigma_rules([_make_event("b1", 0)], [kw_cheat_rule])
    assert benign_only.benign_events == 1 and benign_only.malicious_events == 0 and benign_only.warnings

    # External alert with detected_at BEFORE first_malicious_ts clamps ttd to >= 0.0
    early_alert = DetectionAlert(
        rule_id="r-early",
        event_id="m1",
        detected_at=_BASE_TS - timedelta(seconds=10),
    )
    rep_clamp = evaluate_detections([mal_ev], [early_alert])
    assert rep_clamp.mttd_seconds == 0.0


def test_end_to_end_sigma_benchmark_on_enterprise_stream():
    rules = load_sigma_rules_path(EXAMPLES / "sigma_rules.yaml")
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    stream = stream_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.SMALL,
            total_actors=60,
            threat_ratio=0.35,
            attack_scenarios=list(ATTACK_SCENARIOS.keys()),
            events_per_actor=4.0,
            seed=42,
        ),
        use_llm=False,
    )
    report = evaluate_sigma_rules(stream, rules)
    assert report.total_events == stream.summary.total_events
    assert report.malicious_events > 0
    assert report.true_positives > 0
    assert report.precision >= 0.9
    assert report.recall > 0.2
    assert report.f1_score > 0.3
    assert report.mttd_seconds is not None and report.mttd_seconds >= 0.0
    assert report.median_ttd_seconds is not None
    assert report.mitre_techniques_covered >= 8


def test_cli_and_fastapi_benchmark_endpoints(tmp_path: Path):
    runner = CliRunner()
    out_report = tmp_path / "bench_report.json"

    # 1. CLI benchmark live simulation + --out
    res = runner.invoke(
        cli_app,
        [
            "benchmark",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--scale",
            "tiny",
            "--threat-ratio",
            "0.25",
            "--events-per-actor",
            "3",
            "--rules",
            str(EXAMPLES / "sigma_rules.yaml"),
            "--out",
            str(out_report),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Detection Benchmark Summary" in res.output
    assert out_report.exists()
    parsed = json.loads(out_report.read_text(encoding="utf-8"))
    assert parsed["total_events"] > 0 and parsed["rules_evaluated"] == 7

    # 2. CLI benchmark on --events-file + --alerts-file
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    evs = list(stream_telemetry(spec, ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.2, seed=5), use_llm=False))
    events_ndjson = tmp_path / "events.ndjson"
    write_events_stream(evs, events_ndjson, fmt="ndjson", strip_labels=False)
    mal_first = next(e for e in evs if e.labels.get("is_malicious"))
    alerts_json = tmp_path / "alerts.json"
    alerts_json.write_text(
        json.dumps([{"rule_id": "siem-1", "event_id": mal_first.event_id}]),
        encoding="utf-8",
    )
    res_alerts = runner.invoke(
        cli_app,
        [
            "benchmark",
            "--events-file",
            str(events_ndjson),
            "--alerts-file",
            str(alerts_json),
        ],
    )
    assert res_alerts.exit_code == 0, res_alerts.output
    assert "siem-1" in res_alerts.output

    # CLI validation errors return non-zero cleanly
    res_err = runner.invoke(cli_app, ["benchmark", str(EXAMPLES / "enterprise_saas.yaml"), "--no-llm"])
    assert res_err.exit_code == 1

    # 3. FastAPI POST /api/v1/benchmark (Sigma YAML mode & validation errors)
    client = TestClient(app)
    sigma_yaml_text = (EXAMPLES / "sigma_rules.yaml").read_text(encoding="utf-8")
    r_api = client.post(
        "/api/v1/benchmark",
        json={
            "content": "WAF, EKS, S3 bucket, Okta SSO, and CrowdStrike EDR",
            "format": "natural_language",
            "scale": {"total_actors": 35, "threat_ratio": 0.25, "events_per_actor": 3, "seed": 42},
            "sigma_rules_yaml": sigma_yaml_text,
            "use_llm": False,
        },
    )
    assert r_api.status_code == 200, r_api.text
    body = r_api.json()
    assert body["rules_evaluated"] == 7 and body["malicious_events"] > 0

    r_alerts_api = client.post(
        "/api/v1/benchmark",
        json={
            "content": "WAF and EKS",
            "format": "natural_language",
            "scale": {"total_actors": 15, "threat_ratio": 0.2, "seed": 1},
            "alerts": [{"rule_id": "ext-1", "event_id": "unknown-id"}],
            "use_llm": False,
        },
    )
    assert r_alerts_api.status_code == 200
    assert r_alerts_api.json()["unmatched_alert_ids"] == ["unknown-id"]

    # Missing both / providing both -> 400; invalid Sigma YAML -> 422
    assert client.post("/api/v1/benchmark", json={"content": "WAF", "use_llm": False}).status_code == 400
    assert (
        client.post(
            "/api/v1/benchmark",
            json={"content": "WAF", "sigma_rules_yaml": sigma_yaml_text, "alerts": [], "use_llm": False},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/benchmark",
            json={"content": "WAF", "sigma_rules_yaml": "title: Broken\ndetection:\n  sel:\n    a|badmod: 1\n  condition: sel", "use_llm": False},
        ).status_code
        == 422
    )
