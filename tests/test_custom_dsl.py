"""Tests for WBS 3.4-2: YAML & LLM Custom Attack Scenario DSL, guardrails, CLI, and FastAPI."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.catalog import ATTACK_SCENARIOS
from archsim.cli import app as cli_app
from archsim.exporters.ocsf import to_ocsf_record
from archsim.exporters.syslog_cef import to_syslog_line
from archsim.llm import LLMError
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    LogSourceType,
    NetworkZone,
    ScaleConfig,
    ScalePreset,
)
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.simulator import simulate_telemetry
from archsim.simulator.dsl import (
    build_fallback_custom_scenario,
    generate_custom_scenario_from_prompt,
    load_custom_scenarios_path,
    load_custom_scenarios_yaml,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_FIXED_TIME = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


class _MockScenarioLLM:
    def __init__(self, payload: dict[str, Any] | None = None, fail: Exception | None = None) -> None:
        self.payload = payload or {}
        self.fail = fail
        self.calls = 0

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return self.payload


def _cloud_spec():
    return enrich_architecture(
        ArchitectureSpec(
            name="FinBank Cloud Ledger",
            description="Fintech banking platform",
            environments=["production"],
            components=[
                InfraComponent(id="cloud_iam", name="AWS IAM", type=AssetType.IAM, zone=NetworkZone.CLOUD_CONTROL_PLANE, exposure="restricted"),
                InfraComponent(id="vault_kms", name="KMS Secrets", type=AssetType.SECRETS_MANAGER, zone=NetworkZone.MANAGEMENT, exposure="restricted"),
                InfraComponent(id="settlement_s3", name="Settlement S3", type=AssetType.OBJECT_STORAGE, zone=NetworkZone.DATA, exposure="restricted"),
                InfraComponent(id="ledger_db", name="Ledger DB", type=AssetType.DATABASE, zone=NetworkZone.DATA, exposure="restricted"),
                InfraComponent(id="eks_core", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            ],
        )
    )


def test_load_example_yaml_custom_scenario_and_simulate_with_placeholders():
    initial_builtin_count = len(ATTACK_SCENARIOS)
    custom_map = load_custom_scenarios_path(EXAMPLES / "custom_scenario.yaml")
    assert "kms_key_disable_and_s3_exfil" in custom_map

    spec = _cloud_spec()
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=20,
            threat_ratio=0.2,
            attack_scenarios=["kms_key_disable_and_s3_exfil"],
            events_per_actor=3.0,
            start_time=_FIXED_TIME,
            seed=42,
        ),
        use_llm=False,
        custom_scenarios=custom_map,
    )
    # Global built-in catalog must stay unmutated
    assert len(ATTACK_SCENARIOS) == initial_builtin_count

    custom_events = [
        e for e in sim.events
        if e.labels.get("is_custom_scenario") and e.labels.get("scenario_id") == "kms_key_disable_and_s3_exfil"
    ]
    assert len(custom_events) >= 3
    comp_ids = {c.id for c in spec.components}
    for ev in custom_events:
        assert ev.dst_component in comp_ids
        raw_details = json.dumps(ev.details)
        for token in ("{domain}", "{user}", "{db_name}", "{bucket}", "{namespace}", "{service}"):
            assert token not in raw_details
        ocsf = to_ocsf_record(ev)
        assert ocsf["type_uid"] == ocsf["class_uid"] * 100 + ocsf["activity_id"]
        assert to_syslog_line(ev).startswith("<")

    s3_ev = next(e for e in custom_events if e.log_source == LogSourceType.STORAGE_ACCESS)
    assert s3_ev.details["bucket"] == "settlement-s3"


def test_single_scenario_yaml_and_adversarial_guardrail_rejections():
    single_yaml = """
id: db_privilege_dump
name: Custom DB Role Abuse
actor_category: insider_threat
steps:
  - log_source: db_audit
    mitre_tactic: Collection
    mitre_technique: T1530
    event_type: custom_db_extract
    action: select
    delay_seconds: 15
    details:
      database: "{db_name}"
      sql_statement: "SELECT * FROM sensitive_rows LIMIT 1000;"
"""
    loaded = load_custom_scenarios_yaml(single_yaml)
    assert list(loaded.keys()) == ["db_privilege_dump"]

    # Adversarial cases must all raise ValueError cleanly
    bad_cases = [
        # Invalid MITRE ID
        "id: bad_mitre\nname: Bad\nactor_category: insider_threat\nsteps:\n  - log_source: db_audit\n    mitre_tactic: Collection\n    mitre_technique: INVALID_99\n    event_type: bad_ev\n    action: select\n",
        # Non-threat actor category
        "id: bad_cat\nname: Bad\nactor_category: internal_employee\nsteps:\n  - log_source: db_audit\n    mitre_tactic: Collection\n    mitre_technique: T1530\n    event_type: bad_ev\n    action: select\n",
        # Windows .exe inside os_filter=linux step
        "id: bad_os\nname: Bad\nactor_category: compromised_endpoint\nsteps:\n  - log_source: edr_process\n    mitre_tactic: Execution\n    mitre_technique: T1059.004\n    event_type: bad_proc\n    action: process_start\n    os_filter: linux\n    details:\n      command_line: 'C:\\Windows\\evil.exe --run'\n",
        # Windows .exe inside os_filter=any (default) must also be rejected
        "id: bad_os_any\nname: Bad\nactor_category: compromised_endpoint\nsteps:\n  - log_source: edr_process\n    mitre_tactic: Execution\n    mitre_technique: T1059.001\n    event_type: bad_proc\n    action: process_start\n    details:\n      command_line: 'powershell.exe -c whoami'\n",
        # Invalid RFC 1035 DNS query
        "id: bad_dns\nname: Bad\nactor_category: compromised_endpoint\nsteps:\n  - log_source: dns_query\n    mitre_tactic: Command and Control\n    mitre_technique: T1071.004\n    event_type: bad_dns\n    action: resolve\n    details:\n      query_name: 'not a valid dns!'\n",
        # Empty steps
        "id: empty_steps\nname: Bad\nactor_category: external_attacker\nsteps: []\n",
        # Malformed YAML
        "id: [unclosed",
    ]
    for bad in bad_cases:
        with pytest.raises(ValueError):
            load_custom_scenarios_yaml(bad)


def test_llm_custom_scenario_compilation_guardrails_and_strict_fallback():
    spec = _cloud_spec()
    mock_payload = {
        "id": "llm_k8s_s3_pivot",
        "name": "LLM Compiled K8s to S3 Pivot",
        "actor_category": "compromised_service",
        "steps": [
            # Valid step
            {
                "log_source": "k8s_audit",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1552.007",
                "event_type": "custom_secret_list",
                "action": "list:secrets",
                "details": {"namespace": "{namespace}", "verb": "list"},
            },
            # Adversarial/invalid step (bad MITRE technique) should be stripped cleanly
            {
                "log_source": "cloud_audit",
                "mitre_tactic": "Impact",
                "mitre_technique": "NOT_MITRE",
                "event_type": "bad_step",
                "action": "noop",
            },
            # Valid step
            {
                "log_source": "storage_access",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1530",
                "event_type": "s3_pivot_read",
                "action": "GetObject",
                "details": {"bucket": "{bucket}"},
            },
        ],
    }
    client = _MockScenarioLLM(payload=mock_payload)
    compiled = generate_custom_scenario_from_prompt(
        "Hijacked pod reads K8s secrets and dumps S3",
        spec,
        llm_client=client,
        use_llm=True,
    )
    assert client.calls == 1
    assert compiled.id == "llm_k8s_s3_pivot"
    assert len(compiled.steps) == 2

    # strict_llm=True raises LLMError when LLM disabled/failing
    with pytest.raises(LLMError):
        generate_custom_scenario_from_prompt("Test prompt", spec, use_llm=True, allow_fallback=False)
    failing = _MockScenarioLLM(fail=LLMError("upstream 503"))
    with pytest.raises(LLMError):
        generate_custom_scenario_from_prompt("Test prompt", spec, llm_client=failing, use_llm=True, allow_fallback=False)

    # Korean offline prompt builds grounded scenario using detected assets
    ko_fallback = build_fallback_custom_scenario("내부자가 KMS 키 비활성화 후 S3 버킷 유출", spec)
    assert len(ko_fallback.steps) >= 2
    assert all(st.log_source in set(spec.detected_log_sources) for st in ko_fallback.steps)


def test_custom_scenario_never_emits_phantom_components_on_mismatched_topology():
    custom_map = load_custom_scenarios_path(EXAMPLES / "custom_scenario.yaml")
    db_only = parse_architecture_text("components:\n  - id: solo_db\n    type: database\n", fmt="topology")

    sim = simulate_telemetry(
        db_only,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=10,
            threat_ratio=0.3,
            attack_scenarios=["kms_key_disable_and_s3_exfil"],
            events_per_actor=2.0,
            start_time=_FIXED_TIME,
            seed=7,
        ),
        use_llm=False,
        custom_scenarios=custom_map,
    )
    malicious = [e for e in sim.events if e.labels.get("is_malicious")]
    assert len(malicious) >= 1
    assert all(e.dst_component == "solo_db" for e in malicious)
    assert all(e.labels.get("is_blind_probe") for e in malicious)


def test_cli_and_fastapi_custom_scenario_endpoints(tmp_path: Path):
    # CLI generate with --custom-scenario
    runner = CliRunner()
    out_dir = tmp_path / "cli_out"
    res = runner.invoke(
        cli_app,
        [
            "generate",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--scale",
            "tiny",
            "--threat-ratio",
            "0.2",
            "--custom-scenario",
            str(EXAMPLES / "custom_scenario.yaml"),
            "--scenario",
            "kms_key_disable_and_s3_exfil",
            "--format",
            "ndjson",
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    ndjson_lines = (out_dir / "events.ndjson").read_text(encoding="utf-8").splitlines()
    assert any("kms_key_disable_and_s3_exfil" in line for line in ndjson_lines)

    # FastAPI endpoints: /api/v1/scenarios/compile, /api/v1/predict, /api/v1/simulate
    client = TestClient(app)
    yaml_text = (EXAMPLES / "custom_scenario.yaml").read_text(encoding="utf-8")

    r_comp = client.post(
        "/api/v1/scenarios/compile",
        json={"yaml_content": yaml_text, "use_llm": False},
    )
    assert r_comp.status_code == 200
    assert r_comp.json()["count"] == 1
    assert r_comp.json()["scenarios"][0]["id"] == "kms_key_disable_and_s3_exfil"

    # Bad YAML -> 422
    r_bad = client.post(
        "/api/v1/scenarios/compile",
        json={"yaml_content": "id: x\nsteps: []\n"},
    )
    assert r_bad.status_code == 422

    # strict_llm=True with prompt while LLM disabled -> 502
    r_strict = client.post(
        "/api/v1/scenarios/compile",
        json={"prompt": "KMS attack", "strict_llm": True},
    )
    assert r_strict.status_code == 502

    # /api/v1/simulate with prompt + offline fallback (use_llm=False)
    arch_yaml = "name: FinBank Ops\ncomponents:\n  - id: db\n    type: database\n  - id: s3\n    type: object_storage\n"
    r_sim = client.post(
        "/api/v1/simulate",
        json={
            "content": arch_yaml,
            "format": "topology",
            "custom_scenario_prompt": "Database and S3 exfiltration attack",
            "scale": {"total_actors": 15, "threat_ratio": 0.2, "events_per_actor": 2.0, "seed": 5},
            "use_llm": False,
        },
    )
    assert r_sim.status_code == 200
    assert r_sim.json()["summary"]["malicious_events"] >= 1


def test_single_os_custom_edr_scenario_provisions_matching_endpoints():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    win_yaml = """
id: win_only_custom
name: Windows Only Custom
actor_category: compromised_endpoint
steps:
  - log_source: edr_process
    mitre_tactic: Execution
    mitre_technique: T1059.001
    event_type: win_ps
    action: process_start
    os_filter: windows
    details:
      process_name: powershell.exe
      command_line: "powershell.exe -c whoami"
"""
    custom_map = load_custom_scenarios_yaml(win_yaml)
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=25,
            threat_ratio=0.2,
            attack_scenarios=["win_only_custom"],
            start_time=_FIXED_TIME,
            seed=42,
        ),
        use_llm=False,
        custom_scenarios=custom_map,
    )
    mal = [e for e in sim.events if e.labels.get("is_custom_scenario") and e.event_type == "win_ps"]
    assert len(mal) == 5
    assert all(e.details["os_type"] == "windows" for e in mal)
    assert not any(e.labels.get("is_blind_probe") for e in sim.events if e.labels.get("is_malicious"))
