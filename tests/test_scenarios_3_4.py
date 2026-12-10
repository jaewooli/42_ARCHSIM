"""Tests for WBS 3.4-1: 6 expanded MITRE ATT&CK scenarios, multi-scenario distribution, and blind probing."""

from __future__ import annotations

import random
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.catalog import ATTACK_SCENARIOS
from archsim.exporters.ocsf import to_ocsf_record
from archsim.exporters.syslog_cef import to_cef_line, to_syslog_line
from archsim.models import (
    ActorCategory,
    ActorNature,
    ArchitectureSpec,
    AssetType,
    BehaviorProfile,
    EndpointProfile,
    InfraComponent,
    LogSourceType,
    MockActor,
    NetworkZone,
    ScaleConfig,
    ScalePreset,
)
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.simulator import simulate_telemetry
from archsim.simulator.threats import generate_threat_chain

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_RFC1035_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FIXED_TIME = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def _full_cloud_spec() -> ArchitectureSpec:
    return enrich_architecture(
        ArchitectureSpec(
            name="FinBank Core Banking Cloud",
            description="Fintech banking ledger with CI/CD, DNS, VPN, API Gateway, EKS, and S3",
            environments=["production"],
            components=[
                InfraComponent(id="edge_waf", name="WAF", type=AssetType.WAF, zone=NetworkZone.DMZ, exposure="public"),
                InfraComponent(id="api_gw", name="API Gateway", type=AssetType.API_GATEWAY, zone=NetworkZone.DMZ, exposure="public"),
                InfraComponent(id="corp_vpn", name="VPN", type=AssetType.VPN, zone=NetworkZone.DMZ, exposure="public"),
                InfraComponent(id="corp_dns", name="Route53", type=AssetType.DNS, zone=NetworkZone.CORPORATE, exposure="internal"),
                InfraComponent(id="okta_sso", name="Okta", type=AssetType.IDP_SSO, zone=NetworkZone.CLOUD_CONTROL_PLANE, exposure="public"),
                InfraComponent(id="cloud_iam", name="AWS IAM", type=AssetType.IAM, zone=NetworkZone.CLOUD_CONTROL_PLANE, exposure="restricted"),
                InfraComponent(id="corp_edr", name="CrowdStrike", type=AssetType.EDR, zone=NetworkZone.CORPORATE, exposure="internal"),
                InfraComponent(id="eks_core", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
                InfraComponent(id="cicd_gha", name="GitHub Actions", type=AssetType.CICD, zone=NetworkZone.MANAGEMENT, exposure="restricted"),
                InfraComponent(id="ecr_reg", name="ECR", type=AssetType.CONTAINER_REGISTRY, zone=NetworkZone.MANAGEMENT, exposure="internal"),
                InfraComponent(id="vault_sec", name="Vault", type=AssetType.SECRETS_MANAGER, zone=NetworkZone.MANAGEMENT, exposure="restricted"),
                InfraComponent(id="ledger_db", name="Ledger DB", type=AssetType.DATABASE, zone=NetworkZone.DATA, exposure="restricted"),
                InfraComponent(id="archive_s3", name="Settlement S3", type=AssetType.OBJECT_STORAGE, zone=NetworkZone.DATA, exposure="restricted"),
            ],
        )
    )


def _assert_valid_exports_and_steps(events: list, comp_ids: set[str]) -> None:
    assert len(events) >= 1
    steps = [e.labels["kill_chain_step"] for e in events]
    assert steps == list(range(1, len(events) + 1))
    for ev in events:
        assert ev.dst_component in comp_ids
        ocsf = to_ocsf_record(ev)
        assert ocsf["type_uid"] == ocsf["class_uid"] * 100 + ocsf["activity_id"]
        assert to_syslog_line(ev).startswith("<")
        assert to_cef_line(ev).startswith("CEF:0|ArchSim|")


def test_six_new_mitre_scenarios_end_to_end_and_ocsf_validity():
    spec = _full_cloud_spec()
    comp_ids = {c.id for c in spec.components}
    new_scenarios = (
        "ransomware_encryption_chain",
        "cicd_supply_chain_compromise",
        "cloud_imds_ssrf",
        "dns_tunneling_exfiltration",
        "impossible_travel_account_takeover",
        "container_escape_host_takeover",
    )

    for sc_id in new_scenarios:
        sim = simulate_telemetry(
            spec,
            ScaleConfig(
                preset=ScalePreset.CUSTOM,
                total_actors=20,
                threat_ratio=0.25,
                attack_scenarios=[sc_id],
                events_per_actor=3.0,
                start_time=_FIXED_TIME,
                seed=77,
            ),
            use_llm=False,
        )
        malicious = [e for e in sim.events if e.labels.get("is_malicious") and e.labels.get("scenario_id") == sc_id]
        assert len(malicious) >= 2, f"{sc_id} emitted too few events"

        by_corr: dict[str, list] = defaultdict(list)
        for ev in malicious:
            by_corr[ev.correlation_id].append(ev)
        for cevs in by_corr.values():
            cevs.sort(key=lambda x: x.labels["kill_chain_step"])
            _assert_valid_exports_and_steps(cevs, comp_ids)

        if sc_id == "ransomware_encryption_chain":
            techs = {e.labels["mitre_technique"] for e in malicious}
            assert {"T1490", "T1486", "T1071.001"}.issubset(techs)
            assert any(".locked" in str(e.details.get("file_path", "")) for e in malicious)

        elif sc_id == "cicd_supply_chain_compromise":
            techs = {e.labels["mitre_technique"] for e in malicious}
            assert {"T1195.002", "T1610"}.issubset(techs)
            put_img = next(e for e in malicious if e.action == "ecr:PutImage")
            assert to_ocsf_record(put_img)["activity_name"] == "Create"
            assert any("finbank/" in str(e.details.get("repository", "")) for e in malicious)

        elif sc_id == "cloud_imds_ssrf":
            assert any("169.254.169.254" in str(e.details.get("uri_path", "")) for e in malicious)
            sts_ev = next(e for e in malicious if e.action == "sts:GetCallerIdentity")
            assert to_ocsf_record(sts_ev)["activity_name"] == "Read"

        elif sc_id == "dns_tunneling_exfiltration":
            dns_evs = [e for e in malicious if e.log_source in (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS)]
            assert len(dns_evs) >= 3
            for dev in dns_evs:
                qname = dev.details["query_name"]
                assert len(qname) <= 253
                assert all(_RFC1035_LABEL_RE.fullmatch(lbl) for lbl in qname.split("."))

        elif sc_id == "impossible_travel_account_takeover":
            imp = next(e for e in malicious if e.event_type == "impossible_travel_login")
            assert imp.details["geo_country"] != imp.details["previous_geo_country"]
            assert imp.details["implied_speed_kmh"] >= 95000
            mfa = next(e for e in malicious if e.action == "iam:CreateVirtualMFADevice")
            assert to_ocsf_record(mfa)["activity_name"] == "Create"

        elif sc_id == "container_escape_host_takeover":
            edr_evs = [e for e in malicious if e.log_source.value.startswith("edr_")]
            assert len(edr_evs) == 2 * len(by_corr)
            for ev in edr_evs:
                assert ev.details["os_type"] == "linux"
                assert ".exe" not in str(ev.details.get("process_name", "")).lower()
            assert any(e.details.get("file_path") == "/host/etc/shadow" for e in edr_evs)


def test_ransomware_and_dns_tunneling_branch_across_all_three_oses():
    spec = _full_cloud_spec()
    for os_type, os_ver in (("windows", "Windows 11 23H2"), ("macos", "macOS 14.6"), ("linux", "Ubuntu 24.04 LTS")):
        for sc_id in ("ransomware_encryption_chain", "dns_tunneling_exfiltration"):
            actor = MockActor(
                actor_id=f"test_{sc_id}_{os_type}",
                category=ActorCategory.COMPROMISED_ENDPOINT,
                nature=ActorNature.THREAT,
                username=f"u.{os_type}",
                display_name="Endpoint User",
                role="Employee",
                source_ip="10.20.1.44",
                geo_country="KR",
                endpoint=EndpointProfile(
                    hostname=f"HOST-{os_type.upper()}",
                    os_type=os_type,  # type: ignore[arg-type]
                    os_version=os_ver,
                    edr_vendor="crowdstrike_falcon",
                    edr_agent_id=f"aid-{os_type}",
                    local_ip="10.20.1.44",
                    mac_address="aa:bb:cc:dd:ee:44",
                ),
                behavior=BehaviorProfile(target_components=["corp_edr"]),
                log_sources=[LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE, LogSourceType.EDR_DNS, LogSourceType.EDR_NETWORK],
                is_threat=True,
                assigned_scenario=sc_id,
            )
            chain = generate_threat_chain(random.Random(101), spec, actor, _FIXED_TIME)
            assert len(chain) >= 3
            for ev in chain:
                if ev.log_source.value.startswith("edr_"):
                    assert ev.details["os_type"] == os_type
                    cmd = str(ev.details.get("command_line", "")).lower()
                    path = str(ev.details.get("file_path", ""))
                    if os_type in ("macos", "linux"):
                        assert ".exe" not in str(ev.details.get("process_name", "")).lower()
                        assert "c:\\" not in cmd and "\\" not in path
                    else:
                        if path:
                            assert path.startswith("C:\\")


def test_multi_scenario_distribution_and_catalog_api():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=120,
            threat_ratio=0.15,
            events_per_actor=4.0,
            start_time=_FIXED_TIME,
            seed=42,
        ),
        use_llm=False,
    )
    by_cat: dict[ActorCategory, set[str]] = defaultdict(set)
    for actor in sim.prediction.actors:
        if actor.is_threat and actor.assigned_scenario:
            by_cat[actor.category].add(actor.assigned_scenario)

    assert len(by_cat[ActorCategory.EXTERNAL_ATTACKER]) >= 2
    assert len(by_cat[ActorCategory.COMPROMISED_ENDPOINT]) >= 2
    assert len(by_cat[ActorCategory.COMPROMISED_SERVICE]) >= 2

    client = TestClient(app)
    resp = client.get("/api/v1/catalog")
    assert resp.status_code == 200
    api_scenarios = set(resp.json()["attack_scenarios"])
    assert set(ATTACK_SCENARIOS.keys()).issubset(api_scenarios)
    assert len(api_scenarios) >= 10


def test_zero_exception_blind_probing_across_all_scenarios_on_minimal_topologies():
    waf_web = parse_architecture_text(
        "components:\n  - id: edge_waf\n    type: waf\n  - id: app_web\n    type: web_app\n",
        fmt="topology",
    )
    bare_compose = parse_architecture_text(
        "services:\n  proxy:\n    image: nginx:1.25\n    ports: ['80:80']\n    depends_on: [web]\n"
        "  web:\n    image: node:20\n    depends_on: [orders_db]\n"
        "  orders_db:\n    image: postgres:16\n",
        fmt="docker_compose",
    )
    db_only = parse_architecture_text(
        "components:\n  - id: isolated_db\n    type: database\n",
        fmt="topology",
    )

    for label, spec in (("waf_web", waf_web), ("bare_compose", bare_compose), ("db_only", db_only)):
        comp_ids = {c.id for c in spec.components}
        for sc_id in ATTACK_SCENARIOS:
            sim = simulate_telemetry(
                spec,
                ScaleConfig(
                    preset=ScalePreset.CUSTOM,
                    total_actors=10,
                    threat_ratio=0.3,
                    attack_scenarios=[sc_id],
                    events_per_actor=2.0,
                    start_time=_FIXED_TIME,
                    seed=19,
                ),
                use_llm=False,
            )
            malicious = [e for e in sim.events if e.labels.get("is_malicious")]
            assert len(malicious) >= 1, f"{label}/{sc_id}: no events emitted"
            for ev in malicious:
                assert ev.dst_component in comp_ids, f"{label}/{sc_id}: phantom component {ev.dst_component}"

            if label == "db_only" and sc_id in (
                "web_exploit_and_bruteforce",
                "phishing_edr_c2",
                "ransomware_encryption_chain",
                "cicd_supply_chain_compromise",
                "cloud_imds_ssrf",
                "dns_tunneling_exfiltration",
                "impossible_travel_account_takeover",
                "container_escape_host_takeover",
            ):
                assert any(e.labels.get("is_blind_probe") for e in malicious)
                assert all(e.outcome == "failure" for e in malicious)
