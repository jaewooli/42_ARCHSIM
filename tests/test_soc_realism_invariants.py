"""Cross-architecture SOC realism & domain-consistency invariant tests."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
import re

from archsim.models import (
    ActorCategory,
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
from archsim.simulator.episodes import BASELINE_CATEGORIES, build_fallback_episodes
from archsim.simulator.sessions import _extract_process_name

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_RFC1035_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _hospital_spec() -> ArchitectureSpec:
    return enrich_architecture(
        ArchitectureSpec(
            name="Seoul Hospital Patient Portal",
            description="Healthcare EHR and DICOM medical imaging platform",
            environments=["production"],
            components=[
                InfraComponent(id="edge_waf", name="WAF", type=AssetType.WAF, zone=NetworkZone.DMZ, exposure="public"),
                InfraComponent(id="ehr_web", name="EHR Web", type=AssetType.WEB_APP, zone=NetworkZone.PRIVATE_APP, exposure="public"),
                InfraComponent(id="idp", name="Okta", type=AssetType.IDP_SSO, zone=NetworkZone.CORPORATE, exposure="internal"),
                InfraComponent(id="edr", name="CrowdStrike", type=AssetType.EDR, zone=NetworkZone.CORPORATE, exposure="internal"),
                InfraComponent(id="eks", name="Clinical EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
                InfraComponent(id="patient_db", name="Patient DB", type=AssetType.DATABASE, zone=NetworkZone.DATA, exposure="restricted"),
                InfraComponent(id="dicom_s3", name="DICOM S3", type=AssetType.OBJECT_STORAGE, zone=NetworkZone.DATA, exposure="restricted"),
                InfraComponent(id="vault", name="Vault", type=AssetType.SECRETS_MANAGER, zone=NetworkZone.MANAGEMENT, exposure="restricted"),
            ],
        )
    )


def _bare_compose_spec() -> ArchitectureSpec:
    return parse_architecture_text(
        "services:\n"
        "  proxy:\n"
        "    image: nginx:1.25\n"
        "    ports: ['80:80']\n"
        "    depends_on: [web]\n"
        "  web:\n"
        "    image: node:20\n"
        "    depends_on: [orders_db]\n"
        "  orders_db:\n"
        "    image: postgres:16\n",
        fmt="docker_compose",
    )


def test_extract_process_name_handles_spaces_quotes_and_macos_bundles():
    assert _extract_process_name(r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE Quarterly_Report.xlsx") == "EXCEL.EXE"
    assert _extract_process_name(r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default') == "chrome.exe"
    assert _extract_process_name("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --profile-directory=Default") == "Google Chrome"
    assert _extract_process_name("/Applications/Slack.app/Contents/MacOS/Slack") == "Slack"
    assert _extract_process_name("git fetch origin && pytest tests/ -q") == "git"


def test_cross_architecture_soc_realism_and_zero_phantom_assets():
    specs: list[tuple[str, ArchitectureSpec, str | None]] = [
        ("enterprise_saas", parse_architecture_path(EXAMPLES / "enterprise_saas.yaml"), "corp.example.com"),
        ("aws_infra_tf", parse_architecture_path(EXAMPLES / "aws_infra.tf"), "corp.example.com"),
        ("k8s_fintech", parse_architecture_path(EXAMPLES / "k8s_workloads.yaml"), "finbank.example.com"),
        ("korean_nl", parse_architecture_path(EXAMPLES / "korean_nl.txt"), "corp.example.com"),
        ("hospital_ehr", _hospital_spec(), "medhealth.example.org"),
        ("bare_compose", _bare_compose_spec(), "corp.example.com"),
    ]

    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=100,
        threat_ratio=0.12,
        events_per_actor=8.0,
        start_time=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc),
        seed=42,
    )

    for label, spec, expected_domain in specs:
        res = simulate_telemetry(spec, scale=cfg, use_llm=False)
        comp_ids = {c.id for c in spec.components}
        chains_by_id: dict[str, list] = defaultdict(list)

        for ev in res.events:
            d = ev.details
            proc = d.get("process_name", "")
            parent = d.get("parent_process", "")
            cmd = d.get("command_line", "")

            # 1. Zero mangled executable names from whitespace splits
            assert proc not in ("Program", "Google", "Microsoft"), f"{label}: mangled process {ev.details}"

            # 2. Machine security agents never launch Office apps
            if ev.actor_category == ActorCategory.SECURITY_AGENT and ev.log_source in (
                LogSourceType.EDR_PROCESS,
                LogSourceType.EDR_NETWORK,
                LogSourceType.EDR_FILE,
            ):
                assert proc not in (
                    "chrome.exe",
                    "OUTLOOK.EXE",
                    "EXCEL.EXE",
                    "Teams.exe",
                    "Google Chrome",
                    "Microsoft Outlook",
                ), f"{label}: security_agent ran office proc {proc}"

            # 3. Override coherence & clean anomaly labels
            if ev.log_source == LogSourceType.EDR_PROCESS and d.get("session_type"):
                assert not (parent == "services.exe" and proc != "svchost.exe"), f"{label}: bogus services.exe parent"
                assert not ("Outlook" in parent and "Slack" in proc), f"{label}: bogus Outlook->Slack parent"
                if ev.labels.get("is_benign_anomaly"):
                    assert "Quarterly_Report.xlsx" not in cmd
                    assert "Slack" not in cmd

            # 4. Non-SaaS corporate_domain must replace auto-generated .corp.example.com dst_fqdn
            fqdn = d.get("dst_fqdn", "")
            if expected_domain and expected_domain != "corp.example.com" and fqdn:
                assert fqdn.endswith(f".{expected_domain}"), f"{label}: dst_fqdn domain mismatch {fqdn}"

            # 5. Zero trailing # <domain> shell comments in baseline commands
            assert f"# {expected_domain}" not in cmd, f"{label}: synthetic shell comment in {cmd}"

            # 6. Clean logical DB names (no parser ID prefixes)
            dbn = d.get("database", "")
            if dbn:
                assert not dbn.startswith(("aws_db_instance_", "k8s_statefulset_", "compose_")), f"{label}: raw ID db_name {dbn}"

            # 7. All malicious events target actual components in the topology
            if ev.labels.get("is_malicious"):
                assert ev.dst_component in comp_ids, f"{label}: phantom threat dst_component={ev.dst_component} ({ev.vendor})"
                chains_by_id[ev.correlation_id].append(ev)

            # 8. Universal RFC 1035 DNS label & length check across DNS_QUERY & EDR_DNS
            if ev.log_source in (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS):
                qname = str(d.get("query_name", ""))
                assert 1 <= len(qname) <= 253, f"{label}: invalid DNS FQDN length {qname}"
                assert all(_RFC1035_LABEL_RE.fullmatch(lbl) for lbl in qname.split(".")), f"{label}: non-RFC1035 query {qname}"

            # 9. Universal OS-to-path/binary consistency across ALL EDR events (baseline + malicious)
            if ev.log_source.value.startswith("edr_") and d.get("os_type"):
                ev_os = d["os_type"]
                if ev_os in ("macos", "linux"):
                    assert not proc.lower().endswith(".exe"), f"{label}: .exe on {ev_os}: {proc}"
                    assert "c:\\" not in cmd.lower(), f"{label}: C:\\ cmd on {ev_os}: {cmd}"
                    fpath = str(d.get("file_path", ""))
                    assert "c:\\" not in fpath.lower() and "\\" not in fpath, f"{label}: backslash path on {ev_os}: {fpath}"

            # 10. Impossible Travel alerts must show genuinely distinct countries
            if ev.event_type == "impossible_travel_login":
                assert d.get("geo_country") != d.get("previous_geo_country"), f"{label}: same-country impossible travel {d}"

        # 8. Every attack chain starts at kill_chain_step=1 and stays strictly contiguous
        for corr_id, cevs in chains_by_id.items():
            steps = sorted(e.labels["kill_chain_step"] for e in cevs)
            assert steps == list(range(1, len(steps) + 1)), f"{label} {corr_id}: broken steps {steps}"


def test_healthcare_cloud_audit_and_threats_align_with_telemetry_plan():
    spec = _hospital_spec()
    res = simulate_telemetry(
        spec,
        scale=ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=100,
            threat_ratio=0.15,
            events_per_actor=8.0,
            start_time=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc),
            seed=42,
        ),
        use_llm=False,
    )

    s3_cloud = [
        e for e in res.events
        if e.log_source == LogSourceType.CLOUD_AUDIT and e.dst_component == "dicom_s3"
    ]
    for ev in s3_cloud:
        assert "dicom-s3" in ev.details["resource_arn"]
        assert "corp-app-assets" not in ev.details["resource_arn"]

    malicious = [e for e in res.events if e.labels.get("is_malicious")]
    assert len(malicious) > 0
    for ev in malicious:
        d = ev.details
        assert "corp.example.com" not in str(d)
        assert d.get("database") != "prod_core"
        assert d.get("bucket") != "prod-sensitive-exports"
        assert "stripe" not in str(d.get("secret_ids_accessed", ""))


def test_fallback_episodes_cover_all_baseline_categories_and_keep_anonymous_public():
    episodes = build_fallback_episodes(corporate_domain="finbank.example.com", industry="fintech")
    assert set(episodes.keys()) == {c.value for c in BASELINE_CATEGORIES}

    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=30,
            threat_ratio=0.0,
            category_overrides={ActorCategory.EXTERNAL_ANONYMOUS: 30},
            events_per_actor=5.0,
            start_time=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc),
            seed=99,
        ),
        use_llm=False,
    )
    anon_sessions = [e for e in sim.events if e.correlation_id and e.correlation_id.startswith("sess-")]
    assert len(anon_sessions) > 0
    for ev in anon_sessions:
        assert ev.details.get("http_method") == "GET"
        assert ev.details.get("uri_path") not in ("/api/v1/orders", "/api/v1/profile", "/login")


def test_impossible_travel_dns_tunnel_correlation_endpoint_bg_and_short_window():
    from archsim.simulator.threats import _ANOMALY_GEO_INFO

    spec = parse_architecture_text(
        "name: FinBank Ops\n"
        "components:\n"
        "  - id: idp\n    type: idp_sso\n"
        "  - id: vpn\n    type: vpn\n"
        "  - id: iam\n    type: iam\n"
        "  - id: dns\n    type: dns\n"
        "  - id: edr\n    type: edr\n"
        "  - id: s3\n    type: object_storage\n",
        fmt="topology",
    )
    start = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)

    # 1. Impossible travel uses real distinct corporate usernames & accurate country distances
    sim_it = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=20,
            threat_ratio=0.35,
            attack_scenarios=["impossible_travel_account_takeover"],
            duration_minutes=60,
            events_per_actor=2.0,
            start_time=start,
            seed=42,
        ),
        use_llm=False,
    )
    imp_events = [e for e in sim_it.events if e.event_type == "impossible_travel_login"]
    assert len(imp_events) >= 3
    victims = {e.username for e in imp_events}
    assert "anonymous" not in victims
    assert len(victims) >= 2
    for ev in imp_events:
        geo = ev.details["geo_country"]
        assert ev.details["distance_km"] == _ANOMALY_GEO_INFO[geo][1]
        assert ev.details["implied_speed_kmh"] == int(round(_ANOMALY_GEO_INFO[geo][1] / (120.0 / 3600.0)))

    # 2. DNS tunneling chunk queries match identically between EDR_DNS and DNS_QUERY
    sim_dns = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=10,
            threat_ratio=0.2,
            attack_scenarios=["dns_tunneling_exfiltration"],
            duration_minutes=30,
            events_per_actor=2.0,
            start_time=start,
            seed=7,
        ),
        use_llm=False,
    )
    dns_by_corr: dict[str, list] = defaultdict(list)
    for ev in sim_dns.events:
        if ev.event_type == "dns_tunneling_query":
            dns_by_corr[ev.correlation_id].append(ev)
    assert len(dns_by_corr) >= 1
    for cevs in dns_by_corr.values():
        edr_q = [e for e in cevs if e.log_source == LogSourceType.EDR_DNS]
        srv_q = [e for e in cevs if e.log_source == LogSourceType.DNS_QUERY]
        assert len(edr_q) == 3 and len(srv_q) == 3
        assert [e.details["query_name"] for e in edr_q] == [e.details["query_name"] for e in srv_q]
        assert all(s.timestamp >= e.timestamp for e, s in zip(edr_q, srv_q))

    # 3. Compromised endpoints never emit storage_access as background normal noise & 2m window spreads starts
    sim_ep = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=30,
            threat_ratio=0.4,
            attack_scenarios=["ransomware_encryption_chain"],
            duration_minutes=2,
            events_per_actor=2.0,
            start_time=start,
            seed=19,
        ),
        use_llm=False,
    )
    bg_ep = [
        e for e in sim_ep.events
        if e.actor_category == ActorCategory.COMPROMISED_ENDPOINT and not e.labels.get("is_malicious")
    ]
    assert all(e.log_source != LogSourceType.STORAGE_ACCESS for e in bg_ep)
    step1_offsets = {(e.timestamp - start).total_seconds() for e in sim_ep.events if e.labels.get("kill_chain_step") == 1}
    assert max(step1_offsets) > 5.0
