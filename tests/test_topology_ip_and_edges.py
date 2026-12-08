"""Tests for WBS 2.2: deterministic component IP/FQDN assignment and edge/env/tag simulation."""

from __future__ import annotations

from pathlib import Path

from archsim.exporters.ocsf import to_ocsf_record
from archsim.models import LogSourceType, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.parsers.base import ZONE_SUBNET_PREFIX
from archsim.simulator import simulate_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_all_example_architectures_have_unique_deterministic_ip_and_fqdn():
    for filename in ("enterprise_saas.yaml", "aws_infra.tf", "k8s_workloads.yaml", "korean_nl.txt"):
        spec1 = parse_architecture_path(EXAMPLES / filename)
        spec2 = parse_architecture_path(EXAMPLES / filename)

        ips1 = [c.ip_address for c in spec1.components]
        ips2 = [c.ip_address for c in spec2.components]
        fqdns1 = [c.fqdn for c in spec1.components]

        assert all(ip is not None for ip in ips1)
        assert all(fqdn is not None for fqdn in fqdns1)
        assert len(set(ips1)) == len(ips1)
        assert ips1 == ips2

        for comp in spec1.components:
            expected_prefix = ZONE_SUBNET_PREFIX[comp.zone]
            assert comp.ip_address.startswith(f"{expected_prefix}.")


def test_explicit_ip_and_fqdn_preserved():
    yaml_text = (
        "name: ExplicitNet\n"
        "environments:\n  - staging\n"
        "components:\n"
        "  - id: custom_waf\n"
        "    type: waf\n"
        "    ip_address: 10.10.99.99\n"
        "    fqdn: waf.staging.custom.local\n"
        "    tags:\n      env: staging\n      tier: edge\n"
    )
    spec = parse_architecture_text(yaml_text, fmt="topology")
    comp = spec.components[0]
    assert comp.ip_address == "10.10.99.99"
    assert comp.fqdn == "waf.staging.custom.local"
    assert spec.environments == ["staging"]


def test_simulation_fixed_component_ip_edges_envs_and_tags():
    yaml_text = (
        "name: MultiHopNet\n"
        "environments:\n  - prod-ap\n"
        "components:\n"
        "  - id: edge_waf\n"
        "    type: waf\n"
        "    tags:\n      env: prod-ap\n      owner: secops\n"
        "  - id: app_k8s\n"
        "    type: kubernetes\n"
        "    tags:\n      tier: compute\n"
        "  - id: core_db\n"
        "    type: database\n"
        "    tags:\n      pii: 'true'\n"
        "edges:\n"
        "  - source: edge_waf\n"
        "    target: app_k8s\n"
        "    protocol: https/mtls\n"
        "  - source: app_k8s\n"
        "    target: core_db\n"
        "    protocol: tcp/5432\n"
    )
    spec = parse_architecture_text(yaml_text, fmt="topology")
    by_id = {c.id: c for c in spec.components}

    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, total_actors=30, threat_ratio=0.15, events_per_actor=4.0, seed=11),
    )

    # Every internal event targeting a known component must use that component's exact fixed IP
    # (excluding outbound external internet traffic such as EDR_NETWORK or external C2/exfil).
    for ev in sim.events:
        if ev.log_source in (LogSourceType.EDR_NETWORK, LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE):
            continue
        if ev.dst_component in by_id:
            comp = by_id[ev.dst_component]
            assert ev.dst_ip == comp.ip_address
            assert ev.details.get("dst_fqdn") == comp.fqdn
            assert ev.details.get("environment") == (comp.tags.get("env") or "prod-ap")
            if comp.tags:
                assert ev.details.get("component_tags") == comp.tags

    # Multi-hop edge correlation events exist for baseline traffic
    hop_events = [e for e in sim.events if "upstream_component" in e.details]
    assert len(hop_events) > 0
    for hop in hop_events:
        assert hop.correlation_id is not None
        assert hop.correlation_id.startswith("flow-")
        upstream_comp = by_id[hop.details["upstream_component"]]
        assert hop.src_ip == upstream_comp.ip_address
        assert hop.details["edge_protocol"] in ("https/mtls", "tcp/5432")
        # Matching upstream event shares the same correlation_id
        matching_upstream = [
            e for e in sim.events if e.correlation_id == hop.correlation_id and e.event_id != hop.event_id
        ]
        assert len(matching_upstream) >= 1

    # OCSF dst_endpoint carries dst_fqdn
    ocsf = to_ocsf_record(hop_events[0])
    assert ocsf["dst_endpoint"]["hostname"] == hop_events[0].details["dst_fqdn"]
