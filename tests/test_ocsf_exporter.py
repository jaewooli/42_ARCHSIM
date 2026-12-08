"""Tests for WBS 2.5: OCSF v1.1 base schema validation across all 18 log sources."""

from __future__ import annotations

import random
from datetime import datetime, timezone

from archsim.exporters.ocsf import SOURCE_TO_OCSF_CLASS, to_ocsf_record
from archsim.models import (
    ActorCategory,
    ActorNature,
    BehaviorProfile,
    EndpointProfile,
    LogSourceType,
    MockActor,
)
from archsim.parsers import parse_architecture_text
from archsim.simulator.baseline import generate_baseline_event


def _all_sources_actor() -> MockActor:
    return MockActor(
        actor_id="ocsf_test_actor",
        category=ActorCategory.PRIVILEGED_ADMIN,
        nature=ActorNature.HUMAN,
        username="ocsf.admin",
        display_name="OCSF Admin",
        email="ocsf.admin@corp.example.com",
        role="Principal Admin",
        source_ip="10.90.1.10",
        geo_country="KR",
        user_agent="Mozilla/5.0",
        endpoint=EndpointProfile(
            hostname="ADM-MAC-001",
            os_type="macos",
            os_version="macOS 14.6",
            edr_vendor="crowdstrike_falcon",
            edr_agent_id="aid-ocsf-001",
            local_ip="10.90.1.10",
            mac_address="aa:bb:cc:dd:ee:42",
        ),
        behavior=BehaviorProfile(privilege_level="admin", target_components=["edr", "waf", "db"]),
        log_sources=list(LogSourceType),
    )


def test_all_18_log_sources_emit_valid_ocsf_v11_records():
    assert set(SOURCE_TO_OCSF_CLASS.keys()) == set(LogSourceType)

    spec = parse_architecture_text(
        "components:\n"
        "  - id: waf\n    type: waf\n"
        "  - id: edr\n    type: edr\n"
        "  - id: db\n    type: database\n"
        "  - id: dns\n    type: dns\n"
        "  - id: email\n    type: email_gateway\n",
        fmt="topology",
    )
    actor = _all_sources_actor()
    rng = random.Random(2026)
    now = datetime(2026, 12, 9, 0, 30, tzinfo=timezone.utc)

    records_by_source = {}
    for idx, src in enumerate(LogSourceType):
        ev = generate_baseline_event(rng, spec, actor, src, now, idx)
        rec = to_ocsf_record(ev, strip_labels=False)
        records_by_source[src] = rec

        assert isinstance(rec["class_uid"], int)
        assert isinstance(rec["category_uid"], int)
        assert isinstance(rec["activity_id"], int)
        assert isinstance(rec["type_uid"], int)
        assert isinstance(rec["status_id"], int)
        assert isinstance(rec["severity_id"], int)
        assert isinstance(rec["time"], int)
        assert rec["metadata"]["version"] == "1.1.0"
        assert rec["type_uid"] == rec["class_uid"] * 100 + rec["activity_id"]
        assert rec["category_uid"] == rec["class_uid"] // 1000
        assert rec["type_name"].startswith(f"{rec['class_name']}: ")
        assert "enrichments" in rec

        stripped = to_ocsf_record(ev, strip_labels=True)
        assert "enrichments" not in stripped

    # Endpoint device mac & os enriched on EDR events
    for edr_src in (LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE, LogSourceType.EDR_NETWORK, LogSourceType.EDR_DNS):
        dev = records_by_source[edr_src]["device"]
        assert dev["mac"] == "aa:bb:cc:dd:ee:42"
        assert dev["os"]["name"] == "macos"
        assert dev["os"]["version"] == "macOS 14.6"

    # Class-specific objects populated
    assert records_by_source[LogSourceType.EDR_FILE]["file"]["path"].startswith("/Users/ocsf.admin/Documents/")
    assert records_by_source[LogSourceType.EDR_DNS]["query"]["hostname"]
    assert records_by_source[LogSourceType.DNS_QUERY]["query"]["hostname"]
    assert records_by_source[LogSourceType.EMAIL_SECURITY]["email"]["subject"]
    assert records_by_source[LogSourceType.HTTP_ACCESS]["http_request"]["url"]["path"]
