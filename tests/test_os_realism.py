"""Tests for WBS 2.4-1: OS-aware baseline EDR processes, file paths, os_version, and mac_address."""

from __future__ import annotations

import random
from datetime import datetime, timezone

from archsim.exporters.syslog_cef import to_syslog_line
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


def _make_os_actor(os_type: str, os_version: str, privilege_level: str) -> MockActor:
    return MockActor(
        actor_id=f"emp_{os_type}_{privilege_level}",
        category=ActorCategory.INTERNAL_EMPLOYEE if privilege_level == "standard" else ActorCategory.INTERNAL_DEVELOPER,
        nature=ActorNature.HUMAN,
        username=f"user.{os_type}",
        display_name=f"User {os_type}",
        role="Staff",
        source_ip="10.20.1.50",
        geo_country="KR",
        endpoint=EndpointProfile(
            hostname=f"HOST-{os_type.upper()}-001",
            os_type=os_type,  # type: ignore[arg-type]
            os_version=os_version,
            edr_vendor="crowdstrike_falcon",
            edr_agent_id=f"aid-{os_type}-001",
            local_ip="10.20.1.50",
            mac_address="aa:bb:cc:dd:ee:01",
        ),
        behavior=BehaviorProfile(
            privilege_level=privilege_level,  # type: ignore[arg-type]
            target_components=["corp_edr"],
        ),
        log_sources=[
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_FILE,
            LogSourceType.EDR_NETWORK,
            LogSourceType.EDR_DNS,
        ],
    )


def test_macos_and_linux_edr_never_emit_windows_paths_or_exe():
    spec = parse_architecture_text("components:\n  - id: corp_edr\n    type: edr\n", fmt="topology")
    rng = random.Random(2026)
    now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

    for os_type, os_ver, priv in (
        ("macos", "macOS 14.6", "standard"),
        ("macos", "macOS 14.6", "elevated"),
        ("linux", "Ubuntu 24.04 LTS", "elevated"),
        ("windows", "Windows 11 23H2", "standard"),
        ("windows", "Windows 11 23H2", "elevated"),
    ):
        actor = _make_os_actor(os_type, os_ver, priv)
        for seq in range(20):
            proc_ev = generate_baseline_event(rng, spec, actor, LogSourceType.EDR_PROCESS, now, seq)
            file_ev = generate_baseline_event(rng, spec, actor, LogSourceType.EDR_FILE, now, seq)
            net_ev = generate_baseline_event(rng, spec, actor, LogSourceType.EDR_NETWORK, now, seq)
            dns_ev = generate_baseline_event(rng, spec, actor, LogSourceType.EDR_DNS, now, seq)

            for ev in (proc_ev, file_ev, net_ev, dns_ev):
                assert ev.details["os_type"] == os_type
                assert ev.details["os_version"] == os_ver
                assert ev.details["mac_address"] == "aa:bb:cc:dd:ee:01"

            if os_type in ("macos", "linux"):
                assert not proc_ev.details["process_name"].lower().endswith(".exe")
                assert "C:\\" not in proc_ev.details["command_line"]
                assert "C:\\" not in file_ev.details["file_path"]
                assert "\\" not in file_ev.details["file_path"]
                assert not file_ev.details["process_name"].lower().endswith(".exe")
                assert not net_ev.details["process_name"].lower().endswith(".exe")

            if os_type == "macos":
                assert file_ev.details["file_path"].startswith("/Users/user.macos/Documents/")
            elif os_type == "linux":
                assert file_ev.details["file_path"].startswith("/home/user.linux/work/")
            else:
                assert file_ev.details["file_path"].startswith("C:\\Users\\user.windows\\Documents\\")


def test_syslog_preserves_edr_primary_fields_with_os_metadata():
    spec = parse_architecture_text("components:\n  - id: corp_edr\n    type: edr\n", fmt="topology")
    rng = random.Random(7)
    now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    actor = _make_os_actor("macos", "macOS 14.6", "standard")

    proc_ev = generate_baseline_event(rng, spec, actor, LogSourceType.EDR_PROCESS, now, 1)
    file_ev = generate_baseline_event(rng, spec, actor, LogSourceType.EDR_FILE, now, 2)

    assert "command_line=" in to_syslog_line(proc_ev)
    assert "file_path=" in to_syslog_line(file_ev)
