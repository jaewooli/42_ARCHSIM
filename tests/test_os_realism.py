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


def test_phishing_chain_dynamic_pid_tree_and_os_branching():
    from archsim.simulator.threats import generate_threat_chain

    spec = parse_architecture_text(
        "components:\n  - id: email\n    type: email_gateway\n  - id: corp_edr\n    type: edr\n",
        fmt="topology",
    )
    now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

    win1 = _make_os_actor("windows", "Windows 11 23H2", "standard").model_copy(
        update={"actor_id": "comp_win_1", "is_threat": True, "assigned_scenario": "phishing_edr_c2"}
    )
    win2 = _make_os_actor("windows", "Windows 11 23H2", "standard").model_copy(
        update={"actor_id": "comp_win_2", "is_threat": True, "assigned_scenario": "phishing_edr_c2"}
    )
    chain_w1 = generate_threat_chain(random.Random(101), spec, win1, now)
    chain_w2 = generate_threat_chain(random.Random(202), spec, win2, now)

    procs_w1 = [e for e in chain_w1 if e.log_source == LogSourceType.EDR_PROCESS]
    procs_w2 = [e for e in chain_w2 if e.log_source == LogSourceType.EDR_PROCESS]
    assert len(procs_w1) == 3 and len(procs_w2) == 3
    # No hardcoded static PIDs (8412, 4120, 8590) and distinct PIDs across actors
    assert procs_w1[0].details["pid"] != procs_w2[0].details["pid"]
    assert procs_w1[0].details["pid"] != 8412
    # Linked PID/PPID tree within chain
    assert procs_w1[1].details["ppid"] == procs_w1[0].details["pid"]
    assert procs_w1[2].details["ppid"] == procs_w1[0].details["pid"]

    for os_type, os_ver in (("macos", "macOS 14.6"), ("linux", "Ubuntu 24.04 LTS")):
        actor = _make_os_actor(os_type, os_ver, "standard").model_copy(
            update={"actor_id": f"comp_{os_type}", "is_threat": True, "assigned_scenario": "phishing_edr_c2"}
        )
        chain = generate_threat_chain(random.Random(303), spec, actor, now)
        edr_events = [e for e in chain if e.log_source.value.startswith("edr_")]
        assert len(edr_events) == 5
        for ev in edr_events:
            assert ev.details["os_type"] == os_type
            assert ev.details["os_version"] == os_ver
            assert ev.details["mac_address"] == "aa:bb:cc:dd:ee:01"
            assert ".exe" not in str(ev.details.get("process_name", "")).lower()
            assert "powershell" not in str(ev.details.get("command_line", "")).lower()
            assert "C:\\" not in str(ev.details.get("command_line", ""))
            assert ev.details.get("target_process") != "lsass.exe"
        procs = [e for e in edr_events if e.log_source == LogSourceType.EDR_PROCESS]
        assert procs[1].details["ppid"] == procs[0].details["pid"]
        assert procs[2].details["ppid"] == procs[0].details["pid"]


def test_insider_exfil_file_path_matches_endpoint_os():
    from archsim.simulator.threats import generate_threat_chain

    spec = parse_architecture_text(
        "components:\n  - id: idp\n    type: idp_sso\n  - id: iam\n    type: iam\n"
        "  - id: db\n    type: database\n  - id: s3\n    type: object_storage\n  - id: edr\n    type: edr\n",
        fmt="topology",
    )
    now = datetime(2026, 12, 8, 20, 0, tzinfo=timezone.utc)

    for os_type, os_ver, expected_prefix in (
        ("macos", "macOS 14.6", "/Users/user.macos/Downloads/"),
        ("linux", "Ubuntu 24.04 LTS", "/home/user.linux/tmp/"),
        ("windows", "Windows 11 23H2", "C:\\Users\\user.windows\\Downloads\\"),
    ):
        actor = _make_os_actor(os_type, os_ver, "elevated").model_copy(
            update={"actor_id": f"ins_{os_type}", "is_threat": True, "assigned_scenario": "insider_data_exfiltration"}
        )
        chain = generate_threat_chain(random.Random(55), spec, actor, now)
        edr_file = next(e for e in chain if e.log_source == LogSourceType.EDR_FILE)
        assert edr_file.details["file_path"].startswith(expected_prefix)
        assert edr_file.details["os_version"] == os_ver
        assert edr_file.details["mac_address"] == "aa:bb:cc:dd:ee:01"
