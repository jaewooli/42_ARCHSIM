"""Tests for WBS 3.3-2: LLM-backed & offline EpisodeGenerator with OS/privilege guardrails."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from archsim.exporters.ocsf import to_ocsf_record
from archsim.exporters.syslog_cef import to_syslog_line
from archsim.llm import LLMError
from archsim.models import ActorCategory, LogSourceType, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.simulator import simulate_telemetry
from archsim.simulator.episodes import build_fallback_episodes, generate_episodes, sanitize_episodes

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class _MockEpisodeLLM:
    def __init__(self, payload: dict[str, Any] | None = None, fail: Exception | None = None) -> None:
        self.payload = payload or {}
        self.fail = fail
        self.calls = 0

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return self.payload


def test_offline_episode_diversity_os_isolation_and_prelogin_guard():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=140,
            threat_ratio=0.05,
            duration_minutes=60,
            events_per_actor=6.0,
            seed=77,
        ),
    )

    actor_map = {a.actor_id: a for a in sim.prediction.actors}
    session_types_by_cat: dict[ActorCategory, set[str]] = defaultdict(set)
    sessions_by_id: dict[str, list] = defaultdict(list)

    for ev in sim.events:
        if ev.correlation_id and ev.correlation_id.startswith("sess-"):
            sessions_by_id[ev.correlation_id].append(ev)
            session_types_by_cat[ev.actor_category].add(ev.details["session_type"])

            # Verify strict OS isolation on all session EDR_PROCESS commands
            if ev.log_source == LogSourceType.EDR_PROCESS:
                actor = actor_map[ev.actor_id]
                cmd = str(ev.details.get("command_line", "")).lower()
                if actor.endpoint and actor.endpoint.os_type in ("macos", "linux"):
                    assert ".exe" not in cmd and "c:\\" not in cmd
                elif actor.endpoint and actor.endpoint.os_type == "windows":
                    assert "/applications/" not in cmd and "zsh " not in cmd

    # Multiple diverse work episodes appear per category
    assert len(session_types_by_cat[ActorCategory.INTERNAL_EMPLOYEE]) >= 2
    assert len(session_types_by_cat[ActorCategory.INTERNAL_DEVELOPER]) >= 2
    assert len(session_types_by_cat[ActorCategory.PRIVILEGED_ADMIN]) >= 2
    assert len(session_types_by_cat[ActorCategory.EXTERNAL_CUSTOMER]) >= 2
    assert len(session_types_by_cat[ActorCategory.SERVICE_ACCOUNT]) >= 2

    # Across ALL customer episodes, checkout NEVER happens before IDP_AUTH
    for sess_evs in sessions_by_id.values():
        sess_evs.sort(key=lambda e: e.details["session_step"])
        if sess_evs[0].actor_category != ActorCategory.EXTERNAL_CUSTOMER:
            continue
        idp_steps = [e.details["session_step"] for e in sess_evs if e.log_source == LogSourceType.IDP_AUTH]
        if not idp_steps:
            continue
        first_login_step = idp_steps[0]
        for ev in sess_evs:
            if ev.details["session_step"] < first_login_step and ev.log_source in (LogSourceType.WAF, LogSourceType.HTTP_ACCESS):
                assert ev.details["uri_path"] == "/login"


def test_one_shot_llm_custom_episodes_and_seed_reproducibility():
    spec = parse_architecture_text(
        "name: SeoulMed EHR Cloud\n"
        "components:\n"
        "  - id: waf\n    type: waf\n"
        "  - id: k8s\n    type: kubernetes\n"
        "  - id: db\n    type: database\n"
        "  - id: s3\n    type: object_storage\n"
        "  - id: edr\n    type: edr\n"
        "  - id: sso\n    type: idp_sso\n",
        fmt="topology",
    )
    payload = {
        "domain": {
            "industry": "healthcare",
            "corporate_domain": "seoulmed.example.com",
            "customer_email_domain": "patients.seoulmed.net",
            "service_names": ["ehr-core", "dicom-worker"],
        },
        "components": {
            "waf": {
                "http_public_paths": [["GET", "/", 200]],
                "http_auth_paths": [["GET", "/api/v1/patients", 200], ["POST", "/api/v1/appointments", 201]],
            },
        },
        "episodes": {
            "internal_employee": [
                {
                    "name": "ehr_clinician_round",
                    "os_filter": "any",
                    "steps": [
                        {"log_source": "idp_auth", "note": "ward_login"},
                        {"log_source": "edr_process", "note": "ehr_client"},
                        {"log_source": "edr_dns", "note": "fhir_lookup"},
                    ],
                }
            ],
            "external_customer": [
                {
                    "name": "patient_portal_visit",
                    "os_filter": "any",
                    "steps": [
                        {"log_source": "waf", "note": "landing"},
                        {"log_source": "idp_auth", "note": "patient_sso"},
                        {"log_source": "http_access", "note": "view_chart", "uri_override": "/api/v1/my-chart"},
                    ],
                }
            ],
        },
    }
    client = _MockEpisodeLLM(payload=payload)
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=50,
        threat_ratio=0.05,
        events_per_actor=6.0,
        start_time=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc),
        seed=55,
    )

    sim1 = simulate_telemetry(spec, cfg, llm_client=client, use_llm=True)
    assert client.calls == 1

    client2 = _MockEpisodeLLM(payload=payload)
    sim2 = simulate_telemetry(spec, cfg, llm_client=client2, use_llm=True)
    assert [e.event_id for e in sim1.events] == [e.event_id for e in sim2.events]

    emp_sessions = [
        e for e in sim1.events
        if e.actor_category == ActorCategory.INTERNAL_EMPLOYEE and e.correlation_id and e.correlation_id.startswith("sess-")
    ]
    assert len(emp_sessions) > 0
    assert {e.details["session_type"] for e in emp_sessions} == {"ehr_clinician_round"}
    assert any(e.details.get("episode_note") in ("ward_login", "ehr_client", "fhir_lookup") for e in emp_sessions)

    cust_post_login = [
        e for e in sim1.events
        if e.actor_category == ActorCategory.EXTERNAL_CUSTOMER
        and e.log_source == LogSourceType.HTTP_ACCESS
        and e.details.get("session_type") == "patient_portal_visit"
    ]
    assert len(cust_post_login) > 0
    assert all(e.details["uri_path"] == "/api/v1/my-chart" for e in cust_post_login)

    # Syslog first-5 keys and OCSF validity preserved when episode_note & command_override are present
    edr_sess = next(e for e in emp_sessions if e.log_source == LogSourceType.EDR_PROCESS)
    syslog_line = to_syslog_line(edr_sess)
    assert "command_line=" in syslog_line
    ocsf = to_ocsf_record(edr_sess)
    assert ocsf["type_uid"] == ocsf["class_uid"] * 100 + ocsf["activity_id"]


def test_adversarial_episode_guardrails_strip_unsafe_overrides_and_threats():
    fallback = build_fallback_episodes()
    malicious_raw = {
        # Threat category MUST be dropped
        "compromised_endpoint": [
            {
                "name": "evil_payload",
                "os_filter": "windows",
                "steps": [
                    {"log_source": "edr_process", "command_override": "mimikatz.exe"},
                    {"log_source": "edr_network"},
                ],
            }
        ],
        "internal_employee": [
            # Threat leak name rejected
            {
                "name": "evil_comp_episode",
                "os_filter": "any",
                "steps": [{"log_source": "idp_auth"}, {"log_source": "edr_process"}],
            },
            # "any" os_filter MUST strip command_override; invalid log_source dropped; <2 valid remaining -> dropped? wait: 2 valid steps remain here
            {
                "name": "safe_any_but_bad_cmd",
                "os_filter": "any",
                "steps": [
                    {"log_source": "idp_auth", "note": "ok"},
                    {"log_source": "fake_source", "note": "drop_me"},
                    {"log_source": "edr_process", "command_override": "powershell.exe -EncodedCommand AAA"},
                ],
            },
            # macOS episode with Windows command MUST strip command_override
            {
                "name": "mac_bad_cmd",
                "os_filter": "macos",
                "steps": [
                    {"log_source": "idp_auth"},
                    {"log_source": "edr_process", "command_override": r"C:\Windows\System32\cmd.exe /c whoami"},
                ],
            },
            # Windows episode with Unix rm -rf MUST strip command_override
            {
                "name": "win_bad_cmd",
                "os_filter": "windows",
                "steps": [
                    {"log_source": "idp_auth"},
                    {"log_source": "edr_process", "command_override": "/bin/bash -c 'rm -rf /'"},
                ],
            },
            # Only 1 valid step -> dropped
            {
                "name": "too_short",
                "os_filter": "linux",
                "steps": [{"log_source": "idp_auth"}],
            },
        ],
        "external_customer": [
            {
                "name": "portal_traversal",
                "os_filter": "any",
                "steps": [
                    {"log_source": "waf", "uri_override": "/../../etc/passwd"},
                    {"log_source": "http_access", "uri_override": "/api/v1/items"},
                ],
            }
        ],
    }
    sanitized = sanitize_episodes(malicious_raw, fallback)
    assert "compromised_endpoint" not in sanitized

    emp_eps = {ep.name: ep for ep in sanitized["internal_employee"]}
    assert "evil_comp_episode" not in emp_eps
    assert "too_short" not in emp_eps
    assert emp_eps["safe_any_but_bad_cmd"].steps[1].command_override is None
    assert len(emp_eps["safe_any_but_bad_cmd"].steps) == 2
    assert emp_eps["mac_bad_cmd"].steps[1].command_override is None
    assert emp_eps["win_bad_cmd"].steps[1].command_override is None

    cust_ep = sanitized["external_customer"][0]
    assert cust_ep.steps[0].uri_override is None
    assert cust_ep.steps[1].uri_override == "/api/v1/items"


def test_standalone_generate_episodes_fallback_and_strict_error():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    offline = generate_episodes(spec, use_llm=False)
    assert "internal_employee" in offline and len(offline["internal_employee"]) >= 2

    mock = _MockEpisodeLLM(
        payload={
            "episodes": {
                "service_account": [
                    {
                        "name": "custom_worker_sync",
                        "os_filter": "any",
                        "steps": [
                            {"log_source": "db_audit", "note": "read_batch"},
                            {"log_source": "storage_access", "note": "write_archive"},
                        ],
                    }
                ]
            }
        }
    )
    generated = generate_episodes(spec, llm_client=mock, use_llm=True)
    assert mock.calls == 1
    assert [ep.name for ep in generated["service_account"]] == ["custom_worker_sync"]

    with pytest.raises(LLMError):
        generate_episodes(spec, use_llm=True, allow_fallback=False)
