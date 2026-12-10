"""Deterministic MockActor persona factory with EDR endpoints, identities, and behavioral profiles."""

from __future__ import annotations

import hashlib
import random
from collections.abc import Mapping
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario

from archsim.catalog import ATTACK_SCENARIOS
from archsim.llm_content import DomainContext
from archsim.models import (
    ActorCategory,
    ActorCohortPrediction,
    ArchitectureSpec,
    AssetType,
    BehaviorProfile,
    EndpointProfile,
    MockActor,
    NetworkZone,
)
from archsim.parsers.base import ZONE_SUBNET_PREFIX

FIRST_NAMES = (
    "Minjun", "Seoyeon", "Jihoon", "Hayeon", "Doyun", "Sujin", "Hyunwoo", "Yujin",
    "Alex", "Maya", "Liam", "Sophia", "Ethan", "Chloe", "Noah", "Hannah",
    "Daniel", "Grace", "Kenji", "Aiko", "Lucas", "Elena", "Marcus", "Priya",
)
LAST_NAMES = (
    "Kim", "Lee", "Park", "Choi", "Jung", "Kang", "Cho", "Yoon",
    "Chen", "Patel", "Smith", "Garcia", "Miller", "Wilson", "Taylor", "Anderson",
    "Tanaka", "Sato", "Muller", "Rossi", "Wright", "Lopez", "Hill", "Scott",
)
USER_AGENTS_HUMAN = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36",
)
USER_AGENTS_BOT = (
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "python-requests/2.32.3",
    "curl/8.7.1",
    "Go-http-client/2.0",
)
USER_AGENTS_ATTACKER = (
    "sqlmap/1.8.5#stable (https://sqlmap.org)",
    "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
    "Mozilla/5.0 (compatible; Nmap Scripting Engine)",
    "python-httpx/0.27.0",
)

EXTERNAL_COUNTRIES = ("KR", "US", "JP", "SG", "DE", "GB", "CA", "AU")
THREAT_COUNTRIES = ("RU", "KP", "IR", "CN", "NL", "RO", "UA", "BR")


def _random_ip(rng: random.Random, prefix: str) -> str:
    parts = prefix.split(".")
    while len(parts) < 4:
        parts.append(str(rng.randint(2, 250)))
    return ".".join(parts[:4])


def _random_mac(rng: random.Random) -> str:
    return ":".join(f"{rng.randint(0, 255):02x}" for _ in range(6))


def _detect_edr_vendor(spec: ArchitectureSpec) -> str:
    for comp in spec.components:
        if comp.type == AssetType.EDR:
            return comp.vendor
    return "crowdstrike_falcon"


def _make_endpoint(
    rng: random.Random,
    prefix: str,
    idx: int,
    edr_vendor: str,
    os_choices: tuple[tuple[Literal["windows", "macos", "linux"], str], ...],
    ip_prefix: str = "10.20",
) -> EndpointProfile:
    os_type, os_ver = rng.choice(os_choices)
    host_tag = "WKSTN" if os_type == "windows" else ("MBP" if os_type == "macos" else "LNX")
    hostname = f"{host_tag}-{prefix}-{idx:03d}"
    local_ip = _random_ip(rng, ip_prefix)
    agent_hash = hashlib.sha256(f"{hostname}:{edr_vendor}:{idx}".encode()).hexdigest()[:16]
    return EndpointProfile(
        hostname=hostname,
        os_type=os_type,
        os_version=os_ver,
        edr_vendor=edr_vendor,
        edr_agent_id=f"aid-{agent_hash}",
        local_ip=local_ip,
        mac_address=_random_mac(rng),
    )


def _scenario_for_category(category: ActorCategory) -> str | None:
    for sc in ATTACK_SCENARIOS.values():
        if sc.actor_category == category:
            return sc.id
    return None


def materialize_actors(
    spec: ArchitectureSpec,
    cohorts: list[ActorCohortPrediction],
    seed: int = 42,
    domain_context: DomainContext | None = None,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> list[MockActor]:
    rng = random.Random(seed)
    edr_vendor = _detect_edr_vendor(spec)
    actors: list[MockActor] = []
    ctx = domain_context or DomainContext()
    domain = ctx.corporate_domain
    cust_domain = ctx.customer_email_domain
    corp_departments = tuple(ctx.corp_departments)
    eng_departments = tuple(ctx.eng_departments)
    admin_departments = tuple(ctx.admin_departments)
    service_names = tuple(ctx.service_names)
    insider_departments = (corp_departments[0], eng_departments[0], admin_departments[-1])

    for cohort in cohorts:
        cat = cohort.category
        targets = cohort.triggering_components or [c.id for c in spec.components[:3]] or ["core_infra"]
        cohort_scenarios = list(cohort.assigned_scenarios)
        if not cohort_scenarios and cohort.is_threat:
            default_sc = _scenario_for_category(cat)
            if default_sc:
                cohort_scenarios = [default_sc]

        for i in range(1, cohort.count + 1):
            scenario_id = cohort_scenarios[(i - 1) % len(cohort_scenarios)] if cohort_scenarios else None
            if scenario_id and scenario_id in ATTACK_SCENARIOS:
                actor_mitre = list(ATTACK_SCENARIOS[scenario_id].mitre_techniques)
            elif scenario_id and custom_scenarios and scenario_id in custom_scenarios:
                actor_mitre = list(custom_scenarios[scenario_id].to_attack_scenario_spec().mitre_techniques)
            else:
                actor_mitre = list(cohort.mitre_techniques)
            actor_id = f"{cat.value}_{i:04d}"
            first = rng.choice(FIRST_NAMES)
            last = rng.choice(LAST_NAMES)
            full_name = f"{first} {last}"
            short_user = f"{first[0].lower()}.{last.lower()}{i if i > 1 else ''}"

            if cat == ActorCategory.EXTERNAL_CUSTOMER:
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"cust_{short_user}",
                        display_name=full_name,
                        email=f"{short_user}@{cust_domain}",
                        role="Customer",
                        source_ip=_random_ip(rng, f"{rng.choice([52, 104, 121, 175, 211])}.{rng.randint(10, 220)}"),
                        geo_country=rng.choice(EXTERNAL_COUNTRIES),
                        user_agent=rng.choice(USER_AGENTS_HUMAN),
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="medium",
                            privilege_level="standard",
                            typical_actions=["web_browse", "api_call", "login", "checkout"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.EXTERNAL_ANONYMOUS:
                is_bot = rng.random() < 0.45
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"anon_{'bot' if is_bot else 'visitor'}_{i:04d}",
                        display_name=f"Anonymous {'Crawler' if is_bot else 'Visitor'} #{i}",
                        role="Crawler" if is_bot else "Unauthenticated Visitor",
                        source_ip=_random_ip(rng, f"{rng.choice([34, 66, 157, 198])}.{rng.randint(1, 240)}"),
                        geo_country=rng.choice(EXTERNAL_COUNTRIES),
                        user_agent=rng.choice(USER_AGENTS_BOT if is_bot else USER_AGENTS_HUMAN),
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="low" if not is_bot else "high",
                            privilege_level="anonymous",
                            typical_actions=["http_get", "dns_lookup", "robots_fetch"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.INTERNAL_EMPLOYEE:
                dept = rng.choice(corp_departments)
                ep = _make_endpoint(
                    rng,
                    dept[:3].upper(),
                    i,
                    edr_vendor,
                    (("windows", "Windows 11 23H2"), ("macos", "macOS 14.6")),
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE],
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=short_user,
                        display_name=full_name,
                        email=f"{short_user}@{domain}",
                        department=dept,
                        role=f"{dept} Specialist",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=rng.choice(USER_AGENTS_HUMAN[:2]),
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 10),
                            activity_level="medium",
                            privilege_level="standard",
                            typical_actions=["sso_login", "edr_office_process", "edr_browser_dns", "email_receive", "vpn_connect"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.INTERNAL_DEVELOPER:
                dept = rng.choice(eng_departments)
                ep = _make_endpoint(
                    rng,
                    "DEV",
                    i,
                    edr_vendor,
                    (("macos", "macOS 14.6"), ("linux", "Ubuntu 24.04 LTS"), ("windows", "Windows 11 23H2")),
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE],
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"dev_{short_user}",
                        display_name=full_name,
                        email=f"{short_user}@{domain}",
                        department=dept,
                        role="Software Engineer",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=rng.choice(USER_AGENTS_HUMAN[:2]),
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(1, 13),
                            activity_level="high",
                            privilege_level="elevated",
                            typical_actions=["edr_dev_cli", "git_push", "k8s_get_pods", "ssh_bastion", "sso_login"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.PRIVILEGED_ADMIN:
                dept = rng.choice(admin_departments)
                ep = _make_endpoint(
                    rng,
                    "ADM",
                    i,
                    edr_vendor,
                    (("macos", "macOS 14.6"), ("linux", "Ubuntu 24.04 LTS")),
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.MANAGEMENT],
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"adm_{short_user}",
                        display_name=f"{full_name} (Admin)",
                        email=f"adm.{short_user}@{domain}",
                        department=dept,
                        role=f"Principal {dept} Admin",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=rng.choice(USER_AGENTS_HUMAN[:2]),
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 14),
                            activity_level="medium",
                            privilege_level="admin",
                            typical_actions=["iam_assume_role", "ssh_sudo", "k8s_admin", "db_maintenance", "cloud_config"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.SERVICE_ACCOUNT:
                svc = service_names[(i - 1) % len(service_names)]
                suffix = f"-{i}" if i > len(service_names) else ""
                svc_user = f"svc-{svc}{suffix}"
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=svc_user,
                        display_name=f"Service Account ({svc_user})",
                        department="Workloads",
                        role="Workload Machine Identity",
                        source_ip=_random_ip(rng, ZONE_SUBNET_PREFIX[NetworkZone.PRIVATE_APP]),
                        geo_country="KR",
                        user_agent="archsim-service-mesh/1.4",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="high",
                            privilege_level="system",
                            typical_actions=["db_query", "storage_rw", "k8s_api_watch", "internal_rpc"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.CICD_AUTOMATION:
                runner = f"ci-runner-{i:02d}"
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=runner,
                        display_name=f"CI/CD Pipeline Runner #{i}",
                        department="DevOps",
                        role="Deployment Automation",
                        source_ip=_random_ip(rng, ZONE_SUBNET_PREFIX[NetworkZone.MANAGEMENT]),
                        geo_country="US",
                        user_agent="GitHub-Actions-Runner/2.317.0",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="burst",
                            privilege_level="elevated",
                            typical_actions=["pipeline_run", "image_push", "k8s_deploy", "secret_read"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.SECURITY_AGENT:
                agent_kind = ("edr-sensor-health", "vuln-scanner", "cspm-auditor", "siem-collector")[(i - 1) % 4]
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"sec-{agent_kind}-{i:02d}",
                        display_name=f"Security Telemetry Agent ({agent_kind})",
                        department="SecOps",
                        role="Security Sensor / Scanner",
                        source_ip=_random_ip(rng, ZONE_SUBNET_PREFIX[NetworkZone.MANAGEMENT]),
                        geo_country="KR",
                        user_agent="SecOps-Scanner/4.2",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="medium",
                            privilege_level="system",
                            typical_actions=["cspm_describe", "edr_heartbeat", "vuln_probe", "audit_poll"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.THIRD_PARTY_PARTNER:
                partner = f"partner-b2b-{i:03d}"
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=partner,
                        display_name=f"B2B API Partner #{i}",
                        role="External API Integrator",
                        source_ip=_random_ip(rng, f"{rng.choice([18, 35, 54, 13])}.{rng.randint(20, 200)}"),
                        geo_country=rng.choice(("US", "SG", "KR", "JP")),
                        user_agent="PartnerSyncSDK/3.1",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="medium",
                            privilege_level="standard",
                            typical_actions=["partner_api_sync", "webhook_deliver", "s3_exchange"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                    )
                )

            elif cat == ActorCategory.EXTERNAL_ATTACKER:
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username="anonymous",
                        display_name=f"External Threat Actor #{i}",
                        role="External Attacker",
                        source_ip=_random_ip(rng, f"{rng.choice([45, 91, 185, 194])}.{rng.randint(10, 240)}"),
                        geo_country=rng.choice(THREAT_COUNTRIES),
                        user_agent=rng.choice(USER_AGENTS_ATTACKER),
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="burst",
                            privilege_level="anonymous",
                            typical_actions=["recon_scan", "credential_stuffing", "sqli_probe", "path_traversal"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                        is_threat=True,
                        assigned_scenario=scenario_id,
                        mitre_techniques=actor_mitre,
                    )
                )

            elif cat == ActorCategory.COMPROMISED_ENDPOINT:
                dept = rng.choice(corp_departments)
                os_labels = {
                    "windows": ("windows", "Windows 11 23H2"),
                    "macos": ("macos", "macOS 14.6"),
                    "linux": ("linux", "Ubuntu 24.04 LTS"),
                }
                custom_os: set[str] = set()
                if scenario_id and custom_scenarios and scenario_id in custom_scenarios:
                    custom_os = {
                        st.os_filter
                        for st in custom_scenarios[scenario_id].steps
                        if st.log_source.value.startswith("edr_") and st.os_filter != "any"
                    }
                if len(custom_os) == 1:
                    ep_os_choices: tuple[tuple[Literal["windows", "macos", "linux"], str], ...] = (
                        os_labels[next(iter(custom_os))],
                    )
                elif i == 1:
                    ep_os_choices = (os_labels["windows"],)
                else:
                    ep_os_choices = (os_labels["windows"], os_labels["macos"], os_labels["linux"])
                ep = _make_endpoint(
                    rng,
                    dept[:3].upper(),
                    100 + i,
                    edr_vendor,
                    ep_os_choices,
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE],
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=short_user,
                        display_name=f"{full_name} (Compromised Endpoint)",
                        email=f"{short_user}@{domain}",
                        department=dept,
                        role="Compromised Employee Workstation",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=USER_AGENTS_HUMAN[0] if ep.os_type == "windows" else USER_AGENTS_HUMAN[1],
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="burst",
                            privilege_level="standard",
                            typical_actions=["phishing_open", "powershell_encoded", "ad_discovery", "lsass_access", "c2_beacon"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                        is_threat=True,
                        assigned_scenario=scenario_id,
                        mitre_techniques=actor_mitre,
                    )
                )

            elif cat == ActorCategory.INSIDER_THREAT:
                dept = rng.choice(insider_departments)
                ep = _make_endpoint(
                    rng,
                    dept[:3].upper(),
                    200 + i,
                    edr_vendor,
                    (("macos", "macOS 14.6"), ("windows", "Windows 11 23H2")),
                    ip_prefix=ZONE_SUBNET_PREFIX[NetworkZone.CORPORATE],
                )
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=short_user,
                        display_name=f"{full_name} (Insider Risk)",
                        email=f"{short_user}@{domain}",
                        department=dept,
                        role="Privileged Insider",
                        source_ip=ep.local_ip,
                        geo_country="KR",
                        user_agent=USER_AGENTS_HUMAN[1],
                        endpoint=ep,
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 10),
                            activity_level="burst",
                            privilege_level="elevated",
                            typical_actions=["off_hours_login", "iam_escalate", "bulk_db_dump", "s3_mass_download"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                        is_threat=True,
                        assigned_scenario=scenario_id,
                        mitre_techniques=actor_mitre,
                    )
                )

            elif cat == ActorCategory.COMPROMISED_SERVICE:
                svc = service_names[(i - 1) % len(service_names)]
                suffix = f"-{i}" if i > len(service_names) else ""
                actors.append(
                    MockActor(
                        actor_id=actor_id,
                        category=cat,
                        nature=cohort.nature,
                        username=f"svc-{svc}{suffix}",
                        display_name=f"Hijacked Workload Identity ({svc})",
                        department="Workloads",
                        role="Compromised Service Account",
                        source_ip=_random_ip(rng, ZONE_SUBNET_PREFIX[NetworkZone.PRIVATE_APP]),
                        geo_country="KR",
                        user_agent="kubectl/v1.30.1 (linux/amd64)",
                        behavior=BehaviorProfile(
                            active_hours_utc=(0, 23),
                            activity_level="burst",
                            privilege_level="system",
                            typical_actions=["k8s_list_secrets", "vault_bulk_read", "pod_exec", "anomalous_cloud_api"],
                            target_components=targets,
                        ),
                        log_sources=list(cohort.expected_log_sources),
                        is_threat=True,
                        assigned_scenario=scenario_id,
                        mitre_techniques=actor_mitre,
                    )
                )

    return actors
