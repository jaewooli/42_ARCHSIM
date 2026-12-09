"""Stateful baseline session sequence generators for realistic multi-step user/workload flows."""

from __future__ import annotations

import random
from datetime import datetime, timedelta

from archsim.llm_content import TelemetryPlan
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    LogSourceType,
    MockActor,
    SecurityEvent,
    Severity,
)
from archsim.simulator.baseline import generate_baseline_event
from archsim.simulator.context import TopologyContext

SESSION_TEMPLATES: dict[ActorCategory, tuple[str, tuple[LogSourceType, ...]]] = {
    ActorCategory.INTERNAL_EMPLOYEE: (
        "corporate_workday",
        (
            LogSourceType.IDP_AUTH,
            LogSourceType.VPN_AUTH,
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_DNS,
            LogSourceType.EMAIL_SECURITY,
        ),
    ),
    ActorCategory.INTERNAL_DEVELOPER: (
        "developer_workflow",
        (
            LogSourceType.IDP_AUTH,
            LogSourceType.VPN_AUTH,
            LogSourceType.SSH_AUTH,
            LogSourceType.K8S_AUDIT,
            LogSourceType.CICD_AUDIT,
        ),
    ),
    ActorCategory.PRIVILEGED_ADMIN: (
        "admin_ops_session",
        (
            LogSourceType.IDP_AUTH,
            LogSourceType.SSH_AUTH,
            LogSourceType.IAM_AUDIT,
            LogSourceType.K8S_AUDIT,
            LogSourceType.DB_AUDIT,
        ),
    ),
    ActorCategory.EXTERNAL_CUSTOMER: (
        "customer_web_session",
        (
            LogSourceType.WAF,
            LogSourceType.IDP_AUTH,
            LogSourceType.HTTP_ACCESS,
            LogSourceType.HTTP_ACCESS,
        ),
    ),
    ActorCategory.CICD_AUTOMATION: (
        "cicd_deploy_pipeline",
        (
            LogSourceType.CICD_AUDIT,
            LogSourceType.CLOUD_AUDIT,
            LogSourceType.K8S_AUDIT,
        ),
    ),
    ActorCategory.SERVICE_ACCOUNT: (
        "service_workload_flow",
        (
            LogSourceType.K8S_AUDIT,
            LogSourceType.DB_AUDIT,
            LogSourceType.STORAGE_ACCESS,
        ),
    ),
}


def generate_baseline_session(
    rng: random.Random,
    spec: ArchitectureSpec,
    actor: MockActor,
    start_ts: datetime,
    end_dt: datetime,
    ctx: TopologyContext | None = None,
    max_steps: int = 5,
    session_idx: int = 1,
    telemetry_plan: TelemetryPlan | None = None,
) -> list[SecurityEvent]:
    """Generate a correlated multi-step normal session sequence within [start_ts, end_dt]."""
    template = SESSION_TEMPLATES.get(actor.category)
    if template is None or max_steps < 2:
        return []

    session_name, raw_steps = template
    allowed = set(actor.log_sources)
    eligible = [s for s in raw_steps if s in allowed]
    if len(eligible) < 2:
        return []

    plan: list[tuple[LogSourceType, str]] = []
    injected_idp_retry = False
    seen_idp = False
    for src in eligible:
        if (
            src == LogSourceType.IDP_AUTH
            and not injected_idp_retry
            and len(eligible) + 1 <= max_steps
            and rng.random() < 0.15
        ):
            plan.append((src, "idp_fail"))
            injected_idp_retry = True
        if src == LogSourceType.VPN_AUTH:
            mode = "vpn_connect"
        elif src == LogSourceType.IDP_AUTH:
            mode = "idp_ok"
            seen_idp = True
        elif (
            session_name == "customer_web_session"
            and not seen_idp
            and src in (LogSourceType.WAF, LogSourceType.HTTP_ACCESS)
        ):
            mode = "pre_login_waf"
        else:
            mode = "normal"
        plan.append((src, mode))

    plan = plan[:max_steps]
    if len(plan) < 2:
        return []

    topo = ctx or TopologyContext(spec)
    corr_id = f"sess-{actor.actor_id}-{session_idx}"
    cur_ts = min(start_ts, end_dt)
    events: list[SecurityEvent] = []

    for step_idx, (src, mode) in enumerate(plan, start=1):
        ev = generate_baseline_event(
            rng,
            spec,
            actor,
            src,
            cur_ts,
            step_idx,
            ctx=topo,
            correlation_id=corr_id,
            telemetry_plan=telemetry_plan,
        )
        if mode == "idp_fail":
            ev.outcome = "failure"
            ev.severity = Severity.LOW
            ev.details["failure_reason"] = "INVALID_CREDENTIALS"
        elif mode == "idp_ok":
            ev.outcome = "success"
            ev.severity = Severity.INFO
            ev.details["failure_reason"] = None
        elif mode == "vpn_connect":
            ev.action = "vpn_connect"
        elif mode == "pre_login_waf":
            ev.action = "allow" if src == LogSourceType.WAF else "get"
            ev.details["http_method"] = "GET"
            ev.details["uri_path"] = "/login"
            ev.details["status_code"] = 200

        ev.details["session_type"] = session_name
        ev.details["session_step"] = step_idx
        events.append(ev)

        delta = rng.randint(5, 12) if mode == "idp_fail" else rng.randint(4, 25)
        cur_ts = min(end_dt, cur_ts + timedelta(seconds=delta))

    return events
