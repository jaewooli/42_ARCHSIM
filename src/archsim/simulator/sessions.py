"""Stateful baseline session sequence generators executing diverse OS-aware EpisodeTemplates."""

from __future__ import annotations

import hashlib
import ntpath
import posixpath
import random
import re
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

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
from archsim.simulator.episodes import (
    EpisodeStep,
    build_fallback_episodes,
    select_episode_for_actor,
)

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan

_ANON_FORBIDDEN_TOKENS = ("orders", "profile", "checkout", "admin", "login", "account", "settings", "password", "token")
_WIN_EXE_PATH_RE = re.compile(r"^([A-Za-z]:\\.+?\.(?:exe|bat|cmd|ps1|msi|com))(?:\s|$)", re.IGNORECASE)
_MAC_APP_PATH_RE = re.compile(
    r"^(/[^\r\n]+?\.app/Contents/MacOS/[^/\r\n]+?)(?:\s+--|\s+-|\s+/|\s+\S+\.\S+|\s*$)"
)
_DEV_BINARIES = frozenset({"git.exe", "kubectl.exe", "python.exe", "docker.exe", "ssh.exe", "curl.exe", "powershell.exe", "pwsh.exe"})


def _extract_process_name(cmd: str) -> str:
    stripped = cmd.strip()
    if not stripped:
        return "unknown"

    exe_tok: str | None = None
    if stripped[0] in ('"', "'"):
        quote = stripped[0]
        end_idx = stripped.find(quote, 1)
        if end_idx > 1:
            exe_tok = stripped[1:end_idx]

    if exe_tok is None:
        win_match = _WIN_EXE_PATH_RE.match(stripped)
        if win_match:
            exe_tok = win_match.group(1)
        else:
            mac_match = _MAC_APP_PATH_RE.match(stripped)
            if mac_match:
                exe_tok = mac_match.group(1)

    if exe_tok is None:
        exe_tok = stripped.split(" ", 1)[0]

    if "\\" in exe_tok or (len(exe_tok) >= 2 and exe_tok[1] == ":"):
        return ntpath.basename(exe_tok) or exe_tok
    return posixpath.basename(exe_tok) or exe_tok


def _resolve_override_parent(os_type: str, proc: str, cmd: str, priv: str) -> str:
    if os_type == "windows":
        if priv in ("elevated", "admin") or proc.lower() in _DEV_BINARIES:
            return "pwsh.exe"
        return "explorer.exe"
    if os_type == "macos":
        if priv in ("elevated", "admin") or not cmd.startswith("/Applications/"):
            return "zsh"
        return "launchd"
    return "bash"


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
    if max_steps < 2:
        return []

    domain = telemetry_plan.domain.corporate_domain if telemetry_plan is not None else "corp.example.com"
    industry = telemetry_plan.domain.industry if telemetry_plan is not None else "saas"
    episodes_map = (
        telemetry_plan.episodes
        if (telemetry_plan is not None and telemetry_plan.episodes)
        else build_fallback_episodes(corporate_domain=domain, industry=industry)
    )

    episode = select_episode_for_actor(rng, actor, episodes_map)
    if episode is None:
        return []

    allowed = set(actor.log_sources)
    eligible = [st for st in episode.steps if st.log_source in allowed]
    if len(eligible) < 2:
        return []

    has_idp = any(st.log_source == LogSourceType.IDP_AUTH for st in eligible)
    plan: list[tuple[EpisodeStep, str]] = []
    injected_idp_retry = False
    seen_idp = False
    for ep_step in eligible:
        src = ep_step.log_source
        if (
            src == LogSourceType.IDP_AUTH
            and not injected_idp_retry
            and len(eligible) + 1 <= max_steps
            and rng.random() < 0.15
        ):
            plan.append((EpisodeStep(log_source=src, note="idp_retry_fail"), "idp_fail"))
            injected_idp_retry = True
        if src == LogSourceType.VPN_AUTH:
            mode = "vpn_connect"
        elif src == LogSourceType.IDP_AUTH:
            mode = "idp_ok"
            seen_idp = True
        elif (
            actor.category == ActorCategory.EXTERNAL_CUSTOMER
            and has_idp
            and not seen_idp
            and src in (LogSourceType.WAF, LogSourceType.HTTP_ACCESS)
        ):
            mode = "pre_login_waf"
        else:
            mode = "normal"
        plan.append((ep_step, mode))

    plan = plan[:max_steps]
    if len(plan) < 2:
        return []

    topo = ctx or TopologyContext(spec, corporate_domain=domain)
    corr_id = f"sess-{actor.actor_id}-{session_idx}"
    cur_ts = min(start_ts, end_dt)
    events: list[SecurityEvent] = []

    for step_idx, (ep_step, mode) in enumerate(plan, start=1):
        src = ep_step.log_source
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
        elif mode == "normal":
            if (
                ep_step.command_override
                and src == LogSourceType.EDR_PROCESS
                and actor.endpoint is not None
                and episode.os_filter == actor.endpoint.os_type
            ):
                cmd = ep_step.command_override.replace("{domain}", domain).replace("{user}", actor.username)
                proc = _extract_process_name(cmd)
                ev.details["process_name"] = proc
                ev.details["parent_process"] = _resolve_override_parent(
                    actor.endpoint.os_type,
                    proc,
                    cmd,
                    actor.behavior.privilege_level,
                )
                ev.details["command_line"] = cmd
                ev.details["sha256"] = hashlib.sha256(cmd.encode()).hexdigest()
                ev.labels.pop("is_benign_anomaly", None)
                ev.labels.pop("anomaly_reason", None)
                ev.severity = Severity.INFO
            elif ep_step.uri_override and src in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
                if not ev.labels.get("is_benign_anomaly") and (
                    actor.behavior.privilege_level != "anonymous"
                    or (
                        ev.details.get("http_method") == "GET"
                        and not any(tok in ep_step.uri_override.lower() for tok in _ANON_FORBIDDEN_TOKENS)
                    )
                ):
                    ev.details["uri_path"] = ep_step.uri_override

        ev.details["session_type"] = episode.name
        ev.details["session_step"] = step_idx
        if ep_step.note:
            ev.details["episode_note"] = ep_step.note
        events.append(ev)

        delta = rng.randint(5, 12) if mode == "idp_fail" else rng.randint(4, 25)
        cur_ts = min(end_dt, cur_ts + timedelta(seconds=delta))

    return events
