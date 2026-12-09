"""LLM-backed and deterministic multi-step work episode generator for baseline sessions."""

from __future__ import annotations

import json
import random
import re
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from archsim.llm import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import ActorCategory, ArchitectureSpec, LogSourceType, MockActor

_EPISODE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
_THREAT_LEAK_MARKERS = ("_comp", "ins_", "-hijacked-", "threat_ext_", "malicious", "attacker")
_ANON_FORBIDDEN_PATH_TOKENS = ("orders", "profile", "checkout", "admin", "login", "account", "settings", "password", "token")
_DISALLOWED_CMD_PATTERNS = (
    re.compile(r"rm\s+-rf", re.IGNORECASE),
    re.compile(r"mimikatz", re.IGNORECASE),
    re.compile(r"-encodedcommand", re.IGNORECASE),
    re.compile(r"nc\s+-e", re.IGNORECASE),
    re.compile(r"curl.*\|.*sh", re.IGNORECASE),
)
_WIN_ONLY_MARKERS = (".exe", "c:\\", "powershell", "pwsh", "cmd.exe")
_UNIX_ONLY_MARKERS = ("/bin/", "/usr/", "/opt/", "/applications/", "zsh ", "bash ")

BASELINE_CATEGORIES: frozenset[ActorCategory] = frozenset(
    {
        ActorCategory.EXTERNAL_CUSTOMER,
        ActorCategory.EXTERNAL_ANONYMOUS,
        ActorCategory.INTERNAL_EMPLOYEE,
        ActorCategory.INTERNAL_DEVELOPER,
        ActorCategory.PRIVILEGED_ADMIN,
        ActorCategory.SERVICE_ACCOUNT,
        ActorCategory.CICD_AUTOMATION,
        ActorCategory.SECURITY_AGENT,
        ActorCategory.THIRD_PARTY_PARTNER,
    }
)


class EpisodeStep(BaseModel):
    """Single step inside a baseline work episode."""

    log_source: LogSourceType
    note: str = ""
    command_override: Optional[str] = None
    uri_override: Optional[str] = None


class EpisodeTemplate(BaseModel):
    """Multi-step baseline behavior episode template scoped by category and endpoint OS."""

    name: str
    actor_category: ActorCategory
    os_filter: Literal["any", "windows", "macos", "linux"] = "any"
    steps: list[EpisodeStep] = Field(default_factory=list)


def _step(
    source: LogSourceType,
    note: str = "",
    *,
    cmd: str | None = None,
    uri: str | None = None,
) -> EpisodeStep:
    return EpisodeStep(log_source=source, note=note, command_override=cmd, uri_override=uri)


def build_fallback_episodes(
    corporate_domain: str = "corp.example.com",
    industry: str = "saas",
) -> dict[str, list[EpisodeTemplate]]:
    """Build a diverse, OS-aware library of multi-step baseline episodes without any LLM call."""
    ind_label = industry or "saas"
    episodes: dict[str, list[EpisodeTemplate]] = {
        ActorCategory.INTERNAL_EMPLOYEE.value: [
            EpisodeTemplate(
                name="corporate_workday",
                actor_category=ActorCategory.INTERNAL_EMPLOYEE,
                os_filter="any",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "morning_sso"),
                    _step(LogSourceType.VPN_AUTH, "vpn_tunnel"),
                    _step(LogSourceType.EDR_PROCESS, "office_suite"),
                    _step(LogSourceType.EDR_DNS, "saas_lookup"),
                    _step(LogSourceType.EMAIL_SECURITY, "inbox_sync"),
                ],
            ),
            EpisodeTemplate(
                name="win_office_reporting",
                actor_category=ActorCategory.INTERNAL_EMPLOYEE,
                os_filter="windows",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "sso_login"),
                    _step(LogSourceType.EMAIL_SECURITY, "report_email"),
                    _step(LogSourceType.EDR_FILE, "spreadsheet_edit"),
                    _step(
                        LogSourceType.EDR_PROCESS,
                        f"{ind_label}_excel",
                        cmd=r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE Quarterly_Report.xlsx",
                    ),
                    _step(LogSourceType.EDR_NETWORK, "portal_upload"),
                ],
            ),
            EpisodeTemplate(
                name="mac_collab_review",
                actor_category=ActorCategory.INTERNAL_EMPLOYEE,
                os_filter="macos",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "sso_login"),
                    _step(LogSourceType.VPN_AUTH, "remote_vpn"),
                    _step(
                        LogSourceType.EDR_PROCESS,
                        "team_collab",
                        cmd="/Applications/Slack.app/Contents/MacOS/Slack",
                    ),
                    _step(LogSourceType.EDR_FILE, "review_notes"),
                    _step(LogSourceType.EDR_DNS, "internal_wiki"),
                ],
            ),
        ],
        ActorCategory.INTERNAL_DEVELOPER.value: [
            EpisodeTemplate(
                name="developer_workflow",
                actor_category=ActorCategory.INTERNAL_DEVELOPER,
                os_filter="any",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "dev_sso"),
                    _step(LogSourceType.VPN_AUTH, "eng_vpn"),
                    _step(LogSourceType.SSH_AUTH, "bastion_hop"),
                    _step(LogSourceType.K8S_AUDIT, "cluster_inspect"),
                    _step(LogSourceType.CICD_AUDIT, "pipeline_check"),
                ],
            ),
            EpisodeTemplate(
                name="unix_build_and_deploy",
                actor_category=ActorCategory.INTERNAL_DEVELOPER,
                os_filter="linux",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "cli_sso"),
                    _step(
                        LogSourceType.EDR_PROCESS,
                        "local_test_suite",
                        cmd="git fetch origin && pytest tests/ -q",
                    ),
                    _step(LogSourceType.EDR_FILE, "manifest_edit"),
                    _step(LogSourceType.CICD_AUDIT, "trigger_build"),
                    _step(LogSourceType.K8S_AUDIT, "verify_rollout"),
                ],
            ),
            EpisodeTemplate(
                name="mac_dev_triage",
                actor_category=ActorCategory.INTERNAL_DEVELOPER,
                os_filter="macos",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "dev_sso"),
                    _step(LogSourceType.VPN_AUTH, "eng_vpn"),
                    _step(LogSourceType.K8S_AUDIT, "pod_logs"),
                    _step(LogSourceType.SSH_AUTH, "jump_debug"),
                    _step(
                        LogSourceType.EDR_PROCESS,
                        "kubectl_triage",
                        cmd=f"kubectl get pods -n production --context {corporate_domain}",
                    ),
                ],
            ),
            EpisodeTemplate(
                name="win_dev_workspace",
                actor_category=ActorCategory.INTERNAL_DEVELOPER,
                os_filter="windows",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "dev_sso"),
                    _step(
                        LogSourceType.EDR_PROCESS,
                        "win_git_sync",
                        cmd="git.exe fetch origin && python.exe -m pytest tests/",
                    ),
                    _step(LogSourceType.EDR_FILE, "code_update"),
                    _step(LogSourceType.CICD_AUDIT, "pr_pipeline"),
                    _step(LogSourceType.K8S_AUDIT, "staging_check"),
                ],
            ),
        ],
        ActorCategory.PRIVILEGED_ADMIN.value: [
            EpisodeTemplate(
                name="admin_ops_session",
                actor_category=ActorCategory.PRIVILEGED_ADMIN,
                os_filter="any",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "admin_mfa"),
                    _step(LogSourceType.SSH_AUTH, "bastion_sudo"),
                    _step(LogSourceType.IAM_AUDIT, "role_review"),
                    _step(LogSourceType.K8S_AUDIT, "cluster_ops"),
                    _step(LogSourceType.DB_AUDIT, "db_health"),
                ],
            ),
            EpisodeTemplate(
                name="iam_policy_audit",
                actor_category=ActorCategory.PRIVILEGED_ADMIN,
                os_filter="any",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "admin_mfa"),
                    _step(LogSourceType.IAM_AUDIT, "inspect_policies"),
                    _step(LogSourceType.CLOUD_AUDIT, "audit_control_plane"),
                    _step(LogSourceType.EDR_PROCESS, "admin_cli"),
                ],
            ),
            EpisodeTemplate(
                name="db_maintenance_window",
                actor_category=ActorCategory.PRIVILEGED_ADMIN,
                os_filter="any",
                steps=[
                    _step(LogSourceType.IDP_AUTH, "admin_mfa"),
                    _step(LogSourceType.VPN_AUTH, "mgmt_vpn"),
                    _step(LogSourceType.SSH_AUTH, "db_bastion"),
                    _step(LogSourceType.DB_AUDIT, "analyze_tables"),
                    _step(LogSourceType.CLOUD_AUDIT, "snapshot_verify"),
                ],
            ),
        ],
        ActorCategory.EXTERNAL_ANONYMOUS.value: [
            EpisodeTemplate(
                name="anonymous_public_browse",
                actor_category=ActorCategory.EXTERNAL_ANONYMOUS,
                os_filter="any",
                steps=[
                    _step(LogSourceType.WAF, "edge_public_entry"),
                    _step(LogSourceType.HTTP_ACCESS, "public_catalog_view"),
                    _step(LogSourceType.HTTP_ACCESS, "health_or_docs"),
                ],
            ),
        ],
        ActorCategory.EXTERNAL_CUSTOMER.value: [
            EpisodeTemplate(
                name="customer_web_session",
                actor_category=ActorCategory.EXTERNAL_CUSTOMER,
                os_filter="any",
                steps=[
                    _step(LogSourceType.WAF, "landing_waf"),
                    _step(LogSourceType.IDP_AUTH, "customer_login"),
                    _step(LogSourceType.HTTP_ACCESS, "browse_catalog"),
                    _step(LogSourceType.HTTP_ACCESS, "account_action"),
                ],
            ),
            EpisodeTemplate(
                name="customer_portal_activity",
                actor_category=ActorCategory.EXTERNAL_CUSTOMER,
                os_filter="any",
                steps=[
                    _step(LogSourceType.WAF, "edge_entry"),
                    _step(LogSourceType.IDP_AUTH, "customer_login"),
                    _step(LogSourceType.HTTP_ACCESS, "dashboard_view"),
                    _step(LogSourceType.WAF, "api_waf_pass"),
                    _step(LogSourceType.HTTP_ACCESS, "order_submit"),
                ],
            ),
        ],
        ActorCategory.CICD_AUTOMATION.value: [
            EpisodeTemplate(
                name="cicd_deploy_pipeline",
                actor_category=ActorCategory.CICD_AUTOMATION,
                os_filter="any",
                steps=[
                    _step(LogSourceType.CICD_AUDIT, "build_artifact"),
                    _step(LogSourceType.CLOUD_AUDIT, "push_registry"),
                    _step(LogSourceType.K8S_AUDIT, "deploy_manifest"),
                ],
            ),
            EpisodeTemplate(
                name="cicd_release_promotion",
                actor_category=ActorCategory.CICD_AUTOMATION,
                os_filter="any",
                steps=[
                    _step(LogSourceType.CICD_AUDIT, "tag_release"),
                    _step(LogSourceType.IAM_AUDIT, "oidc_role_assume"),
                    _step(LogSourceType.CLOUD_AUDIT, "update_artifact"),
                    _step(LogSourceType.K8S_AUDIT, "rollout_status"),
                ],
            ),
        ],
        ActorCategory.SERVICE_ACCOUNT.value: [
            EpisodeTemplate(
                name="service_workload_flow",
                actor_category=ActorCategory.SERVICE_ACCOUNT,
                os_filter="any",
                steps=[
                    _step(LogSourceType.K8S_AUDIT, "watch_endpoints"),
                    _step(LogSourceType.DB_AUDIT, "service_query"),
                    _step(LogSourceType.STORAGE_ACCESS, "read_object"),
                ],
            ),
            EpisodeTemplate(
                name="service_batch_sync",
                actor_category=ActorCategory.SERVICE_ACCOUNT,
                os_filter="any",
                steps=[
                    _step(LogSourceType.HTTP_ACCESS, "internal_rpc"),
                    _step(LogSourceType.DB_AUDIT, "batch_write"),
                    _step(LogSourceType.STORAGE_ACCESS, "archive_output"),
                    _step(LogSourceType.CLOUD_AUDIT, "kms_decrypt"),
                ],
            ),
        ],
        ActorCategory.THIRD_PARTY_PARTNER.value: [
            EpisodeTemplate(
                name="partner_webhook_exchange",
                actor_category=ActorCategory.THIRD_PARTY_PARTNER,
                os_filter="any",
                steps=[
                    _step(LogSourceType.HTTP_ACCESS, "partner_sync"),
                    _step(LogSourceType.IAM_AUDIT, "partner_token_check"),
                    _step(LogSourceType.STORAGE_ACCESS, "partner_drop_read"),
                ],
            ),
        ],
        ActorCategory.SECURITY_AGENT.value: [
            EpisodeTemplate(
                name="security_compliance_sweep",
                actor_category=ActorCategory.SECURITY_AGENT,
                os_filter="any",
                steps=[
                    _step(LogSourceType.CLOUD_AUDIT, "cspm_inventory"),
                    _step(LogSourceType.HTTP_ACCESS, "health_probe"),
                    _step(LogSourceType.FIREWALL, "egress_check"),
                    _step(LogSourceType.EDR_PROCESS, "sensor_heartbeat"),
                ],
            ),
        ],
    }
    return episodes


def _has_leak_marker(value: str) -> bool:
    low = value.lower()
    return any(m in low for m in _THREAT_LEAK_MARKERS)


def _sanitize_command_override(
    raw_cmd: Any,
    log_source: LogSourceType,
    os_filter: str,
) -> str | None:
    if not isinstance(raw_cmd, str) or log_source != LogSourceType.EDR_PROCESS or os_filter == "any":
        return None
    cmd = raw_cmd.strip()
    if not cmd or len(cmd) > 220 or "\n" in cmd or "\r" in cmd or _has_leak_marker(cmd):
        return None
    if any(pat.search(cmd) for pat in _DISALLOWED_CMD_PATTERNS):
        return None

    low = cmd.lower()
    if os_filter in ("macos", "linux") and any(m in low for m in _WIN_ONLY_MARKERS):
        return None
    if os_filter == "windows" and any(m in low for m in _UNIX_ONLY_MARKERS):
        return None
    return cmd


def _sanitize_uri_override(
    raw_uri: Any,
    log_source: LogSourceType,
    category: ActorCategory,
) -> str | None:
    if not isinstance(raw_uri, str) or log_source not in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        return None
    uri = raw_uri.strip()
    if not uri.startswith("/") or len(uri) > 120 or re.search(r"\s", uri) or ".." in uri or _has_leak_marker(uri):
        return None
    if category == ActorCategory.EXTERNAL_ANONYMOUS:
        low = uri.lower()
        if any(tok in low for tok in _ANON_FORBIDDEN_PATH_TOKENS):
            return None
    return uri


def sanitize_episodes(
    raw: Any,
    fallback: dict[str, list[EpisodeTemplate]],
) -> dict[str, list[EpisodeTemplate]]:
    """Validate LLM-proposed episodes against category, OS, command, and URI guardrails."""
    result: dict[str, list[EpisodeTemplate]] = {
        k: [ep.model_copy(deep=True) for ep in v] for k, v in fallback.items()
    }
    if not isinstance(raw, dict):
        return result

    for raw_cat, raw_list in raw.items():
        try:
            cat = ActorCategory(str(raw_cat).strip())
        except ValueError:
            continue
        if cat not in BASELINE_CATEGORIES or not isinstance(raw_list, list):
            continue

        valid_eps: list[EpisodeTemplate] = []
        seen_names: set[str] = set()
        for raw_ep in raw_list[:8]:
            if not isinstance(raw_ep, dict):
                continue
            raw_name = raw_ep.get("name")
            if not isinstance(raw_name, str):
                continue
            ep_name = raw_name.strip().lower()
            if not _EPISODE_NAME_RE.fullmatch(ep_name) or _has_leak_marker(ep_name) or ep_name in seen_names:
                continue

            raw_os = raw_ep.get("os_filter", "any")
            os_filter: Literal["any", "windows", "macos", "linux"] = (
                raw_os if raw_os in ("any", "windows", "macos", "linux") else "any"
            )

            raw_steps = raw_ep.get("steps")
            if not isinstance(raw_steps, list):
                continue

            steps: list[EpisodeStep] = []
            for raw_st in raw_steps[:8]:
                if not isinstance(raw_st, dict):
                    continue
                try:
                    ls = LogSourceType(str(raw_st.get("log_source", "")).strip())
                except ValueError:
                    continue
                raw_note = raw_st.get("note", "")
                note = raw_note.strip()[:80] if isinstance(raw_note, str) and "\n" not in raw_note else ""
                if _has_leak_marker(note):
                    note = ""
                cmd_override = _sanitize_command_override(raw_st.get("command_override"), ls, os_filter)
                uri_override = _sanitize_uri_override(raw_st.get("uri_override"), ls, cat)
                steps.append(
                    EpisodeStep(
                        log_source=ls,
                        note=note,
                        command_override=cmd_override,
                        uri_override=uri_override,
                    )
                )

            if len(steps) < 2:
                continue
            seen_names.add(ep_name)
            valid_eps.append(
                EpisodeTemplate(
                    name=ep_name,
                    actor_category=cat,
                    os_filter=os_filter,
                    steps=steps,
                )
            )

        if valid_eps:
            # If LLM didn't provide an "any" episode for this category, retain fallback coverage for uncovered OSes
            if any(ep.os_filter == "any" for ep in valid_eps):
                result[cat.value] = valid_eps
            else:
                covered_os = {ep.os_filter for ep in valid_eps}
                supplement = [
                    ep.model_copy(deep=True)
                    for ep in fallback.get(cat.value, [])
                    if ep.os_filter == "any" or ep.os_filter not in covered_os
                ]
                result[cat.value] = valid_eps + supplement

    return result


def select_episode_for_actor(
    rng: random.Random,
    actor: MockActor,
    episodes_by_cat: dict[str, list[EpisodeTemplate]],
) -> EpisodeTemplate | None:
    """Select an OS-compatible episode whose steps include >=2 of the actor's log sources."""
    candidates = episodes_by_cat.get(actor.category.value) or []
    if not candidates:
        return None
    allowed = set(actor.log_sources)
    actor_os = actor.endpoint.os_type if actor.endpoint is not None else None

    matching: list[EpisodeTemplate] = []
    for ep in candidates:
        if ep.os_filter != "any" and ep.os_filter != actor_os:
            continue
        if sum(1 for st in ep.steps if st.log_source in allowed) >= 2:
            matching.append(ep)

    if not matching:
        return None
    return rng.choice(matching)


_EPISODES_SYSTEM_PROMPT = """You generate realistic multi-step enterprise work episodes in JSON for baseline security telemetry.
Return a SINGLE JSON object with top-level key "episodes" mapping actor categories to lists of episode objects:
{
  "episodes": {
    "internal_employee": [
      {
        "name": "lowercase_snake_case",
        "os_filter": "any | windows | macos | linux",
        "steps": [
          {"log_source": "idp_auth", "note": "short_step_label"},
          {"log_source": "edr_process", "note": "app_launch", "command_override": "optional OS-matching safe command"}
        ]
      }
    ]
  }
}

Strict rules:
- Use ONLY baseline actor categories (never compromised_endpoint, external_attacker, insider_threat, compromised_service).
- Only set `command_override` on `edr_process` when `os_filter` is "windows", "macos", or "linux" (never on "any"), matching that OS cleanly.
- Each episode must have 2 to 6 valid `log_source` steps.
Return ONLY raw JSON without markdown fences."""


def generate_episodes(
    spec: ArchitectureSpec,
    corporate_domain: str = "corp.example.com",
    industry: str = "saas",
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> dict[str, list[EpisodeTemplate]]:
    """Standalone generator for guarded baseline work episodes (LLM + offline fallback)."""
    fallback = build_fallback_episodes(corporate_domain=corporate_domain, industry=industry)
    if not use_llm:
        return fallback

    client = llm_client
    if client is None:
        cfg = LLMConfig.from_env()
        if cfg is None:
            if allow_fallback:
                return fallback
            raise LLMError("LLM is disabled or unconfigured (strict_llm=True).")
        client = OpenAICompatibleLLMClient(cfg)

    prompt_payload = {
        "architecture": spec.name,
        "industry": industry,
        "corporate_domain": corporate_domain,
        "log_sources": [ls.value for ls in spec.detected_log_sources],
    }
    try:
        raw = client.complete_json(_EPISODES_SYSTEM_PROMPT, json.dumps(prompt_payload, ensure_ascii=False))
    except LLMError:
        if allow_fallback:
            return fallback
        raise

    ep_map = raw.get("episodes") if isinstance(raw.get("episodes"), dict) else raw
    return sanitize_episodes(ep_map, fallback)
