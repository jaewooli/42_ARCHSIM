"""Custom Attack Scenario DSL (YAML + LLM/offline compiler) with strict MITRE, OS, and protocol guardrails."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from archsim.catalog import ASSET_CATALOG, AttackScenarioSpec
from archsim.llm import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    LogSourceType,
    Severity,
)

THREAT_CATEGORIES: frozenset[ActorCategory] = frozenset(
    {
        ActorCategory.EXTERNAL_ATTACKER,
        ActorCategory.COMPROMISED_ENDPOINT,
        ActorCategory.INSIDER_THREAT,
        ActorCategory.COMPROMISED_SERVICE,
    }
)

_SCENARIO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
_EVENT_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_MITRE_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_RFC1035_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_WIN_ONLY_MARKERS = (".exe", "c:\\", "powershell", "pwsh", "cmd.exe")
_UNIX_ONLY_MARKERS = ("/etc/", "/bin/", "/usr/", "/opt/", "/tmp/", "/home/", "/users/")


def _no_crlf(val: str, field_name: str) -> str:
    if "\n" in val or "\r" in val:
        raise ValueError(f"'{field_name}' must not contain newline characters.")
    return val


def _is_valid_rfc1035(qname: str) -> bool:
    expanded = (
        qname.replace("{domain}", "example.com")
        .replace("{service}", "api")
        .replace("{user}", "user")
        .strip(".")
        .lower()
    )
    if not expanded or len(expanded) > 253 or "." not in expanded:
        return False
    return all(_RFC1035_LABEL_RE.fullmatch(lbl) for lbl in expanded.split("."))


class CustomScenarioStep(BaseModel):
    """Single step in a custom attack scenario DSL."""

    log_source: LogSourceType
    mitre_tactic: str = Field(..., min_length=1, max_length=64)
    mitre_technique: str
    event_type: str
    action: str = Field(..., min_length=1, max_length=64)
    outcome: Literal["success", "failure", "blocked", "alert"] = "alert"
    severity: Severity = Severity.HIGH
    delay_seconds: int = Field(default=30, ge=0, le=3600)
    preferred_asset_types: list[AssetType] = Field(default_factory=list)
    os_filter: Literal["any", "windows", "macos", "linux"] = "any"
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("mitre_tactic", "action")
    @classmethod
    def _clean_short_str(cls, val: str, info: Any) -> str:
        cleaned = _no_crlf(val.strip(), info.field_name)
        if not cleaned:
            raise ValueError(f"'{info.field_name}' must not be empty.")
        return cleaned

    @field_validator("mitre_technique")
    @classmethod
    def _check_technique(cls, val: str) -> str:
        tech = val.strip().upper()
        if not _MITRE_TECH_RE.fullmatch(tech):
            raise ValueError(f"Invalid MITRE ATT&CK technique '{val}'. Expected format Txxxx or Txxxx.xxx.")
        return tech

    @field_validator("event_type")
    @classmethod
    def _check_event_type(cls, val: str) -> str:
        cleaned = val.strip().lower()
        if not _EVENT_TYPE_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid event_type '{val}'. Use lowercase slug characters.")
        return cleaned

    @field_validator("details")
    @classmethod
    def _check_details_primitives(cls, val: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in val.items():
            key = _no_crlf(str(k).strip(), "details_key")
            if not key or len(key) > 64:
                raise ValueError(f"Invalid details key '{k}'.")
            if isinstance(v, (bool, int, float)) or v is None:
                out[key] = v
            elif isinstance(v, str):
                out[key] = _no_crlf(v, f"details.{key}")[:512]
            elif isinstance(v, list):
                cleaned_list: list[Any] = []
                for item in v[:32]:
                    if isinstance(item, str):
                        cleaned_list.append(_no_crlf(item, f"details.{key}[]")[:256])
                    elif isinstance(item, (bool, int, float)):
                        cleaned_list.append(item)
                    else:
                        raise ValueError(f"Unsupported list item type in 'details.{key}'.")
                out[key] = cleaned_list
            else:
                raise ValueError(f"Unsupported value type for 'details.{key}' (must be scalar or list).")
        return out

    @model_validator(mode="after")
    def _check_cross_field_guardrails(self) -> CustomScenarioStep:
        if self.os_filter in ("macos", "linux"):
            for k in ("command_line", "file_path", "process_name"):
                v = str(self.details.get(k, "")).lower()
                if v and any(m in v for m in _WIN_ONLY_MARKERS):
                    raise ValueError(f"Windows marker in '{k}' is incompatible with os_filter='{self.os_filter}'.")
        elif self.os_filter == "windows":
            for k in ("command_line", "file_path"):
                v = str(self.details.get(k, "")).lower()
                if v and any(m in v for m in _UNIX_ONLY_MARKERS):
                    raise ValueError(f"Unix path marker in '{k}' is incompatible with os_filter='windows'.")

        if self.log_source in (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS) and "query_name" in self.details:
            qname = str(self.details["query_name"])
            if not _is_valid_rfc1035(qname):
                raise ValueError(f"Invalid RFC 1035 query_name '{qname}' in DNS step.")

        if self.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF) and "uri_path" in self.details:
            uri = str(self.details["uri_path"]).strip()
            if not uri.startswith("/") or re.search(r"\s", uri) or ".." in uri:
                raise ValueError(f"Invalid uri_path '{uri}' in HTTP/WAF step.")

        return self


class CustomAttackScenario(BaseModel):
    """User-defined or LLM-compiled MITRE ATT&CK kill chain."""

    id: str
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    actor_category: ActorCategory
    required_any_assets: list[AssetType] = Field(default_factory=list)
    steps: list[CustomScenarioStep] = Field(..., min_length=1, max_length=20)

    @field_validator("id")
    @classmethod
    def _check_id(cls, val: str) -> str:
        cleaned = val.strip().lower()
        if not _SCENARIO_ID_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid scenario id '{val}'. Expected lowercase slug (2..48 chars).")
        return cleaned

    @field_validator("name", "description")
    @classmethod
    def _check_text(cls, val: str, info: Any) -> str:
        return _no_crlf(val.strip(), info.field_name)

    @field_validator("actor_category")
    @classmethod
    def _check_threat_category(cls, val: ActorCategory) -> ActorCategory:
        if val not in THREAT_CATEGORIES:
            allowed = ", ".join(sorted(c.value for c in THREAT_CATEGORIES))
            raise ValueError(f"actor_category '{val.value}' must be a threat category ({allowed}).")
        return val

    def to_attack_scenario_spec(self) -> AttackScenarioSpec:
        """Convert DSL model to catalog AttackScenarioSpec for predictor rules."""
        req_assets: list[AssetType] = list(dict.fromkeys(self.required_any_assets))
        if not req_assets:
            for st in self.steps:
                for asset in st.preferred_asset_types:
                    if asset not in req_assets:
                        req_assets.append(asset)
        if not req_assets:
            step_sources = {st.log_source for st in self.steps}
            for asset, meta in ASSET_CATALOG.items():
                if any(ls in step_sources for ls in meta.log_sources):
                    req_assets.append(asset)

        tactics = tuple(dict.fromkeys(st.mitre_tactic for st in self.steps))
        techniques = tuple(dict.fromkeys(st.mitre_technique for st in self.steps))
        sources = tuple(dict.fromkeys(st.log_source for st in self.steps))
        return AttackScenarioSpec(
            id=self.id,
            name=self.name,
            description=self.description or self.name,
            actor_category=self.actor_category,
            mitre_tactics=tactics,
            mitre_techniques=techniques,
            required_any_assets=tuple(req_assets),
            required_log_sources=sources,
        )


def _extract_raw_scenario_items(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        if "scenarios" in data and isinstance(data["scenarios"], list):
            items = data["scenarios"]
        elif "id" in data and "steps" in data:
            items = [data]
        else:
            raise ValueError("Custom scenario YAML must contain 'scenarios' list or top-level 'id' + 'steps'.")
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("Custom scenario YAML must parse to a mapping or list of scenarios.")

    if not items:
        raise ValueError("Custom scenario YAML contains no scenarios.")
    if any(not isinstance(it, dict) for it in items):
        raise ValueError("Each custom scenario entry must be a YAML mapping.")
    return items


def load_custom_scenarios_yaml(text: str) -> dict[str, CustomAttackScenario]:
    """Strictly parse and validate one or more custom scenarios from YAML text."""
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid custom scenario YAML: {exc}") from exc

    items = _extract_raw_scenario_items(raw)
    scenarios: dict[str, CustomAttackScenario] = {}
    for item in items:
        try:
            sc = CustomAttackScenario.model_validate(item)
        except ValidationError as exc:
            raise ValueError(f"Invalid custom scenario DSL: {exc}") from exc
        if sc.id in scenarios:
            raise ValueError(f"Duplicate custom scenario id '{sc.id}'.")
        scenarios[sc.id] = sc
    return scenarios


def load_custom_scenarios_path(path: Path | str) -> dict[str, CustomAttackScenario]:
    """Load and validate custom scenarios from a YAML file."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Custom scenario file not found: {p}")
    return load_custom_scenarios_yaml(p.read_text(encoding="utf-8"))


def _slug_id(prompt: str) -> str:
    ascii_slug = re.sub(r"[^a-z0-9]+", "_", prompt.lower()).strip("_")[:40]
    if len(ascii_slug) >= 4 and _SCENARIO_ID_RE.fullmatch(ascii_slug):
        return ascii_slug
    return "custom_attack_chain"


def build_fallback_custom_scenario(prompt: str, spec: ArchitectureSpec) -> CustomAttackScenario:
    """Deterministically compile a realistic CustomAttackScenario from NL prompt & architecture assets."""
    low = prompt.lower()
    detected = set(spec.detected_log_sources)
    sc_id = _slug_id(prompt)
    if sc_id == "custom_attack_chain":
        if any(k in low for k in ("kms", "암호키", "키 비활성", "secret", "vault")):
            sc_id = "custom_kms_secret_tamper"
        elif any(k in low for k in ("k8s", "kubernetes", "pod", "컨테이너", "쿠버네티스")):
            sc_id = "custom_k8s_workload_abuse"
        elif any(k in low for k in ("s3", "bucket", "storage", "스토리지", "버킷")):
            sc_id = "custom_s3_data_exfil"
        elif any(k in low for k in ("db", "sql", "database", "데이터베이스")):
            sc_id = "custom_db_exfil_chain"
        elif any(k in low for k in ("dns", "tunnel", "터널")):
            sc_id = "custom_dns_tunnel_chain"

    steps: list[CustomScenarioStep] = []
    actor_cat = ActorCategory.INSIDER_THREAT

    # Prioritize scenario composition matching both prompt intent and actually detected log sources
    if any(k in low for k in ("kms", "iam", "권한", "role", "secret", "vault", "키")):
        actor_cat = ActorCategory.COMPROMISED_SERVICE
        if LogSourceType.IAM_AUDIT in detected:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.IAM_AUDIT,
                    mitre_tactic="Privilege Escalation",
                    mitre_technique="T1098",
                    event_type="iam_policy_tamper",
                    action="iam:PutRolePolicy",
                    severity=Severity.HIGH,
                    delay_seconds=0,
                    preferred_asset_types=[AssetType.IAM, AssetType.SECRETS_MANAGER],
                    details={"target_role": "{service}-role", "policy_name": "InlineAdminAccess", "region": "ap-northeast-2"},
                )
            )
        if LogSourceType.CLOUD_AUDIT in detected:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.CLOUD_AUDIT,
                    mitre_tactic="Impact",
                    mitre_technique="T1485",
                    event_type="kms_key_disable",
                    action="kms:DisableKey",
                    severity=Severity.CRITICAL,
                    delay_seconds=45,
                    preferred_asset_types=[AssetType.SECRETS_MANAGER, AssetType.KUBERNETES, AssetType.IAM],
                    details={"api_operation": "kms:DisableKey", "key_id": "alias/{service}-data-key", "region": "ap-northeast-2"},
                )
            )

    if any(k in low for k in ("k8s", "kubernetes", "pod", "컨테이너", "쿠버네티스")) and LogSourceType.K8S_AUDIT in detected:
        actor_cat = ActorCategory.COMPROMISED_SERVICE
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.K8S_AUDIT,
                mitre_tactic="Execution",
                mitre_technique="T1609",
                event_type="k8s_custom_exec",
                action="create:pods/exec",
                severity=Severity.HIGH,
                delay_seconds=30,
                preferred_asset_types=[AssetType.KUBERNETES],
                details={"verb": "create", "resource": "pods/exec", "namespace": "{namespace}", "pod": "{service}-pod"},
            )
        )

    if any(k in low for k in ("s3", "bucket", "storage", "스토리지", "버킷", "유출", "exfil")) and LogSourceType.STORAGE_ACCESS in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.STORAGE_ACCESS,
                mitre_tactic="Exfiltration",
                mitre_technique="T1530",
                event_type="storage_bulk_extract",
                action="GetObject",
                severity=Severity.HIGH,
                delay_seconds=50,
                preferred_asset_types=[AssetType.OBJECT_STORAGE],
                details={"bucket": "{bucket}", "objects_downloaded": 250, "bytes_transferred": 512000000},
            )
        )

    if any(k in low for k in ("db", "sql", "database", "데이터베이스", "유출", "exfil")) and LogSourceType.DB_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.DB_AUDIT,
                mitre_tactic="Collection",
                mitre_technique="T1530",
                event_type="custom_db_bulk_read",
                action="select",
                severity=Severity.HIGH,
                delay_seconds=45,
                preferred_asset_types=[AssetType.DATABASE, AssetType.DATA_WAREHOUSE],
                details={"database": "{db_name}", "sql_statement": "SELECT * FROM audit_records LIMIT 50000;", "rows_returned": 50000},
            )
        )

    if any(k in low for k in ("web", "waf", "http", "api", "ssrf", "웹", "브루트", "탈취", "외부")) and (
        LogSourceType.HTTP_ACCESS in detected or LogSourceType.WAF in detected
    ):
        actor_cat = ActorCategory.EXTERNAL_ATTACKER
        http_src = LogSourceType.WAF if LogSourceType.WAF in detected else LogSourceType.HTTP_ACCESS
        steps.append(
            CustomScenarioStep(
                log_source=http_src,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="custom_api_exploit",
                action="block" if http_src == LogSourceType.WAF else "post",
                outcome="blocked" if http_src == LogSourceType.WAF else "alert",
                severity=Severity.HIGH,
                delay_seconds=0,
                preferred_asset_types=[AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.WEB_APP, AssetType.API_GATEWAY],
                details={"http_method": "POST", "uri_path": "/api/v1/export", "status_code": 403 if http_src == LogSourceType.WAF else 200},
            )
        )

    if not steps:
        # Generic fallback grounded in first available architecture log source
        first_src = next(iter(spec.detected_log_sources), LogSourceType.HTTP_ACCESS)
        steps.append(
            CustomScenarioStep(
                log_source=first_src,
                mitre_tactic="Discovery",
                mitre_technique="T1087",
                event_type="custom_recon_activity",
                action="probe",
                severity=Severity.MEDIUM,
                delay_seconds=0,
                details={"summary": "architecture_targeted_probe", "domain": "{domain}"},
            )
        )

    return CustomAttackScenario(
        id=sc_id,
        name=prompt.strip()[:120] or "Custom Attack Scenario",
        description=f"Compiled from prompt: {prompt.strip()[:240]}",
        actor_category=actor_cat,
        steps=steps,
    )


_DSL_SYSTEM_PROMPT = """You compile a natural-language threat description into a strict ArchSim CustomAttackScenario JSON object.
Return a SINGLE JSON object matching this schema:
{
  "id": "lowercase_snake_case",
  "name": "Short Scenario Title",
  "description": "One-sentence description",
  "actor_category": "external_attacker | compromised_endpoint | insider_threat | compromised_service",
  "required_any_assets": ["database", "object_storage"],
  "steps": [
    {
      "log_source": "valid log_source from architecture",
      "mitre_tactic": "Collection",
      "mitre_technique": "T1530",
      "event_type": "lowercase_slug",
      "action": "select | GetObject | ecr:PutImage | ...",
      "outcome": "alert | failure | blocked | success",
      "severity": "low | medium | high | critical",
      "delay_seconds": 30,
      "os_filter": "any | windows | macos | linux",
      "details": {"key": "value"}
    }
  ]
}

Strict rules:
- actor_category MUST be one of external_attacker, compromised_endpoint, insider_threat, compromised_service.
- mitre_technique MUST match Txxxx or Txxxx.xxx.
- Use ONLY log_sources present in the input architecture.
- You may use placeholders {domain}, {user}, {db_name}, {bucket}, {namespace}, {service} inside string details.
- Never put .exe or C:\\ in steps with os_filter macos/linux, and never emit invalid DNS domains.
Return ONLY raw JSON without markdown fences."""


def _sanitize_llm_scenario_payload(
    raw: Any,
    fallback: CustomAttackScenario,
) -> CustomAttackScenario:
    if not isinstance(raw, dict):
        return fallback

    raw_id = str(raw.get("id") or fallback.id).strip().lower()
    sc_id = raw_id if _SCENARIO_ID_RE.fullmatch(raw_id) else _slug_id(raw_id or fallback.id)
    if not _SCENARIO_ID_RE.fullmatch(sc_id):
        sc_id = fallback.id

    name_raw = raw.get("name")
    name = name_raw.strip()[:120] if isinstance(name_raw, str) and name_raw.strip() and "\n" not in name_raw else fallback.name
    desc_raw = raw.get("description")
    desc = desc_raw.strip()[:500] if isinstance(desc_raw, str) and "\n" not in desc_raw else fallback.description

    raw_cat = str(raw.get("actor_category") or "").strip()
    try:
        cat = ActorCategory(raw_cat)
        if cat not in THREAT_CATEGORIES:
            cat = fallback.actor_category
    except ValueError:
        cat = fallback.actor_category

    req_assets: list[AssetType] = []
    if isinstance(raw.get("required_any_assets"), list):
        for a in raw["required_any_assets"]:
            try:
                req_assets.append(AssetType(str(a).strip()))
            except ValueError:
                continue

    valid_steps: list[CustomScenarioStep] = []
    if isinstance(raw.get("steps"), list):
        for raw_step in raw["steps"][:20]:
            if not isinstance(raw_step, dict):
                continue
            try:
                valid_steps.append(CustomScenarioStep.model_validate(raw_step))
            except ValidationError:
                continue

    if not valid_steps:
        valid_steps = list(fallback.steps)

    return CustomAttackScenario(
        id=sc_id,
        name=name,
        description=desc,
        actor_category=cat,
        required_any_assets=req_assets,
        steps=valid_steps,
    )


def generate_custom_scenario_from_prompt(
    prompt: str,
    spec: ArchitectureSpec,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> CustomAttackScenario:
    """Compile a natural-language attack description into a guarded CustomAttackScenario."""
    cleaned_prompt = prompt.strip()
    if not cleaned_prompt:
        raise ValueError("Custom scenario prompt must not be empty.")

    fallback = build_fallback_custom_scenario(cleaned_prompt, spec)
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

    payload = {
        "prompt": cleaned_prompt,
        "architecture": spec.name,
        "detected_log_sources": [ls.value for ls in spec.detected_log_sources],
        "components": [{"id": c.id, "type": c.type.value} for c in spec.components[:25]],
    }
    try:
        raw = client.complete_json(_DSL_SYSTEM_PROMPT, json.dumps(payload, ensure_ascii=False))
    except LLMError:
        if allow_fallback:
            return fallback
        raise

    return _sanitize_llm_scenario_payload(raw, fallback)
