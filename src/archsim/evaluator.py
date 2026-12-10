"""Detection Benchmark Evaluator & Safe Sigma Rule Engine for WBS 4.3."""

from __future__ import annotations

import fnmatch
import math
import re
import statistics
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional, Union

import yaml
from pydantic import BaseModel, Field, field_validator

from archsim.models import LogSourceType, SecurityEvent

SigmaLevel = Literal["informational", "low", "medium", "high", "critical"]

_VALID_SIGMA_LEVELS: frozenset[str] = frozenset({"informational", "low", "medium", "high", "critical"})
_ALLOWED_MODIFIERS: frozenset[str] = frozenset(
    {"contains", "startswith", "endswith", "all", "cased", "re", "gt", "gte", "lt", "lte", "exists"}
)
_NUMERIC_MODIFIERS: frozenset[str] = frozenset({"gt", "gte", "lt", "lte"})
_STRING_MODIFIERS: frozenset[str] = frozenset({"contains", "startswith", "endswith", "re"})
_MAX_AST_DEPTH = 64

# Anti-cheating guard: Sigma selectors/keywords MUST NEVER see ground-truth labels
_FORBIDDEN_FIELDS: frozenset[str] = frozenset({"labels", "archsim_ground_truth", "enrichments"})

_AWS_LOG_SOURCES: frozenset[LogSourceType] = frozenset(
    {LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT, LogSourceType.STORAGE_ACCESS}
)

_CATEGORY_MAP: dict[str, frozenset[LogSourceType]] = {
    "process_creation": frozenset({LogSourceType.EDR_PROCESS}),
    "process_access": frozenset({LogSourceType.EDR_PROCESS}),
    "file_event": frozenset({LogSourceType.EDR_FILE}),
    "file_change": frozenset({LogSourceType.EDR_FILE}),
    "file_access": frozenset({LogSourceType.EDR_FILE}),
    "network_connection": frozenset({LogSourceType.EDR_NETWORK, LogSourceType.FIREWALL}),
    "dns_query": frozenset({LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY}),
    "dns": frozenset({LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY}),
    "webserver": frozenset({LogSourceType.HTTP_ACCESS, LogSourceType.WAF}),
    "proxy": frozenset({LogSourceType.HTTP_ACCESS, LogSourceType.WAF}),
    "firewall": frozenset({LogSourceType.FIREWALL, LogSourceType.WAF}),
    "authentication": frozenset({LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH, LogSourceType.SSH_AUTH}),
    "email": frozenset({LogSourceType.EMAIL_SECURITY}),
    "database": frozenset({LogSourceType.DB_AUDIT}),
    "iam": frozenset({LogSourceType.IAM_AUDIT}),
    "storage": frozenset({LogSourceType.STORAGE_ACCESS}),
}

_PRODUCT_MAP: dict[str, frozenset[LogSourceType]] = {
    "aws": _AWS_LOG_SOURCES,
    "cloudtrail": _AWS_LOG_SOURCES,
    "okta": frozenset({LogSourceType.IDP_AUTH}),
    "kubernetes": frozenset({LogSourceType.K8S_AUDIT}),
    "k8s_audit": frozenset({LogSourceType.K8S_AUDIT}),
    "crowdstrike": frozenset(
        {LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE, LogSourceType.EDR_NETWORK, LogSourceType.EDR_DNS}
    ),
    "windows": frozenset(
        {LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE, LogSourceType.EDR_NETWORK, LogSourceType.EDR_DNS}
    ),
    "linux": frozenset(
        {
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_FILE,
            LogSourceType.EDR_NETWORK,
            LogSourceType.EDR_DNS,
            LogSourceType.SSH_AUTH,
        }
    ),
    "macos": frozenset(
        {LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE, LogSourceType.EDR_NETWORK, LogSourceType.EDR_DNS}
    ),
}

_SERVICE_MAP: dict[str, frozenset[LogSourceType]] = {
    "cloudtrail": _AWS_LOG_SOURCES,
    "iam": frozenset({LogSourceType.IAM_AUDIT}),
    "s3": frozenset({LogSourceType.STORAGE_ACCESS}),
    "dns": frozenset({LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY}),
    "sshd": frozenset({LogSourceType.SSH_AUTH}),
    "audit": frozenset({LogSourceType.K8S_AUDIT}),
    "k8s_audit": frozenset({LogSourceType.K8S_AUDIT}),
    "okta": frozenset({LogSourceType.IDP_AUTH}),
    "waf": frozenset({LogSourceType.WAF}),
    "nginx": frozenset({LogSourceType.HTTP_ACCESS}),
    "github_actions": frozenset({LogSourceType.CICD_AUDIT}),
    "cicd": frozenset({LogSourceType.CICD_AUDIT}),
    "email": frozenset({LogSourceType.EMAIL_SECURITY}),
}

_DIRECT_EVENT_ATTRS: frozenset[str] = frozenset(
    {
        "event_id",
        "vendor",
        "event_type",
        "action",
        "outcome",
        "actor_id",
        "username",
        "src_ip",
        "dst_ip",
        "dst_component",
        "hostname",
        "edr_agent_id",
        "correlation_id",
    }
)

_SIGMA_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "image": ("process_name",),
    "imagefilename": ("process_name",),
    "parentimage": ("parent_process",),
    "parentbasefilename": ("parent_process",),
    "commandline": ("command_line",),
    "targetfilename": ("file_path",),
    "queryname": ("query_name", "dst_domain"),
    "domainname": ("query_name", "dst_domain"),
    "querytype": ("query_type",),
    "requesttype": ("query_type",),
    "destinationip": ("dst_ip",),
    "remoteaddressip4": ("dst_ip",),
    "sourceip": ("src_ip",),
    "sourceipaddress": ("src_ip",),
    "destinationport": ("dst_port",),
    "remoteport": ("dst_port",),
    "user": ("username",),
    "username": ("username",),
    "computer": ("hostname",),
    "computername": ("hostname",),
    "cs-uri-stem": ("uri_path",),
    "uri": ("uri_path",),
    "c-useragent": ("user_agent",),
    "useragent": ("user_agent",),
    "sc-status": ("status_code",),
    "cs-method": ("http_method",),
    "targetuser": ("target_user", "target_username"),
}

_ALL_LOG_SOURCES: dict[str, LogSourceType] = {ls.value: ls for ls in LogSourceType}
_MITRE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _slugify(text: str) -> str:
    slug = _SLUG_RE.sub("-", text.strip().lower()).strip("-")
    return slug or "sigma-rule"


# ---------------------------------------------------------------------------
# Public Pydantic Models
# ---------------------------------------------------------------------------


class SigmaRule(BaseModel):
    """Validated Sigma detection rule definition."""

    id: str
    title: str
    status: str = "experimental"
    description: str = ""
    level: SigmaLevel = "medium"
    logsource: dict[str, str] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    detection: dict[str, Any]
    mitre_techniques: list[str] = Field(default_factory=list)


class DetectionAlert(BaseModel):
    """External SIEM/EDR alert matched to a simulated event by `event_id`."""

    rule_id: str
    rule_title: str = ""
    event_id: str
    detected_at: Optional[datetime] = None
    severity: Optional[str] = None

    @field_validator("detected_at", mode="after")
    @classmethod
    def _normalize_detected_at_utc(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is not None and v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


class RuleMetrics(BaseModel):
    """Per-rule confusion metrics and precision/recall/F1."""

    rule_id: str
    rule_title: str = ""
    level: str = "medium"
    total_matches: int = 0
    true_positives: int = 0
    false_positives: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    mitre_techniques_detected: list[str] = Field(default_factory=list)


class TechniqueCoverage(BaseModel):
    """Detection coverage for a single MITRE ATT&CK technique."""

    technique_id: str
    total_events: int
    detected_events: int
    recall: float
    detected: bool
    triggered_rules: list[str] = Field(default_factory=list)


class TacticCoverage(BaseModel):
    """Detection coverage for a single MITRE ATT&CK tactic."""

    tactic: str
    total_events: int
    detected_events: int
    recall: float
    detected: bool
    triggered_rules: list[str] = Field(default_factory=list)


class KillChainCoverage(BaseModel):
    """MTTD & kill-chain progression metrics for one simulated attack campaign."""

    campaign_id: str
    scenario_id: str
    actor_id: str
    first_malicious_ts: datetime
    first_detected_ts: Optional[datetime] = None
    ttd_seconds: Optional[float] = None
    total_steps: int
    detected_steps: int
    step_coverage_ratio: float
    detected: bool
    early_detection: bool


class BenchmarkReport(BaseModel):
    """Complete Ground-Truth detection efficacy, MTTD, and MITRE coverage report."""

    total_events: int = 0
    malicious_events: int = 0
    benign_events: int = 0
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0
    total_alerts: int = 0
    rules_evaluated: int = 0

    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    false_positive_rate: float = 0.0
    alert_duplication_ratio: float = 0.0

    total_campaigns: int = 0
    detected_campaigns: int = 0
    campaign_detection_rate: float = 0.0
    mttd_seconds: Optional[float] = None
    median_ttd_seconds: Optional[float] = None
    mean_kill_chain_coverage: float = 0.0
    kill_chains: list[KillChainCoverage] = Field(default_factory=list)

    mitre_techniques_total: int = 0
    mitre_techniques_covered: int = 0
    mitre_technique_coverage_rate: float = 0.0
    mitre_technique_coverage: dict[str, TechniqueCoverage] = Field(default_factory=dict)
    mitre_tactic_coverage: dict[str, TacticCoverage] = Field(default_factory=dict)

    per_rule: list[RuleMetrics] = Field(default_factory=list)
    unmatched_alert_ids: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Compiled Sigma AST & Matcher
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _FieldMatcher:
    field_name: str
    modifiers: frozenset[str]
    require_all: bool
    cased: bool
    expected_values: tuple[Any, ...]
    compiled_regexes: tuple[re.Pattern[str], ...] = ()
    numeric_thresholds: tuple[float, ...] = ()


@dataclass(frozen=True)
class _SelectionBlock:
    """Matches if ANY dict-branch matches (OR across list of dicts, AND inside each dict)."""

    branches: tuple[tuple[_FieldMatcher, ...], ...] = ()
    keywords: tuple[str, ...] = ()
    is_keyword_only: bool = False


@dataclass(frozen=True)
class _IdentNode:
    name: str


@dataclass(frozen=True)
class _NotNode:
    child: _ConditionNode


@dataclass(frozen=True)
class _AndNode:
    left: _ConditionNode
    right: _ConditionNode


@dataclass(frozen=True)
class _OrNode:
    left: _ConditionNode
    right: _ConditionNode


@dataclass(frozen=True)
class _QuantifierNode:
    mode: Literal["1", "all"]
    target_keys: tuple[str, ...]


_ConditionNode = Union[_IdentNode, _NotNode, _AndNode, _OrNode, _QuantifierNode]

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_*.-]+|\S")


def _tokenize_condition(condition: str) -> list[str]:
    tokens = _TOKEN_RE.findall(condition.strip())
    if not tokens:
        raise ValueError("Sigma condition must not be empty.")
    for tok in tokens:
        if tok not in ("(", ")") and not re.fullmatch(r"[A-Za-z0-9_*.-]+", tok):
            raise ValueError(f"Unsupported token '{tok}' in Sigma condition '{condition}'.")
    return tokens


class _ConditionParser:
    def __init__(self, tokens: list[str], selection_keys: list[str], raw_condition: str) -> None:
        self.tokens = tokens
        self.pos = 0
        self.selection_keys = selection_keys
        self.selection_key_set = set(selection_keys)
        self.raw_condition = raw_condition

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> _ConditionNode:
        node = self._parse_or(depth=0)
        if self.pos != len(self.tokens):
            raise ValueError(
                f"Unexpected trailing token '{self.tokens[self.pos]}' in Sigma condition '{self.raw_condition}'."
            )
        return node

    def _parse_or(self, depth: int) -> _ConditionNode:
        if depth > _MAX_AST_DEPTH:
            raise ValueError("Sigma condition exceeds maximum nesting depth.")
        node = self._parse_and(depth + 1)
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._consume()
            right = self._parse_and(depth + 1)
            node = _OrNode(node, right)
        return node

    def _parse_and(self, depth: int) -> _ConditionNode:
        if depth > _MAX_AST_DEPTH:
            raise ValueError("Sigma condition exceeds maximum nesting depth.")
        node = self._parse_not(depth + 1)
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._consume()
            right = self._parse_not(depth + 1)
            node = _AndNode(node, right)
        return node

    def _parse_not(self, depth: int) -> _ConditionNode:
        if depth > _MAX_AST_DEPTH:
            raise ValueError("Sigma condition exceeds maximum nesting depth.")
        if (tok := self._peek()) is not None and tok.lower() == "not":
            self._consume()
            return _NotNode(self._parse_not(depth + 1))
        return self._parse_primary(depth + 1)

    def _parse_primary(self, depth: int) -> _ConditionNode:
        if depth > _MAX_AST_DEPTH:
            raise ValueError("Sigma condition exceeds maximum nesting depth.")
        tok = self._peek()
        if tok is None:
            raise ValueError(f"Unexpected end of Sigma condition '{self.raw_condition}'.")
        if tok == "(":
            self._consume()
            inner = self._parse_or(depth + 1)
            if self._peek() != ")":
                raise ValueError(f"Unclosed '(' in Sigma condition '{self.raw_condition}'.")
            self._consume()
            return inner
        if tok == ")":
            raise ValueError(f"Unexpected ')' in Sigma condition '{self.raw_condition}'.")

        lower_tok = tok.lower()
        if lower_tok in ("1", "all"):
            next_tok = self.tokens[self.pos + 1].lower() if self.pos + 1 < len(self.tokens) else None
            if next_tok == "of":
                mode: Literal["1", "all"] = "1" if lower_tok == "1" else "all"
                self._consume()  # 1 | all
                self._consume()  # of
                target = self._peek()
                if target is None or target in ("(", ")") or target.lower() in ("and", "or", "not"):
                    raise ValueError(f"Expected 'them' or selection pattern after '{mode} of' in '{self.raw_condition}'.")
                self._consume()
                if target.lower() == "them":
                    matched = tuple(self.selection_keys)
                else:
                    matched = tuple(k for k in self.selection_keys if fnmatch.fnmatchcase(k, target))
                if not matched:
                    raise ValueError(
                        f"Quantifier '{mode} of {target}' matches no selection blocks in '{self.raw_condition}'."
                    )
                return _QuantifierNode(mode=mode, target_keys=matched)

        if lower_tok in ("and", "or", "not", "of", "them", "1", "all"):
            raise ValueError(f"Unexpected keyword '{tok}' in Sigma condition '{self.raw_condition}'.")

        ident = self._consume()
        if ident not in self.selection_key_set:
            raise ValueError(f"Undefined selection '{ident}' referenced in Sigma condition '{self.raw_condition}'.")
        return _IdentNode(ident)


def _compile_field_matcher(raw_key: str, raw_value: Any) -> _FieldMatcher:
    parts = raw_key.split("|")
    field_name = parts[0].strip()
    if not field_name:
        raise ValueError(f"Empty Sigma field selector in '{raw_key}'.")

    mods = [m.strip().lower() for m in parts[1:] if m.strip()]
    unknown = [m for m in mods if m not in _ALLOWED_MODIFIERS]
    if unknown:
        raise ValueError(f"Unsupported Sigma modifier(s) {unknown} in field '{raw_key}'.")

    mod_set = frozenset(mods)
    if field_name.lower() in _FORBIDDEN_FIELDS or field_name.lower().startswith("labels."):
        raise ValueError(f"Field '{field_name}' is restricted and cannot be targeted by Sigma rules.")

    require_all = "all" in mod_set
    cased = "cased" in mod_set
    values = tuple(raw_value) if isinstance(raw_value, list) else (raw_value,)
    if not values:
        raise ValueError(f"Sigma selector '{raw_key}' must contain at least one value.")

    num_mods = mod_set & _NUMERIC_MODIFIERS
    str_mods = mod_set & _STRING_MODIFIERS
    if num_mods and (str_mods or "exists" in mod_set):
        raise ValueError(f"Cannot combine numeric modifier {sorted(num_mods)} with string/exists modifiers in '{raw_key}'.")
    if "exists" in mod_set and (len(values) != 1 or not isinstance(values[0], bool)):
        raise ValueError(f"Sigma 'exists' modifier expects a single boolean value in '{raw_key}'.")

    compiled_regexes: tuple[re.Pattern[str], ...] = ()
    if "re" in mod_set:
        if len(str_mods) > 1:
            raise ValueError(f"Cannot combine 're' with {sorted(str_mods - {'re'})} in '{raw_key}'.")
        flags = 0 if cased else re.IGNORECASE
        patterns: list[re.Pattern[str]] = []
        for val in values:
            try:
                patterns.append(re.compile(str(val), flags))
            except re.error as exc:
                raise ValueError(f"Invalid regex '{val}' in Sigma field '{raw_key}': {exc}") from exc
        compiled_regexes = tuple(patterns)

    thresholds: tuple[float, ...] = ()
    if num_mods:
        if len(num_mods) > 1:
            raise ValueError(f"Multiple conflicting numeric comparison modifiers in '{raw_key}'.")
        parsed_nums: list[float] = []
        for val in values:
            if isinstance(val, bool) or not isinstance(val, (int, float, str)):
                raise ValueError(f"Numeric modifier in '{raw_key}' requires numeric threshold, got {val!r}.")
            try:
                fval = float(val)
            except ValueError as exc:
                raise ValueError(f"Invalid numeric threshold '{val}' in '{raw_key}'.") from exc
            if not math.isfinite(fval):
                raise ValueError(f"Non-finite threshold '{val}' in '{raw_key}'.")
            parsed_nums.append(fval)
        thresholds = tuple(parsed_nums)

    return _FieldMatcher(
        field_name=field_name,
        modifiers=mod_set,
        require_all=require_all,
        cased=cased,
        expected_values=values,
        compiled_regexes=compiled_regexes,
        numeric_thresholds=thresholds,
    )


def _compile_selection(name: str, raw_sel: Any) -> _SelectionBlock:
    if isinstance(raw_sel, dict):
        if not raw_sel:
            raise ValueError(f"Sigma selection '{name}' must not be an empty mapping.")
        branch = tuple(_compile_field_matcher(str(k), v) for k, v in raw_sel.items())
        return _SelectionBlock(branches=(branch,), is_keyword_only=False)

    if isinstance(raw_sel, list):
        if not raw_sel:
            raise ValueError(f"Sigma selection '{name}' must not be an empty list.")
        if all(isinstance(item, dict) for item in raw_sel):
            branches = []
            for item in raw_sel:
                if not item:
                    raise ValueError(f"Sigma selection '{name}' contains an empty dict branch.")
                branches.append(tuple(_compile_field_matcher(str(k), v) for k, v in item.items()))
            return _SelectionBlock(branches=tuple(branches), is_keyword_only=False)
        if any(isinstance(item, dict) for item in raw_sel):
            raise ValueError(f"Sigma selection '{name}' cannot mix dicts and scalar keywords in one list.")
        return _SelectionBlock(keywords=tuple(str(item) for item in raw_sel), is_keyword_only=True)

    raise ValueError(f"Sigma selection '{name}' must be a dict or list, got {type(raw_sel).__name__}.")


@dataclass(frozen=True)
class _CompiledSigmaRule:
    rule: SigmaRule
    allowed_sources: frozenset[LogSourceType] | None  # None = matches any source
    strict_unrecognized: bool
    required_product: str | None
    required_service: str | None
    required_category: str | None
    selections: dict[str, _SelectionBlock]
    ast: _ConditionNode


def _resolve_logsource_filter(
    logsource: dict[str, str],
) -> tuple[frozenset[LogSourceType] | None, bool, str | None, str | None, str | None]:
    if not logsource:
        return None, False, None, None, None

    allowed: set[LogSourceType] | None = None
    strict_unrecognized = False
    cat = logsource.get("category", "").strip().lower() or None
    prod = logsource.get("product", "").strip().lower() or None
    svc = logsource.get("service", "").strip().lower() or None

    def _intersect(candidate: set[LogSourceType] | frozenset[LogSourceType]) -> None:
        nonlocal allowed
        if allowed is None:
            allowed = set(candidate)
        else:
            allowed &= set(candidate)

    if cat:
        if cat in _CATEGORY_MAP:
            _intersect(_CATEGORY_MAP[cat])
        elif cat in _ALL_LOG_SOURCES:
            _intersect({_ALL_LOG_SOURCES[cat]})
        else:
            strict_unrecognized = True

    if prod:
        if prod in _PRODUCT_MAP:
            _intersect(_PRODUCT_MAP[prod])
        elif prod in _ALL_LOG_SOURCES:
            _intersect({_ALL_LOG_SOURCES[prod]})
        else:
            strict_unrecognized = True

    if svc:
        if svc in _SERVICE_MAP:
            _intersect(_SERVICE_MAP[svc])
        elif svc in _ALL_LOG_SOURCES:
            _intersect({_ALL_LOG_SOURCES[svc]})
        else:
            strict_unrecognized = True

    return (frozenset(allowed) if allowed is not None else None), strict_unrecognized, prod, svc, cat


def _compile_rule(rule: SigmaRule) -> _CompiledSigmaRule:
    detection = rule.detection
    raw_condition = detection.get("condition")
    if not isinstance(raw_condition, str) or not raw_condition.strip():
        raise ValueError(f"Sigma rule '{rule.id}' must define a non-empty string 'detection.condition'.")

    selection_keys = [k for k in detection.keys() if k != "condition"]
    if not selection_keys:
        raise ValueError(f"Sigma rule '{rule.id}' must define at least one selection block in 'detection'.")

    compiled_selections: dict[str, _SelectionBlock] = {
        k: _compile_selection(k, detection[k]) for k in selection_keys
    }
    tokens = _tokenize_condition(raw_condition)
    ast = _ConditionParser(tokens, selection_keys, raw_condition).parse()
    allowed_sources, strict_unrecognized, prod, svc, cat = _resolve_logsource_filter(rule.logsource)

    return _CompiledSigmaRule(
        rule=rule,
        allowed_sources=allowed_sources,
        strict_unrecognized=strict_unrecognized,
        required_product=prod,
        required_service=svc,
        required_category=cat,
        selections=compiled_selections,
        ast=ast,
    )


def _extract_mitre_techniques(tags: list[str]) -> list[str]:
    found: list[str] = []
    for tag in tags:
        m = _MITRE_TAG_RE.match(tag.strip())
        if m:
            tech = m.group(1).upper()
            if tech not in found:
                found.append(tech)
    return found


def load_sigma_rules_yaml(yaml_text: str) -> list[SigmaRule]:
    """Load, validate, and pre-compile one or more Sigma YAML rules (multi-document supported)."""
    if not yaml_text or not yaml_text.strip():
        raise ValueError("Sigma rules YAML content must not be empty.")

    try:
        raw_docs = [doc for doc in yaml.safe_load_all(yaml_text) if doc is not None]
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid Sigma YAML: {exc}") from exc

    if not raw_docs:
        raise ValueError("No Sigma rule documents found in YAML input.")

    rules: list[SigmaRule] = []
    seen_ids: set[str] = set()
    for idx, doc in enumerate(raw_docs, start=1):
        if not isinstance(doc, dict):
            raise ValueError(f"Sigma rule document #{idx} must be a YAML mapping.")
        title = str(doc.get("title") or "").strip()
        if not title:
            raise ValueError(f"Sigma rule document #{idx} is missing a non-empty 'title'.")
        raw_id = str(doc.get("id") or "").strip() or _slugify(title)
        if raw_id in seen_ids:
            raise ValueError(f"Duplicate Sigma rule id '{raw_id}'.")
        seen_ids.add(raw_id)

        level = str(doc.get("level") or "medium").strip().lower()
        if level not in _VALID_SIGMA_LEVELS:
            raise ValueError(
                f"Invalid Sigma level '{level}' in rule '{raw_id}'. Expected one of {sorted(_VALID_SIGMA_LEVELS)}."
            )

        raw_detection = doc.get("detection")
        if not isinstance(raw_detection, dict):
            raise ValueError(f"Sigma rule '{raw_id}' must define a 'detection' mapping.")

        raw_logsource = doc.get("logsource") or {}
        if not isinstance(raw_logsource, dict):
            raise ValueError(f"Sigma rule '{raw_id}' 'logsource' must be a mapping.")
        logsource = {str(k): str(v) for k, v in raw_logsource.items() if v is not None}

        raw_tags = doc.get("tags") or []
        if not isinstance(raw_tags, list):
            raise ValueError(f"Sigma rule '{raw_id}' 'tags' must be a list.")
        tags = [str(t) for t in raw_tags if t is not None]

        rule = SigmaRule(
            id=raw_id,
            title=title,
            status=str(doc.get("status") or "experimental"),
            description=str(doc.get("description") or ""),
            level=level,  # type: ignore[arg-type]
            logsource=logsource,
            tags=tags,
            detection=raw_detection,
            mitre_techniques=_extract_mitre_techniques(tags),
        )
        _compile_rule(rule)
        rules.append(rule)

    return rules


def load_sigma_rules_path(path: Path | str) -> list[SigmaRule]:
    """Load Sigma YAML rule(s) from a single file or recursively from a directory."""
    p = Path(path)
    if not p.exists():
        raise ValueError(f"Sigma rules path does not exist: {p}")

    files: list[Path]
    if p.is_file():
        files = [p]
    elif p.is_dir():
        files = sorted(
            [f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in (".yml", ".yaml")]
        )
        if not files:
            raise ValueError(f"No .yml/.yaml Sigma rule files found in directory: {p}")
    else:
        raise ValueError(f"Unsupported Sigma rules path: {p}")

    all_rules: list[SigmaRule] = []
    seen_ids: set[str] = set()
    for file_path in files:
        content = file_path.read_text(encoding="utf-8")
        for rule in load_sigma_rules_yaml(content):
            if rule.id in seen_ids:
                raise ValueError(f"Duplicate Sigma rule id '{rule.id}' across files (including {file_path}).")
            seen_ids.add(rule.id)
            all_rules.append(rule)
    return all_rules


# ---------------------------------------------------------------------------
# Runtime Event Field Resolution & Matching (Zero Ground-Truth Leakage)
# ---------------------------------------------------------------------------


def _extract_cloudtrail_names(event: SecurityEvent) -> tuple[str, str]:
    api_op = str(event.details.get("api_operation") or event.action)
    if ":" in api_op and event.log_source != LogSourceType.K8S_AUDIT:
        svc, op_name = api_op.split(":", 1)
        return f"{svc.lower()}.amazonaws.com", op_name
    if event.log_source == LogSourceType.STORAGE_ACCESS:
        return "s3.amazonaws.com", api_op
    return f"{event.vendor.replace('_', '-').lower()}.amazonaws.com", api_op


def _resolve_field_value(event: SecurityEvent, field_name: str) -> Any:
    """Resolve a Sigma selector field cleanly without EVER reading `event.labels`."""
    lowered = field_name.lower()
    if lowered in _FORBIDDEN_FIELDS or lowered.startswith("labels."):
        return None

    if field_name == "log_source":
        return event.log_source.value
    if field_name == "actor_category":
        return event.actor_category.value
    if field_name == "severity":
        return event.severity.value
    if field_name in _DIRECT_EVENT_ATTRS:
        return getattr(event, field_name)
    if lowered.startswith("details."):
        return event.details.get(field_name[8:])
    if field_name in event.details:
        return event.details[field_name]

    if lowered == "eventname":
        _, op_name = _extract_cloudtrail_names(event)
        return op_name
    if lowered == "eventsource":
        src, _ = _extract_cloudtrail_names(event)
        return src
    if lowered == "edr_detection_name":
        return event.details.get("edr_detection_name")
    if lowered == "query_name":
        return event.details.get("query_name") or event.details.get("dst_domain")

    aliases = _SIGMA_FIELD_ALIASES.get(lowered)
    if aliases:
        for cand in aliases:
            if cand in _DIRECT_EVENT_ATTRS or cand in ("log_source", "actor_category", "severity"):
                val = _resolve_field_value(event, cand)
            else:
                val = event.details.get(cand)
            if val is not None:
                return val

    # Case-insensitive details key lookup as fallback
    for k, v in event.details.items():
        if k.lower() == lowered:
            return v
    return None


def _wildcard_to_regex(pattern: str, cased: bool, *, anchor_start: bool = True, anchor_end: bool = True) -> re.Pattern[str]:
    """Translate Sigma wildcards (`*`, `?`) into an anchored or unanchored regex safely."""
    parts: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n and pattern[i + 1] in ("*", "?", "\\"):
            parts.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
        i += 1
    flags = re.DOTALL | (0 if cased else re.IGNORECASE)
    prefix = "^" if anchor_start else ""
    suffix = "$" if anchor_end else ""
    return re.compile(prefix + "".join(parts) + suffix, flags)


def _match_scalar(actual: Any, expected: Any, matcher: _FieldMatcher, regex_idx: int) -> bool:
    mods = matcher.modifiers

    if matcher.numeric_thresholds:
        if isinstance(actual, bool) or not isinstance(actual, (int, float, str)):
            return False
        try:
            num = float(actual)
        except ValueError:
            return False
        if not math.isfinite(num):
            return False
        thresh = matcher.numeric_thresholds[regex_idx]
        if "gt" in mods:
            return num > thresh
        if "gte" in mods:
            return num >= thresh
        if "lt" in mods:
            return num < thresh
        if "lte" in mods:
            return num <= thresh

    if "re" in mods:
        return bool(matcher.compiled_regexes[regex_idx].search(str(actual)))

    if expected is None:
        return actual is None

    if isinstance(expected, bool) and isinstance(actual, bool):
        return actual is expected

    act_s = str(actual)
    exp_s = str(expected)
    act_cmp = act_s if matcher.cased else act_s.lower()
    exp_cmp = exp_s if matcher.cased else exp_s.lower()
    has_wildcard = "*" in exp_s or "?" in exp_s

    if "contains" in mods:
        if has_wildcard:
            return bool(_wildcard_to_regex(exp_s, matcher.cased, anchor_start=False, anchor_end=False).search(act_s))
        return exp_cmp in act_cmp
    if "startswith" in mods:
        if has_wildcard:
            return bool(_wildcard_to_regex(exp_s, matcher.cased, anchor_start=True, anchor_end=False).search(act_s))
        return act_cmp.startswith(exp_cmp)
    if "endswith" in mods:
        if has_wildcard:
            return bool(_wildcard_to_regex(exp_s, matcher.cased, anchor_start=False, anchor_end=True).search(act_s))
        return act_cmp.endswith(exp_cmp)

    if has_wildcard:
        return bool(_wildcard_to_regex(exp_s, matcher.cased).match(act_s))
    return act_cmp == exp_cmp


def _match_field_matcher(event: SecurityEvent, matcher: _FieldMatcher) -> bool:
    actual = _resolve_field_value(event, matcher.field_name)
    if "exists" in matcher.modifiers:
        want_exists = bool(matcher.expected_values[0])
        return (actual is not None) == want_exists

    if actual is None:
        return any(v is None for v in matcher.expected_values) and not matcher.require_all

    actual_items = list(actual) if isinstance(actual, (list, tuple)) else [actual]

    def _matches_expected(exp: Any, idx: int) -> bool:
        return any(_match_scalar(item, exp, matcher, idx) for item in actual_items)

    if matcher.require_all:
        return all(_matches_expected(exp, idx) for idx, exp in enumerate(matcher.expected_values))
    return any(_matches_expected(exp, idx) for idx, exp in enumerate(matcher.expected_values))


def _collect_searchable_strings(event: SecurityEvent) -> list[str]:
    """Collect public telemetry text fields (strictly excluding `event.labels`)."""
    vals: list[str] = [
        event.log_source.value,
        event.vendor,
        event.event_type,
        event.action,
        event.outcome,
        event.username,
        event.src_ip,
        event.dst_component,
    ]
    if event.dst_ip:
        vals.append(event.dst_ip)
    if event.hostname:
        vals.append(event.hostname)
    for v in event.details.values():
        if v is None:
            continue
        if isinstance(v, (list, tuple)):
            vals.extend(str(item) for item in v if item is not None)
        else:
            vals.append(str(v))
    return [s.lower() for s in vals]


def _match_selection(event: SecurityEvent, selection: _SelectionBlock) -> bool:
    if selection.is_keyword_only:
        haystack = _collect_searchable_strings(event)
        for kw in selection.keywords:
            kw_low = kw.lower()
            if "*" in kw or "?" in kw:
                pat = _wildcard_to_regex(kw, cased=False)
                if any(pat.match(text) for text in haystack):
                    return True
            elif any(kw_low in text for text in haystack):
                return True
        return False

    return any(all(_match_field_matcher(event, fm) for fm in branch) for branch in selection.branches)


def _eval_ast(node: _ConditionNode, event: SecurityEvent, compiled: _CompiledSigmaRule) -> bool:
    if isinstance(node, _IdentNode):
        return _match_selection(event, compiled.selections[node.name])
    if isinstance(node, _NotNode):
        return not _eval_ast(node.child, event, compiled)
    if isinstance(node, _AndNode):
        return _eval_ast(node.left, event, compiled) and _eval_ast(node.right, event, compiled)
    if isinstance(node, _OrNode):
        return _eval_ast(node.left, event, compiled) or _eval_ast(node.right, event, compiled)
    # _QuantifierNode
    if node.mode == "1":
        return any(_match_selection(event, compiled.selections[k]) for k in node.target_keys)
    return all(_match_selection(event, compiled.selections[k]) for k in node.target_keys)


def _matches_logsource(event: SecurityEvent, compiled: _CompiledSigmaRule) -> bool:
    if compiled.strict_unrecognized:
        vendor_low = event.vendor.lower()
        ls_val = event.log_source.value
        for req in (compiled.required_product, compiled.required_service, compiled.required_category):
            if req and req not in (vendor_low, ls_val):
                # Reject unknown explicit logsource dimensions cleanly
                known = (
                    (req in _PRODUCT_MAP)
                    or (req in _SERVICE_MAP)
                    or (req in _CATEGORY_MAP)
                    or (req in _ALL_LOG_SOURCES)
                )
                if not known:
                    return False
    if compiled.allowed_sources is None:
        return True
    return event.log_source in compiled.allowed_sources


def _match_compiled_rule(compiled: _CompiledSigmaRule, event: SecurityEvent) -> bool:
    if not _matches_logsource(event, compiled):
        return False
    return _eval_ast(compiled.ast, event, compiled)


def match_sigma_rule(rule: SigmaRule, event: SecurityEvent) -> bool:
    """Evaluate a single SigmaRule against a single SecurityEvent safely."""
    compiled = _compile_rule(rule)
    return _match_compiled_rule(compiled, event)


def iter_sigma_alerts(events: Iterable[SecurityEvent], rules: Sequence[SigmaRule]) -> Iterator[DetectionAlert]:
    """Lazily yield DetectionAlerts generated by running Sigma rules over a SecurityEvent stream."""
    compiled_rules = [_compile_rule(r) for r in rules]
    for ev in events:
        for compiled in compiled_rules:
            if _match_compiled_rule(compiled, ev):
                yield DetectionAlert(
                    rule_id=compiled.rule.id,
                    rule_title=compiled.rule.title,
                    event_id=ev.event_id,
                    detected_at=ev.timestamp,
                    severity=compiled.rule.level,
                )


# ---------------------------------------------------------------------------
# Streaming Confusion / MTTD / Kill-Chain / MITRE Benchmark Accumulator
# ---------------------------------------------------------------------------


@dataclass
class _CampaignState:
    campaign_id: str
    scenario_id: str
    actor_id: str
    first_malicious_ts: datetime
    first_detected_ts: datetime | None = None
    first_detected_step: int | None = None
    total_steps: int = 0
    steps_seen: set[int] = field(default_factory=set)
    detected_steps: set[int] = field(default_factory=set)


@dataclass
class _RuleAccumulator:
    rule_id: str
    rule_title: str
    level: str
    matched_event_ids: set[str] = field(default_factory=set)
    tp_event_ids: set[str] = field(default_factory=set)
    fp_event_ids: set[str] = field(default_factory=set)
    mitre_techniques: set[str] = field(default_factory=set)


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _f1(precision: float, recall: float) -> float:
    return round(2.0 * precision * recall / (precision + recall), 4) if (precision + recall) > 0 else 0.0


class _BenchmarkAccumulator:
    """O(malicious + rules + alerts) accumulator for streaming evaluation."""

    def __init__(self, rule_meta: Sequence[SigmaRule] | None = None) -> None:
        self.total_events = 0
        self.malicious_events = 0
        self.benign_events = 0

        self.tp_events = 0
        self.fp_events = 0
        self.fn_events = 0
        self.tn_events = 0

        self.total_alerts = 0
        self.unique_alerted_events = 0

        self.rule_accs: dict[str, _RuleAccumulator] = {}
        if rule_meta:
            for r in rule_meta:
                self.rule_accs[r.id] = _RuleAccumulator(
                    rule_id=r.id,
                    rule_title=r.title,
                    level=r.level,
                )

        self.campaigns: dict[str, _CampaignState] = {}

        self.tech_totals: Counter[str] = Counter()
        self.tech_detected: Counter[str] = Counter()
        self.tech_rules: dict[str, set[str]] = {}

        self.tactic_totals: Counter[str] = Counter()
        self.tactic_detected: Counter[str] = Counter()
        self.tactic_rules: dict[str, set[str]] = {}

    def _get_rule_acc(self, rule_id: str, rule_title: str = "", level: str = "medium") -> _RuleAccumulator:
        acc = self.rule_accs.get(rule_id)
        if acc is None:
            acc = _RuleAccumulator(rule_id=rule_id, rule_title=rule_title or rule_id, level=level)
            self.rule_accs[rule_id] = acc
        elif not acc.rule_title and rule_title:
            acc.rule_title = rule_title
        return acc

    def record_event(self, ev: SecurityEvent, fired_alerts: Sequence[DetectionAlert]) -> None:
        self.total_events += 1
        ev_ts = _to_utc(ev.timestamp)
        is_mal = bool(ev.labels.get("is_malicious"))

        dedup_rules_for_event: dict[str, DetectionAlert] = {}
        for al in fired_alerts:
            self.total_alerts += 1
            existing = dedup_rules_for_event.get(al.rule_id)
            if existing is None:
                dedup_rules_for_event[al.rule_id] = al
            elif al.detected_at is not None and (
                existing.detected_at is None or _to_utc(al.detected_at) < _to_utc(existing.detected_at)
            ):
                dedup_rules_for_event[al.rule_id] = al

        detected = len(dedup_rules_for_event) > 0
        if detected:
            self.unique_alerted_events += 1

        if is_mal:
            self.malicious_events += 1
            if detected:
                self.tp_events += 1
            else:
                self.fn_events += 1
        else:
            self.benign_events += 1
            if detected:
                self.fp_events += 1
            else:
                self.tn_events += 1

        tech = str(ev.labels.get("mitre_technique") or "").strip()
        tactic = str(ev.labels.get("mitre_tactic") or "").strip()

        for rid, al in dedup_rules_for_event.items():
            r_acc = self._get_rule_acc(rid, al.rule_title, al.severity or "medium")
            r_acc.matched_event_ids.add(ev.event_id)
            if is_mal:
                r_acc.tp_event_ids.add(ev.event_id)
                if tech:
                    r_acc.mitre_techniques.add(tech)
            else:
                r_acc.fp_event_ids.add(ev.event_id)

        if not is_mal:
            return

        if tech:
            self.tech_totals[tech] += 1
            if detected:
                self.tech_detected[tech] += 1
                self.tech_rules.setdefault(tech, set()).update(dedup_rules_for_event.keys())
        if tactic:
            self.tactic_totals[tactic] += 1
            if detected:
                self.tactic_detected[tactic] += 1
                self.tactic_rules.setdefault(tactic, set()).update(dedup_rules_for_event.keys())

        scenario_id = str(ev.labels.get("scenario_id") or ev.labels.get("attempted_scenario") or "unknown")
        cid = ev.correlation_id or f"{ev.actor_id}:{scenario_id}"
        camp = self.campaigns.get(cid)
        if camp is None:
            camp = _CampaignState(
                campaign_id=cid,
                scenario_id=scenario_id,
                actor_id=ev.actor_id,
                first_malicious_ts=ev_ts,
            )
            self.campaigns[cid] = camp
        elif ev_ts < camp.first_malicious_ts:
            camp.first_malicious_ts = ev_ts

        raw_step = ev.labels.get("kill_chain_step")
        step_num = int(raw_step) if isinstance(raw_step, (int, float)) and not isinstance(raw_step, bool) else (len(camp.steps_seen) + 1)
        camp.steps_seen.add(step_num)
        camp.total_steps = max(camp.total_steps, len(camp.steps_seen))

        if detected:
            camp.detected_steps.add(step_num)
            if camp.first_detected_step is None or step_num < camp.first_detected_step:
                camp.first_detected_step = step_num
            cand_det_ts = min(
                _to_utc(al.detected_at) if al.detected_at is not None else ev_ts
                for al in dedup_rules_for_event.values()
            )
            if camp.first_detected_ts is None or cand_det_ts < camp.first_detected_ts:
                camp.first_detected_ts = cand_det_ts

    def build(self, unmatched_alert_ids: list[str] | None = None) -> BenchmarkReport:
        precision = _safe_div(self.tp_events, self.tp_events + self.fp_events)
        recall = _safe_div(self.tp_events, self.malicious_events)
        f1 = _f1(precision, recall)
        fpr = _safe_div(self.fp_events, self.benign_events)
        dup_ratio = _safe_div(self.total_alerts, self.unique_alerted_events)

        kill_chains: list[KillChainCoverage] = []
        ttds: list[float] = []
        step_ratios: list[float] = []
        detected_campaigns = 0

        for camp in sorted(self.campaigns.values(), key=lambda c: (c.first_malicious_ts, c.campaign_id)):
            is_det = camp.first_detected_ts is not None
            ttd: float | None = None
            if camp.first_detected_ts is not None:
                detected_campaigns += 1
                ttd = round(max(0.0, (camp.first_detected_ts - camp.first_malicious_ts).total_seconds()), 4)
                ttds.append(ttd)

            cov_ratio = _safe_div(len(camp.detected_steps), camp.total_steps)
            step_ratios.append(cov_ratio)
            early_limit = max(1, camp.total_steps // 2)
            early = is_det and camp.first_detected_step is not None and camp.first_detected_step <= early_limit

            kill_chains.append(
                KillChainCoverage(
                    campaign_id=camp.campaign_id,
                    scenario_id=camp.scenario_id,
                    actor_id=camp.actor_id,
                    first_malicious_ts=camp.first_malicious_ts,
                    first_detected_ts=camp.first_detected_ts,
                    ttd_seconds=ttd,
                    total_steps=camp.total_steps,
                    detected_steps=len(camp.detected_steps),
                    step_coverage_ratio=cov_ratio,
                    detected=is_det,
                    early_detection=early,
                )
            )

        mttd = round(sum(ttds) / len(ttds), 4) if ttds else None
        median_ttd = round(float(statistics.median(ttds)), 4) if ttds else None
        mean_kc_cov = round(sum(step_ratios) / len(step_ratios), 4) if step_ratios else 0.0

        tech_cov: dict[str, TechniqueCoverage] = {}
        covered_tech_count = 0
        for tech_id in sorted(self.tech_totals.keys()):
            tot = self.tech_totals[tech_id]
            det_cnt = self.tech_detected[tech_id]
            if det_cnt > 0:
                covered_tech_count += 1
            tech_cov[tech_id] = TechniqueCoverage(
                technique_id=tech_id,
                total_events=tot,
                detected_events=det_cnt,
                recall=_safe_div(det_cnt, tot),
                detected=det_cnt > 0,
                triggered_rules=sorted(self.tech_rules.get(tech_id, set())),
            )

        tactic_cov: dict[str, TacticCoverage] = {}
        for tac in sorted(self.tactic_totals.keys()):
            tot = self.tactic_totals[tac]
            det_cnt = self.tactic_detected[tac]
            tactic_cov[tac] = TacticCoverage(
                tactic=tac,
                total_events=tot,
                detected_events=det_cnt,
                recall=_safe_div(det_cnt, tot),
                detected=det_cnt > 0,
                triggered_rules=sorted(self.tactic_rules.get(tac, set())),
            )

        per_rule: list[RuleMetrics] = []
        for r_acc in sorted(self.rule_accs.values(), key=lambda r: r.rule_id):
            tp_r = len(r_acc.tp_event_ids)
            fp_r = len(r_acc.fp_event_ids)
            p_r = _safe_div(tp_r, tp_r + fp_r)
            rec_r = _safe_div(tp_r, self.malicious_events)
            per_rule.append(
                RuleMetrics(
                    rule_id=r_acc.rule_id,
                    rule_title=r_acc.rule_title,
                    level=r_acc.level,
                    total_matches=len(r_acc.matched_event_ids),
                    true_positives=tp_r,
                    false_positives=fp_r,
                    precision=p_r,
                    recall=rec_r,
                    f1_score=_f1(p_r, rec_r),
                    mitre_techniques_detected=sorted(r_acc.mitre_techniques),
                )
            )

        warnings: list[str] = []
        if self.total_events == 0:
            warnings.append("No events were provided for benchmark evaluation.")
        elif self.malicious_events == 0:
            warnings.append("Zero malicious ground-truth events in stream; Recall/MTTD/MITRE coverage cannot be measured.")
        if unmatched_alert_ids:
            warnings.append(f"{len(unmatched_alert_ids)} alert(s) referenced unknown event_id values not present in the dataset.")

        return BenchmarkReport(
            total_events=self.total_events,
            malicious_events=self.malicious_events,
            benign_events=self.benign_events,
            true_positives=self.tp_events,
            false_positives=self.fp_events,
            false_negatives=self.fn_events,
            true_negatives=self.tn_events,
            total_alerts=self.total_alerts,
            rules_evaluated=len(per_rule),
            precision=precision,
            recall=recall,
            f1_score=f1,
            false_positive_rate=fpr,
            alert_duplication_ratio=dup_ratio,
            total_campaigns=len(kill_chains),
            detected_campaigns=detected_campaigns,
            campaign_detection_rate=_safe_div(detected_campaigns, len(kill_chains)),
            mttd_seconds=mttd,
            median_ttd_seconds=median_ttd,
            mean_kill_chain_coverage=mean_kc_cov,
            kill_chains=kill_chains,
            mitre_techniques_total=len(tech_cov),
            mitre_techniques_covered=covered_tech_count,
            mitre_technique_coverage_rate=_safe_div(covered_tech_count, len(tech_cov)),
            mitre_technique_coverage=tech_cov,
            mitre_tactic_coverage=tactic_cov,
            per_rule=per_rule,
            unmatched_alert_ids=unmatched_alert_ids or [],
            warnings=warnings,
        )


def evaluate_sigma_rules(
    events: Iterable[SecurityEvent],
    rules: Sequence[SigmaRule],
) -> BenchmarkReport:
    """Evaluate compiled Sigma rules across a stream of Ground-Truth labeled SecurityEvents."""
    compiled_rules = [_compile_rule(r) for r in rules]
    acc = _BenchmarkAccumulator(rule_meta=rules)
    for ev in events:
        fired = [
            DetectionAlert(
                rule_id=compiled.rule.id,
                rule_title=compiled.rule.title,
                event_id=ev.event_id,
                detected_at=ev.timestamp,
                severity=compiled.rule.level,
            )
            for compiled in compiled_rules
            if _match_compiled_rule(compiled, ev)
        ]
        acc.record_event(ev, fired)
    return acc.build()


def evaluate_detections(
    events: Iterable[SecurityEvent],
    alerts: Iterable[DetectionAlert],
    *,
    rules: Sequence[SigmaRule] | None = None,
) -> BenchmarkReport:
    """Evaluate external SIEM/EDR alerts against Ground-Truth labeled SecurityEvents."""
    alerts_by_event: dict[str, list[DetectionAlert]] = {}
    for al in alerts:
        alerts_by_event.setdefault(al.event_id, []).append(al)

    matched_event_ids: set[str] = set()
    acc = _BenchmarkAccumulator(rule_meta=rules)
    for ev in events:
        ev_alerts = alerts_by_event.get(ev.event_id, ())
        if ev_alerts:
            matched_event_ids.add(ev.event_id)
        acc.record_event(ev, ev_alerts)

    unmatched = sorted(eid for eid in alerts_by_event.keys() if eid not in matched_event_ids)
    return acc.build(unmatched_alert_ids=unmatched)
