"""Canonical Pydantic models for infrastructure, predicted mock actors, and security telemetry."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class AssetType(str, Enum):
    # Perimeter & Network
    WAF = "waf"
    CDN = "cdn"
    LOAD_BALANCER = "load_balancer"
    API_GATEWAY = "api_gateway"
    WEB_APP = "web_app"
    FIREWALL = "firewall"
    VPN = "vpn"
    DNS = "dns"

    # Compute & Workloads
    KUBERNETES = "kubernetes"
    VM_SERVER = "vm_server"
    SERVERLESS = "serverless"
    BASTION = "bastion"
    MICROSERVICE = "microservice"

    # Identity & Access
    IDP_SSO = "idp_sso"
    IAM = "iam"
    ACTIVE_DIRECTORY = "active_directory"
    SECRETS_MANAGER = "secrets_manager"

    # Corporate Endpoints & Security Stack
    WORKSTATION = "workstation"
    EDR = "edr"
    SIEM = "siem"
    DLP = "dlp"
    EMAIL_GATEWAY = "email_gateway"

    # Data & Storage
    DATABASE = "database"
    OBJECT_STORAGE = "object_storage"
    DATA_WAREHOUSE = "data_warehouse"
    CACHE = "cache"

    # DevOps & CI/CD
    CICD = "cicd"
    GIT_REPO = "git_repo"
    CONTAINER_REGISTRY = "container_registry"


class NetworkZone(str, Enum):
    INTERNET = "internet"
    DMZ = "dmz"
    CORPORATE = "corporate"
    PRIVATE_APP = "private_app"
    DATA = "data"
    MANAGEMENT = "management"
    CLOUD_CONTROL_PLANE = "cloud_control_plane"


class LogSourceType(str, Enum):
    EDR_PROCESS = "edr_process"
    EDR_NETWORK = "edr_network"
    EDR_FILE = "edr_file"
    EDR_DNS = "edr_dns"
    IDP_AUTH = "idp_auth"
    IAM_AUDIT = "iam_audit"
    SSH_AUTH = "ssh_auth"
    VPN_AUTH = "vpn_auth"
    WAF = "waf"
    HTTP_ACCESS = "http_access"
    FIREWALL = "firewall"
    DNS_QUERY = "dns_query"
    CLOUD_AUDIT = "cloud_audit"
    K8S_AUDIT = "k8s_audit"
    DB_AUDIT = "db_audit"
    STORAGE_ACCESS = "storage_access"
    CICD_AUDIT = "cicd_audit"
    EMAIL_SECURITY = "email_security"


class InfraComponent(BaseModel):
    id: str
    name: str
    type: AssetType
    zone: NetworkZone = NetworkZone.PRIVATE_APP
    vendor: str = "generic"
    exposure: Literal["public", "internal", "restricted"] = "internal"
    ip_address: Optional[str] = None
    fqdn: Optional[str] = None
    log_sources: list[LogSourceType] = Field(default_factory=list)
    tags: dict[str, str] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class InfraEdge(BaseModel):
    source: str
    target: str
    protocol: str = "https"
    description: str = ""


class ArchitectureSpec(BaseModel):
    name: str
    description: str = ""
    source_format: str = "topology_yaml"
    components: list[InfraComponent] = Field(default_factory=list)
    edges: list[InfraEdge] = Field(default_factory=list)
    environments: list[str] = Field(default_factory=lambda: ["production"])
    detected_log_sources: list[LogSourceType] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ActorCategory(str, Enum):
    EXTERNAL_CUSTOMER = "external_customer"
    EXTERNAL_ANONYMOUS = "external_anonymous"
    INTERNAL_EMPLOYEE = "internal_employee"
    INTERNAL_DEVELOPER = "internal_developer"
    PRIVILEGED_ADMIN = "privileged_admin"
    SERVICE_ACCOUNT = "service_account"
    CICD_AUTOMATION = "cicd_automation"
    SECURITY_AGENT = "security_agent"
    THIRD_PARTY_PARTNER = "third_party_partner"
    # Threat & anomalous actors
    EXTERNAL_ATTACKER = "external_attacker"
    COMPROMISED_ENDPOINT = "compromised_endpoint"
    INSIDER_THREAT = "insider_threat"
    COMPROMISED_SERVICE = "compromised_service"


class ActorNature(str, Enum):
    HUMAN = "human"
    MACHINE = "machine"
    THREAT = "threat"


class ScalePreset(str, Enum):
    TINY = "tiny"
    STARTUP = "startup"
    SMALL = "small"
    MEDIUM = "medium"
    ENTERPRISE = "enterprise"
    CUSTOM = "custom"


class ScaleConfig(BaseModel):
    preset: ScalePreset = ScalePreset.SMALL
    total_actors: Optional[int] = Field(default=None, ge=1, le=50000)
    scale_multiplier: float = Field(default=1.0, gt=0.0, le=100.0)
    category_overrides: dict[ActorCategory, int] = Field(default_factory=dict)
    threat_ratio: float = Field(default=0.05, ge=0.0, le=0.5)
    attack_scenarios: list[str] = Field(default_factory=list)
    duration_minutes: int = Field(default=60, ge=1, le=10080)
    events_per_actor: float = Field(default=6.0, gt=0.0, le=500.0)
    start_time: Optional[datetime] = None
    seed: int = 42

    @field_validator("start_time", mode="after")
    @classmethod
    def _normalize_start_time_utc(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is not None and v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


class ActorCohortPrediction(BaseModel):
    category: ActorCategory
    nature: ActorNature
    display_name: str
    count: int
    ratio: float
    rationale: str
    triggering_components: list[str] = Field(default_factory=list)
    expected_log_sources: list[LogSourceType] = Field(default_factory=list)
    is_threat: bool = False
    assigned_scenarios: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)


class EndpointProfile(BaseModel):
    hostname: str
    os_type: Literal["windows", "macos", "linux"]
    os_version: str
    edr_vendor: str
    edr_agent_id: str
    local_ip: str
    mac_address: str


class BehaviorProfile(BaseModel):
    active_hours_utc: tuple[int, int] = (0, 23)
    activity_level: Literal["low", "medium", "high", "burst"] = "medium"
    privilege_level: Literal["anonymous", "standard", "elevated", "admin", "system"] = "standard"
    typical_actions: list[str] = Field(default_factory=list)
    target_components: list[str] = Field(default_factory=list)


class MockActor(BaseModel):
    actor_id: str
    category: ActorCategory
    nature: ActorNature
    username: str
    display_name: str
    email: Optional[str] = None
    department: Optional[str] = None
    role: str
    source_ip: str
    geo_country: str
    user_agent: Optional[str] = None
    endpoint: Optional[EndpointProfile] = None
    behavior: BehaviorProfile
    log_sources: list[LogSourceType] = Field(default_factory=list)
    is_threat: bool = False
    assigned_scenario: Optional[str] = None
    mitre_techniques: list[str] = Field(default_factory=list)


class PredictionResult(BaseModel):
    architecture_name: str
    scale_config: ScaleConfig
    total_actors: int
    baseline_actors: int
    threat_actors: int
    cohorts: list[ActorCohortPrediction]
    actors: list[MockActor]
    log_source_coverage: dict[str, int] = Field(default_factory=dict)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityEvent(BaseModel):
    event_id: str
    timestamp: datetime
    log_source: LogSourceType
    vendor: str
    event_type: str
    action: str
    outcome: Literal["success", "failure", "blocked", "alert"]
    severity: Severity
    actor_id: str
    actor_category: ActorCategory
    username: str
    src_ip: str
    dst_ip: Optional[str] = None
    dst_component: str
    hostname: Optional[str] = None
    edr_agent_id: Optional[str] = None
    details: dict[str, Any] = Field(default_factory=dict)
    correlation_id: Optional[str] = None
    labels: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp", mode="after")
    @classmethod
    def _normalize_timestamp_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            return v.replace(tzinfo=timezone.utc)
        return v


class SimulationSummary(BaseModel):
    architecture_name: str
    total_actors: int
    threat_actors: int
    total_events: int
    malicious_events: int
    benign_events: int
    events_by_log_source: dict[str, int] = Field(default_factory=dict)
    events_by_actor_category: dict[str, int] = Field(default_factory=dict)
    events_by_severity: dict[str, int] = Field(default_factory=dict)
    mitre_technique_counts: dict[str, int] = Field(default_factory=dict)
    time_range_start: Optional[datetime] = None
    time_range_end: Optional[datetime] = None


class SimulationResult(BaseModel):
    prediction: PredictionResult
    summary: SimulationSummary
    events: list[SecurityEvent]
