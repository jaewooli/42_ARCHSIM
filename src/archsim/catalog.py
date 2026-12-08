"""Domain knowledge catalog: asset-to-log mappings, actor archetypes, scale presets, and MITRE scenarios."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from archsim.models import (
    ActorCategory,
    ActorNature,
    AssetType,
    LogSourceType,
    NetworkZone,
    ScalePreset,
)


@dataclass(frozen=True)
class AssetMetadata:
    default_zone: NetworkZone
    default_exposure: Literal["public", "internal", "restricted"]
    default_vendor: str
    log_sources: tuple[LogSourceType, ...]


ASSET_CATALOG: dict[AssetType, AssetMetadata] = {
    # Perimeter & Network
    AssetType.WAF: AssetMetadata(
        NetworkZone.DMZ, "public", "aws_waf", (LogSourceType.WAF, LogSourceType.HTTP_ACCESS)
    ),
    AssetType.CDN: AssetMetadata(
        NetworkZone.DMZ, "public", "cloudflare", (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)
    ),
    AssetType.LOAD_BALANCER: AssetMetadata(
        NetworkZone.DMZ, "public", "aws_alb", (LogSourceType.HTTP_ACCESS,)
    ),
    AssetType.API_GATEWAY: AssetMetadata(
        NetworkZone.DMZ, "public", "aws_apigw", (LogSourceType.HTTP_ACCESS, LogSourceType.IAM_AUDIT)
    ),
    AssetType.WEB_APP: AssetMetadata(
        NetworkZone.PRIVATE_APP, "public", "nginx", (LogSourceType.HTTP_ACCESS,)
    ),
    AssetType.FIREWALL: AssetMetadata(
        NetworkZone.DMZ, "public", "paloalto", (LogSourceType.FIREWALL,)
    ),
    AssetType.VPN: AssetMetadata(
        NetworkZone.DMZ, "public", "cisco_anyconnect", (LogSourceType.VPN_AUTH, LogSourceType.FIREWALL)
    ),
    AssetType.DNS: AssetMetadata(
        NetworkZone.CORPORATE, "internal", "route53", (LogSourceType.DNS_QUERY,)
    ),
    # Compute & Workloads
    AssetType.KUBERNETES: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "aws_eks", (LogSourceType.K8S_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.VM_SERVER: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "linux_ec2", (LogSourceType.SSH_AUTH, LogSourceType.EDR_PROCESS)
    ),
    AssetType.SERVERLESS: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "aws_lambda", (LogSourceType.CLOUD_AUDIT, LogSourceType.HTTP_ACCESS)
    ),
    AssetType.BASTION: AssetMetadata(
        NetworkZone.MANAGEMENT, "restricted", "openssh", (LogSourceType.SSH_AUTH, LogSourceType.FIREWALL)
    ),
    AssetType.MICROSERVICE: AssetMetadata(
        NetworkZone.PRIVATE_APP, "internal", "grpc_svc", (LogSourceType.HTTP_ACCESS, LogSourceType.K8S_AUDIT)
    ),
    # Identity & Access
    AssetType.IDP_SSO: AssetMetadata(
        NetworkZone.CLOUD_CONTROL_PLANE, "public", "okta", (LogSourceType.IDP_AUTH,)
    ),
    AssetType.IAM: AssetMetadata(
        NetworkZone.CLOUD_CONTROL_PLANE, "restricted", "aws_iam", (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.ACTIVE_DIRECTORY: AssetMetadata(
        NetworkZone.CORPORATE, "internal", "microsoft_ad", (LogSourceType.IDP_AUTH, LogSourceType.IAM_AUDIT)
    ),
    AssetType.SECRETS_MANAGER: AssetMetadata(
        NetworkZone.MANAGEMENT, "restricted", "hashicorp_vault", (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
    # Corporate Endpoints & Security Stack
    AssetType.WORKSTATION: AssetMetadata(
        NetworkZone.CORPORATE,
        "internal",
        "corporate_endpoint",
        (LogSourceType.EDR_PROCESS, LogSourceType.EDR_NETWORK, LogSourceType.EDR_FILE, LogSourceType.EDR_DNS),
    ),
    AssetType.EDR: AssetMetadata(
        NetworkZone.CORPORATE,
        "internal",
        "crowdstrike_falcon",
        (LogSourceType.EDR_PROCESS, LogSourceType.EDR_NETWORK, LogSourceType.EDR_FILE, LogSourceType.EDR_DNS),
    ),
    AssetType.SIEM: AssetMetadata(
        NetworkZone.MANAGEMENT, "restricted", "splunk", (LogSourceType.CLOUD_AUDIT,)
    ),
    AssetType.DLP: AssetMetadata(
        NetworkZone.CORPORATE, "internal", "symantec_dlp", (LogSourceType.EDR_FILE, LogSourceType.HTTP_ACCESS)
    ),
    AssetType.EMAIL_GATEWAY: AssetMetadata(
        NetworkZone.DMZ, "public", "proofpoint", (LogSourceType.EMAIL_SECURITY,)
    ),
    # Data & Storage
    AssetType.DATABASE: AssetMetadata(
        NetworkZone.DATA, "restricted", "postgresql", (LogSourceType.DB_AUDIT,)
    ),
    AssetType.OBJECT_STORAGE: AssetMetadata(
        NetworkZone.DATA, "restricted", "aws_s3", (LogSourceType.STORAGE_ACCESS, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.DATA_WAREHOUSE: AssetMetadata(
        NetworkZone.DATA, "restricted", "snowflake", (LogSourceType.DB_AUDIT, LogSourceType.IDP_AUTH)
    ),
    AssetType.CACHE: AssetMetadata(
        NetworkZone.DATA, "internal", "redis", (LogSourceType.DB_AUDIT,)
    ),
    # DevOps & CI/CD
    AssetType.CICD: AssetMetadata(
        NetworkZone.MANAGEMENT, "restricted", "github_actions", (LogSourceType.CICD_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
    AssetType.GIT_REPO: AssetMetadata(
        NetworkZone.MANAGEMENT, "internal", "github_enterprise", (LogSourceType.CICD_AUDIT, LogSourceType.IDP_AUTH)
    ),
    AssetType.CONTAINER_REGISTRY: AssetMetadata(
        NetworkZone.MANAGEMENT, "internal", "aws_ecr", (LogSourceType.CICD_AUDIT, LogSourceType.CLOUD_AUDIT)
    ),
}


SCALE_PRESET_TOTALS: dict[ScalePreset, int] = {
    ScalePreset.TINY: 25,
    ScalePreset.STARTUP: 80,
    ScalePreset.SMALL: 250,
    ScalePreset.MEDIUM: 1000,
    ScalePreset.ENTERPRISE: 5000,
    ScalePreset.CUSTOM: 200,
}


@dataclass(frozen=True)
class AttackScenarioSpec:
    id: str
    name: str
    description: str
    actor_category: ActorCategory
    mitre_tactics: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    required_any_assets: tuple[AssetType, ...]
    required_log_sources: tuple[LogSourceType, ...] = field(default_factory=tuple)


ATTACK_SCENARIOS: dict[str, AttackScenarioSpec] = {
    "web_exploit_and_bruteforce": AttackScenarioSpec(
        id="web_exploit_and_bruteforce",
        name="External Web Reconnaissance, Brute Force & Injection",
        description="External threat actor performs automated scanning, credential stuffing against login endpoints, and SQLi/path-traversal probing.",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        mitre_tactics=("Reconnaissance", "Credential Access", "Initial Access"),
        mitre_techniques=("T1595", "T1110.004", "T1190"),
        required_any_assets=(
            AssetType.WAF,
            AssetType.CDN,
            AssetType.LOAD_BALANCER,
            AssetType.API_GATEWAY,
            AssetType.WEB_APP,
            AssetType.IDP_SSO,
        ),
        required_log_sources=(LogSourceType.WAF, LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH),
    ),
    "phishing_edr_c2": AttackScenarioSpec(
        id="phishing_edr_c2",
        name="Phishing Execution -> EDR PowerShell -> Credential Dump -> C2 Beacon",
        description="Compromised employee endpoint receives malicious attachment/link, spawns encoded PowerShell via Office, runs discovery & LSASS access, and beacons to C2.",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        mitre_tactics=("Initial Access", "Execution", "Discovery", "Credential Access", "Command and Control"),
        mitre_techniques=("T1566.001", "T1059.001", "T1087", "T1003.001", "T1071.001"),
        required_any_assets=(
            AssetType.WORKSTATION,
            AssetType.EDR,
            AssetType.EMAIL_GATEWAY,
            AssetType.ACTIVE_DIRECTORY,
            AssetType.IDP_SSO,
            AssetType.VPN,
        ),
        required_log_sources=(
            LogSourceType.EMAIL_SECURITY,
            LogSourceType.EDR_PROCESS,
            LogSourceType.EDR_DNS,
            LogSourceType.EDR_NETWORK,
        ),
    ),
    "insider_data_exfiltration": AttackScenarioSpec(
        id="insider_data_exfiltration",
        name="Off-Hours Insider Privilege Abuse & Bulk Data Exfiltration",
        description="Authenticated internal user or admin abuses off-hours access to query large database tables or download bulk object storage files and escalate IAM permissions.",
        actor_category=ActorCategory.INSIDER_THREAT,
        mitre_tactics=("Persistence", "Collection", "Exfiltration"),
        mitre_techniques=("T1098", "T1530", "T1048"),
        required_any_assets=(
            AssetType.DATABASE,
            AssetType.OBJECT_STORAGE,
            AssetType.DATA_WAREHOUSE,
            AssetType.IAM,
            AssetType.BASTION,
            AssetType.WORKSTATION,
        ),
        required_log_sources=(
            LogSourceType.DB_AUDIT,
            LogSourceType.STORAGE_ACCESS,
            LogSourceType.IAM_AUDIT,
            LogSourceType.EDR_FILE,
        ),
    ),
    "compromised_workload_k8s_secrets": AttackScenarioSpec(
        id="compromised_workload_k8s_secrets",
        name="Compromised Service Account / CI-CD Token Lateral Movement & Secret Dump",
        description="Hijacked service account or CI/CD runner token lists Kubernetes secrets, accesses Secrets Manager, and attempts anomalous cloud API calls.",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        mitre_tactics=("Credential Access", "Lateral Movement", "Execution"),
        mitre_techniques=("T1552.007", "T1021", "T1609"),
        required_any_assets=(
            AssetType.KUBERNETES,
            AssetType.MICROSERVICE,
            AssetType.CICD,
            AssetType.SECRETS_MANAGER,
            AssetType.IAM,
            AssetType.SERVERLESS,
        ),
        required_log_sources=(
            LogSourceType.K8S_AUDIT,
            LogSourceType.CLOUD_AUDIT,
            LogSourceType.IAM_AUDIT,
            LogSourceType.CICD_AUDIT,
        ),
    ),
}


ACTOR_DISPLAY_NAMES: dict[ActorCategory, tuple[str, ActorNature]] = {
    ActorCategory.EXTERNAL_CUSTOMER: ("External Authenticated Customer", ActorNature.HUMAN),
    ActorCategory.EXTERNAL_ANONYMOUS: ("External Anonymous Visitor / Crawler", ActorNature.HUMAN),
    ActorCategory.INTERNAL_EMPLOYEE: ("Internal Corporate Employee (EDR Endpoint)", ActorNature.HUMAN),
    ActorCategory.INTERNAL_DEVELOPER: ("Internal Software / DevOps Engineer", ActorNature.HUMAN),
    ActorCategory.PRIVILEGED_ADMIN: ("Privileged Cloud / Infra / DB Admin", ActorNature.HUMAN),
    ActorCategory.SERVICE_ACCOUNT: ("Service Account / Microservice Workload", ActorNature.MACHINE),
    ActorCategory.CICD_AUTOMATION: ("CI/CD Pipeline & Deployment Runner", ActorNature.MACHINE),
    ActorCategory.SECURITY_AGENT: ("Security Scanner / EDR & SIEM Collector", ActorNature.MACHINE),
    ActorCategory.THIRD_PARTY_PARTNER: ("Third-Party B2B API Partner / Vendor", ActorNature.MACHINE),
    ActorCategory.EXTERNAL_ATTACKER: ("External Threat Actor (Web / Auth Attack)", ActorNature.THREAT),
    ActorCategory.COMPROMISED_ENDPOINT: ("Compromised Corporate Endpoint (EDR Malware/C2)", ActorNature.THREAT),
    ActorCategory.INSIDER_THREAT: ("Malicious / Compromised Insider (Exfiltration)", ActorNature.THREAT),
    ActorCategory.COMPROMISED_SERVICE: ("Hijacked Service / Workload Identity", ActorNature.THREAT),
}
