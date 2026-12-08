"""Natural language (Korean & English) infrastructure architecture parser."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from archsim.catalog import ASSET_CATALOG
from archsim.llm import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    NetworkZone,
)
from archsim.parsers.base import enrich_architecture
from archsim.parsers.topology import _coerce_asset_type, parse_topology_dict


@dataclass(frozen=True)
class NLPatternRule:
    asset_type: AssetType
    comp_id: str
    default_name: str
    default_vendor: str
    patterns: tuple[str, ...]
    vendor_hints: dict[str, str]


NL_RULES: tuple[NLPatternRule, ...] = (
    NLPatternRule(
        AssetType.WAF,
        "edge_waf",
        "Web Application Firewall",
        "aws_waf",
        (r"\bwaf\b", r"방화벽.*웹", r"웹\s*방화벽", r"cloudflare\s*waf", r"aws\s*waf"),
        {"cloudflare": "cloudflare_waf", "aws": "aws_waf", "imperva": "imperva_waf"},
    ),
    NLPatternRule(
        AssetType.CDN,
        "edge_cdn",
        "CDN / Edge Distribution",
        "cloudflare",
        (r"\bcdn\b", r"cloudfront", r"cloudflare", r"akamai"),
        {"cloudfront": "aws_cloudfront", "cloudflare": "cloudflare", "akamai": "akamai"},
    ),
    NLPatternRule(
        AssetType.LOAD_BALANCER,
        "public_alb",
        "Application Load Balancer",
        "aws_alb",
        (r"\balb\b", r"\belb\b", r"\bnlb\b", r"load\s*balancer", r"로드\s*밸런서", r"l4/l7", r"l7\s*스위치"),
        {"nginx": "nginx_lb", "aws": "aws_alb", "haproxy": "haproxy"},
    ),
    NLPatternRule(
        AssetType.API_GATEWAY,
        "api_gateway",
        "API Gateway",
        "aws_apigw",
        (r"api\s*gateway", r"apigw", r"kong", r"api\s*게이트웨이"),
        {"kong": "kong", "aws": "aws_apigw", "apigee": "apigee"},
    ),
    NLPatternRule(
        AssetType.WEB_APP,
        "web_portal",
        "Customer Web Application",
        "nginx",
        (r"web\s*app", r"웹\s*서버", r"웹\s*서비스", r"웹\s*포털", r"쇼핑몰", r"포털", r"frontend", r"프론트엔드", r"사스|saas"),
        {"nginx": "nginx", "react": "nginx", "nextjs": "nextjs"},
    ),
    NLPatternRule(
        AssetType.FIREWALL,
        "perimeter_firewall",
        "Network Firewall",
        "paloalto",
        (r"(?<!웹\s)(?<!웹)방화벽", r"\bfirewall\b", r"\bfw\b", r"palo\s*alto", r"fortigate"),
        {"palo": "paloalto", "forti": "fortigate", "cisco": "cisco_ftd"},
    ),
    NLPatternRule(
        AssetType.VPN,
        "corp_vpn",
        "Corporate Remote Access VPN",
        "cisco_anyconnect",
        (r"\bvpn\b", r"원격\s*접속", r"재택\s*접속", r"wireguard", r"openvpn", r"globalprotect", r"anyconnect"),
        {"globalprotect": "paloalto_globalprotect", "openvpn": "openvpn", "wireguard": "wireguard"},
    ),
    NLPatternRule(
        AssetType.DNS,
        "corp_dns",
        "Internal/External DNS Resolver",
        "route53",
        (r"\bdns\b", r"route53", r"bind9", r"infoblox"),
        {"route53": "aws_route53", "infoblox": "infoblox"},
    ),
    NLPatternRule(
        AssetType.KUBERNETES,
        "k8s_cluster",
        "Kubernetes Cluster",
        "aws_eks",
        (r"\beks\b", r"\baks\b", r"\bgke\b", r"\bk8s\b", r"kubernetes", r"쿠버네티스"),
        {"eks": "aws_eks", "aks": "azure_aks", "gke": "gcp_gke"},
    ),
    NLPatternRule(
        AssetType.MICROSERVICE,
        "app_microservices",
        "Backend Microservices",
        "grpc_svc",
        (r"마이크로서비스", r"microservice", r"백엔드\s*서버", r"api\s*서버", r"\becs\b", r"컨테이너"),
        {"ecs": "aws_ecs", "spring": "spring_boot"},
    ),
    NLPatternRule(
        AssetType.VM_SERVER,
        "app_vm_servers",
        "Linux / Windows Application Servers",
        "linux_ec2",
        (r"\bec2\b", r"\bvm\b", r"가상\s*서버", r"리눅스\s*서버", r"온프레미스\s*서버", r"내부\s*서버"),
        {"ec2": "aws_ec2", "vmware": "vmware"},
    ),
    NLPatternRule(
        AssetType.SERVERLESS,
        "serverless_funcs",
        "Serverless Functions",
        "aws_lambda",
        (r"\blambda\b", r"서버리스", r"serverless", r"cloud\s*functions"),
        {"lambda": "aws_lambda"},
    ),
    NLPatternRule(
        AssetType.BASTION,
        "bastion_host",
        "SSH Bastion / Jump Server",
        "openssh",
        (r"bastion", r"배스천", r"배스쳔", r"점프\s*서버", r"jump\s*box", r"\bssh\b"),
        {"teleport": "teleport", "aws": "aws_ssm"},
    ),
    NLPatternRule(
        AssetType.IDP_SSO,
        "idp_sso",
        "Identity Provider (SSO / MFA)",
        "okta",
        (r"\bokta\b", r"\bsso\b", r"\bidp\b", r"entra\s*id", r"azure\s*ad", r"keycloak", r"google\s*workspace", r"싱글\s*사인온"),
        {"okta": "okta", "entra": "microsoft_entra", "keycloak": "keycloak", "google": "google_workspace"},
    ),
    NLPatternRule(
        AssetType.IAM,
        "cloud_iam",
        "Cloud IAM Control Plane",
        "aws_iam",
        (r"\biam\b", r"aws", r"gcp", r"azure", r"클라우드\s*권한"),
        {"aws": "aws_iam", "gcp": "gcp_iam", "azure": "azure_rbac"},
    ),
    NLPatternRule(
        AssetType.ACTIVE_DIRECTORY,
        "corp_ad",
        "On-Prem Active Directory",
        "microsoft_ad",
        (r"active\s*directory", r"\bad\s*서버", r"사내\s*ad", r"도메인\s*컨트롤러", r"\bldap\b", r"kerberos"),
        {"microsoft": "microsoft_ad"},
    ),
    NLPatternRule(
        AssetType.SECRETS_MANAGER,
        "secrets_vault",
        "Secrets Manager / Vault",
        "hashicorp_vault",
        (r"\bvault\b", r"secrets?\s*manager", r"시크릿\s*매니저", r"key\s*vault", r"\bkms\b"),
        {"vault": "hashicorp_vault", "aws": "aws_secretsmanager", "azure": "azure_keyvault"},
    ),
    NLPatternRule(
        AssetType.WORKSTATION,
        "corp_workstations",
        "Corporate Employee Workstations",
        "corporate_endpoint",
        (r"임직원", r"사내\s*pc", r"노트북", r"업무용\s*pc", r"단말", r"워크스테이션", r"workstation", r"laptop", r"endpoint", r"내부\s*사용자"),
        {"mac": "macos_fleet", "windows": "windows_fleet"},
    ),
    NLPatternRule(
        AssetType.EDR,
        "corp_edr",
        "Endpoint Detection & Response (EDR)",
        "crowdstrike_falcon",
        (r"\bedr\b", r"crowdstrike", r"크라우드스트라이크", r"sentinelone", r"defender", r"sysmon", r"carbon\s*black", r"단말\s*보안"),
        {
            "crowdstrike": "crowdstrike_falcon",
            "sentinel": "sentinelone",
            "defender": "microsoft_defender",
            "sysmon": "windows_sysmon",
        },
    ),
    NLPatternRule(
        AssetType.SIEM,
        "secops_siem",
        "SIEM / Security Operations Platform",
        "splunk",
        (r"\bsiem\b", r"splunk", r"elastic\s*siem", r"sentinel", r"qradar", r"wazuh", r"로그\s*수집"),
        {"splunk": "splunk", "elastic": "elastic_siem", "wazuh": "wazuh", "qradar": "ibm_qradar"},
    ),
    NLPatternRule(
        AssetType.DLP,
        "corp_dlp",
        "Data Loss Prevention (DLP)",
        "symantec_dlp",
        (r"\bdlp\b", r"정보유출방지", r"유출\s*차단"),
        {"symantec": "symantec_dlp", "purview": "microsoft_purview"},
    ),
    NLPatternRule(
        AssetType.EMAIL_GATEWAY,
        "email_gateway",
        "Corporate Email Security Gateway",
        "proofpoint",
        (r"메일", r"이메일", r"\bemail\b", r"proofpoint", r"mimecast", r"exchange", r"m365"),
        {"proofpoint": "proofpoint", "mimecast": "mimecast", "m365": "microsoft_defender_o365"},
    ),
    NLPatternRule(
        AssetType.DATABASE,
        "primary_db",
        "Relational / Transactional Database",
        "postgresql",
        (r"\brds\b", r"\bdb\b", r"데이터베이스", r"postgres", r"mysql", r"aurora", r"oracle", r"mariadb", r"mongodb", r"database"),
        {"rds": "aws_rds", "aurora": "aws_aurora", "postgres": "postgresql", "mysql": "mysql", "oracle": "oracle_db"},
    ),
    NLPatternRule(
        AssetType.OBJECT_STORAGE,
        "object_storage",
        "Cloud Object Storage",
        "aws_s3",
        (r"\bs3\b", r"오브젝트\s*스토리지", r"object\s*storage", r"스토리지\s*버킷", r"\bgcs\b", r"blob\s*storage"),
        {"s3": "aws_s3", "gcs": "gcp_gcs", "blob": "azure_blob"},
    ),
    NLPatternRule(
        AssetType.DATA_WAREHOUSE,
        "data_warehouse",
        "Analytics Data Warehouse",
        "snowflake",
        (r"snowflake", r"bigquery", r"redshift", r"데이터\s*웨어하우스", r"\bdw\b"),
        {"snowflake": "snowflake", "bigquery": "gcp_bigquery", "redshift": "aws_redshift"},
    ),
    NLPatternRule(
        AssetType.CACHE,
        "app_cache",
        "In-Memory Cache",
        "redis",
        (r"redis", r"elasticache", r"memcached", r"캐시"),
        {"redis": "redis", "elasticache": "aws_elasticache"},
    ),
    NLPatternRule(
        AssetType.CICD,
        "cicd_pipeline",
        "CI/CD Build & Deployment Pipeline",
        "github_actions",
        (r"ci\s*/?\s*cd", r"github\s*actions", r"jenkins", r"gitlab\s*ci", r"argocd", r"배포\s*파이프라인"),
        {"github": "github_actions", "jenkins": "jenkins", "gitlab": "gitlab_ci", "argo": "argocd"},
    ),
    NLPatternRule(
        AssetType.GIT_REPO,
        "git_repo",
        "Source Code Repository",
        "github_enterprise",
        (r"\bgit\b", r"github", r"gitlab", r"bitbucket", r"소스\s*코드\s*저장소"),
        {"github": "github_enterprise", "gitlab": "gitlab", "bitbucket": "bitbucket"},
    ),
    NLPatternRule(
        AssetType.CONTAINER_REGISTRY,
        "container_registry",
        "Container Image Registry",
        "aws_ecr",
        (r"\becr\b", r"harbor", r"docker\s*hub", r"컨테이너\s*레지스트리", r"\bgcr\b"),
        {"ecr": "aws_ecr", "harbor": "harbor"},
    ),
)


def build_nl_architecture_system_prompt() -> str:
    """Build the system prompt instructing an LLM to emit canonical ArchitectureSpec JSON."""
    asset_types = ", ".join(t.value for t in AssetType)
    zones = ", ".join(z.value for z in NetworkZone)
    return (
        "You are an infrastructure security architecture parser for archsim.\n"
        "Convert the user's natural language infrastructure description into a single JSON object "
        "matching this exact schema:\n"
        "{\n"
        '  "name": string,\n'
        '  "description": string,\n'
        '  "environments": [string],\n'
        '  "components": [\n'
        "    {\n"
        '      "id": string,\n'
        '      "name": string,\n'
        f'      "type": one of [{asset_types}],\n'
        f'      "zone": one of [{zones}],\n'
        '      "vendor": string,\n'
        '      "exposure": "public" | "internal" | "restricted",\n'
        '      "tags": {string: string}\n'
        "    }\n"
        "  ],\n"
        '  "edges": [\n'
        "    {\n"
        '      "source": string,\n'
        '      "target": string,\n'
        '      "protocol": string,\n'
        '      "description": string\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "Rules:\n"
        "1. Respect negations and exclusions: do NOT include components described as missing, "
        "not deployed, planned for later, or disabled.\n"
        "2. Capture multiple instances and distinct environments accurately with unique component IDs "
        "and appropriate tags (e.g. {\"env\": \"prod\"}).\n"
        "3. Every edge's source and target MUST reference an id present in components.\n"
        "4. Return ONLY valid JSON with no markdown or extra commentary."
    )


def parse_natural_language_with_llm(
    text: str,
    llm_client: LLMClient,
    name: str | None = None,
) -> ArchitectureSpec:
    """Parse natural language architecture description using an LLM structured JSON output."""
    raw = llm_client.complete_json(build_nl_architecture_system_prompt(), text)
    raw_components = raw.get("components")
    if not isinstance(raw_components, list):
        raise LLMError("LLM response missing 'components' list.")

    sanitize_warnings: list[str] = []
    valid_components: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_components, start=1):
        if not isinstance(item, dict) or not item.get("type"):
            sanitize_warnings.append(f"Skipped invalid LLM component #{idx}: missing 'type'.")
            continue
        raw_type = str(item["type"])
        try:
            coerced_type = _coerce_asset_type(raw_type)
        except ValueError:
            sanitize_warnings.append(f"Skipped unrecognized LLM component type: '{raw_type}'.")
            continue

        cleaned = dict(item)
        cleaned["type"] = coerced_type.value

        if cleaned.get("zone") is not None:
            try:
                cleaned["zone"] = NetworkZone(str(cleaned["zone"]).strip().lower()).value
            except ValueError:
                sanitize_warnings.append(f"Normalized invalid zone '{cleaned['zone']}' to catalog default.")
                cleaned["zone"] = None

        if cleaned.get("exposure") not in (None, "public", "internal", "restricted"):
            sanitize_warnings.append(f"Normalized invalid exposure '{cleaned['exposure']}' to catalog default.")
            cleaned["exposure"] = None

        if isinstance(cleaned.get("log_sources"), list):
            valid_ls: list[str] = []
            for ls in cleaned["log_sources"]:
                try:
                    valid_ls.append(LogSourceType(str(ls).strip().lower()).value)
                except ValueError:
                    sanitize_warnings.append(f"Ignored unrecognized log_source '{ls}'.")
            cleaned["log_sources"] = valid_ls

        valid_components.append(cleaned)

    if not valid_components:
        raise LLMError("LLM response contained no valid infrastructure components.")

    sanitized = dict(raw)
    sanitized["components"] = valid_components
    spec = parse_topology_dict(sanitized, source_format="natural_language_llm")
    spec.warnings.extend(sanitize_warnings)
    if name and not raw.get("name"):
        spec.name = name
    return spec


def _parse_natural_language_rules(text: str, name: str = "Natural Language Architecture") -> ArchitectureSpec:
    """Offline deterministic rule-based natural language fallback parser."""
    lowered = text.lower()
    components: list[InfraComponent] = []

    for rule in NL_RULES:
        if any(re.search(pat, lowered, re.ASCII) for pat in rule.patterns):
            vendor = rule.default_vendor
            for hint_key, hint_vendor in rule.vendor_hints.items():
                if hint_key in lowered:
                    vendor = hint_vendor
                    break
            meta = ASSET_CATALOG[rule.asset_type]
            components.append(
                InfraComponent(
                    id=rule.comp_id,
                    name=rule.default_name,
                    type=rule.asset_type,
                    zone=meta.default_zone,
                    vendor=vendor,
                    exposure=meta.default_exposure,
                )
            )

    # Infer logical edges across architectural tiers
    edges: list[InfraEdge] = []
    by_type = {c.type: c.id for c in components}
    tier_pairs = [
        (AssetType.CDN, AssetType.WAF, "https"),
        (AssetType.WAF, AssetType.LOAD_BALANCER, "https"),
        (AssetType.WAF, AssetType.API_GATEWAY, "https"),
        (AssetType.LOAD_BALANCER, AssetType.KUBERNETES, "https"),
        (AssetType.LOAD_BALANCER, AssetType.WEB_APP, "https"),
        (AssetType.API_GATEWAY, AssetType.MICROSERVICE, "https"),
        (AssetType.KUBERNETES, AssetType.DATABASE, "tcp/5432"),
        (AssetType.KUBERNETES, AssetType.OBJECT_STORAGE, "https"),
        (AssetType.MICROSERVICE, AssetType.DATABASE, "tcp/5432"),
        (AssetType.WORKSTATION, AssetType.EDR, "telemetry"),
        (AssetType.WORKSTATION, AssetType.IDP_SSO, "oidc"),
        (AssetType.WORKSTATION, AssetType.VPN, "ipsec"),
        (AssetType.BASTION, AssetType.KUBERNETES, "ssh/https"),
        (AssetType.CICD, AssetType.KUBERNETES, "https"),
    ]
    for src_t, dst_t, proto in tier_pairs:
        if src_t in by_type and dst_t in by_type:
            edges.append(InfraEdge(source=by_type[src_t], target=by_type[dst_t], protocol=proto))

    warnings: list[str] = []
    if not components:
        warnings.append(
            "Could not extract specific infrastructure components from the text. "
            "Try mentioning components like ALB, WAF, EKS, RDS, Okta, EDR, VPN, Bastion, or CI/CD."
        )

    spec = ArchitectureSpec(
        name=name,
        description=text.strip()[:500],
        source_format="natural_language",
        components=components,
        edges=edges,
        warnings=warnings,
    )
    return enrich_architecture(spec)


def parse_natural_language(
    text: str,
    name: str = "Natural Language Architecture",
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> ArchitectureSpec:
    """Parse natural language architecture using LLM first, falling back to rules when offline/unconfigured."""
    if not use_llm:
        return _parse_natural_language_rules(text, name=name)

    client = llm_client
    if client is None:
        cfg = LLMConfig.from_env()
        if cfg is not None:
            client = OpenAICompatibleLLMClient(cfg)

    if client is None:
        if not allow_fallback:
            raise LLMError("LLM parsing requested in strict mode, but no LLM API key or base URL is configured.")
        return _parse_natural_language_rules(text, name=name)

    try:
        return parse_natural_language_with_llm(text, client, name=name)
    except (LLMError, ValueError) as exc:
        if not allow_fallback:
            raise
        spec = _parse_natural_language_rules(text, name=name)
        spec.warnings.append(f"LLM parsing failed ({exc}); fell back to rule-based NL parser.")
        return spec
