"""Terraform HCL (.tf) infrastructure parser."""

from __future__ import annotations

import re

from archsim.catalog import ASSET_CATALOG
from archsim.models import ArchitectureSpec, AssetType, InfraComponent, InfraEdge
from archsim.parsers.base import enrich_architecture

# Maps Terraform resource types (or prefixes) to canonical (AssetType, vendor)
TERRAFORM_RESOURCE_MAP: dict[str, tuple[AssetType, str]] = {
    # AWS
    "aws_wafv2_web_acl": (AssetType.WAF, "aws_waf"),
    "aws_waf_web_acl": (AssetType.WAF, "aws_waf"),
    "aws_cloudfront_distribution": (AssetType.CDN, "aws_cloudfront"),
    "aws_lb": (AssetType.LOAD_BALANCER, "aws_alb"),
    "aws_alb": (AssetType.LOAD_BALANCER, "aws_alb"),
    "aws_elb": (AssetType.LOAD_BALANCER, "aws_elb"),
    "aws_api_gateway_rest_api": (AssetType.API_GATEWAY, "aws_apigw"),
    "aws_apigatewayv2_api": (AssetType.API_GATEWAY, "aws_apigw"),
    "aws_eks_cluster": (AssetType.KUBERNETES, "aws_eks"),
    "aws_ecs_cluster": (AssetType.MICROSERVICE, "aws_ecs"),
    "aws_ecs_service": (AssetType.MICROSERVICE, "aws_ecs"),
    "aws_instance": (AssetType.VM_SERVER, "aws_ec2"),
    "aws_launch_template": (AssetType.VM_SERVER, "aws_ec2"),
    "aws_lambda_function": (AssetType.SERVERLESS, "aws_lambda"),
    "aws_db_instance": (AssetType.DATABASE, "aws_rds"),
    "aws_rds_cluster": (AssetType.DATABASE, "aws_aurora"),
    "aws_dynamodb_table": (AssetType.DATABASE, "aws_dynamodb"),
    "aws_elasticache_cluster": (AssetType.CACHE, "aws_elasticache"),
    "aws_s3_bucket": (AssetType.OBJECT_STORAGE, "aws_s3"),
    "aws_redshift_cluster": (AssetType.DATA_WAREHOUSE, "aws_redshift"),
    "aws_iam_role": (AssetType.IAM, "aws_iam"),
    "aws_iam_user": (AssetType.IAM, "aws_iam"),
    "aws_iam_policy": (AssetType.IAM, "aws_iam"),
    "aws_secretsmanager_secret": (AssetType.SECRETS_MANAGER, "aws_secretsmanager"),
    "aws_ecr_repository": (AssetType.CONTAINER_REGISTRY, "aws_ecr"),
    "aws_vpn_gateway": (AssetType.VPN, "aws_vpn"),
    "aws_ec2_client_vpn_endpoint": (AssetType.VPN, "aws_client_vpn"),
    "aws_networkfirewall_firewall": (AssetType.FIREWALL, "aws_network_firewall"),
    "aws_route53_zone": (AssetType.DNS, "aws_route53"),
    "aws_directory_service_directory": (AssetType.ACTIVE_DIRECTORY, "aws_managed_ad"),
    "aws_cognito_user_pool": (AssetType.IDP_SSO, "aws_cognito"),
    "aws_codepipeline": (AssetType.CICD, "aws_codepipeline"),
    "aws_codebuild_project": (AssetType.CICD, "aws_codebuild"),
    "aws_ses_domain_identity": (AssetType.EMAIL_GATEWAY, "aws_ses"),
    # Azure
    "azurerm_kubernetes_cluster": (AssetType.KUBERNETES, "azure_aks"),
    "azurerm_application_gateway": (AssetType.WAF, "azure_appgw"),
    "azurerm_mssql_database": (AssetType.DATABASE, "azure_sql"),
    "azurerm_postgresql_flexible_server": (AssetType.DATABASE, "azure_postgres"),
    "azurerm_storage_account": (AssetType.OBJECT_STORAGE, "azure_blob"),
    "azurerm_key_vault": (AssetType.SECRETS_MANAGER, "azure_keyvault"),
    "azurerm_virtual_machine": (AssetType.VM_SERVER, "azure_vm"),
    "azurerm_linux_virtual_machine": (AssetType.VM_SERVER, "azure_vm"),
    "azurerm_firewall": (AssetType.FIREWALL, "azure_firewall"),
    "azurerm_bastion_host": (AssetType.BASTION, "azure_bastion"),
    # GCP
    "google_container_cluster": (AssetType.KUBERNETES, "gcp_gke"),
    "google_sql_database_instance": (AssetType.DATABASE, "gcp_cloudsql"),
    "google_storage_bucket": (AssetType.OBJECT_STORAGE, "gcp_gcs"),
    "google_compute_instance": (AssetType.VM_SERVER, "gcp_gce"),
    "google_secret_manager_secret": (AssetType.SECRETS_MANAGER, "gcp_secrets"),
    "google_bigquery_dataset": (AssetType.DATA_WAREHOUSE, "gcp_bigquery"),
    # SaaS / Security / Identity providers
    "okta_app_oauth": (AssetType.IDP_SSO, "okta"),
    "okta_app_saml": (AssetType.IDP_SSO, "okta"),
    "okta_group": (AssetType.IDP_SSO, "okta"),
    "cloudflare_record": (AssetType.CDN, "cloudflare"),
    "cloudflare_ruleset": (AssetType.WAF, "cloudflare"),
    "github_repository": (AssetType.GIT_REPO, "github"),
    "github_actions_secret": (AssetType.CICD, "github_actions"),
    "crowdstrike_host_group": (AssetType.EDR, "crowdstrike_falcon"),
}

RESOURCE_BLOCK_RE = re.compile(
    r'resource\s+"(?P<rtype>[a-zA-Z0-9_]+)"\s+"(?P<rname>[a-zA-Z0-9_-]+)"\s*\{',
    re.MULTILINE,
)


def _extract_block_body(text: str, brace_index: int) -> str:
    depth = 0
    for idx in range(brace_index, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace_index + 1 : idx]
    return text[brace_index + 1 :]


def parse_terraform_text(text: str, name: str = "Terraform Infrastructure") -> ArchitectureSpec:
    components: list[InfraComponent] = []
    resource_id_map: dict[str, str] = {}
    block_bodies: dict[str, str] = {}
    warnings: list[str] = []

    for match in RESOURCE_BLOCK_RE.finditer(text):
        rtype = match.group("rtype")
        rname = match.group("rname")
        body = _extract_block_body(text, match.end() - 1)
        tf_ref = f"{rtype}.{rname}"

        mapping = TERRAFORM_RESOURCE_MAP.get(rtype)
        if not mapping:
            # Heuristic fallback for bastion/edr/siem names in generic resources
            lowered = f"{rtype}_{rname}".lower()
            if "bastion" in lowered or "jump" in lowered:
                mapping = (AssetType.BASTION, "openssh")
            elif "edr" in lowered or "falcon" in lowered:
                mapping = (AssetType.EDR, "edr")
            elif "siem" in lowered or "splunk" in lowered:
                mapping = (AssetType.SIEM, "siem")
            else:
                continue

        asset_type, vendor = mapping
        # Refine generic EC2 instance into Bastion if named bastion/jumpbox
        if asset_type == AssetType.VM_SERVER and any(k in rname.lower() for k in ("bastion", "jump", "ssh")):
            asset_type = AssetType.BASTION
            vendor = "openssh"

        meta = ASSET_CATALOG[asset_type]
        comp_id = f"{rtype.split('_')[0]}_{rname}".lower()
        exposure = meta.default_exposure
        if re.search(r"internal\s*=\s*true", body):
            exposure = "internal"
        elif re.search(r"publicly_accessible\s*=\s*true", body):
            exposure = "public"

        comp = InfraComponent(
            id=comp_id,
            name=f"{rname} ({rtype})",
            type=asset_type,
            zone=meta.default_zone,
            vendor=vendor,
            exposure=exposure,
            metadata={"terraform_type": rtype, "terraform_name": rname},
        )
        components.append(comp)
        resource_id_map[tf_ref] = comp.id
        block_bodies[comp.id] = body

    # Infer edges from cross-resource Terraform references
    edges: list[InfraEdge] = []
    seen_edges: set[tuple[str, str]] = set()
    for comp_id, body in block_bodies.items():
        for tf_ref, target_id in resource_id_map.items():
            if target_id == comp_id:
                continue
            if tf_ref in body and (comp_id, target_id) not in seen_edges:
                seen_edges.add((comp_id, target_id))
                edges.append(InfraEdge(source=comp_id, target=target_id, protocol="iac_ref"))

    if not components:
        warnings.append("No recognized security-relevant Terraform resource blocks were found.")

    spec = ArchitectureSpec(
        name=name,
        description="Parsed from Terraform HCL configuration.",
        source_format="terraform",
        components=components,
        edges=edges,
        warnings=warnings,
    )
    return enrich_architecture(spec)
