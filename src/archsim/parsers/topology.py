"""Structured YAML/JSON topology parser."""

from __future__ import annotations

import json
from typing import Any

import yaml

from archsim.catalog import ASSET_CATALOG
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    NetworkZone,
)
from archsim.parsers.base import enrich_architecture


def _coerce_asset_type(raw: str) -> AssetType:
    key = raw.strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "alb": "load_balancer",
        "nlb": "load_balancer",
        "elb": "load_balancer",
        "apigw": "api_gateway",
        "api": "api_gateway",
        "k8s": "kubernetes",
        "eks": "kubernetes",
        "aks": "kubernetes",
        "gke": "kubernetes",
        "ec2": "vm_server",
        "vm": "vm_server",
        "server": "vm_server",
        "lambda": "serverless",
        "rds": "database",
        "db": "database",
        "postgres": "database",
        "mysql": "database",
        "s3": "object_storage",
        "blob": "object_storage",
        "gcs": "object_storage",
        "okta": "idp_sso",
        "sso": "idp_sso",
        "idp": "idp_sso",
        "ad": "active_directory",
        "laptop": "workstation",
        "endpoint": "workstation",
        "pc": "workstation",
        "crowdstrike": "edr",
        "defender": "edr",
        "sentinelone": "edr",
        "github": "git_repo",
        "gitlab": "git_repo",
        "jenkins": "cicd",
        "github_actions": "cicd",
        "ecr": "container_registry",
        "vault": "secrets_manager",
        "ssh": "bastion",
        "jumpbox": "bastion",
        "redis": "cache",
        "mail": "email_gateway",
        "email": "email_gateway",
    }
    resolved = aliases.get(key, key)
    return AssetType(resolved)


def parse_topology_dict(data: dict[str, Any], source_format: str = "topology_yaml") -> ArchitectureSpec:
    name = str(data.get("name") or "Untitled Architecture")
    description = str(data.get("description") or "")
    environments = data.get("environments") or ["production"]

    components: list[InfraComponent] = []
    warnings: list[str] = []
    for idx, item in enumerate(data.get("components", []), start=1):
        if not isinstance(item, dict) or "type" not in item:
            raise ValueError(f"Component #{idx} must be a mapping containing a 'type' field.")
        asset_type = _coerce_asset_type(str(item["type"]))
        meta = ASSET_CATALOG[asset_type]
        raw_zone = item.get("zone")
        zone = NetworkZone(raw_zone) if raw_zone else meta.default_zone
        raw_sources = item.get("log_sources") or []
        log_sources = [LogSourceType(s) for s in raw_sources]
        comp = InfraComponent(
            id=str(item.get("id") or f"{asset_type.value}_{idx}"),
            name=str(item.get("name") or item.get("id") or asset_type.value),
            type=asset_type,
            zone=zone,
            vendor=str(item.get("vendor") or meta.default_vendor),
            exposure=item.get("exposure") or meta.default_exposure,
            ip_address=str(item["ip_address"]) if item.get("ip_address") else None,
            fqdn=str(item["fqdn"]) if item.get("fqdn") else None,
            log_sources=log_sources,
            tags=dict(item.get("tags") or {}),
            metadata=dict(item.get("metadata") or {}),
        )
        components.append(comp)

    valid_ids = {c.id for c in components}
    edges: list[InfraEdge] = []
    for idx, edge in enumerate(data.get("edges", []) or data.get("connections", []), start=1):
        if not isinstance(edge, dict):
            warnings.append(f"Skipped invalid edge #{idx}: expected mapping.")
            continue
        raw_src = edge.get("source") or edge.get("from")
        raw_dst = edge.get("target") or edge.get("to")
        if not raw_src or not raw_dst:
            warnings.append(f"Skipped edge #{idx}: missing 'source'/'from' or 'target'/'to'.")
            continue
        src = str(raw_src)
        dst = str(raw_dst)
        if src not in valid_ids or dst not in valid_ids:
            warnings.append(f"Skipped dangling edge '{src}' -> '{dst}': unknown component ID.")
            continue
        edges.append(
            InfraEdge(
                source=src,
                target=dst,
                protocol=str(edge.get("protocol") or "https"),
                description=str(edge.get("description") or ""),
            )
        )

    spec = ArchitectureSpec(
        name=name,
        description=description,
        source_format=source_format,
        components=components,
        edges=edges,
        environments=list(environments),
        warnings=warnings,
    )
    return enrich_architecture(spec)


def parse_topology_text(text: str, source_format: str = "topology_yaml") -> ArchitectureSpec:
    stripped = text.strip()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        source_format = "topology_json"
    else:
        data = yaml.safe_load(stripped)
    if not isinstance(data, dict) or "components" not in data:
        raise ValueError("Topology input must be a mapping containing a 'components' list.")
    return parse_topology_dict(data, source_format=source_format)
