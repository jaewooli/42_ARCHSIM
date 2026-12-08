"""Shared normalization helpers for parsed infrastructure architectures."""

from __future__ import annotations

import hashlib
import re

from archsim.catalog import ASSET_CATALOG
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    LogSourceType,
    NetworkZone,
)

ZONE_SUBNET_PREFIX: dict[NetworkZone, str] = {
    NetworkZone.DMZ: "10.10",
    NetworkZone.CORPORATE: "10.20",
    NetworkZone.PRIVATE_APP: "10.30",
    NetworkZone.DATA: "10.40",
    NetworkZone.MANAGEMENT: "10.50",
    NetworkZone.CLOUD_CONTROL_PLANE: "10.60",
    NetworkZone.INTERNET: "198.51",
}


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or "node"


def _assign_component_ip(comp: InfraComponent, used_ips: set[str]) -> str:
    """Assign a deterministic, collision-free zone-based IPv4 address."""
    prefix = ZONE_SUBNET_PREFIX.get(comp.zone, "10.30")
    digest = hashlib.sha256(f"{comp.id}:{comp.type.value}:{comp.zone.value}".encode()).digest()
    third = (digest[0] % 250) + 1
    fourth = (digest[1] % 240) + 10

    candidate = f"{prefix}.{third}.{fourth}"
    while candidate in used_ips:
        fourth += 1
        if fourth > 249:
            fourth = 10
            third = (third % 250) + 1
        candidate = f"{prefix}.{third}.{fourth}"

    used_ips.add(candidate)
    return candidate


def _assign_component_fqdn(comp: InfraComponent, default_env: str) -> str:
    """Assign a deterministic internal FQDN incorporating component id, env, and zone."""
    comp_slug = _slugify(comp.id)
    env_slug = _slugify(comp.tags.get("env") or default_env)
    zone_slug = comp.zone.value.replace("_", "-")
    return f"{comp_slug}.{env_slug}.{zone_slug}.corp.example.com"


def enrich_component(component: InfraComponent) -> InfraComponent:
    """Ensure a component has sane default log sources and vendor metadata."""
    meta = ASSET_CATALOG.get(component.type)
    if meta:
        if not component.log_sources:
            component.log_sources = list(meta.log_sources)
        if not component.vendor or component.vendor == "generic":
            component.vendor = meta.default_vendor
    return component


def enrich_architecture(spec: ArchitectureSpec) -> ArchitectureSpec:
    """Normalize components, assign fixed IPs/FQDNs, infer implicit assets, and aggregate log sources."""
    if not spec.environments:
        spec.environments = ["production"]
    default_env = spec.environments[0]

    seen_ids: set[str] = set()
    normalized: list[InfraComponent] = []
    for comp in spec.components:
        cid = comp.id
        idx = 2
        while cid in seen_ids:
            cid = f"{comp.id}_{idx}"
            idx += 1
        comp.id = cid
        seen_ids.add(cid)
        normalized.append(enrich_component(comp))

    # If EDR exists without an explicit workstation asset, add a corporate workstation fleet
    types_present = {c.type for c in normalized}
    if AssetType.EDR in types_present and AssetType.WORKSTATION not in types_present:
        edr_comp = next(c for c in normalized if c.type == AssetType.EDR)
        ws = enrich_component(
            InfraComponent(
                id="corporate_workstations",
                name="Corporate Employee Workstations (EDR-Managed)",
                type=AssetType.WORKSTATION,
                zone=ASSET_CATALOG[AssetType.WORKSTATION].default_zone,
                vendor=edr_comp.vendor,
                exposure="internal",
                metadata={"inferred_from": edr_comp.id},
            )
        )
        normalized.append(ws)
        spec.warnings.append(
            f"Inferred '{ws.id}' automatically because EDR component '{edr_comp.id}' was defined."
        )

    used_ips: set[str] = {c.ip_address for c in normalized if c.ip_address}
    for comp in normalized:
        if not comp.ip_address:
            comp.ip_address = _assign_component_ip(comp, used_ips)
        if not comp.fqdn:
            comp.fqdn = _assign_component_fqdn(comp, default_env)

    spec.components = normalized

    log_sources: set[LogSourceType] = set()
    for comp in spec.components:
        log_sources.update(comp.log_sources)
    spec.detected_log_sources = sorted(log_sources, key=lambda x: x.value)
    return spec
