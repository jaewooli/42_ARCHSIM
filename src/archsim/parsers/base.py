"""Shared normalization helpers for parsed infrastructure architectures."""

from __future__ import annotations

from archsim.catalog import ASSET_CATALOG
from archsim.models import ArchitectureSpec, AssetType, InfraComponent, LogSourceType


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
    """Normalize components, infer implicit security telemetry sources, and aggregate log sources."""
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

    spec.components = normalized

    log_sources: set[LogSourceType] = set()
    for comp in spec.components:
        log_sources.update(comp.log_sources)
    spec.detected_log_sources = sorted(log_sources, key=lambda x: x.value)
    return spec
