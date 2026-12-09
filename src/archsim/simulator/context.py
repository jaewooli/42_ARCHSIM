"""Topology-aware resolution context for simulation events."""

from __future__ import annotations

import random
from typing import Any

from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    MockActor,
)


class TopologyContext:
    """Indexes architecture components, fixed IPs/FQDNs, edges, environments, and tags."""

    def __init__(self, spec: ArchitectureSpec, corporate_domain: str | None = None) -> None:
        self.spec = spec
        self.corporate_domain = corporate_domain
        self.by_id: dict[str, InfraComponent] = {c.id: c for c in spec.components}
        self.by_log_source: dict[LogSourceType, list[InfraComponent]] = {}
        for comp in spec.components:
            for ls in comp.log_sources:
                self.by_log_source.setdefault(ls, []).append(comp)

        self.outgoing_edges: dict[str, list[InfraEdge]] = {}
        for edge in spec.edges:
            if edge.source in self.by_id and edge.target in self.by_id:
                self.outgoing_edges.setdefault(edge.source, []).append(edge)

    def default_env(self) -> str:
        return self.spec.environments[0] if self.spec.environments else "production"

    def has_any_asset_type(self, asset_types: tuple[AssetType, ...]) -> bool:
        return any(comp.type in asset_types for comp in self.spec.components)

    def has_any_log_source(self, source: LogSourceType) -> bool:
        return bool(self.by_log_source.get(source))

    def component_context_details(self, comp: InfraComponent | None) -> dict[str, Any]:
        """Build environment, FQDN, and tag metadata for an event's details payload."""
        env = (comp.tags.get("env") if comp else None) or self.default_env()
        ctx_details: dict[str, Any] = {"environment": env}
        if comp is not None:
            if comp.fqdn:
                fqdn = comp.fqdn
                if (
                    self.corporate_domain
                    and self.corporate_domain != "corp.example.com"
                    and fqdn.endswith(".corp.example.com")
                ):
                    fqdn = fqdn[: -len(".corp.example.com")] + f".{self.corporate_domain}"
                ctx_details["dst_fqdn"] = fqdn
            if comp.tags:
                ctx_details["component_tags"] = dict(comp.tags)
        return ctx_details

    def resolve_target(
        self,
        source: LogSourceType,
        actor: MockActor,
        rng: random.Random,
    ) -> tuple[InfraComponent | None, str, str, str]:
        """Resolve (component, vendor, dst_component_id, dst_ip) using actor targets and edges."""
        target_ids = list(actor.behavior.target_components)

        # 1. Direct actor target components supporting this log source
        candidates = [
            self.by_id[cid]
            for cid in target_ids
            if cid in self.by_id and source in self.by_id[cid].log_sources
        ]

        # 2. Downstream components reachable via spec.edges from actor targets
        if not candidates:
            seen_ids: set[str] = set()
            for cid in target_ids:
                for edge in self.outgoing_edges.get(cid, []):
                    target_comp = self.by_id.get(edge.target)
                    if target_comp and source in target_comp.log_sources and target_comp.id not in seen_ids:
                        candidates.append(target_comp)
                        seen_ids.add(target_comp.id)

        # 3. Any component in architecture supporting this log source
        if not candidates:
            candidates = list(self.by_log_source.get(source, []))

        if candidates:
            comp = rng.choice(candidates)
            return comp, comp.vendor, comp.id, comp.ip_address or "10.30.0.10"

        if actor.endpoint and source.value.startswith("edr_"):
            return None, actor.endpoint.edr_vendor, "corp_edr", actor.endpoint.local_ip

        fallback_comp = target_ids[0] if target_ids else "core_infra"
        return None, "generic_sensor", fallback_comp, "10.30.0.10"

    def resolve_threat_target(
        self,
        source: LogSourceType,
        fallback_vendor: str,
        fallback_comp: str,
        fallback_ip: str,
        preferred_asset_types: tuple[AssetType, ...] = (),
    ) -> tuple[InfraComponent | None, str, str, str]:
        """Resolve an internal threat target component with fixed IP/FQDN."""
        exact = self.by_id.get(fallback_comp)
        if exact is not None and source in exact.log_sources:
            return exact, exact.vendor, exact.id, exact.ip_address or fallback_ip

        candidates = self.by_log_source.get(source, [])
        if candidates:
            for asset_type in preferred_asset_types:
                for comp in candidates:
                    if comp.type == asset_type:
                        return comp, comp.vendor, comp.id, comp.ip_address or fallback_ip
            for comp in candidates:
                if comp.vendor == fallback_vendor:
                    return comp, comp.vendor, comp.id, comp.ip_address or fallback_ip
            comp = candidates[0]
            return comp, comp.vendor, comp.id, comp.ip_address or fallback_ip

        return None, fallback_vendor, fallback_comp, fallback_ip

    def next_hop_edge(
        self,
        src_comp_id: str,
        rng: random.Random,
    ) -> tuple[InfraEdge, InfraComponent] | None:
        """Select a valid downstream edge from src_comp_id if one exists."""
        edges = [
            e
            for e in self.outgoing_edges.get(src_comp_id, [])
            if e.target in self.by_id and self.by_id[e.target].log_sources
        ]
        if not edges:
            return None
        edge = rng.choice(edges)
        return edge, self.by_id[edge.target]
