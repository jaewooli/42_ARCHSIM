"""Kubernetes multi-document YAML manifest parser."""

from __future__ import annotations

import yaml

from archsim.catalog import ASSET_CATALOG
from archsim.models import ArchitectureSpec, AssetType, InfraComponent, InfraEdge
from archsim.parsers.base import enrich_architecture


def parse_kubernetes_text(text: str, name: str = "Kubernetes Workload Architecture") -> ArchitectureSpec:
    docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict) and "kind" in d]
    components: list[InfraComponent] = []
    edges: list[InfraEdge] = []
    warnings: list[str] = []

    has_cluster = False
    namespaces: set[str] = set()
    service_accounts: list[str] = []
    ingress_ids: list[str] = []
    workload_ids: list[str] = []

    for doc in docs:
        kind = str(doc.get("kind", ""))
        meta = doc.get("metadata") or {}
        res_name = str(meta.get("name") or kind.lower())
        ns = str(meta.get("namespace") or "default")
        namespaces.add(ns)
        has_cluster = True

        if kind == "Ingress":
            comp_id = f"k8s_ingress_{res_name}"
            comp = InfraComponent(
                id=comp_id,
                name=f"Ingress {ns}/{res_name}",
                type=AssetType.LOAD_BALANCER,
                zone=ASSET_CATALOG[AssetType.LOAD_BALANCER].default_zone,
                vendor="k8s_ingress",
                exposure="public",
                metadata={"k8s_kind": kind, "namespace": ns},
            )
            components.append(comp)
            ingress_ids.append(comp_id)
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "CronJob", "Job"):
            lowered = res_name.lower()
            if any(db_kw in lowered for db_kw in ("postgres", "mysql", "mongo", "mariadb", "db")):
                asset_type = AssetType.DATABASE
            elif any(c_kw in lowered for c_kw in ("redis", "memcached", "cache")):
                asset_type = AssetType.CACHE
            elif any(sec_kw in lowered for sec_kw in ("falco", "edr", "crowdstrike", "agent")):
                asset_type = AssetType.EDR
            elif any(w_kw in lowered for w_kw in ("web", "frontend", "portal", "ui")):
                asset_type = AssetType.WEB_APP
            else:
                asset_type = AssetType.MICROSERVICE

            asset_meta = ASSET_CATALOG[asset_type]
            comp_id = f"k8s_{kind.lower()}_{res_name}"
            comp = InfraComponent(
                id=comp_id,
                name=f"{kind} {ns}/{res_name}",
                type=asset_type,
                zone=asset_meta.default_zone,
                vendor="kubernetes",
                exposure="internal",
                metadata={"k8s_kind": kind, "namespace": ns},
            )
            components.append(comp)
            workload_ids.append(comp_id)
        elif kind == "ServiceAccount":
            service_accounts.append(f"{ns}/{res_name}")
        elif kind == "Secret":
            if not any(c.type == AssetType.SECRETS_MANAGER for c in components):
                components.append(
                    InfraComponent(
                        id="k8s_secrets",
                        name="Kubernetes Secrets Store",
                        type=AssetType.SECRETS_MANAGER,
                        zone=ASSET_CATALOG[AssetType.SECRETS_MANAGER].default_zone,
                        vendor="kubernetes_secrets",
                        exposure="restricted",
                        metadata={"namespace": ns},
                    )
                )
        elif kind == "NetworkPolicy":
            if not any(c.type == AssetType.FIREWALL for c in components):
                components.append(
                    InfraComponent(
                        id="k8s_netpol",
                        name="Kubernetes NetworkPolicy Controller",
                        type=AssetType.FIREWALL,
                        zone=ASSET_CATALOG[AssetType.FIREWALL].default_zone,
                        vendor="cilium_calico",
                        exposure="internal",
                        metadata={"namespace": ns},
                    )
                )

    if has_cluster:
        components.insert(
            0,
            InfraComponent(
                id="k8s_control_plane",
                name="Kubernetes API Server & Control Plane",
                type=AssetType.KUBERNETES,
                zone=ASSET_CATALOG[AssetType.KUBERNETES].default_zone,
                vendor="kubernetes",
                exposure="internal",
                metadata={"namespaces": sorted(namespaces), "service_accounts": service_accounts},
            ),
        )
        for ing in ingress_ids:
            for wl in workload_ids:
                edges.append(InfraEdge(source=ing, target=wl, protocol="http"))
    else:
        warnings.append("No Kubernetes manifest documents with a 'kind' field were found.")

    spec = ArchitectureSpec(
        name=name,
        description="Parsed from Kubernetes YAML manifests.",
        source_format="kubernetes",
        components=components,
        edges=edges,
        warnings=warnings,
    )
    return enrich_architecture(spec)
