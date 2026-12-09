"""Kubernetes multi-document YAML manifest parser with Service exposure, RBAC, and Pod security analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from archsim.catalog import ASSET_CATALOG
from archsim.models import ArchitectureSpec, AssetType, InfraComponent, InfraEdge
from archsim.parsers.base import enrich_architecture

_WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "CronJob", "Job"}
_RBAC_KINDS = {"ClusterRole", "Role", "ClusterRoleBinding", "RoleBinding"}
_DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "DAC_OVERRIDE"}
_HTTP_CAPABLE_TYPES = {AssetType.WEB_APP, AssetType.MICROSERVICE, AssetType.API_GATEWAY}

_ENV_NAMESPACE_MAP = {
    "prod": "production",
    "production": "production",
    "stage": "staging",
    "staging": "staging",
    "dev": "development",
    "development": "development",
}

_K8S_TOKEN_RULES: list[tuple[frozenset[str], AssetType, str]] = [
    (frozenset({"postgres"}), AssetType.DATABASE, "postgres"),
    (frozenset({"postgresql"}), AssetType.DATABASE, "postgres"),
    (frozenset({"mysql"}), AssetType.DATABASE, "mysql"),
    (frozenset({"mariadb"}), AssetType.DATABASE, "mariadb"),
    (frozenset({"mongo"}), AssetType.DATABASE, "mongodb"),
    (frozenset({"mongodb"}), AssetType.DATABASE, "mongodb"),
    (frozenset({"cockroachdb"}), AssetType.DATABASE, "cockroachdb"),
    (frozenset({"clickhouse"}), AssetType.DATABASE, "clickhouse"),
    (frozenset({"cassandra"}), AssetType.DATABASE, "cassandra"),
    (frozenset({"elasticsearch"}), AssetType.DATABASE, "elasticsearch"),
    (frozenset({"opensearch"}), AssetType.DATABASE, "opensearch"),
    (frozenset({"redis"}), AssetType.CACHE, "redis"),
    (frozenset({"valkey"}), AssetType.CACHE, "valkey"),
    (frozenset({"memcached"}), AssetType.CACHE, "memcached"),
    (frozenset({"cache"}), AssetType.CACHE, "redis"),
    (frozenset({"falco"}), AssetType.EDR, "falco"),
    (frozenset({"crowdstrike"}), AssetType.EDR, "crowdstrike_falcon"),
    (frozenset({"wazuh"}), AssetType.EDR, "wazuh"),
    (frozenset({"tetragon"}), AssetType.EDR, "tetragon"),
    (frozenset({"edr"}), AssetType.EDR, "edr"),
    (frozenset({"splunk"}), AssetType.SIEM, "splunk"),
    (frozenset({"fluentd"}), AssetType.SIEM, "fluentd"),
    (frozenset({"logstash"}), AssetType.SIEM, "logstash"),
    (frozenset({"kibana"}), AssetType.SIEM, "kibana"),
    (frozenset({"siem"}), AssetType.SIEM, "siem"),
    (frozenset({"vault"}), AssetType.SECRETS_MANAGER, "hashicorp_vault"),
    (frozenset({"openbao"}), AssetType.SECRETS_MANAGER, "openbao"),
    (frozenset({"external", "secrets"}), AssetType.SECRETS_MANAGER, "external_secrets"),
    (frozenset({"web"}), AssetType.WEB_APP, "kubernetes"),
    (frozenset({"frontend"}), AssetType.WEB_APP, "kubernetes"),
    (frozenset({"portal"}), AssetType.WEB_APP, "kubernetes"),
    (frozenset({"dashboard"}), AssetType.WEB_APP, "kubernetes"),
    (frozenset({"nginx"}), AssetType.WEB_APP, "nginx"),
    (frozenset({"nextjs"}), AssetType.WEB_APP, "nextjs"),
    (frozenset({"react"}), AssetType.WEB_APP, "react"),
    (frozenset({"vue"}), AssetType.WEB_APP, "vue"),
]


@dataclass
class _WorkloadRecord:
    comp: InfraComponent
    namespace: str
    labels: dict[str, str]
    service_account: str


@dataclass
class _ServiceRecord:
    name: str
    namespace: str
    svc_type: str
    selector: dict[str, str]
    comp_id: str | None = None


@dataclass
class _IngressRecord:
    comp_id: str
    namespace: str
    backend_services: list[str] = field(default_factory=list)


@dataclass
class _RoleBindingRecord:
    kind: str
    name: str
    namespace: str
    role_kind: str
    role_name: str
    subjects: list[dict[str, str]]


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _sanitize_part(value: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", value.lower()).strip("_") or "res"


def _make_k8s_id(prefix: str, ns: str, res_name: str, used_ids: set[str]) -> str:
    parts = [prefix]
    if ns and ns != "default":
        parts.append(_sanitize_part(ns))
    parts.append(_sanitize_part(res_name))
    base = "_".join(p for p in parts if p)
    candidate = base
    suffix = 2
    while candidate in used_ids:
        candidate = f"{base}_{suffix}"
        suffix += 1
    used_ids.add(candidate)
    return candidate


def _flatten_manifests(docs: list[Any]) -> list[dict[str, Any]]:
    flattened: list[dict[str, Any]] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = str(doc.get("kind") or "")
        items = doc.get("items")
        if (kind == "List" or kind.endswith("List")) and isinstance(items, list):
            for item in items:
                if isinstance(item, dict) and "kind" in item:
                    flattened.append(item)
        elif "kind" in doc:
            flattened.append(doc)
    return flattened


def _tokenize_image_repo(image: str) -> set[str]:
    clean = image.strip().lower().split("@", 1)[0]
    if "/" in clean:
        head, tail = clean.split("/", 1)
        if "." in head or ":" in head or head == "localhost":
            clean = tail
    # Strip :tag only from the final path segment
    last_slash = clean.rfind("/")
    colon_idx = clean.find(":", last_slash + 1)
    if colon_idx != -1:
        clean = clean[:colon_idx]
    return {t for t in re.split(r"[^a-z0-9]+", clean) if t}


def _classify_k8s_workload(res_name: str, images: list[str]) -> tuple[AssetType, str]:
    img_tokens: set[str] = set()
    for img in images:
        img_tokens.update(_tokenize_image_repo(img))

    for required, asset_type, vendor in _K8S_TOKEN_RULES:
        if required.issubset(img_tokens):
            return asset_type, vendor

    name_tokens = {t for t in re.split(r"[^a-z0-9]+", res_name.lower()) if t}
    for required, asset_type, vendor in _K8S_TOKEN_RULES:
        if required.issubset(name_tokens):
            return asset_type, vendor

    return AssetType.MICROSERVICE, "kubernetes"


def _extract_pod_spec_and_labels(
    kind: str,
    meta: dict[str, Any],
    spec: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, str]]:
    meta_labels = {str(k): str(v) for k, v in _as_dict(meta.get("labels")).items() if v is not None}
    if kind == "Pod":
        return spec, meta_labels

    if kind == "CronJob":
        template = _as_dict(_as_dict(_as_dict(spec.get("jobTemplate")).get("spec")).get("template"))
    else:
        template = _as_dict(spec.get("template"))

    tpl_meta = _as_dict(template.get("metadata"))
    tpl_labels = {str(k): str(v) for k, v in _as_dict(tpl_meta.get("labels")).items() if v is not None}
    pod_spec = _as_dict(template.get("spec"))
    return pod_spec, (tpl_labels or meta_labels)


def _extract_container_images(pod_spec: dict[str, Any]) -> list[str]:
    images: list[str] = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for container in _as_list(pod_spec.get(key)):
            if isinstance(container, dict) and container.get("image"):
                images.append(str(container["image"]))
    return images


def _is_root_uid(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val == 0


def _audit_pod_security(pod_spec: dict[str, Any]) -> list[str]:
    risks: list[str] = []

    def _add(risk: str) -> None:
        if risk not in risks:
            risks.append(risk)

    if pod_spec.get("hostNetwork") is True:
        _add("hostNetwork")
    if pod_spec.get("hostPID") is True:
        _add("hostPID")
    if pod_spec.get("hostIPC") is True:
        _add("hostIPC")

    pod_sc = _as_dict(pod_spec.get("securityContext"))
    if _is_root_uid(pod_sc.get("runAsUser")):
        _add("runAsRoot")

    for key in ("containers", "initContainers", "ephemeralContainers"):
        for container in _as_list(pod_spec.get(key)):
            if not isinstance(container, dict):
                continue
            sc = _as_dict(container.get("securityContext"))
            if sc.get("privileged") is True:
                _add("privileged")
            if sc.get("allowPrivilegeEscalation") is True:
                _add("allowPrivilegeEscalation")
            if _is_root_uid(sc.get("runAsUser")):
                _add("runAsRoot")
            caps = _as_dict(sc.get("capabilities"))
            for cap in _as_list(caps.get("add")):
                if str(cap).upper() in _DANGEROUS_CAPS:
                    _add("dangerous_capabilities")
                    break

    for vol in _as_list(pod_spec.get("volumes")):
        if not isinstance(vol, dict):
            continue
        hp = vol.get("hostPath")
        if isinstance(hp, dict):
            _add("hostPath")
            hp_path = str(hp.get("path") or "").lower()
            if "docker.sock" in hp_path or "containerd.sock" in hp_path:
                _add("docker_sock")

    return risks


def _extract_ingress_backends(spec: dict[str, Any]) -> list[str]:
    backends: list[str] = []

    def _collect_backend(node: Any) -> None:
        b = _as_dict(node)
        svc = _as_dict(b.get("service"))
        name = svc.get("name") or b.get("serviceName")
        if name and str(name) not in backends:
            backends.append(str(name))

    if "defaultBackend" in spec:
        _collect_backend(spec.get("defaultBackend"))
    elif "backend" in spec:
        _collect_backend(spec.get("backend"))

    for rule in _as_list(spec.get("rules")):
        http = _as_dict(_as_dict(rule).get("http"))
        for path in _as_list(http.get("paths")):
            _collect_backend(_as_dict(path).get("backend"))
    return backends


def _audit_rbac_rules(rules_raw: Any) -> list[str]:
    reasons: list[str] = []

    def _add(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    for rule in _as_list(rules_raw):
        if not isinstance(rule, dict):
            continue
        verbs = {str(v).lower() for v in _as_list(rule.get("verbs"))}
        resources = {str(r).lower() for r in _as_list(rule.get("resources"))}
        api_groups = {str(g).lower() for g in _as_list(rule.get("apiGroups"))}

        if "*" in verbs or "*" in resources or "*" in api_groups:
            _add("wildcard_permissions")
        if "secrets" in resources and bool(verbs & {"*", "get", "list", "watch"}):
            _add("secrets_access")
        if "pods/exec" in resources or "pods/*" in resources:
            _add("pods_exec")
        if bool(verbs & {"impersonate", "escalate", "bind"}):
            _add("privilege_escalation_verbs")
    return reasons


def _resolve_k8s_env(labels: dict[str, str], ns: str) -> str | None:
    for key in ("env", "environment", "app.kubernetes.io/env"):
        if labels.get(key):
            return labels[key]
    return _ENV_NAMESPACE_MAP.get(ns.lower())


def parse_kubernetes_text(text: str, name: str = "Kubernetes Workload Architecture") -> ArchitectureSpec:
    """Parse multi-document Kubernetes YAML manifests into an ArchitectureSpec (2-pass)."""
    raw_docs = list(yaml.safe_load_all(text))
    docs = _flatten_manifests(raw_docs)

    components: list[InfraComponent] = []
    edges: list[InfraEdge] = []
    seen_edges: set[tuple[str, str]] = set()
    warnings: list[str] = []
    used_ids: set[str] = {"k8s_control_plane"}

    namespaces: set[str] = set()
    service_accounts: list[str] = []
    envs: list[str] = []

    workloads: list[_WorkloadRecord] = []
    services: dict[tuple[str, str], _ServiceRecord] = {}
    exposed_services: list[_ServiceRecord] = []
    ingresses: list[_IngressRecord] = []

    cluster_roles: dict[str, list[str]] = {}
    namespaced_roles: dict[tuple[str, str], list[str]] = {}
    role_bindings: list[_RoleBindingRecord] = []
    has_rbac = False

    def _record_env(env_val: str | None) -> None:
        if env_val and env_val not in envs:
            envs.append(env_val)

    def _add_edge(src: str, dst: str, protocol: str = "http") -> None:
        if src != dst and (src, dst) not in seen_edges:
            seen_edges.add((src, dst))
            edges.append(InfraEdge(source=src, target=dst, protocol=protocol))

    # Pass 1: Extract components, roles, bindings, and routing metadata
    for doc in docs:
        kind = str(doc.get("kind") or "")
        meta = _as_dict(doc.get("metadata"))
        spec = _as_dict(doc.get("spec"))
        res_name = str(meta.get("name") or kind.lower())
        ns = str(meta.get("namespace") or "default")
        namespaces.add(ns)
        meta_labels = {str(k): str(v) for k, v in _as_dict(meta.get("labels")).items() if v is not None}

        if kind == "Ingress":
            comp_id = _make_k8s_id("k8s_ingress", ns, res_name, used_ids)
            tags: dict[str, str] = {}
            if (env_val := _resolve_k8s_env(meta_labels, ns)) is not None:
                tags["env"] = env_val
                _record_env(env_val)
            comp = InfraComponent(
                id=comp_id,
                name=f"Ingress {ns}/{res_name}",
                type=AssetType.LOAD_BALANCER,
                zone=ASSET_CATALOG[AssetType.LOAD_BALANCER].default_zone,
                vendor="k8s_ingress",
                exposure="public",
                tags=tags,
                metadata={"k8s_kind": kind, "namespace": ns, "k8s_name": res_name},
            )
            components.append(comp)
            ingresses.append(
                _IngressRecord(
                    comp_id=comp_id,
                    namespace=ns,
                    backend_services=_extract_ingress_backends(spec),
                )
            )
        elif kind == "Service":
            svc_type = str(spec.get("type") or "ClusterIP")
            ext_ips = [str(ip) for ip in _as_list(spec.get("externalIPs")) if ip]
            selector = {str(k): str(v) for k, v in _as_dict(spec.get("selector")).items() if v is not None}

            svc_comp_id: str | None = None
            if svc_type in ("LoadBalancer", "NodePort") or ext_ips:
                svc_comp_id = _make_k8s_id("k8s_svc", ns, res_name, used_ids)
                tags = {}
                if (env_val := _resolve_k8s_env(meta_labels, ns)) is not None:
                    tags["env"] = env_val
                    _record_env(env_val)
                if svc_type == "NodePort":
                    tags["exposure_risk"] = "nodeport"
                    warnings.append(
                        f"Kubernetes Service '{ns}/{res_name}' uses NodePort exposure on cluster nodes."
                    )
                if ext_ips:
                    tags["external_ips"] = "true"
                    warnings.append(
                        f"Kubernetes Service '{ns}/{res_name}' exposes externalIPs ({', '.join(ext_ips)})."
                    )
                comp = InfraComponent(
                    id=svc_comp_id,
                    name=f"Service {ns}/{res_name} ({svc_type})",
                    type=AssetType.LOAD_BALANCER,
                    zone=ASSET_CATALOG[AssetType.LOAD_BALANCER].default_zone,
                    vendor=f"k8s_{svc_type.lower()}",
                    exposure="public",
                    tags=tags,
                    metadata={
                        "k8s_kind": kind,
                        "k8s_name": res_name,
                        "namespace": ns,
                        "service_type": svc_type,
                        "external_ips": ext_ips,
                    },
                )
                components.append(comp)

            rec = _ServiceRecord(
                name=res_name,
                namespace=ns,
                svc_type=svc_type,
                selector=selector,
                comp_id=svc_comp_id,
            )
            services[(ns, res_name)] = rec
            if svc_comp_id is not None:
                exposed_services.append(rec)
        elif kind in _WORKLOAD_KINDS:
            pod_spec, pod_labels = _extract_pod_spec_and_labels(kind, meta, spec)
            images = _extract_container_images(pod_spec)
            asset_type, vendor = _classify_k8s_workload(res_name, images)
            risks = _audit_pod_security(pod_spec)
            sa_name = str(pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount") or "default")

            asset_meta = ASSET_CATALOG[asset_type]
            comp_id = _make_k8s_id(f"k8s_{kind.lower()}", ns, res_name, used_ids)

            tags = {}
            if (env_val := _resolve_k8s_env(pod_labels, ns)) is not None:
                tags["env"] = env_val
                _record_env(env_val)
            if "privileged" in risks:
                tags["privileged"] = "true"
            if risks:
                tags["security_risks"] = ",".join(risks)
                warnings.append(
                    f"Kubernetes {kind} '{ns}/{res_name}' has risky securityContext/pod settings: {', '.join(risks)}."
                )

            comp_meta: dict[str, Any] = {
                "k8s_kind": kind,
                "k8s_name": res_name,
                "namespace": ns,
                "service_account": sa_name,
            }
            if images:
                comp_meta["images"] = images
            if risks:
                comp_meta["privileged"] = "privileged" in risks
                comp_meta["security_risks"] = risks

            wl_exposure = "restricted" if asset_meta.default_exposure == "restricted" else "internal"
            comp = InfraComponent(
                id=comp_id,
                name=f"{kind} {ns}/{res_name}",
                type=asset_type,
                zone=asset_meta.default_zone,
                vendor=vendor,
                exposure=wl_exposure,
                tags=tags,
                metadata=comp_meta,
            )
            components.append(comp)
            workloads.append(
                _WorkloadRecord(
                    comp=comp,
                    namespace=ns,
                    labels=pod_labels,
                    service_account=sa_name,
                )
            )
        elif kind == "ServiceAccount":
            service_accounts.append(f"{ns}/{res_name}")
        elif kind == "Secret":
            if not any(c.type == AssetType.SECRETS_MANAGER for c in components):
                used_ids.add("k8s_secrets")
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
                used_ids.add("k8s_netpol")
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
        elif kind == "ClusterRole":
            has_rbac = True
            cluster_roles[res_name] = _audit_rbac_rules(doc.get("rules"))
        elif kind == "Role":
            has_rbac = True
            namespaced_roles[(ns, res_name)] = _audit_rbac_rules(doc.get("rules"))
        elif kind in ("ClusterRoleBinding", "RoleBinding"):
            has_rbac = True
            role_ref = _as_dict(doc.get("roleRef"))
            subjects: list[dict[str, str]] = []
            for subj in _as_list(doc.get("subjects")):
                if isinstance(subj, dict):
                    subjects.append(
                        {
                            "kind": str(subj.get("kind") or ""),
                            "name": str(subj.get("name") or ""),
                            "namespace": str(subj.get("namespace") or ns),
                        }
                    )
            role_bindings.append(
                _RoleBindingRecord(
                    kind=kind,
                    name=res_name,
                    namespace=ns,
                    role_kind=str(role_ref.get("kind") or "Role"),
                    role_name=str(role_ref.get("name") or ""),
                    subjects=subjects,
                )
            )

    if not docs:
        warnings.append("No Kubernetes manifest documents with a 'kind' field were found.")
        spec = ArchitectureSpec(
            name=name,
            description="Parsed from Kubernetes YAML manifests.",
            source_format="kubernetes",
            components=components,
            edges=edges,
            environments=envs or ["production"],
            warnings=warnings,
        )
        return enrich_architecture(spec)

    # Control Plane component
    components.insert(
        0,
        InfraComponent(
            id="k8s_control_plane",
            name="Kubernetes API Server & Control Plane",
            type=AssetType.KUBERNETES,
            zone=ASSET_CATALOG[AssetType.KUBERNETES].default_zone,
            vendor="kubernetes",
            exposure="internal",
            metadata={"namespaces": sorted(namespaces), "service_accounts": sorted(set(service_accounts))},
        ),
    )

    def _matching_workloads(target_ns: str, selector: dict[str, str]) -> list[_WorkloadRecord]:
        if not selector:
            return []
        return [
            wl
            for wl in workloads
            if wl.namespace == target_ns and all(wl.labels.get(k) == v for k, v in selector.items())
        ]

    # Pass 2A: Exposed Services -> matched Workloads
    for svc in exposed_services:
        if svc.comp_id is None:
            continue
        proto = "tcp" if svc.svc_type == "NodePort" else "http"
        for wl in _matching_workloads(svc.namespace, svc.selector):
            _add_edge(svc.comp_id, wl.comp.id, protocol=proto)

    # Pass 2B: Ingress -> Backend Service / Workload routing
    for ing in ingresses:
        routed = False
        for svc_name in ing.backend_services:
            svc_rec = services.get((ing.namespace, svc_name))
            if svc_rec is None:
                continue
            if svc_rec.comp_id is not None:
                _add_edge(ing.comp_id, svc_rec.comp_id, protocol="http")
                routed = True
            else:
                for wl in _matching_workloads(svc_rec.namespace, svc_rec.selector):
                    _add_edge(ing.comp_id, wl.comp.id, protocol="http")
                    routed = True

        if not ing.backend_services and not routed:
            # Fallback for minimal Ingress manifests lacking backend spec: same-ns HTTP workloads only
            for wl in workloads:
                if wl.namespace == ing.namespace and wl.comp.type in _HTTP_CAPABLE_TYPES:
                    _add_edge(ing.comp_id, wl.comp.id, protocol="http")

    # Pass 2C: RBAC evaluation & ServiceAccount correlation
    if has_rbac:
        used_ids.add("k8s_rbac")
        overprivileged_findings: list[dict[str, Any]] = []
        overprivileged_sas: set[tuple[str, str]] = set()

        for rb in role_bindings:
            reasons: list[str] = []

            def _add_reason(r: str) -> None:
                if r not in reasons:
                    reasons.append(r)

            if rb.role_name == "cluster-admin":
                _add_reason("cluster_admin")

            if rb.role_kind == "ClusterRole":
                for r in cluster_roles.get(rb.role_name, []):
                    _add_reason(r)
            else:
                for r in namespaced_roles.get((rb.namespace, rb.role_name), []):
                    _add_reason(r)

            for subj in rb.subjects:
                sname = subj.get("name", "")
                skind = subj.get("kind", "")
                if sname in ("system:anonymous", "system:unauthenticated"):
                    _add_reason("anonymous_subject")
                if rb.kind == "ClusterRoleBinding" and (
                    rb.role_name == "cluster-admin" or "wildcard_permissions" in reasons
                ):
                    if skind == "ServiceAccount" or sname == "system:authenticated":
                        _add_reason("overprivileged_subject")

            if reasons:
                subj_labels = [f"{s['kind']}:{s['namespace']}/{s['name']}" for s in rb.subjects]
                overprivileged_findings.append(
                    {
                        "binding": f"{rb.kind}/{rb.namespace}/{rb.name}",
                        "role": f"{rb.role_kind}/{rb.role_name}",
                        "subjects": subj_labels,
                        "reasons": reasons,
                    }
                )
                warnings.append(
                    f"Over-privileged RBAC {rb.kind} '{rb.namespace}/{rb.name}' binds '{rb.role_name}' "
                    f"({', '.join(reasons)}) to {', '.join(subj_labels) or 'unspecified subjects'}."
                )
                for subj in rb.subjects:
                    if subj.get("kind") == "ServiceAccount" and subj.get("name"):
                        overprivileged_sas.add((subj.get("namespace") or rb.namespace, subj["name"]))

        rbac_tags: dict[str, str] = {}
        rbac_meta: dict[str, Any] = {"binding_count": len(role_bindings)}
        if overprivileged_findings:
            rbac_tags["rbac_overprivileged"] = "true"
            rbac_tags["overprivileged_binding_count"] = str(len(overprivileged_findings))
            rbac_meta["overprivileged_bindings"] = overprivileged_findings

        rbac_comp = InfraComponent(
            id="k8s_rbac",
            name="Kubernetes RBAC Authorization Policy",
            type=AssetType.IAM,
            zone=ASSET_CATALOG[AssetType.IAM].default_zone,
            vendor="k8s_rbac",
            exposure="restricted",
            tags=rbac_tags,
            metadata=rbac_meta,
        )
        components.append(rbac_comp)
        _add_edge("k8s_control_plane", rbac_comp.id, protocol="rbac")

        for wl in workloads:
            if (wl.namespace, wl.service_account) in overprivileged_sas:
                wl.comp.tags["rbac_overprivileged"] = "true"
                _add_edge(wl.comp.id, rbac_comp.id, protocol="k8s_rbac_binding")

    spec = ArchitectureSpec(
        name=name,
        description="Parsed from Kubernetes YAML manifests.",
        source_format="kubernetes",
        components=components,
        edges=edges,
        environments=envs or ["production"],
        warnings=warnings,
    )
    return enrich_architecture(spec)
