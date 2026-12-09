"""Docker Compose (v2/v3/Compose Spec) infrastructure YAML parser."""

from __future__ import annotations

import re
from typing import Any

import yaml

from archsim.catalog import ASSET_CATALOG
from archsim.models import ArchitectureSpec, AssetType, InfraComponent, InfraEdge
from archsim.parsers.base import enrich_architecture

_DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "DAC_OVERRIDE"}
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
_SENSITIVE_DATA_TYPES = {
    AssetType.DATABASE,
    AssetType.CACHE,
    AssetType.SECRETS_MANAGER,
    AssetType.DATA_WAREHOUSE,
}
_PROXY_TOKENS = {"nginx", "traefik", "haproxy", "caddy", "envoy"}
_PROXY_NAME_HINTS = {"proxy", "lb", "gateway", "ingress", "edge", "balancer", "reverse"}
_WEB_NAME_HINTS = {"web", "frontend", "portal", "dashboard", "ui"}

_COMPOSE_TOKEN_RULES: list[tuple[frozenset[str], AssetType, str]] = [
    (frozenset({"postgres"}), AssetType.DATABASE, "postgres"),
    (frozenset({"postgresql"}), AssetType.DATABASE, "postgres"),
    (frozenset({"mysql"}), AssetType.DATABASE, "mysql"),
    (frozenset({"mariadb"}), AssetType.DATABASE, "mariadb"),
    (frozenset({"mongo"}), AssetType.DATABASE, "mongodb"),
    (frozenset({"mongodb"}), AssetType.DATABASE, "mongodb"),
    (frozenset({"cockroachdb"}), AssetType.DATABASE, "cockroachdb"),
    (frozenset({"clickhouse"}), AssetType.DATABASE, "clickhouse"),
    (frozenset({"elasticsearch"}), AssetType.DATABASE, "elasticsearch"),
    (frozenset({"opensearch"}), AssetType.DATABASE, "opensearch"),
    (frozenset({"redis"}), AssetType.CACHE, "redis"),
    (frozenset({"valkey"}), AssetType.CACHE, "valkey"),
    (frozenset({"memcached"}), AssetType.CACHE, "memcached"),
    (frozenset({"modsecurity"}), AssetType.WAF, "modsecurity"),
    (frozenset({"coraza"}), AssetType.WAF, "coraza"),
    (frozenset({"waf"}), AssetType.WAF, "waf"),
    (frozenset({"kong"}), AssetType.API_GATEWAY, "kong"),
    (frozenset({"tyk"}), AssetType.API_GATEWAY, "tyk"),
    (frozenset({"krakend"}), AssetType.API_GATEWAY, "krakend"),
    (frozenset({"apisix"}), AssetType.API_GATEWAY, "apisix"),
    (frozenset({"keycloak"}), AssetType.IDP_SSO, "keycloak"),
    (frozenset({"authentik"}), AssetType.IDP_SSO, "authentik"),
    (frozenset({"dex"}), AssetType.IDP_SSO, "dex"),
    (frozenset({"authelia"}), AssetType.IDP_SSO, "authelia"),
    (frozenset({"openldap"}), AssetType.ACTIVE_DIRECTORY, "openldap"),
    (frozenset({"vault"}), AssetType.SECRETS_MANAGER, "hashicorp_vault"),
    (frozenset({"openbao"}), AssetType.SECRETS_MANAGER, "openbao"),
    (frozenset({"infisical"}), AssetType.SECRETS_MANAGER, "infisical"),
    (frozenset({"minio"}), AssetType.OBJECT_STORAGE, "minio"),
    (frozenset({"localstack"}), AssetType.OBJECT_STORAGE, "localstack"),
    (frozenset({"jenkins"}), AssetType.CICD, "jenkins"),
    (frozenset({"drone"}), AssetType.CICD, "drone"),
    (frozenset({"argocd"}), AssetType.CICD, "argocd"),
    (frozenset({"gitea"}), AssetType.GIT_REPO, "gitea"),
    (frozenset({"gitlab"}), AssetType.GIT_REPO, "gitlab"),
    (frozenset({"forgejo"}), AssetType.GIT_REPO, "forgejo"),
    (frozenset({"harbor"}), AssetType.CONTAINER_REGISTRY, "harbor"),
    (frozenset({"registry"}), AssetType.CONTAINER_REGISTRY, "docker_registry"),
    (frozenset({"falco"}), AssetType.EDR, "falco"),
    (frozenset({"wazuh"}), AssetType.EDR, "wazuh"),
    (frozenset({"osquery"}), AssetType.EDR, "osquery"),
    (frozenset({"splunk"}), AssetType.SIEM, "splunk"),
    (frozenset({"graylog"}), AssetType.SIEM, "graylog"),
    (frozenset({"kibana"}), AssetType.SIEM, "kibana"),
    (frozenset({"coredns"}), AssetType.DNS, "coredns"),
    (frozenset({"pihole"}), AssetType.DNS, "pihole"),
    (frozenset({"unbound"}), AssetType.DNS, "unbound"),
    (frozenset({"wireguard"}), AssetType.VPN, "wireguard"),
    (frozenset({"openvpn"}), AssetType.VPN, "openvpn"),
    (frozenset({"postfix"}), AssetType.EMAIL_GATEWAY, "postfix"),
    (frozenset({"mailhog"}), AssetType.EMAIL_GATEWAY, "mailhog"),
    (frozenset({"mailpit"}), AssetType.EMAIL_GATEWAY, "mailpit"),
    (frozenset({"bastion"}), AssetType.BASTION, "openssh"),
    (frozenset({"jumpbox"}), AssetType.BASTION, "openssh"),
    (frozenset({"frontend"}), AssetType.WEB_APP, "docker"),
    (frozenset({"web"}), AssetType.WEB_APP, "docker"),
    (frozenset({"portal"}), AssetType.WEB_APP, "docker"),
    (frozenset({"dashboard"}), AssetType.WEB_APP, "docker"),
    (frozenset({"nextjs"}), AssetType.WEB_APP, "nextjs"),
    (frozenset({"react"}), AssetType.WEB_APP, "react"),
    (frozenset({"vue"}), AssetType.WEB_APP, "vue"),
]


def is_docker_compose_dict(data: Any) -> bool:
    """Return True if parsed YAML/JSON looks like a Docker Compose file."""
    if not isinstance(data, dict):
        return False
    if "components" in data or ("apiVersion" in data and "kind" in data):
        return False
    return isinstance(data.get("services"), dict)


def _tokenize_image(image: str) -> set[str]:
    if not image:
        return set()
    clean = image.strip().lower().split("@", 1)[0]
    if "/" in clean:
        head, tail = clean.split("/", 1)
        if "." in head or ":" in head or head == "localhost":
            clean = tail
    last_slash = clean.rfind("/")
    colon_idx = clean.find(":", last_slash + 1)
    if colon_idx != -1:
        clean = clean[:colon_idx]
    return {t for t in re.split(r"[^a-z0-9]+", clean) if t}


def _match_compose_tokens(tokens: set[str]) -> tuple[AssetType, str] | None:
    for required, asset_type, vendor in _COMPOSE_TOKEN_RULES:
        if required.issubset(tokens):
            return asset_type, vendor
    return None


def _classify_compose_service(
    svc_name: str,
    image: str,
    has_depends_on: bool,
) -> tuple[AssetType, str]:
    img_tokens = _tokenize_image(image)
    name_tokens = {t for t in re.split(r"[^a-z0-9]+", svc_name.lower()) if t}

    if img_tokens & _PROXY_TOKENS:
        proxy_vendor = next(t for t in ("nginx", "traefik", "haproxy", "caddy", "envoy") if t in img_tokens)
        is_frontend_only = bool(name_tokens & _WEB_NAME_HINTS) and not has_depends_on and not bool(name_tokens & _PROXY_NAME_HINTS)
        if is_frontend_only:
            return AssetType.WEB_APP, proxy_vendor
        return AssetType.LOAD_BALANCER, proxy_vendor

    if (matched := _match_compose_tokens(img_tokens)) is not None:
        return matched
    if name_tokens & _PROXY_NAME_HINTS:
        return AssetType.LOAD_BALANCER, "docker_proxy"
    if (matched := _match_compose_tokens(name_tokens)) is not None:
        return matched

    return AssetType.MICROSERVICE, "docker"


def _analyze_compose_ports(ports_raw: Any) -> tuple[bool, list[str]]:
    """Inspect Compose `ports` entries and detect non-loopback public exposure."""
    if not isinstance(ports_raw, list):
        return False, []

    public_bindings: list[str] = []
    for entry in ports_raw:
        if isinstance(entry, int) and not isinstance(entry, bool):
            public_bindings.append(str(entry))
            continue

        if isinstance(entry, dict):
            host_ip = str(entry.get("host_ip") or "").strip().lower().strip("[]")
            published = entry.get("published") or entry.get("target")
            if published is not None and host_ip not in _LOOPBACK_HOSTS:
                public_bindings.append(f"{host_ip or '0.0.0.0'}:{published}")
            continue

        if isinstance(entry, str):
            raw = re.sub(r"/(tcp|udp|sctp)$", "", entry.strip(), flags=re.IGNORECASE)
            if not raw:
                continue
            if raw.startswith("["):
                close_idx = raw.find("]")
                if close_idx != -1:
                    host_ip = raw[1:close_idx].strip().lower()
                    if host_ip not in _LOOPBACK_HOSTS:
                        public_bindings.append(entry.strip())
                    continue

            parts = raw.split(":")
            if len(parts) >= 3:
                host_ip = parts[0].strip().lower()
                if host_ip not in _LOOPBACK_HOSTS:
                    public_bindings.append(entry.strip())
            else:
                public_bindings.append(entry.strip())

    return bool(public_bindings), public_bindings


def _audit_compose_security(cfg: dict[str, Any]) -> list[str]:
    risks: list[str] = []

    def _add(r: str) -> None:
        if r not in risks:
            risks.append(r)

    if cfg.get("privileged") is True:
        _add("privileged")
    if str(cfg.get("network_mode") or "").strip().lower() == "host":
        _add("host_network")
    if str(cfg.get("pid") or "").strip().lower() == "host":
        _add("host_pid")
    if str(cfg.get("user") or "").strip().lower() in ("root", "0", "0:0"):
        _add("run_as_root")

    cap_add = cfg.get("cap_add")
    if isinstance(cap_add, list):
        for cap in cap_add:
            if str(cap).strip().upper() in _DANGEROUS_CAPS:
                _add("dangerous_capabilities")
                break

    volumes = cfg.get("volumes")
    if isinstance(volumes, list):
        for vol in volumes:
            vol_str = ""
            if isinstance(vol, str):
                vol_str = vol.lower()
            elif isinstance(vol, dict):
                vol_str = f"{vol.get('source') or ''}:{vol.get('target') or ''}".lower()
            if "docker.sock" in vol_str or "containerd.sock" in vol_str:
                _add("docker_sock")
                break

    return risks


def _extract_compose_env(env_raw: Any) -> str | None:
    target_keys = ("ENV", "ENVIRONMENT", "APP_ENV", "NODE_ENV")
    env_map: dict[str, str] = {}
    if isinstance(env_raw, dict):
        for k, v in env_raw.items():
            if v is not None:
                env_map[str(k).upper()] = str(v)
    elif isinstance(env_raw, list):
        for item in env_raw:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                if v.strip():
                    env_map[k.strip().upper()] = v.strip()

    for key in target_keys:
        if env_map.get(key):
            return env_map[key]
    return None


def _extract_compose_deps(cfg: dict[str, Any]) -> list[str]:
    deps: list[str] = []

    def _add_dep(name: str) -> None:
        cleaned = name.strip()
        if cleaned and cleaned not in deps:
            deps.append(cleaned)

    dep_raw = cfg.get("depends_on")
    if isinstance(dep_raw, list):
        for item in dep_raw:
            if isinstance(item, str):
                _add_dep(item)
    elif isinstance(dep_raw, dict):
        for k in dep_raw:
            _add_dep(str(k))

    links_raw = cfg.get("links")
    if isinstance(links_raw, list):
        for item in links_raw:
            if isinstance(item, str):
                _add_dep(item.split(":", 1)[0])

    return deps


def _sanitize_id(svc_name: str, used_ids: set[str]) -> str:
    base = "compose_" + (re.sub(r"[^a-z0-9_]+", "_", svc_name.lower()).strip("_") or "service")
    candidate = base
    suffix = 2
    while candidate in used_ids:
        candidate = f"{base}_{suffix}"
        suffix += 1
    used_ids.add(candidate)
    return candidate


def parse_docker_compose_text(text: str, name: str = "Docker Compose Stack") -> ArchitectureSpec:
    """Parse a Docker Compose YAML manifest into an ArchitectureSpec."""
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        raise ValueError("Docker Compose input must be a YAML mapping containing a 'services' mapping.")

    services = data["services"]
    components: list[InfraComponent] = []
    edges: list[InfraEdge] = []
    seen_edges: set[tuple[str, str]] = set()
    warnings: list[str] = []
    envs: list[str] = []
    used_ids: set[str] = set()
    svc_to_comp_id: dict[str, str] = {}
    pending_deps: list[tuple[str, str, list[str]]] = []

    if not services:
        warnings.append("Docker Compose manifest defines no services.")

    for raw_name, raw_cfg in services.items():
        svc_name = str(raw_name)
        if raw_cfg is None:
            cfg: dict[str, Any] = {}
        elif isinstance(raw_cfg, dict):
            cfg = raw_cfg
        else:
            raise ValueError(f"Docker Compose service '{svc_name}' must be a mapping.")

        image = str(cfg.get("image") or "")
        deps = _extract_compose_deps(cfg)
        asset_type, vendor = _classify_compose_service(svc_name, image, has_depends_on=bool(deps))
        meta = ASSET_CATALOG[asset_type]

        is_public, public_ports = _analyze_compose_ports(cfg.get("ports"))
        exposure = "public" if is_public else ("restricted" if meta.default_exposure == "restricted" else "internal")

        risks = _audit_compose_security(cfg)
        tags: dict[str, str] = {}
        if (env_val := _extract_compose_env(cfg.get("environment"))) is not None:
            tags["env"] = env_val
            if env_val not in envs:
                envs.append(env_val)
        if "privileged" in risks:
            tags["privileged"] = "true"
        if risks:
            tags["security_risks"] = ",".join(risks)
            warnings.append(
                f"Docker Compose service '{svc_name}' has risky container settings: {', '.join(risks)}."
            )
        if is_public and asset_type in _SENSITIVE_DATA_TYPES:
            tags["exposed_port_risk"] = "true"
            warnings.append(
                f"Docker Compose {asset_type.value} service '{svc_name}' exposes public ports ({', '.join(public_ports)})."
            )

        comp_id = _sanitize_id(svc_name, used_ids)
        comp_meta: dict[str, Any] = {"compose_service": svc_name}
        if image:
            comp_meta["image"] = image
        if public_ports:
            comp_meta["published_ports"] = public_ports
        if risks:
            comp_meta["privileged"] = "privileged" in risks
            comp_meta["security_risks"] = risks

        components.append(
            InfraComponent(
                id=comp_id,
                name=f"{svc_name} ({image or 'build'})",
                type=asset_type,
                zone=meta.default_zone,
                vendor=vendor,
                exposure=exposure,
                tags=tags,
                metadata=comp_meta,
            )
        )
        svc_to_comp_id[svc_name] = comp_id
        pending_deps.append((svc_name, comp_id, deps))

    for src_name, src_id, deps in pending_deps:
        for dep_name in deps:
            target_id = svc_to_comp_id.get(dep_name)
            if not target_id:
                warnings.append(
                    f"Docker Compose service '{src_name}' references unknown depends_on/link service '{dep_name}'."
                )
                continue
            if src_id != target_id and (src_id, target_id) not in seen_edges:
                seen_edges.add((src_id, target_id))
                edges.append(InfraEdge(source=src_id, target=target_id, protocol="docker_network"))

    spec = ArchitectureSpec(
        name=str(data.get("name") or name),
        description="Parsed from Docker Compose specification.",
        source_format="docker_compose",
        components=components,
        edges=edges,
        environments=envs or ["production"],
        warnings=warnings,
    )
    return enrich_architecture(spec)
