
"""Baseline (benign) security telemetry event generators for every log source."""

from __future__ import annotations

import hashlib
import random
from datetime import datetime
from typing import TYPE_CHECKING, Any

from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    LogSourceType,
    MockActor,
    SecurityEvent,
    Severity,
)
from archsim.simulator.context import TopologyContext

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan

BENIGN_WIN_OFFICE_PROCS = (
    ("explorer.exe", "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe --profile-directory=Default"),
    ("explorer.exe", "OUTLOOK.EXE", r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"),
    ("OUTLOOK.EXE", "EXCEL.EXE", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE Q4_Forecast.xlsx"),
    ("explorer.exe", "Teams.exe", r"C:\Users\corp\AppData\Local\Microsoft\Teams\Teams.exe"),
    ("services.exe", "svchost.exe", r"C:\Windows\System32\svchost.exe -k netsvcs"),
)

BENIGN_WIN_DEV_PROCS = (
    ("pwsh.exe", "git.exe", "git.exe pull origin main"),
    ("pwsh.exe", "kubectl.exe", "kubectl.exe get pods -n production"),
    ("pwsh.exe", "python.exe", "python.exe -m pytest tests/"),
    ("pwsh.exe", "docker.exe", "docker.exe build -t app-service:local ."),
    ("pwsh.exe", "ssh.exe", r"ssh.exe -i C:\Users\dev\.ssh\id_ed25519 dev@bastion.corp.example.com"),
)

BENIGN_MAC_OFFICE_PROCS = (
    ("launchd", "Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome --profile-directory=Default"),
    ("launchd", "Microsoft Outlook", "/Applications/Microsoft Outlook.app/Contents/MacOS/Microsoft Outlook"),
    ("Microsoft Outlook", "Microsoft Excel", "/Applications/Microsoft Excel.app/Contents/MacOS/Microsoft Excel Q4_Forecast.xlsx"),
    ("launchd", "Slack", "/Applications/Slack.app/Contents/MacOS/Slack"),
    ("launchd", "Finder", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"),
)

BENIGN_UNIX_DEV_PROCS = (
    ("zsh", "git", "git pull origin main"),
    ("zsh", "kubectl", "kubectl get pods -n production"),
    ("zsh", "python3", "python3 -m pytest tests/"),
    ("zsh", "docker", "docker build -t app-service:local ."),
    ("zsh", "ssh", "ssh -i ~/.ssh/id_ed25519 dev@bastion.corp.example.com"),
)

BENIGN_SECURITY_AGENT_PROCS = (
    ("systemd", "falcon-sensor", "/opt/CrowdStrike/falcon-sensor --heartbeat"),
    ("systemd", "osqueryd", "/usr/bin/osqueryd --flagfile=/etc/osquery/osquery.flags"),
    ("systemd", "trivy", "/usr/local/bin/trivy image --quiet --severity HIGH"),
    ("systemd", "cspm-scanner", "/opt/secops/cspm-scanner --mode inventory"),
)

BENIGN_PARTNER_HTTP_PATHS = (
    ("POST", "/api/v1/partner/sync", 200),
    ("POST", "/api/v1/webhooks/events", 202),
    ("GET", "/api/v1/partner/status", 200),
)

BENIGN_K8S_READ_OPS = (
    ("get", "pods", "production"),
    ("list", "deployments", "production"),
    ("watch", "endpoints", "payments"),
    ("get", "configmaps", "production"),
)

BENIGN_K8S_WRITE_OPS = (
    ("patch", "deployments", "staging"),
)

BENIGN_CLOUD_OPS = (
    ("sts:AssumeRole", "arn:aws:iam::123456789012:role/AppReadOnly"),
    ("s3:GetObject", "arn:aws:s3:::corp-app-assets/config/settings.json"),
    ("ec2:DescribeInstances", "arn:aws:ec2:ap-northeast-2:123456789012:instance/*"),
    ("kms:Decrypt", "arn:aws:kms:ap-northeast-2:123456789012:key/a1b2c3d4"),
    ("ecr:GetAuthorizationToken", "arn:aws:ecr:ap-northeast-2:123456789012:repository/backend"),
)

BENIGN_IAM_OPS = (
    ("sts:AssumeRole", "arn:aws:iam::123456789012:role/AppReadOnly"),
    ("iam:GetRole", "arn:aws:iam::123456789012:role/PlatformEngineer"),
    ("iam:ListAccessKeys", "arn:aws:iam::123456789012:user/ci-deployer"),
    ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:ap-northeast-2:123456789012:secret:app/config"),
)

CLOUD_OPS_BY_ASSET_TYPE: dict[AssetType, tuple[tuple[str, str], ...]] = {
    AssetType.OBJECT_STORAGE: (
        ("s3:GetObject", "arn:aws:s3:::corp-app-assets/config/settings.json"),
        ("s3:ListBucket", "arn:aws:s3:::corp-app-assets"),
    ),
    AssetType.SECRETS_MANAGER: (
        ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:ap-northeast-2:123456789012:secret:app/config"),
        ("kms:Decrypt", "arn:aws:kms:ap-northeast-2:123456789012:key/a1b2c3d4"),
    ),
    AssetType.KUBERNETES: (
        ("eks:DescribeCluster", "arn:aws:eks:ap-northeast-2:123456789012:cluster/prod"),
        ("ecr:GetAuthorizationToken", "arn:aws:ecr:ap-northeast-2:123456789012:repository/backend"),
    ),
    AssetType.CICD: (
        ("codebuild:StartBuild", "arn:aws:codebuild:ap-northeast-2:123456789012:project/core"),
        ("ecr:GetAuthorizationToken", "arn:aws:ecr:ap-northeast-2:123456789012:repository/backend"),
        ("sts:AssumeRoleWithWebIdentity", "arn:aws:iam::123456789012:role/GitHubActionsDeploy"),
    ),
    AssetType.CONTAINER_REGISTRY: (
        ("ecr:GetAuthorizationToken", "arn:aws:ecr:ap-northeast-2:123456789012:repository/backend"),
        ("ecr:BatchGetImage", "arn:aws:ecr:ap-northeast-2:123456789012:repository/backend"),
    ),
    AssetType.SERVERLESS: (
        ("lambda:InvokeFunction", "arn:aws:lambda:ap-northeast-2:123456789012:function:api-handler"),
        ("kms:Decrypt", "arn:aws:kms:ap-northeast-2:123456789012:key/a1b2c3d4"),
    ),
    AssetType.IAM: (
        ("sts:AssumeRole", "arn:aws:iam::123456789012:role/AppReadOnly"),
        ("iam:GetRole", "arn:aws:iam::123456789012:role/AdminRole"),
    ),
    AssetType.SIEM: (
        ("ec2:DescribeInstances", "arn:aws:ec2:ap-northeast-2:123456789012:instance/*"),
        ("sts:AssumeRole", "arn:aws:iam::123456789012:role/SecurityAudit"),
    ),
}

ACTION_TO_LOG_SOURCES: dict[str, tuple[LogSourceType, ...]] = {
    "sso_login": (LogSourceType.IDP_AUTH,),
    "login": (LogSourceType.IDP_AUTH,),
    "vpn_connect": (LogSourceType.VPN_AUTH,),
    "email_receive": (LogSourceType.EMAIL_SECURITY,),
    "edr_office_process": (LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE),
    "edr_dev_cli": (LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE),
    "edr_browser_dns": (LogSourceType.EDR_DNS, LogSourceType.EDR_NETWORK),
    "edr_heartbeat": (LogSourceType.EDR_PROCESS,),
    "git_push": (LogSourceType.CICD_AUDIT, LogSourceType.IDP_AUTH),
    "pipeline_run": (LogSourceType.CICD_AUDIT,),
    "image_push": (LogSourceType.CICD_AUDIT, LogSourceType.CLOUD_AUDIT),
    "k8s_get_pods": (LogSourceType.K8S_AUDIT,),
    "k8s_admin": (LogSourceType.K8S_AUDIT,),
    "k8s_deploy": (LogSourceType.K8S_AUDIT,),
    "k8s_api_watch": (LogSourceType.K8S_AUDIT,),
    "ssh_bastion": (LogSourceType.SSH_AUTH,),
    "ssh_sudo": (LogSourceType.SSH_AUTH,),
    "db_query": (LogSourceType.DB_AUDIT,),
    "db_maintenance": (LogSourceType.DB_AUDIT,),
    "storage_rw": (LogSourceType.STORAGE_ACCESS,),
    "s3_exchange": (LogSourceType.STORAGE_ACCESS,),
    "iam_assume_role": (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT),
    "cloud_config": (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT),
    "cspm_describe": (LogSourceType.CLOUD_AUDIT,),
    "secret_read": (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT),
    "audit_poll": (LogSourceType.CLOUD_AUDIT,),
    "web_browse": (LogSourceType.HTTP_ACCESS, LogSourceType.WAF),
    "api_call": (LogSourceType.HTTP_ACCESS,),
    "checkout": (LogSourceType.HTTP_ACCESS,),
    "http_get": (LogSourceType.HTTP_ACCESS, LogSourceType.WAF),
    "robots_fetch": (LogSourceType.HTTP_ACCESS,),
    "partner_api_sync": (LogSourceType.HTTP_ACCESS,),
    "webhook_deliver": (LogSourceType.HTTP_ACCESS,),
    "dns_lookup": (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS),
    "vuln_probe": (LogSourceType.HTTP_ACCESS, LogSourceType.FIREWALL),
    "internal_rpc": (LogSourceType.HTTP_ACCESS,),
}


def select_weighted_log_source(
    rng: random.Random,
    actor: MockActor,
    sources: list[LogSourceType],
) -> LogSourceType:
    """Select a log source biased toward the actor's typical_actions profile."""
    if len(sources) == 1:
        return sources[0]
    preferred: set[LogSourceType] = set()
    for act in actor.behavior.typical_actions:
        preferred.update(ACTION_TO_LOG_SOURCES.get(act, ()))
    if not preferred:
        return rng.choice(sources)
    weights = [3.0 if s in preferred else 1.0 for s in sources]
    return rng.choices(sources, weights=weights, k=1)[0]


def _endpoint_meta(actor: MockActor) -> dict[str, Any]:
    if actor.endpoint is None:
        return {}
    return {
        "os_type": actor.endpoint.os_type,
        "os_version": actor.endpoint.os_version,
        "mac_address": actor.endpoint.mac_address,
    }


def _clean_comp_slug(comp: InfraComponent | None, fallback: str = "core") -> str:
    if comp is None:
        return fallback
    meta = comp.metadata or {}
    raw = str(
        meta.get("terraform_name")
        or meta.get("k8s_name")
        or meta.get("compose_service")
        or comp.id
    )
    return raw.strip().lower().replace("_", "-") or fallback


def _cloud_ops_for_component(
    target_comp: InfraComponent | None,
    comp_plan: ComponentTelemetrySpec,
    domain_ctx: DomainContext,
) -> tuple[tuple[str, str], ...]:
    bucket = comp_plan.storage_bucket
    prefix = comp_plan.storage_prefixes[0] if comp_plan.storage_prefixes else "config"
    svc = domain_ctx.service_names[0] if domain_ctx.service_names else "backend"
    comp_slug = _clean_comp_slug(target_comp)

    if target_comp is None:
        return ()
    if target_comp.type == AssetType.OBJECT_STORAGE:
        return (
            ("s3:GetObject", f"arn:aws:s3:::{bucket}/{prefix}/settings.json"),
            ("s3:ListBucket", f"arn:aws:s3:::{bucket}"),
        )
    if target_comp.type == AssetType.SECRETS_MANAGER:
        return (
            ("secretsmanager:GetSecretValue", f"arn:aws:secretsmanager:ap-northeast-2:123456789012:secret:{svc}/config"),
            ("kms:Decrypt", "arn:aws:kms:ap-northeast-2:123456789012:key/a1b2c3d4"),
        )
    if target_comp.type == AssetType.KUBERNETES:
        ns = comp_plan.k8s_namespaces[0] if comp_plan.k8s_namespaces else "prod"
        return (
            ("eks:DescribeCluster", f"arn:aws:eks:ap-northeast-2:123456789012:cluster/{comp_slug}-{ns}"),
            ("ecr:GetAuthorizationToken", f"arn:aws:ecr:ap-northeast-2:123456789012:repository/{svc}"),
        )
    if target_comp.type == AssetType.CICD:
        return (
            ("codebuild:StartBuild", f"arn:aws:codebuild:ap-northeast-2:123456789012:project/{svc}"),
            ("ecr:GetAuthorizationToken", f"arn:aws:ecr:ap-northeast-2:123456789012:repository/{svc}"),
            ("sts:AssumeRoleWithWebIdentity", "arn:aws:iam::123456789012:role/GitHubActionsDeploy"),
        )
    if target_comp.type == AssetType.CONTAINER_REGISTRY:
        return (
            ("ecr:GetAuthorizationToken", f"arn:aws:ecr:ap-northeast-2:123456789012:repository/{svc}"),
            ("ecr:BatchGetImage", f"arn:aws:ecr:ap-northeast-2:123456789012:repository/{svc}"),
        )
    if target_comp.type == AssetType.SERVERLESS:
        return (
            ("lambda:InvokeFunction", f"arn:aws:lambda:ap-northeast-2:123456789012:function:{svc}-handler"),
            ("kms:Decrypt", "arn:aws:kms:ap-northeast-2:123456789012:key/a1b2c3d4"),
        )
    return CLOUD_OPS_BY_ASSET_TYPE.get(target_comp.type, ())


def generate_baseline_event(
    rng: random.Random,
    spec: ArchitectureSpec,
    actor: MockActor,
    source: LogSourceType,
    ts: datetime,
    seq: int,
    ctx: TopologyContext | None = None,
    correlation_id: str | None = None,
    override_target: InfraComponent | None = None,
    src_ip_override: str | None = None,
    telemetry_plan: TelemetryPlan | None = None,
) -> SecurityEvent:
    from archsim.llm_content import ComponentTelemetrySpec, DomainContext

    topo = ctx or TopologyContext(spec)
    domain_ctx = telemetry_plan.domain if telemetry_plan is not None else DomainContext()
    if override_target is not None:
        target_comp: InfraComponent | None = override_target
        vendor = override_target.vendor
        dst_comp = override_target.id
        resolved_ip = override_target.ip_address or "10.30.0.10"
    else:
        target_comp, vendor, dst_comp, resolved_ip = topo.resolve_target(source, actor, rng)
    comp_plan = (
        telemetry_plan.components.get(dst_comp) if telemetry_plan is not None else None
    ) or ComponentTelemetrySpec()

    event_id = hashlib.sha256(
        f"{actor.actor_id}:{source.value}:{ts.isoformat()}:{seq}:{correlation_id or ''}".encode()
    ).hexdigest()[:20]
    hostname = actor.endpoint.hostname if actor.endpoint else None
    edr_aid = actor.endpoint.edr_agent_id if actor.endpoint else None

    event_type = source.value
    action = "activity"
    outcome: Any = "success"
    severity = Severity.INFO
    dst_ip = resolved_ip
    src_ip = src_ip_override or actor.source_ip
    details: dict[str, Any] = {}
    labels: dict[str, Any] = {"is_malicious": False}

    if source == LogSourceType.EDR_PROCESS:
        is_sec_agent = actor.category == ActorCategory.SECURITY_AGENT
        os_type = actor.endpoint.os_type if actor.endpoint else "linux"
        is_dev = actor.behavior.privilege_level in ("elevated", "admin")
        if is_sec_agent:
            parent, proc, cmd = rng.choice(BENIGN_SECURITY_AGENT_PROCS)
        elif (
            not actor.is_threat
            and actor.category in (ActorCategory.PRIVILEGED_ADMIN, ActorCategory.INTERNAL_DEVELOPER)
            and rng.random() < 0.12
        ):
            if actor.category == ActorCategory.PRIVILEGED_ADMIN:
                if os_type == "windows":
                    parent, proc, cmd = (
                        "pwsh.exe",
                        "powershell.exe",
                        r"powershell.exe -NoProfile -File C:\Ops\cert-rotation-check.ps1",
                    )
                else:
                    parent = "zsh" if os_type == "macos" else "bash"
                    proc = "bash"
                    cmd = "bash /opt/ops/cert-rotation-check.sh --verify"
                labels["is_benign_anomaly"] = True
                labels["anomaly_reason"] = "legitimate_admin_script"
            else:
                if os_type == "windows":
                    parent, proc, cmd = (
                        "pwsh.exe",
                        "curl.exe",
                        "curl.exe -s https://api.corp.example.com/healthz",
                    )
                else:
                    parent = "zsh" if os_type == "macos" else "bash"
                    proc = "curl"
                    cmd = "curl -s https://api.corp.example.com/healthz | jq ."
                labels["is_benign_anomaly"] = True
                labels["anomaly_reason"] = "legitimate_dev_diagnostics"
            severity = Severity.LOW
        else:
            if actor.endpoint is None:
                proc_pool = BENIGN_UNIX_DEV_PROCS
            elif os_type == "windows":
                proc_pool = BENIGN_WIN_DEV_PROCS if is_dev else BENIGN_WIN_OFFICE_PROCS
            elif os_type == "macos":
                proc_pool = BENIGN_UNIX_DEV_PROCS if is_dev else BENIGN_MAC_OFFICE_PROCS
            else:
                proc_pool = BENIGN_UNIX_DEV_PROCS
            parent, proc, cmd = rng.choice(proc_pool)
        event_type = "process_creation"
        action = "process_start"
        cmd = cmd.replace("corp.example.com", domain_ctx.corporate_domain)
        details = {
            "parent_process": parent,
            "process_name": proc,
            "command_line": cmd,
            "pid": rng.randint(1200, 48000),
            "ppid": rng.randint(400, 1199),
            "sha256": hashlib.sha256(cmd.encode()).hexdigest(),
            "signed": True,
            **(_endpoint_meta(actor) or {"os_type": os_type}),
        }

    elif source == LogSourceType.EDR_NETWORK:
        os_type = actor.endpoint.os_type if actor.endpoint else "linux"
        is_dev = actor.behavior.privilege_level in ("elevated", "admin")
        if actor.category == ActorCategory.SECURITY_AGENT:
            net_proc = "osqueryd"
        elif os_type == "windows":
            net_proc = "chrome.exe"
        elif os_type == "macos" and not is_dev:
            net_proc = "Google Chrome"
        else:
            net_proc = "curl"
        domain = rng.choice(domain_ctx.benign_domains)
        event_type = "endpoint_network_connect"
        action = "tcp_connect"
        dst_ip = f"52.{rng.randint(10, 220)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}"
        details = {
            "process_name": net_proc,
            "dst_domain": domain,
            "dst_port": 443,
            "protocol": "tcp",
            "bytes_out": rng.randint(512, 24000),
            "bytes_in": rng.randint(1024, 180000),
            **_endpoint_meta(actor),
        }

    elif source == LogSourceType.EDR_FILE:
        os_type = actor.endpoint.os_type if actor.endpoint else "linux"
        fname = rng.choice(("Q4_Budget.xlsx", "Architecture_Review.pdf", "notes.md", "deploy.yaml", "invoice_042.pdf"))
        event_type = "file_modification"
        action = rng.choice(("file_write", "file_read"))
        if actor.category == ActorCategory.SECURITY_AGENT:
            file_path = f"/var/log/secops/{actor.username}-inventory.json"
            file_proc = "osqueryd"
        elif os_type == "windows":
            file_path = f"C:\\Users\\{actor.username}\\Documents\\{fname}"
            file_proc = "EXCEL.EXE" if fname.endswith(".xlsx") else "code.exe"
        elif os_type == "macos":
            file_path = f"/Users/{actor.username}/Documents/{fname}"
            file_proc = "Microsoft Excel" if fname.endswith(".xlsx") else "Code"
        else:
            file_path = f"/home/{actor.username}/work/{fname}"
            file_proc = "python3" if fname.endswith(".xlsx") else "code"
        details = {
            "file_path": file_path,
            "process_name": file_proc,
            "file_size_bytes": rng.randint(4096, 2500000),
            **_endpoint_meta(actor),
        }

    elif source in (LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY):
        domain = rng.choice(domain_ctx.benign_domains)
        event_type = "dns_query"
        action = "resolve"
        dns_comps = topo.by_log_source.get(LogSourceType.DNS_QUERY, [])
        dns_server_ip = (dns_comps[0].ip_address if dns_comps else None) or "10.10.0.53"
        if target_comp is None:
            dst_ip = dns_server_ip
        details = {
            "query_name": domain,
            "query_type": rng.choice(("A", "AAAA", "HTTPS")),
            "rcode": "NOERROR",
            "dns_server_ip": dns_server_ip,
            "resolved_ip": f"13.{rng.randint(20, 240)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}",
            **(_endpoint_meta(actor) if source == LogSourceType.EDR_DNS else {}),
        }

    elif source == LogSourceType.IDP_AUTH:
        failed = rng.random() < 0.04
        event_type = "sso_authentication"
        action = "user_login"
        outcome = "failure" if failed else "success"
        severity = Severity.LOW if failed else Severity.INFO
        details = {
            "app_name": rng.choice(domain_ctx.sso_apps),
            "auth_protocol": "OIDC",
            "mfa_method": rng.choice(("okta_verify_push", "webauthn", "totp")),
            "geo_country": actor.geo_country,
            "user_agent": actor.user_agent,
            "failure_reason": "INVALID_CREDENTIALS" if failed else None,
        }

    elif source == LogSourceType.VPN_AUTH:
        event_type = "vpn_session"
        action = rng.choice(("vpn_connect", "vpn_disconnect"))
        details = {
            "tunnel_protocol": "IKEv2/IPSec",
            "assigned_vpn_ip": f"10.250.{rng.randint(1, 20)}.{rng.randint(2, 250)}",
            "geo_country": actor.geo_country,
            "mfa_verified": True,
        }

    elif source == LogSourceType.SSH_AUTH:
        event_type = "ssh_session"
        priv = actor.behavior.privilege_level
        typical = set(actor.behavior.typical_actions)
        if priv == "admin":
            action = rng.choice(("ssh_login_publickey", "sudo_command"))
        elif priv == "elevated" and "ssh_sudo" in typical:
            action = rng.choice(("ssh_login_publickey", "sudo_command"))
        else:
            action = "ssh_login_publickey"
        details = {
            "auth_method": "publickey",
            "target_host": dst_comp,
            "port": 22,
            "command": "systemctl status nginx" if action == "sudo_command" else None,
        }

    elif source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        typical = set(actor.behavior.typical_actions)
        if (
            source == LogSourceType.HTTP_ACCESS
            and not actor.is_threat
            and actor.category == ActorCategory.SECURITY_AGENT
            and rng.random() < 0.12
        ):
            method, path, status = rng.choice((("GET", "/.well-known/security.txt", 404), ("GET", "/admin/health", 404)))
            event_type = "http_request"
            action = "get"
            outcome = "failure"
            severity = Severity.LOW
            labels["is_benign_anomaly"] = True
            labels["anomaly_reason"] = "authorized_vuln_scan"
        else:
            if actor.behavior.privilege_level == "anonymous":
                if "robots_fetch" in typical and rng.random() < 0.35:
                    method, path, status = ("GET", "/robots.txt", 200)
                else:
                    method, path, status = rng.choice(comp_plan.http_public_paths)
            elif "partner_api_sync" in typical or "webhook_deliver" in typical:
                method, path, status = rng.choice(BENIGN_PARTNER_HTTP_PATHS)
            elif "checkout" in typical and rng.random() < 0.30:
                post_paths = [p for p in comp_plan.http_auth_paths if p[0] == "POST"]
                method, path, status = rng.choice(post_paths) if post_paths else ("POST", "/api/v1/orders", 201)
            else:
                method, path, status = rng.choice(comp_plan.http_auth_paths)
            event_type = "waf_inspection" if source == LogSourceType.WAF else "http_request"
            action = "allow" if source == LogSourceType.WAF else method.lower()
        details = {
            "http_method": method,
            "uri_path": path,
            "status_code": status,
            "user_agent": actor.user_agent,
            "bytes_sent": rng.randint(350, 65000),
            "latency_ms": rng.randint(8, 320),
            "waf_rule_matched": None,
        }

    elif source == LogSourceType.FIREWALL:
        event_type = "network_flow"
        action = "allow"
        details = {
            "protocol": "TCP",
            "src_port": rng.randint(32768, 65000),
            "dst_port": rng.choice((443, 5432, 6379, 8080)),
            "bytes_in": rng.randint(500, 45000),
            "bytes_out": rng.randint(400, 20000),
        }

    elif source == LogSourceType.K8S_AUDIT:
        typical = set(actor.behavior.typical_actions)
        can_write = actor.behavior.privilege_level in ("admin", "elevated") or bool(
            typical & {"k8s_admin", "k8s_deploy"}
        )
        k8s_pool = BENIGN_K8S_READ_OPS + BENIGN_K8S_WRITE_OPS if can_write else BENIGN_K8S_READ_OPS
        verb, resource, default_ns = rng.choice(k8s_pool)
        ns = rng.choice(comp_plan.k8s_namespaces) if comp_plan.k8s_namespaces else default_ns
        event_type = "k8s_api_audit"
        action = f"{verb}:{resource}"
        details = {
            "verb": verb,
            "resource": resource,
            "namespace": ns,
            "response_code": 200,
            "user_agent": actor.user_agent or "kube-controller-manager/v1.30",
        }

    elif source == LogSourceType.IAM_AUDIT:
        typical = set(actor.behavior.typical_actions)
        if "iam_assume_role" in typical and rng.random() < 0.5:
            api_call, resource_arn = ("sts:AssumeRole", "arn:aws:iam::123456789012:role/AdminRole")
        elif "secret_read" in typical and rng.random() < 0.5:
            api_call, resource_arn = ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:ap-northeast-2:123456789012:secret:ci/deploy")
        else:
            api_call, resource_arn = rng.choice(BENIGN_IAM_OPS)
        event_type = "iam_audit"
        action = api_call
        details = {
            "api_operation": api_call,
            "resource_arn": resource_arn,
            "region": "ap-northeast-2",
            "mfa_authenticated": actor.behavior.privilege_level == "admin",
        }

    elif source == LogSourceType.CLOUD_AUDIT:
        typical = set(actor.behavior.typical_actions)
        comp_ops = _cloud_ops_for_component(target_comp, comp_plan, domain_ctx)
        if comp_ops:
            api_call, resource_arn = rng.choice(comp_ops)
        elif "cspm_describe" in typical and rng.random() < 0.5:
            api_call, resource_arn = ("ec2:DescribeInstances", "arn:aws:ec2:ap-northeast-2:123456789012:instance/*")
        elif "iam_assume_role" in typical and rng.random() < 0.5:
            api_call, resource_arn = ("sts:AssumeRole", "arn:aws:iam::123456789012:role/AdminRole")
        elif "secret_read" in typical and rng.random() < 0.5:
            api_call, resource_arn = ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:ap-northeast-2:123456789012:secret:ci/deploy")
        else:
            api_call, resource_arn = rng.choice(BENIGN_CLOUD_OPS)
            resource_arn = resource_arn.replace("corp-app-assets", comp_plan.storage_bucket)
        event_type = "cloud_api_audit"
        action = api_call
        details = {
            "api_operation": api_call,
            "resource_arn": resource_arn,
            "region": "ap-northeast-2",
            "mfa_authenticated": actor.behavior.privilege_level == "admin",
        }

    elif source == LogSourceType.DB_AUDIT:
        typical = set(actor.behavior.typical_actions)
        priv = actor.behavior.privilege_level
        if target_comp is not None and target_comp.type == AssetType.CACHE:
            op, key_name = rng.choice(
                (
                    ("GET", f"session:{actor.username}"),
                    ("SETEX", f"ratelimit:{actor.username}"),
                    ("HGET", f"feature_flags:{actor.category.value}"),
                )
            )
            event_type = "cache_command"
            action = op.lower()
            details = {
                "cache_engine": "redis",
                "command": op,
                "key": key_name,
                "duration_ms": rng.randint(1, 8),
            }
        elif (
            not actor.is_threat
            and actor.category == ActorCategory.PRIVILEGED_ADMIN
            and rng.random() < 0.12
        ):
            table = comp_plan.db_read_queries[0][1]
            op, sql = ("SELECT", f"SELECT COUNT(*) AS row_count FROM {table};")
            event_type = "database_query"
            action = "select"
            severity = Severity.LOW
            labels["is_benign_anomaly"] = True
            labels["anomaly_reason"] = "scheduled_admin_report"
            details = {
                "database": comp_plan.db_name,
                "table": table,
                "sql_statement": sql,
                "rows_returned": rng.randint(15000, 45000),
                "duration_ms": rng.randint(350, 1200),
            }
        else:
            read_queries = comp_plan.db_read_queries
            write_queries = comp_plan.db_write_queries
            admin_queries = [("ANALYZE", read_queries[0][1], f"ANALYZE VERBOSE {read_queries[0][1]};")]
            if priv == "admin" or "db_maintenance" in typical:
                db_pool = read_queries + write_queries + admin_queries
            elif priv == "system":
                db_pool = read_queries + write_queries
            else:
                db_pool = read_queries
            op, table, sql = rng.choice(db_pool)
            event_type = "database_query"
            action = op.lower()
            details = {
                "database": comp_plan.db_name,
                "table": table,
                "sql_statement": sql,
                "rows_returned": rng.randint(1, 50) if op == "SELECT" else 1,
                "duration_ms": rng.randint(2, 85),
            }

    elif source == LogSourceType.STORAGE_ACCESS:
        op = rng.choice(("GetObject", "PutObject", "ListBucket"))
        prefix = rng.choice(comp_plan.storage_prefixes)
        event_type = "object_storage_access"
        action = op
        details = {
            "bucket": comp_plan.storage_bucket,
            "object_key": f"{prefix}/item_{rng.randint(100, 999)}.json",
            "bytes_transferred": rng.randint(1024, 512000),
        }

    elif source == LogSourceType.CICD_AUDIT:
        typical = set(actor.behavior.typical_actions)
        event_type = "cicd_pipeline_event"
        if "image_push" in typical and rng.random() < 0.4:
            action = "container_image_push"
        else:
            action = rng.choice(("workflow_run", "artifact_upload", "container_image_push"))
        details = {
            "repository": rng.choice(domain_ctx.git_repos),
            "branch": rng.choice(("main", "release/v2.4")),
            "commit_sha": hashlib.sha1(f"{seq}:{actor.actor_id}".encode()).hexdigest()[:12],
            "runner": actor.username,
        }

    elif source == LogSourceType.EMAIL_SECURITY:
        if src_ip_override is None:
            src_ip = f"54.{rng.randint(10, 220)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
        event_type = "email_delivery"
        action = "deliver"
        details = {
            "sender": f"partner{rng.randint(1, 40)}@trusted-vendor.com",
            "recipient": actor.email or f"{actor.username}@{domain_ctx.corporate_domain}",
            "subject": rng.choice(domain_ctx.email_subjects),
            "spf": "pass",
            "dkim": "pass",
            "dmarc": "pass",
            "attachment": None,
        }

    enriched_details = {
        **details,
        **topo.component_context_details(target_comp),
        "privilege_level": actor.behavior.privilege_level,
    }

    return SecurityEvent(
        event_id=event_id,
        timestamp=ts,
        log_source=source,
        vendor=vendor,
        event_type=event_type,
        action=action,
        outcome=outcome,
        severity=severity,
        actor_id=actor.actor_id,
        actor_category=actor.category,
        username=actor.username,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_component=dst_comp,
        hostname=hostname,
        edr_agent_id=edr_aid,
        details=enriched_details,
        correlation_id=correlation_id,
        labels=labels,
    )
