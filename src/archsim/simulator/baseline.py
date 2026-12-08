"""Baseline (benign) security telemetry event generators for every log source."""

from __future__ import annotations

import hashlib
import random
from datetime import datetime
from typing import Any

from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    InfraComponent,
    LogSourceType,
    MockActor,
    SecurityEvent,
    Severity,
)
from archsim.simulator.context import TopologyContext

BENIGN_OFFICE_PROCS = (
    ("explorer.exe", "chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe --profile-directory=Default"),
    ("explorer.exe", "OUTLOOK.EXE", r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"),
    ("OUTLOOK.EXE", "EXCEL.EXE", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE Q4_Forecast.xlsx"),
    ("explorer.exe", "Teams.exe", r"C:\Users\corp\AppData\Local\Microsoft\Teams\Teams.exe"),
    ("services.exe", "svchost.exe", r"C:\Windows\System32\svchost.exe -k netsvcs"),
)

BENIGN_DEV_PROCS = (
    ("zsh", "git", "git pull origin main"),
    ("zsh", "kubectl", "kubectl get pods -n production"),
    ("zsh", "python3", "python3 -m pytest tests/"),
    ("zsh", "docker", "docker build -t app-service:local ."),
    ("zsh", "ssh", "ssh -i ~/.ssh/id_ed25519 dev@bastion.corp.example.com"),
)

BENIGN_DOMAINS = (
    "sso.corp.example.com", "api.corp.example.com", "slack.com", "github.com",
    "docs.google.com", "pypi.org", "registry.npmjs.org", "aws.amazon.com",
)

BENIGN_HTTP_PATHS = (
    ("GET", "/api/v1/products", 200),
    ("GET", "/api/v1/profile", 200),
    ("POST", "/api/v1/orders", 201),
    ("GET", "/dashboard", 200),
    ("GET", "/static/app.bundle.js", 304),
    ("POST", "/api/v1/search", 200),
    ("GET", "/healthz", 200),
)

BENIGN_DB_QUERIES = (
    ("SELECT", "orders", "SELECT id, status, total FROM orders WHERE customer_id = $1 LIMIT 20"),
    ("INSERT", "audit_trail", "INSERT INTO audit_trail (actor, action, ts) VALUES ($1, $2, NOW())"),
    ("UPDATE", "sessions", "UPDATE sessions SET last_seen = NOW() WHERE session_id = $1"),
    ("SELECT", "products", "SELECT sku, name, price FROM products WHERE active = true LIMIT 50"),
)

BENIGN_K8S_OPS = (
    ("get", "pods", "production"),
    ("list", "deployments", "production"),
    ("watch", "endpoints", "payments"),
    ("get", "configmaps", "production"),
    ("patch", "deployments", "staging"),
)

BENIGN_CLOUD_OPS = (
    ("sts:AssumeRole", "arn:aws:iam::123456789012:role/AppReadOnly"),
    ("s3:GetObject", "arn:aws:s3:::corp-app-assets/config/settings.json"),
    ("ec2:DescribeInstances", "arn:aws:ec2:ap-northeast-2:123456789012:instance/*"),
    ("kms:Decrypt", "arn:aws:kms:ap-northeast-2:123456789012:key/a1b2c3d4"),
    ("ecr:GetAuthorizationToken", "arn:aws:ecr:ap-northeast-2:123456789012:repository/backend"),
)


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
) -> SecurityEvent:
    topo = ctx or TopologyContext(spec)
    if override_target is not None:
        target_comp: InfraComponent | None = override_target
        vendor = override_target.vendor
        dst_comp = override_target.id
        resolved_ip = override_target.ip_address or "10.30.0.10"
    else:
        target_comp, vendor, dst_comp, resolved_ip = topo.resolve_target(source, actor, rng)

    event_id = hashlib.sha256(f"{actor.actor_id}:{source.value}:{ts.isoformat()}:{seq}".encode()).hexdigest()[:20]
    hostname = actor.endpoint.hostname if actor.endpoint else None
    edr_aid = actor.endpoint.edr_agent_id if actor.endpoint else None

    event_type = source.value
    action = "activity"
    outcome: Any = "success"
    severity = Severity.INFO
    dst_ip = resolved_ip
    details: dict[str, Any] = {}

    if source == LogSourceType.EDR_PROCESS:
        if actor.category in (ActorCategory.INTERNAL_DEVELOPER, ActorCategory.PRIVILEGED_ADMIN):
            parent, proc, cmd = rng.choice(BENIGN_DEV_PROCS)
        else:
            parent, proc, cmd = rng.choice(BENIGN_OFFICE_PROCS)
        event_type = "process_creation"
        action = "process_start"
        details = {
            "parent_process": parent,
            "process_name": proc,
            "command_line": cmd,
            "pid": rng.randint(1200, 48000),
            "ppid": rng.randint(400, 1199),
            "sha256": hashlib.sha256(cmd.encode()).hexdigest(),
            "signed": True,
            "os_type": actor.endpoint.os_type if actor.endpoint else "windows",
        }

    elif source == LogSourceType.EDR_NETWORK:
        domain = rng.choice(BENIGN_DOMAINS)
        event_type = "endpoint_network_connect"
        action = "tcp_connect"
        dst_ip = f"52.{rng.randint(10, 220)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}"
        details = {
            "process_name": "chrome.exe" if (actor.endpoint and actor.endpoint.os_type == "windows") else "curl",
            "dst_domain": domain,
            "dst_port": 443,
            "protocol": "tcp",
            "bytes_out": rng.randint(512, 24000),
            "bytes_in": rng.randint(1024, 180000),
        }

    elif source == LogSourceType.EDR_FILE:
        fname = rng.choice(("Q4_Budget.xlsx", "Architecture_Review.pdf", "notes.md", "deploy.yaml", "invoice_042.pdf"))
        event_type = "file_modification"
        action = rng.choice(("file_write", "file_read"))
        details = {
            "file_path": f"C:\\Users\\{actor.username}\\Documents\\{fname}",
            "process_name": "EXCEL.EXE" if fname.endswith(".xlsx") else "code.exe",
            "file_size_bytes": rng.randint(4096, 2500000),
        }

    elif source in (LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY):
        domain = rng.choice(BENIGN_DOMAINS)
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
        }

    elif source == LogSourceType.IDP_AUTH:
        failed = rng.random() < 0.04
        event_type = "sso_authentication"
        action = "user_login"
        outcome = "failure" if failed else "success"
        severity = Severity.LOW if failed else Severity.INFO
        details = {
            "app_name": rng.choice(("AWS Console", "GitHub Enterprise", "Slack", "Jira", "Customer Portal")),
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
        action = rng.choice(("ssh_login_publickey", "sudo_command"))
        details = {
            "auth_method": "publickey",
            "target_host": dst_comp,
            "port": 22,
            "command": "systemctl status nginx" if action == "sudo_command" else None,
        }

    elif source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        method, path, status = rng.choice(BENIGN_HTTP_PATHS)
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
        verb, resource, ns = rng.choice(BENIGN_K8S_OPS)
        event_type = "k8s_api_audit"
        action = f"{verb}:{resource}"
        details = {
            "verb": verb,
            "resource": resource,
            "namespace": ns,
            "response_code": 200,
            "user_agent": actor.user_agent or "kube-controller-manager/v1.30",
        }

    elif source in (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT):
        api_call, resource_arn = rng.choice(BENIGN_CLOUD_OPS)
        event_type = "cloud_api_audit"
        action = api_call
        details = {
            "api_operation": api_call,
            "resource_arn": resource_arn,
            "region": "ap-northeast-2",
            "mfa_authenticated": actor.category == ActorCategory.PRIVILEGED_ADMIN,
        }

    elif source == LogSourceType.DB_AUDIT:
        op, table, sql = rng.choice(BENIGN_DB_QUERIES)
        event_type = "database_query"
        action = op.lower()
        details = {
            "database": "prod_core",
            "table": table,
            "sql_statement": sql,
            "rows_returned": rng.randint(1, 50) if op == "SELECT" else 1,
            "duration_ms": rng.randint(2, 85),
        }

    elif source == LogSourceType.STORAGE_ACCESS:
        op = rng.choice(("GetObject", "PutObject", "ListBucket"))
        event_type = "object_storage_access"
        action = op
        details = {
            "bucket": "corp-prod-data",
            "object_key": f"uploads/2026/12/item_{rng.randint(100, 999)}.json",
            "bytes_transferred": rng.randint(1024, 512000),
        }

    elif source == LogSourceType.CICD_AUDIT:
        event_type = "cicd_pipeline_event"
        action = rng.choice(("workflow_run", "artifact_upload", "container_image_push"))
        details = {
            "repository": "corp/core-platform",
            "branch": rng.choice(("main", "release/v2.4")),
            "commit_sha": hashlib.sha1(f"{seq}:{actor.actor_id}".encode()).hexdigest()[:12],
            "runner": actor.username,
        }

    elif source == LogSourceType.EMAIL_SECURITY:
        event_type = "email_delivery"
        action = "deliver"
        details = {
            "sender": f"partner{rng.randint(1, 40)}@trusted-vendor.com",
            "recipient": actor.email or f"{actor.username}@corp.example.com",
            "subject": rng.choice(("Weekly Sync Notes", "Q4 Roadmap Update", "Invoice Receipt #4412")),
            "spf": "pass",
            "dkim": "pass",
            "dmarc": "pass",
            "attachment": None,
        }

    enriched_details = {**topo.component_context_details(target_comp), **details}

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
        src_ip=src_ip_override or actor.source_ip,
        dst_ip=dst_ip,
        dst_component=dst_comp,
        hostname=hostname,
        edr_agent_id=edr_aid,
        details=enriched_details,
        correlation_id=correlation_id,
        labels={"is_malicious": False},
    )
