"""OCSF (Open Cybersecurity Schema Framework v1.1) event exporter."""

from __future__ import annotations

from typing import Any

from archsim.models import LogSourceType, SecurityEvent, Severity

SEVERITY_TO_OCSF: dict[Severity, tuple[int, str]] = {
    Severity.INFO: (1, "Informational"),
    Severity.LOW: (2, "Low"),
    Severity.MEDIUM: (3, "Medium"),
    Severity.HIGH: (4, "High"),
    Severity.CRITICAL: (5, "Critical"),
}

SOURCE_TO_OCSF_CLASS: dict[LogSourceType, tuple[int, str, int, str]] = {
    LogSourceType.EDR_PROCESS: (1007, "Process Activity", 1, "System Activity"),
    LogSourceType.EDR_FILE: (1001, "File System Activity", 1, "System Activity"),
    LogSourceType.EDR_NETWORK: (4001, "Network Activity", 4, "Network Activity"),
    LogSourceType.EDR_DNS: (4003, "DNS Activity", 4, "Network Activity"),
    LogSourceType.DNS_QUERY: (4003, "DNS Activity", 4, "Network Activity"),
    LogSourceType.FIREWALL: (4001, "Network Activity", 4, "Network Activity"),
    LogSourceType.HTTP_ACCESS: (4002, "HTTP Activity", 4, "Network Activity"),
    LogSourceType.WAF: (4002, "HTTP Activity", 4, "Network Activity"),
    LogSourceType.IDP_AUTH: (3002, "Authentication", 3, "Identity & Access Management"),
    LogSourceType.VPN_AUTH: (3002, "Authentication", 3, "Identity & Access Management"),
    LogSourceType.SSH_AUTH: (3002, "Authentication", 3, "Identity & Access Management"),
    LogSourceType.IAM_AUDIT: (3001, "Account Change", 3, "Identity & Access Management"),
    LogSourceType.CLOUD_AUDIT: (6003, "API Activity", 6, "Application Activity"),
    LogSourceType.K8S_AUDIT: (6003, "API Activity", 6, "Application Activity"),
    LogSourceType.DB_AUDIT: (6003, "API Activity", 6, "Application Activity"),
    LogSourceType.STORAGE_ACCESS: (6003, "API Activity", 6, "Application Activity"),
    LogSourceType.CICD_AUDIT: (6003, "API Activity", 6, "Application Activity"),
    LogSourceType.EMAIL_SECURITY: (4009, "Email Activity", 4, "Network Activity"),
}


def to_ocsf_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    class_uid, class_name, cat_uid, cat_name = SOURCE_TO_OCSF_CLASS.get(
        event.log_source, (6003, "API Activity", 6, "Application Activity")
    )
    sev_id, sev_label = SEVERITY_TO_OCSF[event.severity]

    record: dict[str, Any] = {
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": cat_uid,
        "category_name": cat_name,
        "severity_id": sev_id,
        "severity": sev_label,
        "time": int(event.timestamp.timestamp() * 1000),
        "time_dt": event.timestamp.isoformat(),
        "status": event.outcome,
        "activity_name": event.action,
        "metadata": {
            "version": "1.1.0",
            "uid": event.event_id,
            "product": {
                "name": event.vendor,
                "vendor_name": event.vendor,
                "feature": {"name": event.log_source.value},
            },
            "correlation_uid": event.correlation_id,
        },
        "actor": {
            "user": {
                "uid": event.actor_id,
                "name": event.username,
                "type": event.actor_category.value,
            }
        },
        "src_endpoint": {
            "ip": event.src_ip,
            "hostname": event.hostname,
        },
        "dst_endpoint": {
            "ip": event.dst_ip,
            "hostname": event.details.get("dst_fqdn"),
            "svc_name": event.dst_component,
        },
        "unmapped": event.details,
    }

    if event.hostname or event.edr_agent_id:
        record["device"] = {
            "hostname": event.hostname,
            "uid": event.edr_agent_id,
            "ip": event.src_ip,
        }

    if event.log_source == LogSourceType.EDR_PROCESS:
        record["process"] = {
            "name": event.details.get("process_name"),
            "cmd_line": event.details.get("command_line"),
            "pid": event.details.get("pid"),
            "parent_process": {
                "name": event.details.get("parent_process"),
                "pid": event.details.get("ppid"),
            },
        }
    elif event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        record["http_request"] = {
            "http_method": event.details.get("http_method"),
            "url": {"path": event.details.get("uri_path")},
            "user_agent": event.details.get("user_agent"),
        }
        record["http_response"] = {"code": event.details.get("status_code")}

    if not strip_labels and event.labels:
        record["enrichments"] = [{"name": "archsim_ground_truth", "data": event.labels}]

    return record
