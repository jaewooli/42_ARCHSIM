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

STATUS_TO_OCSF: dict[str, int] = {
    "success": 1,
    "failure": 2,
    "blocked": 2,
    "alert": 99,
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


def _compact(mapping: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in mapping.items() if v is not None}


def _resolve_activity(class_uid: int, event: SecurityEvent) -> tuple[int, str]:
    action_lower = event.action.lower()
    if class_uid == 1007:  # Process Activity
        if action_lower == "process_start":
            return 1, "Launch"
        if action_lower == "process_access":
            return 2, "Open"
        return 99, "Other"
    if class_uid == 1001:  # File System Activity
        if action_lower == "file_read":
            return 2, "Read"
        if action_lower == "file_write":
            return 3, "Update"
        return 99, "Other"
    if class_uid == 4001:  # Network Activity
        if action_lower == "block":
            return 5, "Refuse"
        return 1, "Open"
    if class_uid == 4002:  # HTTP Activity
        method = str(event.details.get("http_method") or action_lower).upper()
        http_map = {"GET": (3, "Get"), "POST": (5, "Post"), "PUT": (6, "Put"), "DELETE": (7, "Delete")}
        return http_map.get(method, (99, "Other"))
    if class_uid == 4003:  # DNS Activity
        return 1, "Query"
    if class_uid == 4009:  # Email Activity
        return 2, "Receive"
    if class_uid == 3002:  # Authentication
        if action_lower == "vpn_disconnect":
            return 2, "Logoff"
        return 1, "Logon"
    if class_uid == 3001:  # Account Change
        parts = action_lower.split(":", 1)
        verb = parts[0] if parts[0] in ("create", "delete", "put", "add", "remove") else parts[-1]
        if "attachpolicy" in verb or "attachuserpolicy" in verb:
            return 3, "Attach Policy"
        if verb.startswith(("create", "put", "add", "enable")):
            return 1, "Create"
        if verb.startswith(("delete", "detach", "remove", "disable")):
            return 4, "Delete"
        return 99, "Other"
    if class_uid == 6003:  # API Activity
        parts = action_lower.split(":", 1)
        k8s_verbs = {"create", "insert", "put", "select", "get", "list", "watch", "describe", "update", "patch", "analyze", "delete"}
        verb = parts[0] if parts[0] in k8s_verbs else parts[-1]
        if verb.startswith(("create", "insert", "put", "start", "push")) or "modify" in verb:
            return 1, "Create"
        if verb.startswith(("select", "get", "list", "watch", "describe", "check")):
            return 2, "Read"
        if verb.startswith(("update", "patch", "analyze", "disable", "enable")):
            return 3, "Update"
        if verb.startswith(("delete", "drop", "remove")):
            return 4, "Delete"
        return 99, "Other"
    return 99, "Other"


def to_ocsf_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    class_uid, class_name, cat_uid, cat_name = SOURCE_TO_OCSF_CLASS.get(
        event.log_source, (6003, "API Activity", 6, "Application Activity")
    )
    sev_id, sev_label = SEVERITY_TO_OCSF[event.severity]
    activity_id, activity_label = _resolve_activity(class_uid, event)
    type_uid = class_uid * 100 + activity_id

    record: dict[str, Any] = {
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": cat_uid,
        "category_name": cat_name,
        "activity_id": activity_id,
        "activity_name": activity_label,
        "type_uid": type_uid,
        "type_name": f"{class_name}: {activity_label}",
        "severity_id": sev_id,
        "severity": sev_label,
        "time": int(event.timestamp.timestamp() * 1000),
        "time_dt": event.timestamp.isoformat(),
        "status_id": STATUS_TO_OCSF.get(event.outcome, 0),
        "status": event.outcome,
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
        "src_endpoint": _compact({
            "ip": event.src_ip,
            "hostname": event.hostname,
        }),
        "dst_endpoint": _compact({
            "ip": event.dst_ip,
            "hostname": event.details.get("dst_fqdn"),
            "svc_name": event.dst_component,
        }),
        "unmapped": event.details,
    }

    os_type = event.details.get("os_type")
    os_version = event.details.get("os_version")
    mac_addr = event.details.get("mac_address")
    if event.hostname or event.edr_agent_id or mac_addr or os_type:
        device_obj: dict[str, Any] = _compact({
            "hostname": event.hostname,
            "uid": event.edr_agent_id,
            "ip": event.src_ip,
            "mac": mac_addr,
        })
        if os_type or os_version:
            device_obj["os"] = _compact({"name": os_type, "version": os_version})
        record["device"] = device_obj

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
    elif event.log_source == LogSourceType.EDR_FILE:
        record["file"] = _compact({
            "path": event.details.get("file_path"),
            "size": event.details.get("file_size_bytes"),
        })
    elif event.log_source in (LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY):
        record["query"] = _compact({
            "hostname": event.details.get("query_name"),
            "type": event.details.get("query_type"),
        })
    elif event.log_source == LogSourceType.EMAIL_SECURITY:
        recipient = event.details.get("recipient")
        record["email"] = _compact({
            "from": event.details.get("sender"),
            "to": [recipient] if recipient else None,
            "subject": event.details.get("subject"),
        })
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
