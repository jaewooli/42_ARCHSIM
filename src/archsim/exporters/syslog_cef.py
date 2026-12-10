"""RFC 5424 Syslog and ArcSight CEF security log exporters."""

from __future__ import annotations

import re

from archsim.models import SecurityEvent, Severity

SYSLOG_SEV: dict[Severity, int] = {
    Severity.INFO: 6,
    Severity.LOW: 5,
    Severity.MEDIUM: 4,
    Severity.HIGH: 3,
    Severity.CRITICAL: 2,
}

CEF_SEV: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 3,
    Severity.MEDIUM: 5,
    Severity.HIGH: 8,
    Severity.CRITICAL: 10,
}


def _cef_escape(val: object) -> str:
    return (
        str(val)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("=", "\\=")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _syslog_token(val: str) -> str:
    """Sanitize RFC 5424 header tokens (HOSTNAME / APP-NAME / MSGID) so they contain no whitespace."""
    cleaned = re.sub(r"\s+", "_", val.strip())
    return cleaned or "-"


def _syslog_sd_escape(val: object) -> str:
    """Escape RFC 5424 SD-PARAM value (`\\`, `"`, `]`) and strip line breaks."""
    return (
        str(val)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("]", "\\]")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def _syslog_msg_clean(val: object) -> str:
    """Strip CR/LF characters from free-form syslog MSG text to prevent line injection."""
    return str(val).replace("\r", " ").replace("\n", " ")


def to_cef_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    sev = CEF_SEV[event.severity]
    ext_parts = [
        f"rt={int(event.timestamp.timestamp() * 1000)}",
        f"src={_cef_escape(event.src_ip)}",
        f"dst={_cef_escape(event.dst_ip or '')}",
        f"suser={_cef_escape(event.username)}",
        f"act={_cef_escape(event.action)}",
        f"outcome={_cef_escape(event.outcome)}",
        f"cs1Label=ActorCategory cs1={_cef_escape(event.actor_category.value)}",
        f"cs2Label=DstComponent cs2={_cef_escape(event.dst_component)}",
    ]
    if event.hostname:
        ext_parts.append(f"shost={_cef_escape(event.hostname)}")
    if event.edr_agent_id:
        ext_parts.append(f"cs3Label=EdrAgentId cs3={_cef_escape(event.edr_agent_id)}")
    if event.correlation_id:
        ext_parts.append(f"cs4Label=CorrelationId cs4={_cef_escape(event.correlation_id)}")
    if "command_line" in event.details:
        ext_parts.append(f"cs5Label=CommandLine cs5={_cef_escape(event.details['command_line'])}")
    if "uri_path" in event.details:
        ext_parts.append(f"request={_cef_escape(event.details['uri_path'])}")
    if not strip_labels and event.labels.get("mitre_technique"):
        ext_parts.append(f"cs6Label=MitreTechnique cs6={_cef_escape(event.labels['mitre_technique'])}")

    ext = " ".join(ext_parts)
    return (
        f"CEF:0|ArchSim|{_cef_escape(event.vendor)}|0.1|"
        f"{_cef_escape(event.log_source.value)}|{_cef_escape(event.event_type)}|{sev}|{ext}"
    )


def to_syslog_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    # Facility 10 (security/authpriv) * 8 + severity
    pri = 10 * 8 + SYSLOG_SEV[event.severity]
    ts = event.timestamp.isoformat()
    host = _syslog_token(event.hostname or event.dst_component)
    app = _syslog_token(event.vendor)
    msgid = _syslog_token(event.log_source.value)

    sd_fields = [
        f'actor="{_syslog_sd_escape(event.actor_id)}"',
        f'user="{_syslog_sd_escape(event.username)}"',
        f'category="{_syslog_sd_escape(event.actor_category.value)}"',
        f'src="{_syslog_sd_escape(event.src_ip)}"',
        f'dst="{_syslog_sd_escape(event.dst_ip or "-")}"',
        f'action="{_syslog_sd_escape(event.action)}"',
        f'outcome="{_syslog_sd_escape(event.outcome)}"',
    ]
    if event.correlation_id:
        sd_fields.append(f'corr="{_syslog_sd_escape(event.correlation_id)}"')
    if not strip_labels and event.labels.get("mitre_technique"):
        sd_fields.append(f'mitre="{_syslog_sd_escape(event.labels["mitre_technique"])}"')

    detail_preview = " ".join(
        f"{_syslog_msg_clean(k)}={_syslog_msg_clean(v)}"
        for k, v in list(event.details.items())[:5]
        if v is not None
    )
    sd = f"[archsim@32473 {' '.join(sd_fields)}]"
    return f"<{pri}>1 {ts} {host} {app} - {msgid} {sd} {_syslog_msg_clean(event.event_type)} {detail_preview}".strip()
