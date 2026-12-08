"""Multi-format security telemetry exporters (JSON, NDJSON, OCSF, Syslog, CEF)."""

from __future__ import annotations

import json
from typing import Literal

from archsim.exporters.ocsf import to_ocsf_record
from archsim.exporters.syslog_cef import to_cef_line, to_syslog_line
from archsim.models import SecurityEvent

ExportFormat = Literal["json", "ndjson", "ocsf", "syslog", "cef"]


def _event_dict(event: SecurityEvent, strip_labels: bool) -> dict:
    data = event.model_dump(mode="json")
    if strip_labels:
        data.pop("labels", None)
    return data


def export_events(
    events: list[SecurityEvent],
    fmt: ExportFormat = "ndjson",
    strip_labels: bool = False,
) -> str:
    if fmt == "json":
        payload = [_event_dict(e, strip_labels) for e in events]
        return json.dumps(payload, indent=2, ensure_ascii=False)
    if fmt == "ndjson":
        return "\n".join(json.dumps(_event_dict(e, strip_labels), ensure_ascii=False) for e in events)
    if fmt == "ocsf":
        return "\n".join(
            json.dumps(to_ocsf_record(e, strip_labels=strip_labels), ensure_ascii=False)
            for e in events
        )
    if fmt == "syslog":
        return "\n".join(to_syslog_line(e, strip_labels=strip_labels) for e in events)
    if fmt == "cef":
        return "\n".join(to_cef_line(e, strip_labels=strip_labels) for e in events)
    raise ValueError(f"Unsupported export format: {fmt}")


def export_extension(fmt: ExportFormat) -> str:
    return {
        "json": ".json",
        "ndjson": ".ndjson",
        "ocsf": ".ocsf.ndjson",
        "syslog": ".syslog.log",
        "cef": ".cef.log",
    }[fmt]
