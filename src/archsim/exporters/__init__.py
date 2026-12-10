"""Multi-format security telemetry exporters (JSON, NDJSON, OCSF, Syslog, CEF)."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import IO, Any, Literal

from archsim.exporters.native import (
    to_cloudtrail_record,
    to_crowdstrike_record,
    to_native_record,
    to_okta_record,
)
from archsim.exporters.ocsf import to_ocsf_record
from archsim.exporters.syslog_cef import to_cef_line, to_syslog_line
from archsim.models import SecurityEvent

ExportFormat = Literal[
    "json",
    "ndjson",
    "ocsf",
    "syslog",
    "cef",
    "cloudtrail",
    "okta",
    "crowdstrike",
    "native",
]
_VALID_FORMATS = frozenset(
    {"json", "ndjson", "ocsf", "syslog", "cef", "cloudtrail", "okta", "crowdstrike", "native"}
)


def _event_dict(event: SecurityEvent, strip_labels: bool) -> dict[str, Any]:
    data = event.model_dump(mode="json")
    if strip_labels:
        data.pop("labels", None)
    return data


def event_to_record(
    event: SecurityEvent,
    fmt: ExportFormat = "ocsf",
    strip_labels: bool = False,
) -> dict[str, Any]:
    """Convert a SecurityEvent into a structured dict for JSON-capable export formats."""
    if fmt in ("json", "ndjson"):
        return _event_dict(event, strip_labels)
    if fmt == "ocsf":
        return to_ocsf_record(event, strip_labels=strip_labels)
    if fmt == "cloudtrail":
        return to_cloudtrail_record(event, strip_labels=strip_labels)
    if fmt == "okta":
        return to_okta_record(event, strip_labels=strip_labels)
    if fmt == "crowdstrike":
        return to_crowdstrike_record(event, strip_labels=strip_labels)
    if fmt == "native":
        return to_native_record(event, strip_labels=strip_labels)
    raise ValueError(f"Format '{fmt}' does not produce structured JSON records.")


def _format_line(event: SecurityEvent, fmt: ExportFormat, strip_labels: bool) -> str:
    if fmt in ("ndjson", "ocsf", "cloudtrail", "okta", "crowdstrike", "native"):
        return json.dumps(event_to_record(event, fmt=fmt, strip_labels=strip_labels), ensure_ascii=False)
    if fmt == "syslog":
        return to_syslog_line(event, strip_labels=strip_labels)
    if fmt == "cef":
        return to_cef_line(event, strip_labels=strip_labels)
    raise ValueError(f"Unsupported export format: {fmt}")


def iter_export_lines(
    events: Iterable[SecurityEvent],
    fmt: ExportFormat = "ndjson",
    strip_labels: bool = False,
) -> Iterator[str]:
    """Lazily format SecurityEvents into O(1)-memory output lines/chunks."""
    if fmt not in _VALID_FORMATS:
        raise ValueError(f"Unsupported export format: {fmt}")

    def _gen() -> Iterator[str]:
        if fmt == "json":
            yielded_any = False
            for ev in events:
                indented = "  " + json.dumps(_event_dict(ev, strip_labels), indent=2, ensure_ascii=False).replace("\n", "\n  ")
                if not yielded_any:
                    yield "[\n"
                    yielded_any = True
                else:
                    yield ",\n"
                yield indented
            if yielded_any:
                yield "\n]\n"
            else:
                yield "[]\n"
            return

        for ev in events:
            yield f"{_format_line(ev, fmt, strip_labels)}\n"

    return _gen()


def write_events_stream(
    events: Iterable[SecurityEvent],
    destination: Path | str | IO[str],
    fmt: ExportFormat = "ndjson",
    strip_labels: bool = False,
) -> int:
    """Stream formatted events directly to a file path or text IO handle and return exported count."""
    count = 0

    def _counting_iter() -> Iterator[SecurityEvent]:
        nonlocal count
        for ev in events:
            count += 1
            yield ev

    chunks = iter_export_lines(_counting_iter(), fmt=fmt, strip_labels=strip_labels)
    if isinstance(destination, (Path, str)):
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as fh:
            for chunk in chunks:
                fh.write(chunk)
    else:
        for chunk in chunks:
            destination.write(chunk)
    return count


def export_events(
    events: Iterable[SecurityEvent],
    fmt: ExportFormat = "ndjson",
    strip_labels: bool = False,
) -> str:
    return "".join(iter_export_lines(events, fmt=fmt, strip_labels=strip_labels)).rstrip("\n")


def export_extension(fmt: ExportFormat) -> str:
    return {
        "json": ".json",
        "ndjson": ".ndjson",
        "ocsf": ".ocsf.ndjson",
        "syslog": ".syslog.log",
        "cef": ".cef.log",
        "cloudtrail": ".cloudtrail.ndjson",
        "okta": ".okta.ndjson",
        "crowdstrike": ".falcon.ndjson",
        "native": ".native.ndjson",
    }[fmt]
