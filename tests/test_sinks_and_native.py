"""Tests for WBS 4.2: vendor-native exporters, SIEM sinks, and real-time/accelerated replay."""

from __future__ import annotations

import json
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.cli import app as cli_app
from archsim.exporters import export_events, iter_export_lines
from archsim.exporters.native import (
    to_cloudtrail_record,
    to_crowdstrike_record,
    to_native_record,
    to_okta_record,
)
from archsim.models import ActorCategory, LogSourceType, ScaleConfig, ScalePreset, SecurityEvent, Severity
from archsim.parsers import parse_architecture_path
from archsim.simulator import simulate_telemetry, stream_telemetry
from archsim.sinks import (
    OpenSearchSink,
    SinkError,
    SplunkHECSink,
    SyslogSink,
    replay_events,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_FIXED_TIME = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def test_vendor_native_exporters_and_all_nine_formats_strip_labels():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.SMALL,
            threat_ratio=0.15,
            events_per_actor=5.0,
            start_time=_FIXED_TIME,
            seed=42,
        ),
        use_llm=False,
    )

    cloud_ev = next(e for e in sim.events if e.log_source in (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT))
    ct = to_cloudtrail_record(cloud_ev)
    assert ct["eventVersion"] == "1.09"
    assert ct["eventSource"].endswith(".amazonaws.com")
    assert ct["userIdentity"]["type"] in ("IAMUser", "AssumedRole")
    assert "archsim_ground_truth" in ct
    assert "archsim_ground_truth" not in to_cloudtrail_record(cloud_ev, strip_labels=True)

    idp_ev = next(e for e in sim.events if e.log_source == LogSourceType.IDP_AUTH)
    okta = to_okta_record(idp_ev)
    assert okta["uuid"] == idp_ev.event_id
    assert "geographicalContext" in okta["client"]
    assert okta["outcome"]["result"] in ("SUCCESS", "FAILURE", "DENY", "CHALLENGE")
    assert "archsim_ground_truth" not in to_okta_record(idp_ev, strip_labels=True)

    edr_proc = next(e for e in sim.events if e.log_source == LogSourceType.EDR_PROCESS)
    cs = to_crowdstrike_record(edr_proc)
    assert cs["event_simpleName"] == "ProcessRollup2"
    assert cs["event_platform"] in ("Win", "Mac", "Lin")
    assert "ImageFileName" in cs and "CommandLine" in cs
    assert "archsim_ground_truth" not in to_crowdstrike_record(edr_proc, strip_labels=True)

    # Auto-routing via to_native_record
    assert "eventVersion" in to_native_record(cloud_ev)
    assert "eventType" in to_native_record(idp_ev)
    assert "event_simpleName" in to_native_record(edr_proc)

    # Verify strip_labels across ALL 9 supported export formats
    subset = sim.events[:25]
    for fmt in ("json", "ndjson", "ocsf", "syslog", "cef", "cloudtrail", "okta", "crowdstrike", "native"):
        rendered = export_events(subset, fmt=fmt, strip_labels=True)
        assert rendered
        assert "is_malicious" not in rendered
        assert "archsim_ground_truth" not in rendered
        if fmt in ("ndjson", "ocsf", "cloudtrail", "okta", "crowdstrike", "native"):
            streamed = "".join(iter_export_lines(subset, fmt=fmt, strip_labels=True)).rstrip("\n")
            assert streamed == rendered


def test_syslog_sink_udp_and_tcp_loopback_delivery():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    events = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.1, events_per_actor=3.0, start_time=_FIXED_TIME, seed=7),
        use_llm=False,
    ).events[:6]

    # UDP loopback receiver
    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_port = udp_srv.getsockname()[1]
    udp_received: list[str] = []

    def _udp_worker() -> None:
        udp_srv.settimeout(3.0)
        for _ in range(len(events)):
            data, _ = udp_srv.recvfrom(65535)
            udp_received.append(data.decode("utf-8"))

    t_udp = threading.Thread(target=_udp_worker, daemon=True)
    t_udp.start()
    try:
        report_udp = replay_events(
            events,
            SyslogSink("127.0.0.1", port=udp_port, protocol="udp", line_format="syslog"),
            speed=0.0,
            batch_size=3,
        )
        t_udp.join(timeout=3.0)
    finally:
        udp_srv.close()

    assert report_udp.events_sent == len(events)
    assert report_udp.batches_sent == 2
    assert len(udp_received) == len(events)
    assert all(line.startswith("<") and "[archsim@32473 " in line for line in udp_received)

    # TCP loopback receiver (testing CEF mode)
    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.bind(("127.0.0.1", 0))
    tcp_srv.listen(1)
    tcp_port = tcp_srv.getsockname()[1]
    tcp_chunks: list[bytes] = []

    def _tcp_worker() -> None:
        tcp_srv.settimeout(3.0)
        conn, _ = tcp_srv.accept()
        with conn:
            conn.settimeout(2.0)
            while True:
                buf = conn.recv(65535)
                if not buf:
                    break
                tcp_chunks.append(buf)

    t_tcp = threading.Thread(target=_tcp_worker, daemon=True)
    t_tcp.start()
    try:
        report_tcp = replay_events(
            events,
            SyslogSink("127.0.0.1", port=tcp_port, protocol="tcp", line_format="cef"),
            speed=0.0,
            batch_size=2,
        )
        t_tcp.join(timeout=3.0)
    finally:
        tcp_srv.close()

    tcp_lines = b"".join(tcp_chunks).decode("utf-8").splitlines()
    assert report_tcp.events_sent == len(events)
    assert len(tcp_lines) == len(events)
    assert all(line.startswith("CEF:0|ArchSim|") for line in tcp_lines)

    with pytest.raises(SinkError, match="port"):
        SyslogSink("127.0.0.1", port=99999)


def test_splunk_hec_and_opensearch_sinks_retries_errors_and_secret_scrubbing():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    events = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.1, events_per_actor=3.0, start_time=_FIXED_TIME, seed=11),
        use_llm=False,
    ).events[:5]

    # 1. Splunk HEC: 429 retry -> 200 OK
    splunk_calls = {"n": 0, "headers": {}, "body": ""}

    def _splunk_handler(request: httpx.Request) -> httpx.Response:
        splunk_calls["n"] += 1
        splunk_calls["headers"] = dict(request.headers)
        splunk_calls["body"] = request.content.decode("utf-8")
        if splunk_calls["n"] == 1:
            return httpx.Response(429, json={"text": "Busy"})
        return httpx.Response(200, json={"text": "Success", "code": 0})

    splunk_sink = SplunkHECSink(
        "https://splunk.local:8088",
        token="super-secret-hec-token",
        index="secops",
        export_format="ocsf",
        transport=httpx.MockTransport(_splunk_handler),
        sleep_fn=lambda _: None,
    )
    report_sp = replay_events(events, splunk_sink, speed=0.0, batch_size=10)
    assert report_sp.events_sent == len(events)
    assert splunk_calls["n"] == 2
    assert splunk_calls["headers"]["authorization"] == "Splunk super-secret-hec-token"
    first_hec = json.loads(splunk_calls["body"].splitlines()[0])
    assert first_hec["index"] == "secops" and "class_uid" in first_hec["event"]

    # 401 failure scrubs secret token cleanly
    bad_splunk = SplunkHECSink(
        "https://splunk.local:8088/services/collector/event",
        token="super-secret-hec-token",
        transport=httpx.MockTransport(lambda req: httpx.Response(401, text="Invalid token super-secret-hec-token")),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(SinkError) as exc_info:
        replay_events(events[:1], bad_splunk, speed=0.0)
    assert "super-secret-hec-token" not in str(exc_info.value)

    # 2. OpenSearch _bulk: partial bulk item error counting + 503 retry recovery
    os_calls = {"n": 0, "url": "", "body": "", "auth": ""}

    def _os_handler(request: httpx.Request) -> httpx.Response:
        os_calls["n"] += 1
        os_calls["url"] = str(request.url)
        os_calls["auth"] = request.headers.get("authorization", "")
        os_calls["body"] = request.content.decode("utf-8")
        if os_calls["n"] == 1:
            return httpx.Response(503, text="Cluster unavailable")
        return httpx.Response(
            200,
            json={
                "errors": True,
                "items": [
                    {"index": {"status": 201}},
                    {"index": {"status": 400, "error": {"type": "mapper_parsing_exception"}}},
                ],
            },
        )

    os_sink = OpenSearchSink(
        "https://opensearch.local:9200",
        index="archsim-idx",
        api_key="os-api-key-secret",
        export_format="native",
        transport=httpx.MockTransport(_os_handler),
        sleep_fn=lambda _: None,
    )
    report_os = replay_events(events[:2], os_sink, speed=0.0, batch_size=10)
    assert os_calls["n"] == 2
    assert os_calls["url"].endswith("/_bulk")
    assert os_calls["auth"] == "ApiKey os-api-key-secret"
    bulk_lines = os_calls["body"].splitlines()
    assert len(bulk_lines) == 4  # 2 action lines + 2 document lines
    assert report_os.events_sent == 1
    assert report_os.failed_events == 1
    assert len(report_os.errors) == 1


def test_accelerated_replay_pacing_with_streaming_pipeline():
    base = _FIXED_TIME
    evs = [
        SecurityEvent(
            event_id=f"e{i}",
            timestamp=base + timedelta(seconds=ts_off),
            log_source=LogSourceType.HTTP_ACCESS,
            vendor="nginx",
            event_type="http_request",
            action="get",
            outcome="success",
            severity=Severity.INFO,
            actor_id="act_1",
            actor_category=ActorCategory.EXTERNAL_CUSTOMER,
            username="u1",
            src_ip="52.1.1.1",
            dst_component="web",
        )
        for i, ts_off in enumerate((0, 10, 100))
    ]
    recorded_sleeps: list[float] = []

    class _DummySink(SyslogSink):
        def __init__(self) -> None:
            super().__init__("127.0.0.1", port=5140, protocol="udp")
            self.batches: list[int] = []

        def send_batch(self, batch: list[SecurityEvent]) -> tuple[int, int, list[str]]:
            self.batches.append(len(batch))
            return len(batch) * 100, 0, []

        def close(self) -> None:
            return None

    sink = _DummySink()
    report = replay_events(
        iter(evs),
        sink,
        speed=10.0,
        batch_size=50,
        max_sleep_seconds=2.5,
        sleep_fn=recorded_sleeps.append,
    )
    # t=0->10 at 10x = 1.0s; t=10->100 at 10x = 9.0s capped to max_sleep=2.5s
    assert recorded_sleeps == [1.0, 2.5]
    assert sink.batches == [1, 1, 1]
    assert report.events_sent == 3

    # Integration with stream_telemetry
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    stream = stream_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, events_per_actor=2.0, start_time=_FIXED_TIME, seed=3),
        use_llm=False,
    )
    burst_sink = _DummySink()
    burst_report = replay_events(stream, burst_sink, speed=0.0, batch_size=20)
    assert burst_report.events_sent == stream.summary.total_events > 0


def test_cli_replay_and_api_native_formats(tmp_path: Path):
    runner = CliRunner()
    out_dir = tmp_path / "native_out"
    res = runner.invoke(
        cli_app,
        [
            "generate",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--scale",
            "tiny",
            "--format",
            "native",
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    native_file = out_dir / "events.native.ndjson"
    assert native_file.exists()
    assert len(native_file.read_text(encoding="utf-8").splitlines()) > 0

    # CLI replay against local UDP listener
    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    port = udp_srv.getsockname()[1]
    got: list[bytes] = []

    def _drain() -> None:
        udp_srv.settimeout(0.5)
        while True:
            try:
                data, _ = udp_srv.recvfrom(65535)
                got.append(data)
            except TimeoutError:
                break

    t = threading.Thread(target=_drain, daemon=True)
    t.start()
    try:
        r_rep = runner.invoke(
            cli_app,
            [
                "replay",
                str(EXAMPLES / "enterprise_saas.yaml"),
                "--no-llm",
                "--scale",
                "tiny",
                "--events-per-actor",
                "2",
                "--sink",
                "syslog-udp",
                "--target",
                f"127.0.0.1:{port}",
            ],
        )
        t.join(timeout=3.0)
    finally:
        udp_srv.close()

    assert r_rep.exit_code == 0, r_rep.output
    assert "Replay complete!" in r_rep.output
    assert len(got) > 0

    # Invalid port -> clean Sink Error exit(1)
    r_bad = runner.invoke(
        cli_app,
        [
            "replay",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--sink",
            "syslog-udp",
            "--target",
            "127.0.0.1:notaport",
        ],
    )
    assert r_bad.exit_code == 1
    assert "Sink Error" in r_bad.output

    # FastAPI native & cloudtrail format endpoints
    client = TestClient(app)
    r_api = client.post(
        "/api/v1/simulate",
        json={
            "content": "AWS S3 bucket, IAM, and CrowdStrike EDR",
            "format": "natural_language",
            "export_format": "native",
            "scale": {"total_actors": 15, "threat_ratio": 0.1, "events_per_actor": 3, "seed": 4},
            "use_llm": False,
        },
    )
    assert r_api.status_code == 200
    assert len(r_api.json()["events"]) > 0

    r_stream = client.post(
        "/api/v1/simulate/stream",
        json={
            "content": "AWS S3 bucket and IAM",
            "format": "natural_language",
            "export_format": "cloudtrail",
            "scale": {"total_actors": 10, "events_per_actor": 2, "seed": 4},
            "use_llm": False,
        },
    )
    assert r_stream.status_code == 200
    ct_records = [json.loads(line) for line in r_stream.text.splitlines()]
    assert len(ct_records) > 0 and all(rec["eventVersion"] == "1.09" for rec in ct_records)
