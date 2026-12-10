"""Tests for WBS 4.1: memory-efficient generator streaming pipeline, external merge, and exporters."""

from __future__ import annotations

import json
import tempfile
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.cli import app as cli_app
from archsim.exporters import export_events, iter_export_lines, write_events_stream
from archsim.models import ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_path
from archsim.simulator import simulate_telemetry, stream_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_FIXED_TIME = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def test_stream_telemetry_external_merge_matches_simulate_exactly():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=80,
        threat_ratio=0.12,
        events_per_actor=6.0,
        start_time=_FIXED_TIME,
        seed=42,
    )

    materialized = simulate_telemetry(spec, cfg, use_llm=False)
    # chunk_size=50 forces >10 spill files so multi-file K-way merge runs
    stream = stream_telemetry(spec, cfg, use_llm=False, sort_events=True, chunk_size=50)
    streamed_events = list(stream)

    assert len(streamed_events) == len(materialized.events)
    assert [e.event_id for e in streamed_events] == [e.event_id for e in materialized.events]
    assert [e.model_dump(mode="json") for e in streamed_events] == [
        e.model_dump(mode="json") for e in materialized.events
    ]
    assert stream.summary is not None
    assert stream.summary.model_dump(mode="json") == materialized.summary.model_dump(mode="json")

    # Single-pass guard: second iteration raises RuntimeError cleanly
    with pytest.raises(RuntimeError, match="single-pass"):
        list(stream)


def test_stream_telemetry_early_exit_cleans_up_temp_files_and_unsorted_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=60,
        threat_ratio=0.1,
        events_per_actor=6.0,
        start_time=_FIXED_TIME,
        seed=19,
    )

    stream = stream_telemetry(spec, cfg, use_llm=False, sort_events=True, chunk_size=40)
    it = iter(stream)
    first_five = [next(it) for _ in range(5)]
    assert len(first_five) == 5
    it.close()

    # All archsim_stream_ spill directories must be cleaned up immediately on close
    leftover = [p for p in tmp_path.iterdir() if p.name.startswith("archsim_stream_")]
    assert leftover == []
    assert stream.summary is not None
    assert stream.summary.total_events == 5

    # Unsorted streaming produces exact same event count and summary without sorting
    unsorted_stream = stream_telemetry(spec, cfg, use_llm=False, sort_events=False)
    unsorted_events = list(unsorted_stream)
    ref = simulate_telemetry(spec, cfg, use_llm=False)
    assert len(unsorted_events) == len(ref.events)
    assert {e.event_id for e in unsorted_events} == {e.event_id for e in ref.events}
    assert unsorted_stream.summary is not None
    assert unsorted_stream.summary.model_dump(mode="json") == ref.summary.model_dump(mode="json")


def test_streaming_exporters_all_five_formats_empty_and_strip_labels(tmp_path: Path):
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    cfg = ScaleConfig(
        preset=ScalePreset.TINY,
        threat_ratio=0.15,
        events_per_actor=4.0,
        start_time=_FIXED_TIME,
        seed=7,
    )
    events = simulate_telemetry(spec, cfg, use_llm=False).events[:30]

    for fmt in ("json", "ndjson", "ocsf", "syslog", "cef"):
        out_path = tmp_path / f"out.{fmt}"
        count = write_events_stream(iter(events), out_path, fmt=fmt, strip_labels=False)
        assert count == len(events)
        streamed_text = out_path.read_text(encoding="utf-8").rstrip("\n")
        assert streamed_text == export_events(events, fmt=fmt, strip_labels=False)

        if fmt == "json":
            parsed = json.loads(streamed_text)
            assert isinstance(parsed, list) and len(parsed) == len(events)

        # Stripped output leaks zero ground-truth markers
        stripped = "".join(iter_export_lines(events, fmt=fmt, strip_labels=True))
        assert "is_malicious" not in stripped
        assert "archsim_ground_truth" not in stripped

    # Empty iterables behave cleanly across all formats
    assert "".join(iter_export_lines([], fmt="json")) == "[]\n"
    assert "".join(iter_export_lines([], fmt="ndjson")) == ""

    with pytest.raises(ValueError, match="Unsupported export format"):
        iter_export_lines([], fmt="xml")  # type: ignore[arg-type]


def test_streaming_10k_events_memory_bound_and_sorted(tmp_path: Path):
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    # 1,000 actors * ~10 events/actor = ~10,000+ events, bounded chunk_size=500
    cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=1050,
        threat_ratio=0.05,
        events_per_actor=10.0,
        start_time=_FIXED_TIME,
        seed=123,
    )

    out_file = tmp_path / "large_stream.ndjson"
    tracemalloc.start()
    try:
        stream = stream_telemetry(spec, cfg, use_llm=False, sort_events=True, chunk_size=500)
        count = write_events_stream(stream, out_file, fmt="ndjson")
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert count >= 9000
    # Strict memory cap: bounded external merge keeps peak traced Python allocations well under 64 MiB
    assert peak_bytes < 64 * 1024 * 1024, f"Peak memory too high: {peak_bytes / (1024 * 1024):.1f} MiB"

    prev_ts = ""
    line_count = 0
    with out_file.open("r", encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            ts = obj["timestamp"]
            assert ts >= prev_ts
            prev_ts = ts
            line_count += 1
    assert line_count == count


def test_cli_and_api_streaming_endpoints(tmp_path: Path):
    runner = CliRunner()
    out_dir = tmp_path / "cli_stream"
    res = runner.invoke(
        cli_app,
        [
            "generate",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--scale",
            "tiny",
            "--events-per-actor",
            "4",
            "--chunk-size",
            "100",
            "--format",
            "ocsf",
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    ocsf_lines = (out_dir / "events.ocsf.ndjson").read_text(encoding="utf-8").splitlines()
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert len(ocsf_lines) == summary["total_events"] > 0
    assert "type_uid" in json.loads(ocsf_lines[0])

    # Unsorted O(1) CLI flag works cleanly too
    out_unsorted = tmp_path / "cli_unsorted"
    res2 = runner.invoke(
        cli_app,
        [
            "generate",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--scale",
            "tiny",
            "--unsorted",
            "--format",
            "syslog",
            "--out",
            str(out_unsorted),
        ],
    )
    assert res2.exit_code == 0, res2.output
    assert (out_unsorted / "events.syslog.log").exists()

    # FastAPI POST /api/v1/simulate/stream across NDJSON, OCSF, JSON, Syslog + error handling
    client = TestClient(app)
    for fmt, ctype in (
        ("ndjson", "application/x-ndjson"),
        ("ocsf", "application/x-ndjson"),
        ("json", "application/json"),
        ("syslog", "text/plain"),
    ):
        resp = client.post(
            "/api/v1/simulate/stream",
            json={
                "content": "WAF, EKS, and Postgres DB",
                "format": "natural_language",
                "export_format": fmt,
                "chunk_size": 100,
                "scale": {"total_actors": 20, "threat_ratio": 0.1, "events_per_actor": 4, "seed": 9},
                "use_llm": False,
            },
        )
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith(ctype)
        if fmt == "json":
            assert len(resp.json()) > 0
        elif fmt == "syslog":
            assert all(line.startswith("<") for line in resp.text.splitlines())
        else:
            lines = resp.text.splitlines()
            assert len(lines) > 0 and isinstance(json.loads(lines[0]), dict)

    r_bad = client.post(
        "/api/v1/simulate/stream",
        json={"content": "WAF", "scale": {"attack_scenarios": ["bad_sc"]}, "use_llm": False},
    )
    assert r_bad.status_code == 422

    r_strict = client.post(
        "/api/v1/simulate/stream",
        json={"content": "WAF and EKS", "strict_llm": True},
    )
    assert r_strict.status_code == 502


def test_stream_honors_max_events_returned_and_skips_disk_temp_in_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Ensure in-memory streaming (when events < chunk_size) creates ZERO temp directories
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    tiny_cfg = ScaleConfig(preset=ScalePreset.TINY, events_per_actor=2.0, start_time=_FIXED_TIME, seed=5)
    before_dirs = list(tmp_path.iterdir())
    events = list(stream_telemetry(spec, tiny_cfg, use_llm=False, chunk_size=10000))
    assert len(events) > 0
    assert list(tmp_path.iterdir()) == before_dirs

    # FastAPI POST /api/v1/simulate/stream respects max_events_returned and leaves zero spill dirs
    client = TestClient(app)
    resp = client.post(
        "/api/v1/simulate/stream",
        json={
            "content": "WAF, EKS, and Postgres DB",
            "format": "natural_language",
            "export_format": "ndjson",
            "max_events_returned": 5,
            "chunk_size": 100,
            "scale": {"total_actors": 30, "events_per_actor": 4, "seed": 9},
            "use_llm": False,
        },
    )
    assert resp.status_code == 200
    assert len(resp.text.splitlines()) == 5
    assert [p for p in tmp_path.iterdir() if p.name.startswith("archsim_stream_")] == []
