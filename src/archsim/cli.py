"""Command-line interface for archsim."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Optional

import typer
import uvicorn
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from archsim.catalog import ATTACK_SCENARIOS, SCALE_PRESET_TOTALS
from archsim.evaluator import (
    DetectionAlert,
    SigmaRule,
    evaluate_detections,
    evaluate_sigma_rules,
    load_sigma_rules_path,
)
from archsim.exporters import ExportFormat, export_extension, write_events_stream
from archsim.llm import LLMError
from archsim.models import ActorCategory, ArchitectureSpec, ScaleConfig, ScalePreset, SecurityEvent
from archsim.parsers import InputFormat, parse_architecture_path, parse_architecture_text
from archsim.predictor import predict_actors
from archsim.simulator import stream_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    generate_custom_scenario_from_prompt,
    load_custom_scenarios_path,
)
from archsim.sinks import (
    OpenSearchSink,
    SinkError,
    SinkKind,
    SplunkHECSink,
    SyslogSink,
    TelemetrySink,
    replay_events,
)

app = typer.Typer(
    name="archsim",
    help="Predict mock security actors (external, internal EDR, admins, workloads, threats) from infrastructure architectures and generate security logs.",
    no_args_is_help=True,
)
console = Console()


def _load_spec(
    source: Optional[str],
    text: Optional[str],
    fmt: InputFormat,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> ArchitectureSpec:
    try:
        if text:
            return parse_architecture_text(text, fmt=fmt, use_llm=use_llm, allow_fallback=allow_fallback)
        if source:
            p = Path(source)
            if p.exists():
                return parse_architecture_path(p, fmt=fmt, use_llm=use_llm, allow_fallback=allow_fallback)
            # Treat non-existent source string as inline natural language description
            return parse_architecture_text(source, fmt=fmt, use_llm=use_llm, allow_fallback=allow_fallback)
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (ValueError, yaml.YAMLError, FileNotFoundError) as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    raise typer.BadParameter("Provide either a file/directory path or --text.")


def _parse_overrides(overrides: list[str]) -> dict[ActorCategory, int]:
    result: dict[ActorCategory, int] = {}
    for item in overrides:
        if "=" not in item:
            raise typer.BadParameter(f"Invalid override '{item}'. Expected format: category=count")
        raw_cat, raw_val = item.split("=", 1)
        try:
            cat = ActorCategory(raw_cat.strip())
            val = int(raw_val.strip())
            if val < 0:
                raise ValueError("count must be >= 0")
        except ValueError as exc:
            raise typer.BadParameter(f"Invalid override '{item}': {exc}") from exc
        result[cat] = val
    return result


def _load_custom_scenarios(
    paths: list[Path],
    prompt: Optional[str],
    spec: ArchitectureSpec,
    *,
    use_llm: bool,
    allow_fallback: bool,
) -> dict[str, CustomAttackScenario]:
    merged: dict[str, CustomAttackScenario] = {}
    try:
        for path in paths:
            loaded = load_custom_scenarios_path(path)
            for sc_id, sc in loaded.items():
                if sc_id in merged:
                    raise ValueError(f"Duplicate custom scenario id '{sc_id}'.")
                merged[sc_id] = sc
        if prompt:
            compiled = generate_custom_scenario_from_prompt(
                prompt,
                spec,
                use_llm=use_llm,
                allow_fallback=allow_fallback,
            )
            merged[compiled.id] = compiled
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (ValueError, yaml.YAMLError, FileNotFoundError) as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    return merged


@app.command("parse")
def cmd_parse(
    source: Optional[str] = typer.Argument(None, help="Path to topology YAML/JSON, .tf file/dir, K8s YAML, or inline text."),
    text: Optional[str] = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    fmt: InputFormat = typer.Option("auto", "--format", "-f", help="auto|topology|terraform|kubernetes|docker_compose|natural_language"),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM for natural language parsing."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail instead of falling back to rule-based parser if LLM fails or is unconfigured."),
    json_out: bool = typer.Option(False, "--json", help="Print normalized ArchitectureSpec as JSON."),
) -> None:
    """Parse an infrastructure architecture and inspect components & detected security log sources."""
    spec = _load_spec(source, text, fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    if json_out:
        typer.echo(spec.model_dump_json(indent=2))
        return

    console.print(f"[bold cyan]Architecture:[/bold cyan] {spec.name} ([dim]{spec.source_format}[/dim])")
    table = Table(title=f"Parsed Components ({len(spec.components)})")
    table.add_column("ID", style="cyan")
    table.add_column("Type", style="green")
    table.add_column("Zone")
    table.add_column("Exposure")
    table.add_column("Vendor")
    table.add_column("Log Sources", style="yellow")
    for comp in spec.components:
        table.add_row(
            comp.id,
            comp.type.value,
            comp.zone.value,
            comp.exposure,
            comp.vendor,
            ", ".join(ls.value for ls in comp.log_sources),
        )
    console.print(table)
    console.print(
        f"[bold]Detected Log Sources ({len(spec.detected_log_sources)}):[/bold] "
        + ", ".join(ls.value for ls in spec.detected_log_sources)
    )
    for w in spec.warnings:
        console.print(f"[yellow]Warning:[/yellow] {w}")


@app.command("predict")
def cmd_predict(
    source: Optional[str] = typer.Argument(None, help="Architecture file/dir path or inline text."),
    text: Optional[str] = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    fmt: InputFormat = typer.Option("auto", "--input-format", help="Input format."),
    scale: ScalePreset = typer.Option(ScalePreset.SMALL, "--scale", "-s", help="tiny|startup|small|medium|enterprise"),
    total_actors: Optional[int] = typer.Option(None, "--total-actors", "-n", help="Exact total mock actor count."),
    multiplier: float = typer.Option(1.0, "--multiplier", "-m", help="Scale multiplier."),
    threat_ratio: float = typer.Option(0.05, "--threat-ratio", help="Fraction of threat/compromised actors (0.0-0.5)."),
    scenario: list[str] = typer.Option([], "--scenario", help="Specific MITRE attack scenario IDs (repeatable)."),
    custom_scenario: list[Path] = typer.Option([], "--custom-scenario", help="Path to custom YAML attack scenario DSL file (repeatable)."),
    scenario_prompt: Optional[str] = typer.Option(None, "--scenario-prompt", help="Natural-language prompt to compile into a custom attack scenario DSL."),
    override: list[str] = typer.Option([], "--override", help="Override category count, e.g. internal_employee=200."),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM for natural language parsing."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail instead of falling back to rule-based parser if LLM fails or is unconfigured."),
    seed: int = typer.Option(42, "--seed", help="Random seed for reproducibility."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write full PredictionResult JSON to file."),
) -> None:
    """Predict security actor cohorts and materialize mock user/endpoint/workload personas."""
    spec = _load_spec(source, text, fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    custom_map = _load_custom_scenarios(
        custom_scenario,
        scenario_prompt,
        spec,
        use_llm=use_llm,
        allow_fallback=not strict_llm,
    )
    cfg = ScaleConfig(
        preset=scale,
        total_actors=total_actors,
        scale_multiplier=multiplier,
        category_overrides=_parse_overrides(override),
        threat_ratio=threat_ratio,
        attack_scenarios=scenario,
        seed=seed,
    )
    try:
        pred = predict_actors(
            spec,
            cfg,
            use_llm=use_llm,
            allow_fallback=not strict_llm,
            custom_scenarios=custom_map or None,
        )
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except ValueError as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Predicted Security Actors — {spec.name} (Total: {pred.total_actors})")
    table.add_column("Category", style="cyan")
    table.add_column("Nature")
    table.add_column("Count", justify="right", style="bold")
    table.add_column("Share", justify="right")
    table.add_column("Log Sources", style="yellow")
    table.add_column("MITRE", style="red")
    for c in pred.cohorts:
        table.add_row(
            c.category.value,
            c.nature.value,
            str(c.count),
            f"{c.ratio * 100:.1f}%",
            ", ".join(ls.value for ls in c.expected_log_sources[:4]),
            ", ".join(c.mitre_techniques) if c.mitre_techniques else "-",
        )
    console.print(table)

    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(pred.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved prediction & {len(pred.actors)} mock actors to {out}[/green]")


@app.command("generate")
def cmd_generate(
    source: Optional[str] = typer.Argument(None, help="Architecture file/dir path or inline text."),
    text: Optional[str] = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    input_fmt: InputFormat = typer.Option("auto", "--input-format", help="Input format."),
    scale: ScalePreset = typer.Option(ScalePreset.TINY, "--scale", "-s", help="tiny|startup|small|medium|enterprise"),
    total_actors: Optional[int] = typer.Option(None, "--total-actors", "-n", help="Exact total mock actor count."),
    multiplier: float = typer.Option(1.0, "--multiplier", "-m", help="Scale multiplier."),
    threat_ratio: float = typer.Option(0.08, "--threat-ratio", help="Fraction of threat/compromised actors."),
    scenario: list[str] = typer.Option([], "--scenario", help="Specific MITRE attack scenario IDs."),
    custom_scenario: list[Path] = typer.Option([], "--custom-scenario", help="Path to custom YAML attack scenario DSL file (repeatable)."),
    scenario_prompt: Optional[str] = typer.Option(None, "--scenario-prompt", help="Natural-language prompt to compile into a custom attack scenario DSL."),
    override: list[str] = typer.Option([], "--override", help="Override category count, e.g. internal_employee=50."),
    duration: int = typer.Option(60, "--duration", "-d", help="Simulation time window in minutes."),
    events_per_actor: float = typer.Option(6.0, "--events-per-actor", help="Average baseline events per actor."),
    export_fmt: ExportFormat = typer.Option(
        "ndjson",
        "--format",
        "-f",
        help="json|ndjson|ocsf|syslog|cef|cloudtrail|okta|crowdstrike|native",
    ),
    strip_labels: bool = typer.Option(False, "--strip-labels", help="Omit ground-truth malicious/MITRE labels from exported logs."),
    chunk_size: int = typer.Option(10000, "--chunk-size", min=100, help="Max events buffered in RAM before external merge spill."),
    unsorted: bool = typer.Option(False, "--unsorted", help="Stream events directly in O(1) RAM without chronological sorting."),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM for natural language parsing."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail instead of falling back to rule-based parser if LLM fails or is unconfigured."),
    seed: int = typer.Option(42, "--seed", help="Random seed."),
    out_dir: Path = typer.Option(Path("./archsim_output"), "--out", "-o", help="Output directory for generated dataset."),
) -> None:
    """Run full pipeline: parse -> predict mock actors -> stream telemetry -> export logs."""
    spec = _load_spec(source, text, input_fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    custom_map = _load_custom_scenarios(
        custom_scenario,
        scenario_prompt,
        spec,
        use_llm=use_llm,
        allow_fallback=not strict_llm,
    )
    cfg = ScaleConfig(
        preset=scale,
        total_actors=total_actors,
        scale_multiplier=multiplier,
        category_overrides=_parse_overrides(override),
        threat_ratio=threat_ratio,
        attack_scenarios=scenario,
        duration_minutes=duration,
        events_per_actor=events_per_actor,
        seed=seed,
    )
    try:
        stream = stream_telemetry(
            spec,
            cfg,
            use_llm=use_llm,
            allow_fallback=not strict_llm,
            custom_scenarios=custom_map or None,
            sort_events=not unsorted,
            chunk_size=chunk_size,
        )
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except ValueError as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "architecture.json").write_text(spec.model_dump_json(indent=2), encoding="utf-8")
    (out_dir / "actors.json").write_text(stream.prediction.model_dump_json(indent=2), encoding="utf-8")

    events_file = out_dir / f"events{export_extension(export_fmt)}"
    write_events_stream(stream, events_file, fmt=export_fmt, strip_labels=strip_labels)
    summary = stream.summary or stream.current_summary()
    (out_dir / "summary.json").write_text(summary.model_dump_json(indent=2), encoding="utf-8")

    console.print(f"[bold green]Simulation complete![/bold green] Output written to [cyan]{out_dir.resolve()}[/cyan]")
    console.print(
        f"Actors: [bold]{summary.total_actors}[/bold] (Threat: [red]{summary.threat_actors}[/red]) | "
        f"Events: [bold]{summary.total_events}[/bold] "
        f"(Benign: {summary.benign_events}, Malicious: [red]{summary.malicious_events}[/red])"
    )
    if summary.mitre_technique_counts:
        console.print(
            "[bold]MITRE ATT&CK Coverage:[/bold] "
            + ", ".join(f"{k}({v})" for k, v in summary.mitre_technique_counts.items())
        )
    console.print(f"Telemetry file: [yellow]{events_file}[/yellow] ({export_fmt})")


def _parse_host_port(target: str, default_port: int = 514) -> tuple[str, int]:
    cleaned = target.strip()
    if not cleaned:
        raise SinkError("Syslog target must not be empty.")
    if cleaned.startswith("["):
        end_idx = cleaned.find("]")
        if end_idx == -1:
            raise SinkError(f"Invalid IPv6 Syslog target '{target}': missing closing ']'.")
        host = cleaned[1:end_idx].strip()
        if not host:
            raise SinkError(f"Empty host in Syslog target '{target}'.")
        rest = cleaned[end_idx + 1 :]
        if not rest:
            return host, default_port
        if rest.startswith(":"):
            try:
                port = int(rest[1:])
            except ValueError as exc:
                raise SinkError(f"Invalid Syslog port in target '{target}'.") from exc
            return host, port
        raise SinkError(f"Invalid Syslog target '{target}'. Expected '[host]:port'.")
    if cleaned.count(":") > 1:
        raise SinkError("IPv6 syslog targets must wrap the host in brackets, e.g. '[::1]:514'.")
    if ":" in cleaned:
        host, raw_port = cleaned.rsplit(":", 1)
        try:
            port = int(raw_port)
        except ValueError as exc:
            raise SinkError(f"Invalid Syslog port in target '{target}'.") from exc
        return host, port
    return cleaned, default_port


def _build_sink(
    sink_kind: SinkKind,
    target: str,
    *,
    export_fmt: Optional[ExportFormat],
    strip_labels: bool,
    token: Optional[str],
    username: Optional[str],
    password: Optional[str],
    index: str,
    verify_tls: bool,
) -> TelemetrySink:
    if sink_kind in ("syslog-udp", "syslog-tcp"):
        resolved_fmt = export_fmt or "syslog"
        if resolved_fmt not in ("syslog", "cef"):
            raise SinkError(
                f"Syslog sink only supports 'syslog' or 'cef' formats, got '{resolved_fmt}'."
            )
        host, port = _parse_host_port(target)
        proto = "udp" if sink_kind == "syslog-udp" else "tcp"
        line_fmt = "cef" if resolved_fmt == "cef" else "syslog"
        return SyslogSink(host=host, port=port, protocol=proto, line_format=line_fmt, strip_labels=strip_labels)
    if sink_kind == "splunk-hec":
        hec_token = token or os.environ.get("SPLUNK_HEC_TOKEN") or ""
        return SplunkHECSink(
            url=target,
            token=hec_token,
            index=index,
            export_format=export_fmt or "ocsf",
            strip_labels=strip_labels,
            verify_tls=verify_tls,
        )
    if sink_kind == "opensearch":
        if username is not None or password is not None:
            api_key = token
            os_user = username
            os_pwd = password
        else:
            api_key = token or os.environ.get("OPENSEARCH_API_KEY")
            if api_key:
                os_user = None
                os_pwd = None
            else:
                os_user = os.environ.get("OPENSEARCH_USERNAME")
                os_pwd = os.environ.get("OPENSEARCH_PASSWORD") if os_user else None
        return OpenSearchSink(
            url=target,
            index=index,
            api_key=api_key,
            username=os_user,
            password=os_pwd,
            export_format=export_fmt or "ocsf",
            strip_labels=strip_labels,
            verify_tls=verify_tls,
        )
    raise SinkError(f"Unsupported sink type: {sink_kind}")


@app.command("replay")
def cmd_replay(
    source: Optional[str] = typer.Argument(None, help="Architecture file/dir path or inline text."),
    sink: SinkKind = typer.Option(..., "--sink", help="syslog-udp|syslog-tcp|splunk-hec|opensearch"),
    target: str = typer.Option(..., "--target", help="Destination host:port (syslog) or HTTP(S) URL (Splunk/OpenSearch)."),
    text: Optional[str] = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    input_fmt: InputFormat = typer.Option("auto", "--input-format", help="Input format."),
    scale: ScalePreset = typer.Option(ScalePreset.TINY, "--scale", "-s", help="tiny|startup|small|medium|enterprise"),
    total_actors: Optional[int] = typer.Option(None, "--total-actors", "-n", help="Exact total mock actor count."),
    threat_ratio: float = typer.Option(0.08, "--threat-ratio", help="Fraction of threat/compromised actors."),
    scenario: list[str] = typer.Option([], "--scenario", help="Specific MITRE attack scenario IDs."),
    custom_scenario: list[Path] = typer.Option([], "--custom-scenario", help="Path to custom YAML attack scenario DSL file."),
    scenario_prompt: Optional[str] = typer.Option(None, "--scenario-prompt", help="Natural-language prompt for custom attack scenario."),
    duration: int = typer.Option(60, "--duration", "-d", help="Simulation window in minutes."),
    events_per_actor: float = typer.Option(4.0, "--events-per-actor", help="Average baseline events per actor."),
    export_fmt: Optional[ExportFormat] = typer.Option(
        None,
        "--format",
        "-f",
        help="Event payload format (defaults to 'syslog' for syslog sinks, 'ocsf' for HTTP sinks).",
    ),
    strip_labels: bool = typer.Option(False, "--strip-labels", help="Omit ground-truth labels before sending to SIEM."),
    token: Optional[str] = typer.Option(None, "--token", help="Splunk HEC token or OpenSearch API key."),
    username: Optional[str] = typer.Option(None, "--username", help="OpenSearch Basic auth username."),
    password: Optional[str] = typer.Option(None, "--password", help="OpenSearch Basic auth password."),
    index: str = typer.Option("archsim-telemetry", "--index", help="Target index name for Splunk/OpenSearch."),
    speed: float = typer.Option(0.0, "--speed", help="Replay speed multiplier (0=burst, 1.0=real-time, 10.0=10x)."),
    batch_size: int = typer.Option(100, "--batch-size", min=1, help="Batch size per sink transmission."),
    max_sleep: float = typer.Option(5.0, "--max-sleep", min=0.0, help="Cap inter-event sleep in seconds during timed replay."),
    insecure: bool = typer.Option(False, "--insecure", help="Disable TLS certificate verification for lab SIEM endpoints."),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail if LLM fails or is unconfigured."),
    seed: int = typer.Option(42, "--seed", help="Random seed."),
) -> None:
    """Stream simulated telemetry directly into a SIEM or Syslog endpoint."""
    spec = _load_spec(source, text, input_fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    custom_map = _load_custom_scenarios(
        custom_scenario,
        scenario_prompt,
        spec,
        use_llm=use_llm,
        allow_fallback=not strict_llm,
    )
    cfg = ScaleConfig(
        preset=scale,
        total_actors=total_actors,
        threat_ratio=threat_ratio,
        attack_scenarios=scenario,
        duration_minutes=duration,
        events_per_actor=events_per_actor,
        seed=seed,
    )
    try:
        stream = stream_telemetry(
            spec,
            cfg,
            use_llm=use_llm,
            allow_fallback=not strict_llm,
            custom_scenarios=custom_map or None,
        )
        with _build_sink(
            sink,
            target,
            export_fmt=export_fmt,
            strip_labels=strip_labels,
            token=token,
            username=username,
            password=password,
            index=index,
            verify_tls=not insecure,
        ) as sink_client:
            report = replay_events(
                stream,
                sink_client,
                speed=speed,
                batch_size=batch_size,
                max_sleep_seconds=max_sleep,
            )
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except SinkError as exc:
        console.print(f"[bold red]Sink Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except ValueError as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[bold green]Replay complete![/bold green] sink={report.sink_type} target={report.target} "
        f"sent={report.events_sent} failed={report.failed_events} batches={report.batches_sent} "
        f"bytes={report.bytes_sent} elapsed={report.elapsed_seconds}s"
    )
    if report.failed_events > 0:
        console.print(f"[yellow]Partial failures:[/yellow] {'; '.join(report.errors[:3])}")
    if report.events_sent == 0 and report.failed_events > 0:
        raise typer.Exit(code=1)


def _iter_json_or_ndjson(path: Path, model_cls: type[SecurityEvent] | type[DetectionAlert]) -> Iterator[Any]:
    if not path.is_file():
        raise ValueError(f"File does not exist: {path}")
    with path.open("r", encoding="utf-8") as fh:
        first_char = ""
        while True:
            ch = fh.read(1)
            if not ch:
                break
            if not ch.isspace():
                first_char = ch
                break
        if not first_char:
            return
        fh.seek(0)
        if first_char == "[":
            try:
                raw_items = json.load(fh)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON array in {path}: {exc}") from exc
            if not isinstance(raw_items, list):
                raise ValueError(f"Expected JSON array in {path}.")
            for idx, item in enumerate(raw_items, start=1):
                try:
                    yield model_cls.model_validate(item)
                except ValidationError as exc:
                    raise ValueError(f"Invalid {model_cls.__name__} at index {idx} in {path}: {exc}") from exc
            return
        for line_no, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                yield model_cls.model_validate_json(stripped)
            except (ValidationError, ValueError) as exc:
                raise ValueError(f"Invalid {model_cls.__name__} at {path}:{line_no}: {exc}") from exc


def _load_events_file(path: Path) -> Iterator[SecurityEvent]:
    return _iter_json_or_ndjson(path, SecurityEvent)


def _load_alerts_file(path: Path) -> list[DetectionAlert]:
    return list(_iter_json_or_ndjson(path, DetectionAlert))


@app.command("benchmark")
def cmd_benchmark(
    source: Optional[str] = typer.Argument(None, help="Architecture file/dir path or inline text."),
    text: Optional[str] = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    events_file: Optional[Path] = typer.Option(None, "--events-file", help="Evaluate pre-generated SecurityEvent JSON/NDJSON file."),
    rules: list[Path] = typer.Option([], "--rules", help="Sigma YAML rule file or directory (repeatable)."),
    alerts_file: Optional[Path] = typer.Option(None, "--alerts-file", help="External alerts JSON/NDJSON file."),
    input_fmt: InputFormat = typer.Option("auto", "--input-format", help="Input format."),
    scale: ScalePreset = typer.Option(ScalePreset.SMALL, "--scale", "-s", help="tiny|startup|small|medium|enterprise"),
    total_actors: Optional[int] = typer.Option(None, "--total-actors", "-n", help="Exact total mock actor count."),
    threat_ratio: float = typer.Option(0.1, "--threat-ratio", help="Fraction of threat/compromised actors."),
    scenario: list[str] = typer.Option([], "--scenario", help="Specific MITRE attack scenario IDs."),
    custom_scenario: list[Path] = typer.Option([], "--custom-scenario", help="Path to custom YAML attack scenario DSL file."),
    scenario_prompt: Optional[str] = typer.Option(None, "--scenario-prompt", help="Natural-language prompt for custom scenario."),
    duration: int = typer.Option(60, "--duration", "-d", help="Simulation window in minutes."),
    events_per_actor: float = typer.Option(4.0, "--events-per-actor", help="Average baseline events per actor."),
    seed: int = typer.Option(42, "--seed", help="Random seed."),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Optional path to write BenchmarkReport JSON."),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail if LLM fails or is unconfigured."),
) -> None:
    """Benchmark Sigma rules or external SIEM alerts against Ground-Truth telemetry."""
    if not rules and alerts_file is None:
        console.print("[bold red]Input Error:[/bold red] Provide either --rules or --alerts-file.")
        raise typer.Exit(code=1)
    if rules and alerts_file is not None:
        console.print("[bold red]Input Error:[/bold red] Provide either --rules or --alerts-file, not both.")
        raise typer.Exit(code=1)
    if events_file is not None and (source is not None or text is not None):
        console.print("[bold red]Input Error:[/bold red] Provide either --events-file or an architecture source, not both.")
        raise typer.Exit(code=1)
    if events_file is None and source is None and text is None:
        console.print("[bold red]Input Error:[/bold red] Provide an architecture source, --text, or --events-file.")
        raise typer.Exit(code=1)

    try:
        if events_file is not None:
            events_iter = _load_events_file(events_file)
        else:
            spec = _load_spec(source, text, input_fmt, use_llm=use_llm, allow_fallback=not strict_llm)
            custom_map = _load_custom_scenarios(
                custom_scenario,
                scenario_prompt,
                spec,
                use_llm=use_llm,
                allow_fallback=not strict_llm,
            )
            cfg = ScaleConfig(
                preset=scale,
                total_actors=total_actors,
                threat_ratio=threat_ratio,
                attack_scenarios=scenario,
                duration_minutes=duration,
                events_per_actor=events_per_actor,
                seed=seed,
            )
            events_iter = stream_telemetry(
                spec,
                cfg,
                use_llm=use_llm,
                allow_fallback=not strict_llm,
                custom_scenarios=custom_map or None,
            )

        if rules:
            loaded_rules: list[SigmaRule] = []
            seen_rule_ids: set[str] = set()
            for r_path in rules:
                for rule in load_sigma_rules_path(r_path):
                    if rule.id in seen_rule_ids:
                        raise ValueError(f"Duplicate Sigma rule id '{rule.id}' across --rules inputs.")
                    seen_rule_ids.add(rule.id)
                    loaded_rules.append(rule)
            report = evaluate_sigma_rules(events_iter, loaded_rules)
        else:
            assert alerts_file is not None
            alerts = _load_alerts_file(alerts_file)
            report = evaluate_detections(events_iter, alerts)
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (ValueError, yaml.YAMLError, FileNotFoundError) as exc:
        console.print(f"[bold red]Benchmark Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    summary_tbl = Table(title="Detection Benchmark Summary")
    summary_tbl.add_column("Metric", style="cyan")
    summary_tbl.add_column("Value", style="bold")
    summary_tbl.add_row("Events (Malicious / Benign)", f"{report.total_events} ({report.malicious_events} / {report.benign_events})")
    summary_tbl.add_row("TP / FP / FN / TN", f"{report.true_positives} / {report.false_positives} / {report.false_negatives} / {report.true_negatives}")
    summary_tbl.add_row("Precision / Recall / F1", f"{report.precision:.4f} / {report.recall:.4f} / {report.f1_score:.4f}")
    summary_tbl.add_row("False Positive Rate", f"{report.false_positive_rate:.4f}")
    summary_tbl.add_row("Campaigns Detected", f"{report.detected_campaigns} / {report.total_campaigns} ({report.campaign_detection_rate:.1%})")
    summary_tbl.add_row("MTTD / Median TTD (sec)", f"{report.mttd_seconds} / {report.median_ttd_seconds}")
    summary_tbl.add_row("Mean Kill-Chain Coverage", f"{report.mean_kill_chain_coverage:.1%}")
    summary_tbl.add_row(
        "MITRE Technique Coverage",
        f"{report.mitre_techniques_covered} / {report.mitre_techniques_total} ({report.mitre_technique_coverage_rate:.1%})",
    )
    console.print(summary_tbl)

    if report.per_rule:
        rule_tbl = Table(title="Per-Rule Metrics")
        rule_tbl.add_column("Rule ID", style="cyan")
        rule_tbl.add_column("TP", justify="right")
        rule_tbl.add_column("FP", justify="right")
        rule_tbl.add_column("Precision", justify="right")
        rule_tbl.add_column("Recall", justify="right")
        rule_tbl.add_column("F1", justify="right")
        for rm in report.per_rule:
            rule_tbl.add_row(
                rm.rule_id,
                str(rm.true_positives),
                str(rm.false_positives),
                f"{rm.precision:.4f}",
                f"{rm.recall:.4f}",
                f"{rm.f1_score:.4f}",
            )
        console.print(rule_tbl)

    if report.mitre_technique_coverage:
        mitre_tbl = Table(title="MITRE ATT&CK Coverage")
        mitre_tbl.add_column("Technique", style="red")
        mitre_tbl.add_column("Detected / Total", justify="right")
        mitre_tbl.add_column("Recall", justify="right")
        mitre_tbl.add_column("Triggered Rules")
        for tc in report.mitre_technique_coverage.values():
            mitre_tbl.add_row(
                tc.technique_id,
                f"{tc.detected_events} / {tc.total_events}",
                f"{tc.recall:.4f}",
                ", ".join(tc.triggered_rules) or "-",
            )
        console.print(mitre_tbl)

    for warn in report.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warn}")

    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved benchmark report to {out}[/green]")


@app.command("catalog")
def cmd_catalog() -> None:
    """Display available scale presets and MITRE ATT&CK threat scenarios."""
    preset_table = Table(title="Scale Presets")
    preset_table.add_column("Preset", style="cyan")
    preset_table.add_column("Default Total Actors", justify="right", style="bold")
    for p, cnt in SCALE_PRESET_TOTALS.items():
        preset_table.add_row(p.value, str(cnt))
    console.print(preset_table)

    sc_table = Table(title="Built-in MITRE ATT&CK Threat Scenarios")
    sc_table.add_column("Scenario ID", style="cyan")
    sc_table.add_column("Actor Category", style="yellow")
    sc_table.add_column("MITRE Techniques", style="red")
    sc_table.add_column("Description")
    for sc in ATTACK_SCENARIOS.values():
        sc_table.add_row(sc.id, sc.actor_category.value, ", ".join(sc.mitre_techniques), sc.name)
    console.print(sc_table)


@app.command("serve")
def cmd_serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port."),
) -> None:
    """Launch the archsim FastAPI REST server."""
    console.print(
        f"[bold green]Starting archsim server[/bold green] | "
        f"Dashboard: http://{host}:{port}/ | API Docs: http://{host}:{port}/docs"
    )
    uvicorn.run("archsim.api.app:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
