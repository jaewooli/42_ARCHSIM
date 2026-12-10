"""FastAPI REST API for archsim."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, Optional

import yaml
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from archsim import __version__
from archsim.catalog import ACTOR_DISPLAY_NAMES, ASSET_CATALOG, ATTACK_SCENARIOS, SCALE_PRESET_TOTALS
from archsim.evaluator import (
    BenchmarkReport,
    DetectionAlert,
    evaluate_detections,
    evaluate_sigma_rules,
    load_sigma_rules_yaml,
)
from archsim.exporters import ExportFormat, event_to_record, export_events, iter_export_lines
from archsim.llm import LLMConfig, LLMError
from archsim.models import ArchitectureSpec, ScaleConfig, SecurityEvent
from archsim.parsers import InputFormat, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.predictor import predict_actors
from archsim.simulator import simulate_telemetry, stream_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    generate_custom_scenario_from_prompt,
    load_custom_scenarios_yaml,
)

app = FastAPI(
    title="archsim — Infrastructure Security Actor & Telemetry Engine",
    version=__version__,
    description=(
        "Predicts all security-log-producing actors (external users, corporate EDR endpoints, "
        "developers, privileged admins, service accounts, CI/CD runners, and threat actors) "
        "from infrastructure architectures and generates multi-format security telemetry."
    ),
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
EXAMPLES_DIR = Path(__file__).resolve().parents[3] / "examples"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

_DASHBOARD_EXAMPLES: tuple[tuple[str, str, str, InputFormat, str], ...] = (
    (
        "enterprise_saas",
        "Enterprise SaaS (YAML)",
        "enterprise_saas.yaml",
        "topology",
        "name: EnterpriseSaaS\ncomponents:\n  - id: edge-waf\n    type: waf\n  - id: eks\n    type: kubernetes\n  - id: s3\n    type: s3_storage\n  - id: okta\n    type: identity_provider\n",
    ),
    (
        "aws_infra",
        "AWS Terraform IaC (.tf)",
        "aws_infra.tf",
        "terraform",
        'resource "aws_lb" "public" { name = "web-alb" }\nresource "aws_s3_bucket" "data" { bucket = "prod-data" }\n',
    ),
    (
        "k8s_workloads",
        "Kubernetes Manifests (YAML)",
        "k8s_workloads.yaml",
        "kubernetes",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n",
    ),
    (
        "korean_nl",
        "Korean Natural Language (.txt)",
        "korean_nl.txt",
        "natural_language",
        "AWS EKS 클러스터, WAF, RDS PostgreSQL, Okta SSO, 사내 CrowdStrike EDR 기반 핀테크 서비스",
    ),
)
_FALLBACK_SIGMA_YAML = """title: EDR Credential Dumping & Keychain Extraction
id: archsim-edr-cred-dump
level: critical
logsource:
  category: process_creation
tags:
  - attack.credential_access
  - attack.t1003.001
detection:
  sel:
    CommandLine|contains:
      - sekurlsa
      - lsass
      - /etc/shadow
      - dump-keychain
  condition: sel
"""


class ParseRequest(BaseModel):
    content: str = Field(..., description="YAML topology, Terraform HCL, Kubernetes YAML, or natural language text.")
    format: InputFormat = "auto"
    name: Optional[str] = None
    use_llm: bool = True
    strict_llm: bool = False


class PredictRequest(BaseModel):
    content: Optional[str] = None
    format: InputFormat = "auto"
    architecture: Optional[ArchitectureSpec] = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: Optional[str] = None
    custom_scenario_prompt: Optional[str] = None
    include_actors: bool = True
    actor_limit: int = Field(default=500, ge=1, le=10000)
    use_llm: bool = True
    strict_llm: bool = False


class SimulateRequest(BaseModel):
    content: Optional[str] = None
    format: InputFormat = "auto"
    architecture: Optional[ArchitectureSpec] = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: Optional[str] = None
    custom_scenario_prompt: Optional[str] = None
    export_format: ExportFormat = "json"
    strip_labels: bool = False
    max_events_returned: int = Field(default=1000, ge=1, le=20000)
    include_architecture: bool = False
    use_llm: bool = True
    strict_llm: bool = False


class StreamSimulateRequest(SimulateRequest):
    max_events_returned: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    sort_events: bool = True
    chunk_size: int = Field(default=10000, ge=100, le=200000)


class ScenarioCompileRequest(BaseModel):
    yaml_content: Optional[str] = None
    prompt: Optional[str] = None
    content: Optional[str] = None
    format: InputFormat = "auto"
    architecture: Optional[ArchitectureSpec] = None
    use_llm: bool = True
    strict_llm: bool = False


class BenchmarkRequest(BaseModel):
    content: Optional[str] = None
    format: InputFormat = "auto"
    architecture: Optional[ArchitectureSpec] = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: Optional[str] = None
    custom_scenario_prompt: Optional[str] = None
    sigma_rules_yaml: Optional[str] = None
    alerts: Optional[list[DetectionAlert]] = None
    use_llm: bool = True
    strict_llm: bool = False


def _resolve_custom_scenarios(
    spec: ArchitectureSpec,
    yaml_text: Optional[str],
    prompt: Optional[str],
    *,
    use_llm: bool,
    strict_llm: bool,
) -> dict[str, CustomAttackScenario]:
    merged: dict[str, CustomAttackScenario] = {}
    try:
        if yaml_text:
            merged.update(load_custom_scenarios_yaml(yaml_text))
        if prompt:
            compiled = generate_custom_scenario_from_prompt(
                prompt,
                spec,
                use_llm=use_llm,
                allow_fallback=not strict_llm,
            )
            merged[compiled.id] = compiled
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return merged


def _resolve_spec(req: PredictRequest | SimulateRequest | BenchmarkRequest) -> ArchitectureSpec:
    if req.architecture is not None:
        return enrich_architecture(req.architecture.model_copy(deep=True))
    if req.content:
        try:
            return parse_architecture_text(
                req.content,
                fmt=req.format,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
            )
        except LLMError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    raise HTTPException(status_code=400, detail="Provide either 'content' or 'architecture'.")


@app.get("/", include_in_schema=False)
def dashboard_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/health")
def health() -> dict[str, Any]:
    try:
        cfg = LLMConfig.from_env()
    except LLMError:
        cfg = None
    return {
        "status": "ok",
        "version": __version__,
        "llm_enabled": cfg is not None,
        "llm_model": cfg.model if cfg else None,
        "llm_base_url": cfg.base_url if cfg else None,
    }


@app.get("/api/v1/catalog")
def get_catalog() -> dict[str, Any]:
    return {
        "asset_types": {
            k.value: {
                "default_zone": v.default_zone.value,
                "default_exposure": v.default_exposure,
                "default_vendor": v.default_vendor,
                "log_sources": [ls.value for ls in v.log_sources],
            }
            for k, v in ASSET_CATALOG.items()
        },
        "actor_categories": {
            k.value: {"display_name": name, "nature": nature.value}
            for k, (name, nature) in ACTOR_DISPLAY_NAMES.items()
        },
        "scale_presets": {k.value: v for k, v in SCALE_PRESET_TOTALS.items()},
        "attack_scenarios": {
            k: {
                "name": sc.name,
                "description": sc.description,
                "actor_category": sc.actor_category.value,
                "mitre_tactics": list(sc.mitre_tactics),
                "mitre_techniques": list(sc.mitre_techniques),
            }
            for k, sc in ATTACK_SCENARIOS.items()
        },
    }


@app.get("/api/v1/examples")
def get_examples() -> dict[str, Any]:
    examples_payload: list[dict[str, str]] = []
    for ex_id, label, filename, fmt, fallback in _DASHBOARD_EXAMPLES:
        file_path = EXAMPLES_DIR / filename
        content = file_path.read_text(encoding="utf-8") if file_path.is_file() else fallback
        examples_payload.append({"id": ex_id, "label": label, "format": fmt, "content": content})

    sigma_path = EXAMPLES_DIR / "sigma_rules.yaml"
    sigma_yaml = sigma_path.read_text(encoding="utf-8") if sigma_path.is_file() else _FALLBACK_SIGMA_YAML
    return {"examples": examples_payload, "sigma_rules_yaml": sigma_yaml}


@app.post("/api/v1/parse", response_model=ArchitectureSpec)
def api_parse(req: ParseRequest) -> ArchitectureSpec:
    try:
        return parse_architecture_text(
            req.content,
            fmt=req.format,
            name=req.name,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/scenarios/compile")
def api_compile_scenarios(req: ScenarioCompileRequest) -> dict[str, Any]:
    if not req.yaml_content and not req.prompt:
        raise HTTPException(status_code=400, detail="Provide either 'yaml_content' or 'prompt'.")
    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content:
        try:
            spec = parse_architecture_text(
                req.content,
                fmt=req.format,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
            )
        except LLMError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        spec = ArchitectureSpec(name="CustomDSLTarget", components=[])

    compiled = _resolve_custom_scenarios(
        spec,
        req.yaml_content,
        req.prompt,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    return {
        "count": len(compiled),
        "scenarios": [sc.model_dump(mode="json") for sc in compiled.values()],
    }


@app.post("/api/v1/predict")
def api_predict(req: PredictRequest) -> dict[str, Any]:
    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    try:
        result = predict_actors(
            spec,
            req.scale,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
            custom_scenarios=custom_map or None,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    payload = result.model_dump(mode="json")
    if not req.include_actors:
        payload["actors"] = []
    elif len(payload["actors"]) > req.actor_limit:
        payload["actors"] = payload["actors"][: req.actor_limit]
        payload["actors_truncated"] = True
    return payload


@app.post("/api/v1/simulate")
def api_simulate(req: SimulateRequest) -> dict[str, Any]:
    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    try:
        sim = simulate_telemetry(
            spec,
            req.scale,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
            custom_scenarios=custom_map or None,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    events_slice = sim.events[: req.max_events_returned]

    response: dict[str, Any] = {
        "summary": sim.summary.model_dump(mode="json"),
        "cohorts": [c.model_dump(mode="json") for c in sim.prediction.cohorts],
        "export_format": req.export_format,
        "events_returned": len(events_slice),
        "events_truncated": len(sim.events) > len(events_slice),
    }

    if req.include_architecture:
        response["architecture"] = spec.model_dump(mode="json")

    if req.export_format in ("json", "ocsf", "cloudtrail", "okta", "crowdstrike", "native"):
        response["events"] = [
            event_to_record(e, fmt=req.export_format, strip_labels=req.strip_labels)
            for e in events_slice
        ]
    else:
        response["raw_output"] = export_events(events_slice, fmt=req.export_format, strip_labels=req.strip_labels)

    return response


def _iter_limited(events: Iterable[SecurityEvent], limit: int | None) -> Iterator[SecurityEvent]:
    """Yield up to `limit` events (or all if None) while closing the underlying iterator cleanly."""
    it = iter(events)
    try:
        for idx, ev in enumerate(it):
            if limit is not None and idx >= limit:
                break
            yield ev
    finally:
        close_fn = getattr(it, "close", None)
        if callable(close_fn):
            close_fn()


@app.post("/api/v1/simulate/stream")
def api_simulate_stream(req: StreamSimulateRequest) -> StreamingResponse:
    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    try:
        stream = stream_telemetry(
            spec,
            req.scale,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
            custom_scenarios=custom_map or None,
            sort_events=req.sort_events,
            chunk_size=req.chunk_size,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    media_types: dict[ExportFormat, str] = {
        "json": "application/json",
        "ndjson": "application/x-ndjson",
        "ocsf": "application/x-ndjson",
        "cloudtrail": "application/x-ndjson",
        "okta": "application/x-ndjson",
        "crowdstrike": "application/x-ndjson",
        "native": "application/x-ndjson",
        "syslog": "text/plain; charset=utf-8",
        "cef": "text/plain; charset=utf-8",
    }
    return StreamingResponse(
        iter_export_lines(
            _iter_limited(stream, req.max_events_returned),
            fmt=req.export_format,
            strip_labels=req.strip_labels,
        ),
        media_type=media_types[req.export_format],
    )


@app.post("/api/v1/benchmark", response_model=BenchmarkReport)
def api_benchmark(req: BenchmarkRequest) -> BenchmarkReport:
    has_rules = req.sigma_rules_yaml is not None
    has_alerts = req.alerts is not None
    if not has_rules and not has_alerts:
        raise HTTPException(status_code=400, detail="Provide either 'sigma_rules_yaml' or 'alerts'.")
    if has_rules and has_alerts:
        raise HTTPException(status_code=400, detail="Provide either 'sigma_rules_yaml' or 'alerts', not both.")

    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    try:
        if has_rules:
            assert req.sigma_rules_yaml is not None
            compiled_rules = load_sigma_rules_yaml(req.sigma_rules_yaml)
        stream = stream_telemetry(
            spec,
            req.scale,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
            custom_scenarios=custom_map or None,
        )
        if has_rules:
            return evaluate_sigma_rules(stream, compiled_rules)
        assert req.alerts is not None
        return evaluate_detections(stream, req.alerts)
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
