# archsim

Infrastructure-driven **Mock Security Actor Predictor & Multi-Format Security Telemetry Simulator**.

Given an infrastructure architecture (YAML/JSON topology, Terraform `.tf`, Kubernetes YAML, or Korean/English natural language), `archsim`:

1. **Parses & Normalizes** the architecture into canonical security assets and log collection points.
2. **Predicts All Security-Log-Producing Actors** — not just external web users, but corporate employees on EDR-monitored workstations, internal developers, privileged SRE/IAM/DB admins, service accounts, CI/CD runners, security scanners, B2B partners, and MITRE ATT&CK threat actors.
3. **Controls Scale & Threat Ratio** via presets (`tiny` to `enterprise`), exact actor counts, multipliers, per-category overrides, and threat ratios.
4. **Simulates Correlated Security Telemetry** (normal baseline + multi-step MITRE ATT&CK attack chains) and exports to **JSON, NDJSON, OCSF v1.1, Syslog (RFC 5424), and ArcSight CEF**.

## Quick Start

### Linux / macOS

```bash
# 1. Inspect parsed infrastructure and detected log sources
.venv/bin/archsim parse examples/enterprise_saas.yaml
.venv/bin/archsim parse examples/aws_infra.tf
.venv/bin/archsim parse examples/korean_nl.txt

# 2. Predict mock security actors at desired scale
.venv/bin/archsim predict examples/enterprise_saas.yaml --scale medium --threat-ratio 0.05 --override internal_employee=300

# 3. Generate full synthetic security telemetry dataset (OCSF / NDJSON / Syslog / CEF)
.venv/bin/archsim generate examples/enterprise_saas.yaml --scale small --duration 60 --format ocsf --out ./output_ocsf

# 4. Run REST API server (OpenAPI docs at http://127.0.0.1:8000/docs)
.venv/bin/archsim serve --port 8000
```

> **Windows (PowerShell)**: Replace `.venv/bin/archsim` with `.\.venv\Scripts\archsim.exe` and `/` with `\`.

## LLM Configuration (OpenAI-Compatible)

Natural language architecture inputs automatically use an OpenAI-compatible LLM when configured, and cleanly fall back to the deterministic offline rule parser when no API key is set (or when `ARCHSIM_LLM_DISABLED=1`).

```bash
# Generic OpenAI-compatible provider (OpenAI, Gemini OpenAI-compat, Ollama, vLLM, LiteLLM)
export ARCHSIM_LLM_API_KEY="your-api-key"
export ARCHSIM_LLM_BASE_URL="https://generativelanguage.googleapis.com/v1beta/openai"
export ARCHSIM_LLM_MODEL="gemini-2.5-flash"

# Or standard provider keys (auto-detected)
export OPENAI_API_KEY="sk-..."      # defaults to gpt-4o-mini
export GEMINI_API_KEY="AIza..."     # defaults to gemini-2.5-flash

# Force offline deterministic rule fallback
export ARCHSIM_LLM_DISABLED=1
```

## Project Roadmap & WBS

See [docs/WBS.md](docs/WBS.md) for the current milestone schedule and engineering backlog.
