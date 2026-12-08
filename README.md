# archsim

Infrastructure-driven **Mock Security Actor Predictor & Multi-Format Security Telemetry Simulator**.

Given an infrastructure architecture (YAML/JSON topology, Terraform `.tf`, Kubernetes YAML, or Korean/English natural language), `archsim`:

1. **Parses & Normalizes** the architecture into canonical security assets and log collection points.
2. **Predicts All Security-Log-Producing Actors** — not just external web users, but corporate employees on EDR-monitored workstations, internal developers, privileged SRE/IAM/DB admins, service accounts, CI/CD runners, security scanners, B2B partners, and MITRE ATT&CK threat actors.
3. **Controls Scale & Threat Ratio** via presets (`tiny` to `enterprise`), exact actor counts, multipliers, per-category overrides, and threat ratios.
4. **Simulates Correlated Security Telemetry** (normal baseline + multi-step MITRE ATT&CK attack chains) and exports to **JSON, NDJSON, OCSF v1.1, Syslog (RFC 5424), and ArcSight CEF**.

## Quick Start

```powershell
# 1. Inspect parsed infrastructure and detected log sources
.\.venv\Scripts\archsim.exe parse examples\enterprise_saas.yaml
.\.venv\Scripts\archsim.exe parse examples\aws_infra.tf
.\.venv\Scripts\archsim.exe parse examples\korean_nl.txt

# 2. Predict mock security actors at desired scale
.\.venv\Scripts\archsim.exe predict examples\enterprise_saas.yaml --scale medium --threat-ratio 0.05 --override internal_employee=300

# 3. Generate full synthetic security telemetry dataset (OCSF / NDJSON / Syslog / CEF)
.\.venv\Scripts\archsim.exe generate examples\enterprise_saas.yaml --scale small --duration 60 --format ocsf --out .\output_ocsf

# 4. Run REST API server (OpenAPI docs at http://127.0.0.1:8000/docs)
.\.venv\Scripts\archsim.exe serve --port 8000
```
