"""Tests for WBS 3.2: enhanced Kubernetes parser (Service/RBAC/securityContext) and Docker Compose parser."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.models import AssetType, ScaleConfig, ScalePreset
from archsim.parsers import detect_format, parse_architecture_path, parse_architecture_text
from archsim.parsers.docker_compose import parse_docker_compose_text
from archsim.parsers.kubernetes import parse_kubernetes_text
from archsim.predictor import predict_actors
from archsim.simulator import simulate_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_k8s_service_exposure_ingress_routing_order_independence_and_classification():
    # Ingress appears BEFORE Service and Deployments (2-pass order independence)
    manifests = """
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: edge-gw
  namespace: prod
spec:
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web-internal
                port:
                  number: 80
---
apiVersion: v1
kind: Service
metadata:
  name: web-internal
  namespace: prod
spec:
  type: ClusterIP
  selector:
    app: storefront
---
apiVersion: v1
kind: Service
metadata:
  name: grpc-lb
  namespace: prod
spec:
  type: LoadBalancer
  selector:
    app: billing-svc
---
apiVersion: v1
kind: Service
metadata:
  name: debug-nodeport
  namespace: prod
spec:
  type: NodePort
  externalIPs:
    - 203.0.113.10
  selector:
    app: billing-svc
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: admin-dashboard
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: storefront
    spec:
      containers:
        - name: web
          image: ghcr.io/acme/admin-dashboard:v1.2
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: audit-builder
  namespace: staging
spec:
  template:
    metadata:
      labels:
        app: worker
    spec:
      containers:
        - name: worker
          image: registry.internal:5000/core/audit-builder:2026
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: billing-svc
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: billing-svc
    spec:
      containers:
        - name: api
          image: acme/billing:1.0
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: store
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: db
    spec:
      containers:
        - name: primary
          image: postgres:16-alpine
"""
    spec = parse_kubernetes_text(manifests, name="K8sRouting")
    by_id = {c.id: c for c in spec.components}
    all_ids = set(by_id)

    # ClusterIP must NOT become a LOAD_BALANCER, while LoadBalancer & NodePort must
    assert "k8s_svc_prod_web_internal" not in by_id
    lb = by_id["k8s_svc_prod_grpc_lb"]
    np = by_id["k8s_svc_prod_debug_nodeport"]
    assert lb.type == AssetType.LOAD_BALANCER and lb.exposure == "public"
    assert np.type == AssetType.LOAD_BALANCER and np.exposure == "public"
    assert np.tags.get("exposure_risk") == "nodeport"
    assert np.tags.get("external_ips") == "true"

    # Exact-token classification: dashboard != DATABASE, audit-builder != WEB_APP, postgres image -> DATABASE
    dash = by_id["k8s_deployment_prod_admin_dashboard"]
    builder = by_id["k8s_deployment_staging_audit_builder"]
    billing = by_id["k8s_deployment_prod_billing_svc"]
    db = by_id["k8s_statefulset_prod_store"]
    assert dash.type == AssetType.WEB_APP and dash.exposure == "internal"
    assert builder.type == AssetType.MICROSERVICE
    assert db.type == AssetType.DATABASE and db.exposure == "restricted"
    assert "prod" in spec.environments or "production" in spec.environments

    # Ingress -> ClusterIP -> admin-dashboard (NOT to postgres or staging worker!)
    ing = by_id["k8s_ingress_prod_edge_gw"]
    assert any(e.source == ing.id and e.target == dash.id for e in spec.edges)
    assert not any(e.source == ing.id and e.target in (db.id, builder.id) for e in spec.edges)
    assert any(e.source == lb.id and e.target == billing.id for e in spec.edges)

    # No dangling or self edges anywhere
    assert all(e.source != e.target and e.source in all_ids and e.target in all_ids for e in spec.edges)


def test_k8s_examples_namespace_isolation_and_list_resilience():
    # Minimal example k8s_workloads.yaml: Ingress in production must route only to payments-api (not data DB / security EDR)
    ex_spec = parse_architecture_path(EXAMPLES / "k8s_workloads.yaml")
    ing = next(c for c in ex_spec.components if c.metadata.get("k8s_kind") == "Ingress")
    db = next(c for c in ex_spec.components if c.type == AssetType.DATABASE)
    edr = next(c for c in ex_spec.components if c.type == AssetType.EDR)
    api = next(c for c in ex_spec.components if c.metadata.get("k8s_name") == "payments-api")
    assert any(e.source == ing.id and e.target == api.id for e in ex_spec.edges)
    assert not any(e.source == ing.id and e.target in (db.id, edr.id) for e in ex_spec.edges)

    # kind: List unwrapping, null metadata/spec resilience, and cross-namespace same-name Deployments
    list_yaml = """
apiVersion: v1
kind: List
items:
  - apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: api
      namespace: staging
    spec:
      template:
        spec:
          containers:
            - name: app
              image: acme/api:latest
  - apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: api
      namespace: production
    spec:
      template:
        spec:
          containers:
            - name: app
              image: acme/api:latest
  - apiVersion: v1
    kind: ConfigMap
    metadata: null
    spec: null
"""
    list_spec = parse_kubernetes_text(list_yaml)
    ids = [c.id for c in list_spec.components]
    assert len(ids) == len(set(ids))
    assert "k8s_deployment_staging_api" in ids
    assert "k8s_deployment_production_api" in ids


def test_k8s_rbac_overprivilege_and_least_privilege_separation():
    # Binding declared BEFORE custom ClusterRole to test 2-pass RBAC resolution
    rbac_yaml = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-binding
subjects:
  - kind: ServiceAccount
    name: ops-bot
    namespace: ops
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: secret-wildcard-binding
subjects:
  - kind: ServiceAccount
    name: secret-reader
    namespace: ops
roleRef:
  kind: ClusterRole
  name: custom-wildcard
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: custom-wildcard
rules:
  - apiGroups: [""]
    resources: ["secrets", "pods/exec"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: config-viewer
  namespace: ops
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: config-viewer-binding
  namespace: ops
subjects:
  - kind: ServiceAccount
    name: safe-app
    namespace: ops
roleRef:
  kind: Role
  name: config-viewer
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ops-runner
  namespace: ops
spec:
  template:
    spec:
      serviceAccountName: ops-bot
      containers:
        - name: runner
          image: alpine:3.20
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: safe-worker
  namespace: ops
spec:
  template:
    spec:
      serviceAccountName: safe-app
      containers:
        - name: worker
          image: python:3.12-slim
"""
    spec = parse_kubernetes_text(rbac_yaml)
    by_id = {c.id: c for c in spec.components}
    rbac_comp = by_id["k8s_rbac"]
    assert rbac_comp.type == AssetType.IAM
    assert rbac_comp.tags.get("rbac_overprivileged") == "true"
    assert rbac_comp.tags.get("overprivileged_binding_count") == "2"

    ops_runner = by_id["k8s_deployment_ops_ops_runner"]
    safe_worker = by_id["k8s_deployment_ops_safe_worker"]
    assert ops_runner.tags.get("rbac_overprivileged") == "true"
    assert "rbac_overprivileged" not in safe_worker.tags
    assert any(e.source == ops_runner.id and e.target == rbac_comp.id for e in spec.edges)
    assert not any(e.source == safe_worker.id and e.target == rbac_comp.id for e in spec.edges)

    # Least-privilege RBAC standalone must NOT trigger overprivileged flags
    least_priv_only = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: reader
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: reader-bind
subjects:
  - kind: ServiceAccount
    name: app
roleRef:
  kind: Role
  name: reader
  apiGroup: rbac.authorization.k8s.io
"""
    lp_spec = parse_kubernetes_text(least_priv_only)
    lp_rbac = next(c for c in lp_spec.components if c.id == "k8s_rbac")
    assert "rbac_overprivileged" not in lp_rbac.tags


def test_k8s_privileged_and_hardened_pod_security_detection():
    pods_yaml = """
apiVersion: v1
kind: Pod
metadata:
  name: escape-pod
spec:
  hostPID: true
  hostNetwork: true
  volumes:
    - name: sock
      hostPath:
        path: /var/run/docker.sock
  containers:
    - name: root-ctr
      image: ubuntu:24.04
      securityContext:
        privileged: true
        runAsUser: 0
        capabilities:
          add: ["SYS_ADMIN"]
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly-hardened
spec:
  jobTemplate:
    spec:
      template:
        spec:
          securityContext:
            runAsNonRoot: true
            runAsUser: 1000
          containers:
            - name: job
              image: busybox:1.36
              securityContext:
                privileged: false
                allowPrivilegeEscalation: false
"""
    spec = parse_kubernetes_text(pods_yaml)
    by_id = {c.id: c for c in spec.components}
    escape_pod = by_id["k8s_pod_escape_pod"]
    hardened = by_id["k8s_cronjob_nightly_hardened"]

    assert escape_pod.tags.get("privileged") == "true"
    assert escape_pod.metadata.get("privileged") is True
    for expected in ("hostPID", "hostNetwork", "privileged", "runAsRoot", "dangerous_capabilities", "hostPath", "docker_sock"):
        assert expected in escape_pod.metadata["security_risks"]
    assert any("escape-pod" in w for w in spec.warnings)

    assert "privileged" not in hardened.tags
    assert "security_risks" not in hardened.tags


def test_docker_compose_parsing_ports_security_edges_and_api_e2e(tmp_path: Path):
    compose_yaml = """
services:
  proxy:
    image: nginx:1.27-alpine
    ports:
      - "80:80"
      - "443:443/tcp"
    depends_on:
      - api
      - frontend
  frontend:
    image: nginx:alpine
  api:
    image: python:3.12
    ports:
      - target: 8000
        published: 8000
    environment:
      - APP_ENV=staging
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_started
  postgres:
    image: postgres:16
    ports:
      - "127.0.0.1:5432:5432"
  redis:
    image: redis:7
    ports:
      - "[::1]:6379:6379"
  exposed_mongo:
    image: mongo:7
    ports:
      - "27017:27017"
  auth:
    image: quay.io/keycloak/keycloak:25.0
    environment:
      ENV: staging
  vault:
    image: hashicorp/vault:1.17
  dind_runner:
    image: docker:27-dind
    privileged: true
    network_mode: host
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock"
  stub_cache:
"""
    # Content auto-detection without filename
    assert detect_format(compose_yaml) == "docker_compose"
    # Directory resolution prioritizes docker-compose.yml
    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(compose_yaml, encoding="utf-8")
    spec = parse_architecture_path(tmp_path)
    assert spec.source_format == "docker_compose"

    by_id = {c.id: c for c in spec.components}
    assert by_id["compose_proxy"].type == AssetType.LOAD_BALANCER and by_id["compose_proxy"].exposure == "public"
    # nginx frontend with no depends_on & frontend name stays WEB_APP and internal without published ports
    assert by_id["compose_frontend"].type == AssetType.WEB_APP and by_id["compose_frontend"].exposure == "internal"
    assert by_id["compose_api"].type == AssetType.MICROSERVICE and by_id["compose_api"].exposure == "public"
    assert by_id["compose_api"].tags.get("env") == "staging"
    assert "staging" in spec.environments

    # Loopback-bound Postgres and IPv6-loopback Redis remain non-public
    assert by_id["compose_postgres"].type == AssetType.DATABASE
    assert by_id["compose_postgres"].exposure == "restricted"
    assert by_id["compose_redis"].type == AssetType.CACHE
    assert by_id["compose_redis"].exposure == "internal"

    # Publicly exposed Mongo flags exposed_port_risk
    mongo = by_id["compose_exposed_mongo"]
    assert mongo.type == AssetType.DATABASE and mongo.exposure == "public"
    assert mongo.tags.get("exposed_port_risk") == "true"

    # IdP, Secrets Manager, and stub null service handled cleanly
    assert by_id["compose_auth"].type == AssetType.IDP_SSO
    assert by_id["compose_vault"].type == AssetType.SECRETS_MANAGER
    assert "compose_stub_cache" in by_id

    # Container security risks flagged
    dind = by_id["compose_dind_runner"]
    assert dind.tags.get("privileged") == "true"
    assert {"privileged", "host_network", "docker_sock"}.issubset(set(dind.metadata["security_risks"]))

    # Edges from list & dict depends_on
    assert any(e.source == "compose_proxy" and e.target == "compose_api" for e in spec.edges)
    assert any(e.source == "compose_api" and e.target == "compose_postgres" for e in spec.edges)
    assert any(e.source == "compose_api" and e.target == "compose_redis" for e in spec.edges)

    # E2E prediction & simulation
    pred = predict_actors(spec, ScaleConfig(preset=ScalePreset.TINY, total_actors=25, seed=7))
    assert pred.total_actors == 25
    sim = simulate_telemetry(spec, ScaleConfig(preset=ScalePreset.TINY, total_actors=15, duration_minutes=10, seed=7))
    assert len(sim.events) > 0

    # Adversarial cases: empty services, dangling depends_on, invalid YAML via API
    empty_spec = parse_docker_compose_text("services: {}\n")
    assert empty_spec.components == []
    assert any("no services" in w.lower() for w in empty_spec.warnings)

    dangling_spec = parse_docker_compose_text("services:\n  api:\n    image: alpine\n    depends_on: [ghost_svc]\n")
    assert dangling_spec.edges == []
    assert any("ghost_svc" in w for w in dangling_spec.warnings)

    with pytest.raises(ValueError, match="services"):
        parse_architecture_text("just: a_dict\nwithout: services\n", fmt="docker_compose")

    client = TestClient(app, raise_server_exceptions=False)
    r_parse = client.post("/api/v1/parse", json={"content": compose_yaml, "format": "auto"})
    assert r_parse.status_code == 200
    assert r_parse.json()["source_format"] == "docker_compose"

    r_bad = client.post("/api/v1/simulate", json={"content": "services:\n  bad: [1,2\n", "format": "docker_compose"})
    assert r_bad.status_code == 422
