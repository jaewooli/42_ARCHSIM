"""Unit tests for OpenAI-compatible LLM client and LLM-first natural language parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.llm import LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import AssetType
from archsim.parsers import parse_architecture_text
from archsim.parsers.natural_language import parse_natural_language

_LLM_ENV_VARS = (
    "ARCHSIM_LLM_DISABLED",
    "ARCHSIM_LLM_BASE_URL",
    "ARCHSIM_LLM_API_KEY",
    "ARCHSIM_LLM_MODEL",
    "ARCHSIM_LLM_TIMEOUT",
    "ARCHSIM_LLM_MAX_TOKENS",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
)


def _clear_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _LLM_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


class _StubLLMClient:
    def __init__(self, payload: dict[str, Any] | None = None, error: Exception | None = None) -> None:
        self.payload = payload or {}
        self.error = error
        self.calls: list[tuple[str, str]] = []

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self.calls.append((system_prompt, user_prompt))
        if self.error is not None:
            raise self.error
        return self.payload


def test_llm_config_from_env_variants(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    _clear_llm_env(monkeypatch)
    assert LLMConfig.from_env() is None

    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-test-1234")
    cfg_openai = LLMConfig.from_env()
    assert cfg_openai is not None
    assert cfg_openai.base_url == "https://api.openai.com/v1"
    assert cfg_openai.model == "gpt-4o-mini"
    assert cfg_openai.api_key is not None
    assert cfg_openai.api_key.get_secret_value() == "sk-secret-test-1234"
    # SecretStr must mask the API key in repr/str
    assert "sk-secret-test-1234" not in repr(cfg_openai)
    assert "sk-secret-test-1234" not in str(cfg_openai)

    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-test")
    cfg_gemini = LLMConfig.from_env()
    assert cfg_gemini is not None
    assert "generativelanguage.googleapis.com" in cfg_gemini.base_url
    assert cfg_gemini.model == "gemini-2.5-flash"

    # Keyless local server (e.g. Ollama / vLLM) via ARCHSIM_LLM_BASE_URL
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("ARCHSIM_LLM_BASE_URL", "http://localhost:11434/v1")
    monkeypatch.setenv("ARCHSIM_LLM_MODEL", "llama3.1")
    monkeypatch.setenv("ARCHSIM_LLM_MAX_TOKENS", "1024")
    cfg_local = LLMConfig.from_env()
    assert cfg_local is not None
    assert cfg_local.base_url == "http://localhost:11434/v1"
    assert cfg_local.model == "llama3.1"
    assert cfg_local.max_tokens == 1024
    assert cfg_local.api_key is None

    # Explicit disable overrides keys
    monkeypatch.setenv("ARCHSIM_LLM_DISABLED", "1")
    assert LLMConfig.from_env() is None


def test_llm_config_dotenv_loading_respects_existing_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _clear_llm_env(monkeypatch)
    env_file = tmp_path / ".env"
    env_file.write_text(
        '# comment\n'
        'export ARCHSIM_LLM_BASE_URL="https://custom.llm/v1"\n'
        "ARCHSIM_LLM_API_KEY='dotenv-key'\n"
        "ARCHSIM_LLM_MODEL=dotenv-model\n",
        encoding="utf-8",
    )
    # Pre-existing env var must win over .env
    monkeypatch.setenv("ARCHSIM_LLM_MODEL", "override-model")
    cfg = LLMConfig.from_env(dotenv_path=env_file)
    assert cfg is not None
    assert cfg.base_url == "https://custom.llm/v1"
    assert cfg.api_key is not None
    assert cfg.api_key.get_secret_value() == "dotenv-key"
    assert cfg.model == "override-model"


def test_openai_compatible_client_mock_transport():
    def handler_ok(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers.get("Authorization") == "Bearer test-key"
        body = json.loads(request.content.decode("utf-8"))
        assert body["response_format"] == {"type": "json_object"}
        assert body["max_tokens"] == 512
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '```json\n{"name": "Demo", "components": [{"id": "alb", "type": "load_balancer"}]}\n```'
                        }
                    }
                ]
            },
        )

    client_ok = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key", base_url="https://llm.local/v1", model="test-model", max_tokens=512),
        http_client=httpx.Client(transport=httpx.MockTransport(handler_ok)),
        sleep_fn=lambda _: None,
    )
    out = client_ok.complete_json("sys", "usr")
    assert out["name"] == "Demo"
    assert out["components"][0]["id"] == "alb"

    client_500 = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key", max_retries=0),
        http_client=httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(500, text="boom"))),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(LLMError, match="HTTP 500"):
        client_500.complete_json("sys", "usr")

    client_bad_json = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key"),
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, json={"choices": [{"message": {"content": "not-json"}}]})
            )
        ),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(LLMError, match="invalid JSON"):
        client_bad_json.complete_json("sys", "usr")


def test_openai_compatible_client_retries_429_and_not_401():
    attempts_429 = 0

    def handler_429_then_200(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_429
        attempts_429 += 1
        if attempts_429 == 1:
            return httpx.Response(429, text="rate limited")
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"components": []}'}}]})

    sleeps: list[float] = []
    client_retry = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key", max_retries=2),
        http_client=httpx.Client(transport=httpx.MockTransport(handler_429_then_200)),
        sleep_fn=sleeps.append,
    )
    res = client_retry.complete_json("sys", "usr")
    assert res == {"components": []}
    assert attempts_429 == 2
    assert sleeps == [0.5]

    attempts_401 = 0

    def handler_401(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_401
        attempts_401 += 1
        return httpx.Response(401, text="invalid api key")

    client_401 = OpenAICompatibleLLMClient(
        LLMConfig(api_key="bad-key", max_retries=2),
        http_client=httpx.Client(transport=httpx.MockTransport(handler_401)),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(LLMError, match="HTTP 401"):
        client_401.complete_json("sys", "usr")
    assert attempts_401 == 1


def test_parse_nl_with_llm_handles_negation_multi_instance_and_sanitization():
    stub = _StubLLMClient(
        payload={
            "name": "Prod & Staging EKS",
            "description": "ALB + two EKS clusters + RDS; WAF intentionally excluded.",
            "environments": ["production", "staging"],
            "components": [
                {"id": "edge_alb", "name": "Public ALB", "type": "load_balancer", "zone": "dmz", "exposure": "public"},
                {"id": "eks_prod", "name": "Prod EKS", "type": "kubernetes", "tags": {"env": "production"}},
                {"id": "eks_stg", "name": "Staging EKS", "type": "kubernetes", "tags": {"env": "staging"}},
                {"id": "hallucinated", "name": "Unknown", "type": "quantum_flux_router"},
            ],
            "edges": [
                {"source": "edge_alb", "target": "eks_prod", "protocol": "https"},
                {"source": "edge_alb", "target": "eks_stg", "protocol": "https"},
            ],
        }
    )

    spec = parse_architecture_text(
        "WAF는 아직 도입 전이고 ALB 뒤에 운영 EKS와 스테이징 EKS 두 개를 둡니다.",
        fmt="natural_language",
        llm_client=stub,
    )
    assert spec.source_format == "natural_language_llm"
    assert spec.name == "Prod & Staging EKS"
    assert spec.environments == ["production", "staging"]
    types = [c.type for c in spec.components]
    assert AssetType.WAF not in types
    assert types.count(AssetType.KUBERNETES) == 2
    assert len(spec.edges) == 2
    assert any("quantum_flux_router" in w for w in spec.warnings)
    assert len(stub.calls) == 1

    # use_llm=False must skip LLM even if a client is supplied
    spec_no_llm = parse_architecture_text(
        "WAF와 EKS 사용",
        fmt="natural_language",
        llm_client=stub,
        use_llm=False,
    )
    assert spec_no_llm.source_format == "natural_language"
    assert len(stub.calls) == 1


def test_parse_nl_fallback_and_strict_error_and_offline_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    _clear_llm_env(monkeypatch)

    # Offline / unconfigured env uses rule-based parser cleanly
    spec_offline = parse_natural_language("WAF와 EKS 사용")
    assert spec_offline.source_format == "natural_language"
    assert {c.type for c in spec_offline.components} == {AssetType.WAF, AssetType.KUBERNETES}

    # Unconfigured env with allow_fallback=False must raise LLMError
    with pytest.raises(LLMError, match="no LLM API key"):
        parse_natural_language("WAF와 EKS 사용", allow_fallback=False)

    # LLM error with allow_fallback=True falls back to rule-based parser with warning
    failing_stub = _StubLLMClient(error=LLMError("upstream timeout"))
    spec_fallback = parse_natural_language("WAF와 EKS 사용", llm_client=failing_stub, allow_fallback=True)
    assert spec_fallback.source_format == "natural_language"
    assert {c.type for c in spec_fallback.components} == {AssetType.WAF, AssetType.KUBERNETES}
    assert any("fell back to rule-based NL parser" in w for w in spec_fallback.warnings)

    # LLM error with allow_fallback=False raises LLMError
    with pytest.raises(LLMError, match="upstream timeout"):
        parse_natural_language("WAF와 EKS 사용", llm_client=failing_stub, allow_fallback=False)


def test_api_health_llm_status_and_strict_llm(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)

    # Default test fixture disables live LLM
    r_health_off = client.get("/health")
    assert r_health_off.status_code == 200
    body_off = r_health_off.json()
    assert body_off["llm_enabled"] is False
    assert body_off["llm_model"] is None

    # strict_llm=True returns 502 when LLM is disabled/unconfigured
    r_strict = client.post(
        "/api/v1/parse",
        json={"content": "WAF와 EKS 사용", "format": "natural_language", "strict_llm": True},
    )
    assert r_strict.status_code == 502

    # When LLM is configured, /health reports model/base_url without leaking api_key
    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-never-leak-this")
    r_health_on = client.get("/health")
    assert r_health_on.status_code == 200
    body_on = r_health_on.json()
    assert body_on["llm_enabled"] is True
    assert body_on["llm_model"] == "gpt-4o-mini"
    assert "api_key" not in body_on
    assert "sk-never-leak-this" not in r_health_on.text
