"""Unit tests for OpenAI-compatible LLM client and LLM-first natural language parser."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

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


def test_llm_config_from_env_variants(monkeypatch: pytest.MonkeyPatch):
    _clear_llm_env(monkeypatch)
    assert LLMConfig.from_env() is None

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    cfg_openai = LLMConfig.from_env()
    assert cfg_openai is not None
    assert cfg_openai.base_url == "https://api.openai.com/v1"
    assert cfg_openai.model == "gpt-4o-mini"
    assert cfg_openai.api_key == "sk-test"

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
    cfg_local = LLMConfig.from_env()
    assert cfg_local is not None
    assert cfg_local.base_url == "http://localhost:11434/v1"
    assert cfg_local.model == "llama3.1"
    assert cfg_local.api_key is None

    # Explicit disable overrides keys
    monkeypatch.setenv("ARCHSIM_LLM_DISABLED", "1")
    assert LLMConfig.from_env() is None


def test_openai_compatible_client_mock_transport():
    def handler_ok(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers.get("Authorization") == "Bearer test-key"
        body = json.loads(request.content.decode("utf-8"))
        assert body["response_format"] == {"type": "json_object"}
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
        LLMConfig(api_key="test-key", base_url="https://llm.local/v1", model="test-model"),
        http_client=httpx.Client(transport=httpx.MockTransport(handler_ok)),
    )
    out = client_ok.complete_json("sys", "usr")
    assert out["name"] == "Demo"
    assert out["components"][0]["id"] == "alb"

    client_500 = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key"),
        http_client=httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(500, text="boom"))),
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
    )
    with pytest.raises(LLMError, match="invalid JSON"):
        client_bad_json.complete_json("sys", "usr")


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


def test_parse_nl_fallback_and_strict_error_and_offline_mode(monkeypatch: pytest.MonkeyPatch):
    _clear_llm_env(monkeypatch)

    # Offline / unconfigured env uses rule-based parser cleanly
    spec_offline = parse_natural_language("WAF와 EKS 사용")
    assert spec_offline.source_format == "natural_language"
    assert {c.type for c in spec_offline.components} == {AssetType.WAF, AssetType.KUBERNETES}

    # LLM error with allow_fallback=True falls back to rule-based parser with warning
    failing_stub = _StubLLMClient(error=LLMError("upstream timeout"))
    spec_fallback = parse_natural_language("WAF와 EKS 사용", llm_client=failing_stub, allow_fallback=True)
    assert spec_fallback.source_format == "natural_language"
    assert {c.type for c in spec_fallback.components} == {AssetType.WAF, AssetType.KUBERNETES}
    assert any("fell back to rule-based NL parser" in w for w in spec_fallback.warnings)

    # LLM error with allow_fallback=False raises LLMError
    with pytest.raises(LLMError, match="upstream timeout"):
        parse_natural_language("WAF와 EKS 사용", llm_client=failing_stub, allow_fallback=False)
