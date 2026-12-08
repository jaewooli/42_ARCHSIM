"""OpenAI-compatible multi-provider LLM client for structured JSON outputs."""

from __future__ import annotations

import json
import os
import re
from typing import Any, Optional, Protocol

import httpx
from pydantic import BaseModel, Field


class LLMError(RuntimeError):
    """Raised when an external LLM call or JSON response parsing fails."""


class LLMConfig(BaseModel):
    """Configuration for any OpenAI-compatible chat completions endpoint."""

    api_key: Optional[str] = None
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)

    @classmethod
    def from_env(cls) -> Optional["LLMConfig"]:
        """Resolve LLM configuration from environment variables, or return None if unconfigured/disabled."""
        if os.getenv("ARCHSIM_LLM_DISABLED", "").strip().lower() in ("1", "true", "yes"):
            return None

        custom_base = os.getenv("ARCHSIM_LLM_BASE_URL")
        custom_key = os.getenv("ARCHSIM_LLM_API_KEY")
        custom_model = os.getenv("ARCHSIM_LLM_MODEL")
        openai_key = os.getenv("OPENAI_API_KEY")
        gemini_key = os.getenv("GEMINI_API_KEY")

        timeout_raw = os.getenv("ARCHSIM_LLM_TIMEOUT")
        timeout = 30.0
        if timeout_raw:
            try:
                timeout = float(timeout_raw)
            except ValueError as exc:
                raise LLMError(f"Invalid ARCHSIM_LLM_TIMEOUT '{timeout_raw}': must be a number.") from exc

        if custom_base or custom_key:
            return cls(
                api_key=custom_key or openai_key or gemini_key,
                base_url=custom_base or "https://api.openai.com/v1",
                model=custom_model or "gpt-4o-mini",
                timeout_seconds=timeout,
            )
        if openai_key:
            return cls(
                api_key=openai_key,
                base_url="https://api.openai.com/v1",
                model=custom_model or "gpt-4o-mini",
                timeout_seconds=timeout,
            )
        if gemini_key:
            return cls(
                api_key=gemini_key,
                base_url="https://generativelanguage.googleapis.com/v1beta/openai",
                model=custom_model or "gemini-2.5-flash",
                timeout_seconds=timeout,
            )
        return None


class LLMClient(Protocol):
    """Protocol for structured JSON completion clients."""

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Execute a prompt and return a parsed JSON object."""
        ...


def _strip_markdown_fences(raw: str) -> str:
    """Remove optional ```json ... ``` wrappers around JSON text."""
    text = raw.strip()
    match = re.match(r"^```(?:json)?\s*\n?(.*?)\n?```$", text, re.DOTALL | re.IGNORECASE)
    if match:
        return match.group(1).strip()
    return text


class OpenAICompatibleLLMClient:
    """HTTP client for OpenAI, Gemini OpenAI-compat, Ollama, vLLM, and LiteLLM endpoints."""

    def __init__(self, config: LLMConfig, http_client: httpx.Client | None = None) -> None:
        self.config = config
        self._http_client = http_client

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Send a chat completion request expecting a JSON object response."""
        endpoint = f"{self.config.base_url.rstrip('/')}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        payload: dict[str, Any] = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        try:
            if self._http_client is not None:
                resp = self._http_client.post(endpoint, headers=headers, json=payload)
            else:
                with httpx.Client(timeout=self.config.timeout_seconds) as client:
                    resp = client.post(endpoint, headers=headers, json=payload)
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc

        if resp.status_code >= 400:
            raise LLMError(f"LLM HTTP {resp.status_code}: {resp.text[:300]}")

        try:
            body = resp.json()
            content = body["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"Unexpected LLM response envelope: {exc}") from exc

        if not isinstance(content, str) or not content.strip():
            raise LLMError("LLM returned empty message content.")

        cleaned = _strip_markdown_fences(content)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise LLMError(f"LLM returned invalid JSON: {exc}") from exc

        if not isinstance(parsed, dict):
            raise LLMError("LLM JSON output must be a JSON object.")
        return parsed
