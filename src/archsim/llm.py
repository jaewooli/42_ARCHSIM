"""OpenAI-compatible multi-provider LLM client for structured JSON outputs."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Optional, Protocol

import httpx
from pydantic import BaseModel, Field, SecretStr


class LLMError(RuntimeError):
    """Raised when an external LLM call or JSON response parsing fails."""


def _is_truthy(val: str | None) -> bool:
    return (val or "").strip().lower() in ("1", "true", "yes")


def _read_dotenv_file(dotenv_path: Path | None = None) -> dict[str, str]:
    """Read key=value pairs from a .env file without mutating os.environ."""
    target = dotenv_path or (Path.cwd() / ".env")
    if not target.is_file():
        return {}

    parsed: dict[str, str] = {}
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        parsed.setdefault(key, val)
    return parsed


class LLMConfig(BaseModel):
    """Configuration for any OpenAI-compatible chat completions endpoint."""

    api_key: Optional[SecretStr] = None
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=None, gt=0)
    max_retries: int = Field(default=2, ge=0, le=5)

    @classmethod
    def from_env(
        cls,
        load_dotenv: bool = True,
        dotenv_path: Path | None = None,
    ) -> Optional["LLMConfig"]:
        """Resolve LLM configuration from environment/.env, or return None if unconfigured/disabled."""
        if _is_truthy(os.getenv("ARCHSIM_LLM_DISABLED")):
            return None

        env = {**_read_dotenv_file(dotenv_path), **os.environ} if load_dotenv else dict(os.environ)
        if _is_truthy(env.get("ARCHSIM_LLM_DISABLED")):
            return None

        custom_base = env.get("ARCHSIM_LLM_BASE_URL")
        custom_key = env.get("ARCHSIM_LLM_API_KEY")
        custom_model = env.get("ARCHSIM_LLM_MODEL")
        openai_key = env.get("OPENAI_API_KEY")
        gemini_key = env.get("GEMINI_API_KEY")

        timeout_raw = env.get("ARCHSIM_LLM_TIMEOUT")
        timeout = 30.0
        if timeout_raw:
            try:
                timeout = float(timeout_raw)
            except ValueError as exc:
                raise LLMError(f"Invalid ARCHSIM_LLM_TIMEOUT '{timeout_raw}': must be a number.") from exc

        max_tokens_raw = env.get("ARCHSIM_LLM_MAX_TOKENS")
        max_tokens: Optional[int] = None
        if max_tokens_raw:
            try:
                max_tokens = int(max_tokens_raw)
                if max_tokens <= 0:
                    raise ValueError("must be > 0")
            except ValueError as exc:
                raise LLMError(f"Invalid ARCHSIM_LLM_MAX_TOKENS '{max_tokens_raw}': {exc}") from exc

        if custom_base or custom_key:
            resolved_key = custom_key or openai_key or gemini_key
            return cls(
                api_key=SecretStr(resolved_key) if resolved_key else None,
                base_url=custom_base or "https://api.openai.com/v1",
                model=custom_model or "gpt-4o-mini",
                timeout_seconds=timeout,
                max_tokens=max_tokens,
            )
        if openai_key:
            return cls(
                api_key=SecretStr(openai_key),
                base_url="https://api.openai.com/v1",
                model=custom_model or "gpt-4o-mini",
                timeout_seconds=timeout,
                max_tokens=max_tokens,
            )
        if gemini_key:
            return cls(
                api_key=SecretStr(gemini_key),
                base_url="https://generativelanguage.googleapis.com/v1beta/openai",
                model=custom_model or "gemini-2.5-flash",
                timeout_seconds=timeout,
                max_tokens=max_tokens,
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


_RETRYABLE_STATUS_CODES = {429, 502, 503, 504}


class OpenAICompatibleLLMClient:
    """HTTP client for OpenAI, Gemini OpenAI-compat, Ollama, vLLM, and LiteLLM endpoints."""

    def __init__(
        self,
        config: LLMConfig,
        http_client: httpx.Client | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self._http_client = http_client
        self._sleep_fn = sleep_fn

    def _post_with_retries(
        self,
        endpoint: str,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> httpx.Response:
        max_attempts = 1 + self.config.max_retries
        for attempt in range(max_attempts):
            try:
                if self._http_client is not None:
                    resp = self._http_client.post(endpoint, headers=headers, json=payload)
                else:
                    with httpx.Client(timeout=self.config.timeout_seconds) as client:
                        resp = client.post(endpoint, headers=headers, json=payload)
            except httpx.HTTPError as exc:
                if attempt + 1 < max_attempts:
                    self._sleep_fn(0.5 * (2**attempt))
                    continue
                raise LLMError(f"LLM request failed: {exc}") from exc

            if resp.status_code in _RETRYABLE_STATUS_CODES and attempt + 1 < max_attempts:
                self._sleep_fn(0.5 * (2**attempt))
                continue

            if resp.status_code >= 400:
                raise LLMError(f"LLM HTTP {resp.status_code}: {resp.text[:300]}")
            return resp

        raise LLMError("LLM request exhausted retries.")

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Send a chat completion request expecting a JSON object response."""
        endpoint = f"{self.config.base_url.rstrip('/')}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.config.api_key is not None:
            headers["Authorization"] = f"Bearer {self.config.api_key.get_secret_value()}"

        payload: dict[str, Any] = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self.config.max_tokens is not None:
            payload["max_tokens"] = self.config.max_tokens

        resp = self._post_with_retries(endpoint, headers, payload)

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
