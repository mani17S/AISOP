"""
AISOP OpenAI-compatible chat-completions provider: one implementation for any service that speaks ``POST {base}/chat/completions``
with a Bearer key (OpenAI, and services or local servers that copy that API, such as LM Studio, vLLM or the llama.cpp server).

Off by default. It is built only when the operator sets ``LLM_PROVIDER=openai_compatible`` with a base URL and a model. A loopback base URL
(localhost, 127.0.0.0/8, ::1) counts as local, as it does for Ollama; any other host is a third-party service and needs the same explicit
``LLM_ALLOW_EXTERNAL_PROVIDER=true`` as Cloudflare, plus https. With a remote URL the prompt, including evidence text, leaves this machine.

Output is requested with the JSON schema (or JSON mode), exactly as for the other providers, and every claim still goes through the gated
generator and the deterministic claim validator. Failures raise only the typed errors in ``llm/exceptions.py`` so callers fall back to the
deterministic result.

Secrets: the key is held in a SecretStr and appears only in the Authorization header. It is never put in a request body, a log line, an
error, a health response or a stored raw response; the base URL is not echoed either. The response body is read with a byte cap.
"""

from __future__ import annotations

import asyncio

import json
import time
from typing import Any

import httpx
from loguru import logger
from pydantic import SecretStr

from app.modules.ai.llm.exceptions import (
    LLMConfigurationError,
    LLMConnectionError,
    LLMModelNotFoundError,
    LLMResponseError,
    LLMTimeoutError,
)
from app.modules.ai.providers.ollama.provider import _inference_gate
from app.schemas.ai import LLMRequest, LLMResponse, MessageRole, ProviderHealthResponse, TokenUsage

PROVIDER_NAME = "openai_compatible"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # a chat answer is a few KiB; anything near this is not an answer


class OpenAICompatibleProvider:
    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str | SecretStr | None = None,
        timeout_seconds: int = 120,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._base_url = base_url.strip().rstrip("/")
        self._model = model
        self._key = api_key if isinstance(api_key, SecretStr) or api_key is None else SecretStr(api_key)
        self._timeout = timeout_seconds
        self._max_bytes = max_response_bytes
        self._client = client
        self._owns_client = client is None

    def __repr__(self) -> str:  # never show the key (or the URL)
        return f"OpenAICompatibleProvider(model={self._model!r})"

    @property
    def model_name(self) -> str:
        return self._model

    # ── transport ─────────────────────────────────────────────────────────────────────────────────────────────

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=httpx.Timeout(self._timeout, connect=10.0))
            self._owns_client = True
        return self._client

    async def aclose(self) -> None:
        if self._owns_client and self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._key is not None and self._key.get_secret_value():
            headers["Authorization"] = f"Bearer {self._key.get_secret_value()}"
        return headers

    @staticmethod
    def _raise_for_status(status: int) -> None:
        if status in (401, 403):
            raise LLMConfigurationError("The AI service rejected the configured credentials.", details={"status_code": status})
        if status == 429:
            raise LLMConnectionError("The AI service is rate limiting requests; try again shortly.", details={"status_code": status})
        if status in (404, 410):
            raise LLMModelNotFoundError("The configured AI model is not available.", details={"status_code": status})
        if status >= 500:
            raise LLMResponseError("The AI service returned a server error.", details={"status_code": status})
        raise LLMResponseError("The AI service refused the request.", details={"status_code": status})

    def _body(self, request: LLMRequest) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": request.model or self._model,
            "messages": [{"role": getattr(m.role, "value", str(m.role)), "content": m.content} for m in request.messages],
            "max_tokens": request.max_tokens or 1024,
            "temperature": request.temperature if request.temperature is not None else 0.0,
        }
        if request.response_schema:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "aisop_output", "schema": request.response_schema}}
        elif request.json_mode:
            body["response_format"] = {"type": "json_object"}
        return body

    async def _read_bounded(self, response: httpx.Response) -> bytes:
        declared = response.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > self._max_bytes:
            raise LLMResponseError("The AI service returned an answer larger than allowed.", details={"max_bytes": self._max_bytes})
        buf = bytearray()
        async for chunk in response.aiter_bytes():
            buf.extend(chunk)
            if len(buf) > self._max_bytes:
                raise LLMResponseError("The AI service returned an answer larger than allowed.", details={"max_bytes": self._max_bytes})
        return bytes(buf)

    # ── LLMProvider contract ──────────────────────────────────────────────────────────────────────────────────

    async def generate(self, request: LLMRequest) -> LLMResponse:
        target_model = request.model or self._model
        started = time.monotonic()
        async with _inference_gate():  # one shared cap on concurrent model calls, as for the other providers
            async def _call() -> bytes:
                async with self._get_client().stream(
                    "POST",
                    f"{self._base_url}/chat/completions",
                    headers=self._headers(),
                    json=self._body(request),
                    timeout=httpx.Timeout(self._timeout, connect=10.0),
                ) as response:
                    if response.status_code != 200:
                        self._raise_for_status(response.status_code)
                    return await self._read_bounded(response)

            try:
                # httpx timeouts are per read; a total deadline stops an endpoint that drips bytes from holding the shared
                # inference slot indefinitely (security review 2026-12-06).
                raw = await asyncio.wait_for(_call(), timeout=self._timeout + 10.0)
            except (httpx.TimeoutException, asyncio.TimeoutError):
                raise LLMTimeoutError("The AI service did not answer in time.") from None
            except httpx.HTTPError as exc:
                raise LLMConnectionError("The AI service could not be reached.", details={"error_type": type(exc).__name__}) from None
        try:
            data = json.loads(raw)
            choice = data["choices"][0]
            content = (choice.get("message") or {}).get("content")
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            raise LLMResponseError("The AI service returned an answer in an unexpected shape.") from None
        if not isinstance(content, str):
            raise LLMResponseError("The AI service returned no text.")
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        try:
            prompt_tokens = int(usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("completion_tokens") or 0)
            total_tokens = int(usage.get("total_tokens") or (prompt_tokens + completion_tokens))
        except (TypeError, ValueError, OverflowError):  # OverflowError: a hostile 1e999 token count
            prompt_tokens = completion_tokens = total_tokens = 0
        duration_ms = round((time.monotonic() - started) * 1000.0, 2)
        logger.info(
            "OpenAI-compatible inference completed",
            model=target_model, prompt_tokens=prompt_tokens, completion_tokens=completion_tokens, duration_ms=duration_ms,
        )
        return LLMResponse(
            content=content,
            role=MessageRole.ASSISTANT,
            model=target_model,
            usage=TokenUsage(
                prompt_tokens=prompt_tokens, completion_tokens=completion_tokens, total_tokens=total_tokens, duration_ms=duration_ms,
            ),
            finish_reason=str(choice.get("finish_reason") or "stop"),
            raw_response=None,  # never store the service's raw answer
        )

    async def health(self) -> ProviderHealthResponse:
        """Probe ``GET {base}/models`` (no inference, no cost): reachability and credentials. Reports instead of raising."""
        started = time.monotonic()
        try:
            async with self._get_client().stream(
                "GET", f"{self._base_url}/models", headers=self._headers(), timeout=httpx.Timeout(10.0, connect=5.0)
            ) as response:
                status = response.status_code
        except httpx.HTTPError:
            return ProviderHealthResponse(
                status="unavailable", model=self._model, provider=PROVIDER_NAME, latency_ms=0.0, error="The AI service could not be reached."
            )
        latency = round((time.monotonic() - started) * 1000.0, 2)
        if status == 200:
            return ProviderHealthResponse(status="healthy", model=self._model, provider=PROVIDER_NAME, latency_ms=latency)
        return ProviderHealthResponse(
            status="degraded", model=self._model, provider=PROVIDER_NAME, latency_ms=latency, error=f"The AI service answered {status}."
        )
