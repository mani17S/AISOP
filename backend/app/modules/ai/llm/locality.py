"""
Local-first endpoint guard for the Ollama adapter (and the embedder that shares its endpoint).

The check is purely syntactic: it never resolves DNS and never opens a connection. Only ``localhost``, ``127.0.0.0/8`` and ``::1`` count as local.
Anything else needs the explicit operator opt-in ``LLM_ALLOW_NON_LOCAL_ENDPOINT=true``. URLs carrying credentials are always rejected so that
secrets can never reach logs, health output or error messages. Error messages never echo the configured URL.

Every non-local AI endpoint (remote Ollama, Cloudflare, a non-loopback OpenAI-compatible URL) additionally needs
``LLM_EXTERNAL_DATA_ACK=synthetic_only`` (security audit 2026-12-07, D-05/D-06): the "synthetic data only" rule is an explicit,
checked operator statement instead of policy text, and each such build logs a WARNING naming the provider and host (never a secret).
A remote Ollama endpoint must use https (D-06: prompts and evidence would otherwise cross the network in clear).
"""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit

from loguru import logger

from app.modules.ai.llm.exceptions import LLMConfigurationError

EXTERNAL_DATA_ACK = "synthetic_only"


def is_local_host(host: str | None) -> bool:
    if not host:
        return False
    host = host.strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def assert_endpoint_allowed(base_url: str, allow_non_local: bool) -> None:
    """Raise ``LLMConfigurationError`` (fixed, secret-free message) unless the endpoint is acceptable under the local-first policy."""
    try:
        parts = urlsplit((base_url or "").strip())
        host, scheme, has_credentials = parts.hostname, parts.scheme.lower(), bool(parts.username or parts.password)
        parts.port  # noqa: B018 - validates the port component
    except ValueError:
        raise LLMConfigurationError("LLM endpoint configuration is invalid.") from None
    if scheme not in ("http", "https") or not host:
        raise LLMConfigurationError("LLM endpoint configuration is invalid (an http(s) URL with a host is required).")
    if has_credentials:
        raise LLMConfigurationError("LLM endpoint configuration is invalid (credentials in the URL are not allowed).")
    if not allow_non_local and not is_local_host(host):
        raise LLMConfigurationError(
            "LLM endpoint is not local. Set LLM_ALLOW_NON_LOCAL_ENDPOINT=true to explicitly allow sending prompts to another host."
        )


def require_external_data_ack(ack: str | None, *, provider: str, host: str) -> None:
    """Refuse a non-local AI endpoint unless ``LLM_EXTERNAL_DATA_ACK=synthetic_only``; when accepted, log a WARNING (provider, host)."""
    if (ack or "").strip().lower() != EXTERNAL_DATA_ACK:
        raise LLMConfigurationError(
            "A non-local AI provider is configured without the data acknowledgement. Set "
            f"LLM_EXTERNAL_DATA_ACK={EXTERNAL_DATA_ACK} only if this deployment processes synthetic data only."
        )
    logger.warning(
        "Non-local AI provider in use: provider={} host={}. Prompts and evidence text leave this machine "
        "(LLM_EXTERNAL_DATA_ACK={}: synthetic data only).", provider, host, EXTERNAL_DATA_ACK,
    )


def assert_ollama_endpoint_allowed(cfg: Any, provider: str = "ollama") -> None:
    """The Ollama chat and embedding endpoint: loopback is always allowed; any other host needs the opt-in flag, https and the data ack."""
    base_url = cfg.OLLAMA_BASE_URL
    assert_endpoint_allowed(base_url, cfg.LLM_ALLOW_NON_LOCAL_ENDPOINT)
    parts = urlsplit((base_url or "").strip())
    if is_local_host(parts.hostname):
        return
    if parts.scheme.lower() != "https":
        raise LLMConfigurationError("A non-local Ollama endpoint must use https (prompts and evidence would cross the network in clear).")
    require_external_data_ack(getattr(cfg, "LLM_EXTERNAL_DATA_ACK", ""), provider=provider, host=parts.hostname or "")
