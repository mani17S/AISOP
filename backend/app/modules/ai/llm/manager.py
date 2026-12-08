"""
AISOP LLM Provider Manager & Factory.

Instantiates and configures LLMProvider implementations based on application settings.
In accordance with ADR-001: Provides a single, clean factory interface for application
services to acquire the configured provider.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from app.core.config import Settings, get_settings
from app.modules.ai.llm.exceptions import LLMConfigurationError, LLMError
from app.modules.ai.llm.inert import InertLLMProvider
from app.modules.ai.llm.locality import assert_endpoint_allowed, assert_ollama_endpoint_allowed, require_external_data_ack
from app.modules.ai.llm.protocol import LLMProvider
from app.modules.ai.providers.ollama.provider import OllamaProvider


ProviderFactory = Callable[[Settings], LLMProvider]
_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
_FACTORIES: dict[str, ProviderFactory] = {}


def register_llm_provider(name: str, factory: ProviderFactory, *, replace: bool = False) -> None:
    """
    Add an LLM provider by name, without editing this module. ``factory(settings)`` must return an object that satisfies the
    ``LLMProvider`` protocol. A provider is used only when the operator selects it with ``LLM_PROVIDER=<name>``; registering one never
    activates it, there is no fallback between providers, and a provider that talks to another host must enforce the same local-first
    rule (``assert_endpoint_allowed``). Verify a new provider with ``backend/scripts/llm_provider_contract.py``.
    """
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise LLMConfigurationError("LLM provider name is invalid (lower case letters, digits, '_' or '-', 2 to 32 characters).")
    if name in _FACTORIES and not replace:
        raise LLMConfigurationError("An LLM provider with this name is already registered.")
    _FACTORIES[name] = factory


def registered_llm_providers() -> list[str]:
    return sorted(_FACTORIES)


def _ollama_factory(cfg: Settings) -> LLMProvider:
    assert_ollama_endpoint_allowed(cfg)  # non-local: opt-in flag, https and LLM_EXTERNAL_DATA_ACK (audit D-05/D-06)
    return OllamaProvider(
        base_url=cfg.OLLAMA_BASE_URL,
        model=cfg.OLLAMA_MODEL,
        timeout_seconds=cfg.OLLAMA_TIMEOUT_SECONDS,
        temperature=cfg.OLLAMA_TEMPERATURE,
        max_retries=cfg.OLLAMA_MAX_RETRIES,
        keep_alive=cfg.OLLAMA_KEEP_ALIVE,
        num_ctx=getattr(cfg, "OLLAMA_NUM_CTX", None),
    )


register_llm_provider("ollama", _ollama_factory)  # built in: local, free, the default


def require_external_opt_in(cfg: Settings) -> tuple[str, Any]:
    """The external (third-party) AI service needs an explicit opt-in plus credentials. Never inferred, never partially configured."""
    if not cfg.LLM_ALLOW_EXTERNAL_PROVIDER:
        raise LLMConfigurationError(
            "An external AI provider is configured but not allowed. Setting LLM_ALLOW_EXTERNAL_PROVIDER=true is an explicit decision "
            "to send prompts and evidence text to a third-party service."
        )
    if not cfg.CLOUDFLARE_ACCOUNT_ID or cfg.CLOUDFLARE_AI_API_TOKEN is None or not cfg.CLOUDFLARE_AI_API_TOKEN.get_secret_value():
        raise LLMConfigurationError("The external AI provider needs CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_AI_API_TOKEN.")
    require_external_data_ack(cfg.LLM_EXTERNAL_DATA_ACK, provider="cloudflare_workers_ai", host="api.cloudflare.com")
    return cfg.CLOUDFLARE_ACCOUNT_ID, cfg.CLOUDFLARE_AI_API_TOKEN


def _cloudflare_factory(cfg: Settings) -> LLMProvider:
    from app.modules.ai.providers.cloudflare.provider import CloudflareWorkersAIProvider

    account_id, token = require_external_opt_in(cfg)
    return CloudflareWorkersAIProvider(
        account_id=account_id,
        api_token=token,
        model=cfg.CLOUDFLARE_AI_MODEL,
        timeout_seconds=cfg.CLOUDFLARE_AI_TIMEOUT_SECONDS,
        daily_neuron_limit=cfg.CLOUDFLARE_AI_DAILY_NEURON_LIMIT,
    )


register_llm_provider("cloudflare_workers_ai", _cloudflare_factory)  # OPT-IN, external (ADR-016): synthetic demo data only


def _openai_compatible_factory(cfg: Settings) -> LLMProvider:
    """
    Loopback base URL = local (as for Ollama). Any other host is a third-party service: it needs LLM_ALLOW_EXTERNAL_PROVIDER=true (the
    Cloudflare opt-in) and https, because the Bearer key and the evidence text would otherwise cross the network in clear.
    """
    from urllib.parse import urlsplit

    from app.modules.ai.llm.locality import is_local_host
    from app.modules.ai.providers.openai_compatible.provider import OpenAICompatibleProvider

    base_url, model = (cfg.OPENAI_COMPATIBLE_BASE_URL or "").strip(), (cfg.OPENAI_COMPATIBLE_MODEL or "").strip()
    if not base_url or not model:
        raise LLMConfigurationError("The OpenAI-compatible provider needs OPENAI_COMPATIBLE_BASE_URL and OPENAI_COMPATIBLE_MODEL.")
    assert_endpoint_allowed(base_url, allow_non_local=True)  # syntax only: http(s), a host, no credentials in the URL
    parts = urlsplit(base_url)
    if not is_local_host(parts.hostname):
        if not cfg.LLM_ALLOW_EXTERNAL_PROVIDER:
            raise LLMConfigurationError(
                "An external AI provider is configured but not allowed. Setting LLM_ALLOW_EXTERNAL_PROVIDER=true is an explicit decision "
                "to send prompts and evidence text to a third-party service."
            )
        if parts.scheme.lower() != "https":
            raise LLMConfigurationError("An external OpenAI-compatible endpoint must use https.")
        require_external_data_ack(cfg.LLM_EXTERNAL_DATA_ACK, provider="openai_compatible", host=parts.hostname or "")
    return OpenAICompatibleProvider(
        base_url=base_url,
        model=model,
        api_key=cfg.OPENAI_COMPATIBLE_API_KEY,
        timeout_seconds=cfg.OPENAI_COMPATIBLE_TIMEOUT_SECONDS,
    )


register_llm_provider("openai_compatible", _openai_compatible_factory)  # OPT-IN; external unless the base URL is loopback


def get_llm_provider(settings: Settings | None = None) -> LLMProvider:
    """
    Factory to retrieve the configured LLM provider instance.

    Args:
        settings: Optional Settings instance. If None, resolved via get_settings().

    Returns:
        Configured LLMProvider instance.

    Local-first rules (Task 2): AI disabled returns an inert provider (no client, no network); the provider is chosen only by
    ``LLM_PROVIDER`` (never inferred from API keys); unknown names and non-local endpoints fail closed; there is no fallback to another provider.

    Raises:
        LLMError: If the configured provider name is unknown or unsupported (``LLMConfigurationError`` for an unsafe endpoint).
    """
    cfg = settings or get_settings()
    if not cfg.LLM_ENABLED:
        return InertLLMProvider.disabled()
    provider_name = (cfg.LLM_PROVIDER or "ollama").strip().lower()

    factory = _FACTORIES.get(provider_name)
    if factory is None:
        raise LLMError(f"Unsupported LLM provider. Supported providers: {registered_llm_providers()}")
    try:
        provider = factory(cfg)
    except LLMError:
        raise
    except Exception:  # noqa: BLE001 - a third-party factory must never leak its error text (it may hold a secret)
        raise LLMConfigurationError("LLM provider could not be built from the configuration.") from None
    if not isinstance(provider, LLMProvider):
        raise LLMConfigurationError("LLM provider does not satisfy the provider contract.")
    return provider


def get_llm_provider_or_inert(settings: Settings | None = None) -> LLMProvider:
    """
    Dependency-safe variant: a configuration error must not break deterministic endpoints that merely accept a provider.
    Returns an inert provider (typed ``LLMConfigurationError`` on use) instead of raising; never falls back to another provider.
    """
    try:
        return get_llm_provider(settings)
    except LLMError:
        return InertLLMProvider.misconfigured()
