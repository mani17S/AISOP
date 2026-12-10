"""
AISOP AI/LLM Domain Exceptions.

Hierarchy of typed exceptions for errors encountered during LLM provider communication,
inference, model availability checks, and response parsing.
"""

from __future__ import annotations

from typing import Any


class LLMError(Exception):
    """Base exception for all AI/LLM domain errors."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def __str__(self) -> str:
        if self.details:
            return f"{self.message} | Details: {self.details}"
        return self.message


class LLMDisabledError(LLMError):
    """Raised by the inert provider when AI assistance is disabled by configuration. No network call precedes it."""


class LLMConfigurationError(LLMError):
    """Raised when the LLM configuration is invalid or unsafe (for example a non-local endpoint that was not explicitly allowed)."""


class LLMConnectionError(LLMError):
    """Raised when the LLM provider daemon is unreachable, connection is refused, or network fails."""


class LLMBusyError(LLMConnectionError):
    """Raised at once, without a network call, when too many model calls already wait for a slot (bounded queue, audit E-07)."""


class LLMTimeoutError(LLMError):
    """Raised when an inference or health request exceeds the configured timeout threshold."""


class LLMModelNotFoundError(LLMError):
    """Raised when the requested model tag is not available or has not been pulled in the provider."""


class LLMResponseError(LLMError):
    """Raised when the provider returns an unexpected HTTP error (e.g. 5xx, 4xx) or malformed payload."""

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        response_body: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message, details)
        self.status_code = status_code
        self.response_body = response_body

    def __str__(self) -> str:
        parts = [self.message]
        if self.status_code is not None:
            parts.append(f"Status: {self.status_code}")
        if self.response_body:
            parts.append(f"Body: {self.response_body[:200]}")
        return " | ".join(parts)


#: details["reason"] a provider sets when it aborts an answer larger than its cap.
RESPONSE_TOO_LARGE = "response_too_large"


#: Fixed fallback_reason for a model answer that could not be parsed. The parser's message can quote model output (an echoed
#: id, a pydantic input snippet), so it is never copied into the analyst-facing fallback (security audit 2026-12-07, AS-16).
RESPONSE_PARSING_FAILED_REASON = "Response parsing failure (llm_response_unparseable)"


def safe_fallback_reason(exc: BaseException) -> str:
    """
    Fixed, analyst-facing reason for a failed model call (it reaches fallback_reason, the summary and the API).

    The exception text can carry a provider response body, an endpoint URL or other provider-controlled text, so it is
    never copied; callers log a bounded str(exc) server-side only (security review 2026-12-07, P4).
    """
    if isinstance(exc, LLMTimeoutError):
        return "LLM inference timed out (llm_timeout)"
    if isinstance(exc, LLMBusyError):
        return "LLM busy: too many model calls are waiting (llm_busy)"
    if isinstance(exc, LLMConnectionError):
        return "LLM provider unavailable (llm_unavailable)"
    if isinstance(exc, LLMDisabledError):
        return "AI assistance is disabled by configuration (llm_disabled)"
    if isinstance(exc, LLMError) and exc.details.get("reason") == RESPONSE_TOO_LARGE:
        return "LLM response too large (llm_response_too_large)"
    if isinstance(exc, LLMError):
        return "LLM provider failure (llm_provider_error)"
    return "Internal inference execution failure (llm_internal_error)"
