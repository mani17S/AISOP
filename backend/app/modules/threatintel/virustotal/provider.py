"""
VirusTotal threat intelligence adapter (API v3: ``/ip_addresses/{ip}``, ``/domains/{domain}``, ``/files/{hash}``).

Like the AbuseIPDB adapter, this performs I/O only when called. It is never constructed by application code and is
queried only when the operator has enabled external lookups (``TI_EXTERNAL_ENABLED``), listed ``virustotal`` in
``TI_ENABLED_SOURCES`` and supplied ``VIRUSTOTAL_API_KEY``; the orchestrator applies the private-network shield and
the external-disclosure gate first. The provider's terms of use are UNVERIFIED: the owner must read them before
enabling the source (the public API is documented for non-commercial use with a low request quota).

Rate limit: the public API allows 4 requests per minute. The adapter holds its own ``TokenBucketRateLimiter``
(capacity 4, refill 4/60 per second) and returns RATE_LIMITED without making a request when it is exhausted.

Verdict policy over ``last_analysis_stats`` (conservative, AbuseIPDB-style thresholds):
* malicious >= 5                      -> MALICIOUS (several independent engines agree)
* malicious 1..4 or suspicious >= 1   -> SUSPICIOUS (a single engine flag is a common false positive)
* otherwise                           -> UNKNOWN. ``harmless``/``undetected`` counts are never reported as BENIGN.
Operational failures never produce a verdict other than UNKNOWN. The result is threat-intelligence CONTEXT
(``trust_class = ti_context``), never observed evidence or corroboration.
"""

from __future__ import annotations

from typing import Any

import httpx

from app.modules.evidence_domains.model import TrustClass
from app.modules.threatintel.exceptions import InvalidObservableError
from app.modules.threatintel.models import (
    ObservableType,
    ThreatIntelLookupStatus,
    ThreatIntelRequest,
    ThreatIntelResult,
    ThreatVerdict,
)
from app.modules.threatintel.resilience import TokenBucketRateLimiter
from app.modules.threatintel.validation import normalize_observable

_DEFAULT_BASE_URL = "https://www.virustotal.com/api/v3"
_PROVIDER = "virustotal"
MAX_RESPONSE_BYTES = 2_000_000  # a larger body is refused, not parsed
MALICIOUS_THRESHOLD = 5
PUBLIC_API_REQUESTS_PER_MINUTE = 4
_STAT_KEYS = ("malicious", "suspicious", "harmless", "undetected")

_COLLECTION = {
    ObservableType.IPV4: "ip_addresses",
    ObservableType.IPV6: "ip_addresses",
    ObservableType.DOMAIN: "domains",
    ObservableType.MD5: "files",
    ObservableType.SHA1: "files",
    ObservableType.SHA256: "files",
}


def public_api_rate_limiter() -> TokenBucketRateLimiter:
    """The documented public-API quota: 4 requests per minute, no burst beyond that."""
    return TokenBucketRateLimiter(capacity=PUBLIC_API_REQUESTS_PER_MINUTE, refill_rate=PUBLIC_API_REQUESTS_PER_MINUTE / 60.0)


def verdict_from_stats(stats: dict[str, int]) -> ThreatVerdict:
    if stats["malicious"] >= MALICIOUS_THRESHOLD:
        return ThreatVerdict.MALICIOUS
    if stats["malicious"] >= 1 or stats["suspicious"] >= 1:
        return ThreatVerdict.SUSPICIOUS
    return ThreatVerdict.UNKNOWN


class VirusTotalProvider:
    """Asynchronous VirusTotal v3 client satisfying the ThreatIntelProvider protocol."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = _DEFAULT_BASE_URL,
        client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 5.0,
        rate_limiter: TokenBucketRateLimiter | None = None,
    ) -> None:
        self._api_key = api_key.strip()
        self._base_url = base_url.rstrip("/")
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=timeout_seconds)
        self._rate_limiter = rate_limiter or public_api_rate_limiter()

    @property
    def provider_name(self) -> str:
        return _PROVIDER

    @property
    def supported_observable_types(self) -> frozenset[ObservableType]:
        return frozenset(_COLLECTION)

    @staticmethod
    def _failure(request: ThreatIntelRequest, otype: ObservableType, normalized: str, status: ThreatIntelLookupStatus, message: str) -> ThreatIntelResult:
        return ThreatIntelResult(
            provider_name=_PROVIDER,
            observable_type=otype,
            raw_observable=request.observable,
            normalized_observable=normalized,
            status=status,
            verdict=ThreatVerdict.UNKNOWN,
            error_message=message,
        )

    async def lookup(self, request: ThreatIntelRequest) -> ThreatIntelResult:
        try:
            observable = normalize_observable(request.observable, request.observable_type)
        except InvalidObservableError:
            return self._failure(
                request, request.observable_type or ObservableType.DOMAIN, request.observable,
                ThreatIntelLookupStatus.UNSUPPORTED_OBSERVABLE, "VirusTotal supports IP addresses, domains and MD5/SHA-1/SHA-256 hashes only.",
            )
        otype, normalized = observable.type, observable.normalized_value

        if not self._api_key:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.MISSING_CREDENTIALS, "No VirusTotal API key is configured.")
        if not self._rate_limiter.acquire():
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.RATE_LIMITED, "VirusTotal public API quota (4/min) reached; no request was made.")

        try:
            response = await self._client.get(
                f"{self._base_url}/{_COLLECTION[otype]}/{normalized}",
                headers={"x-apikey": self._api_key, "Accept": "application/json"},
                timeout=request.timeout_seconds,
            )
        except httpx.TimeoutException:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.TIMEOUT, "VirusTotal request timed out.")
        except httpx.HTTPError:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.PROVIDER_FAILURE, "VirusTotal request failed.")

        if response.status_code == 429:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.RATE_LIMITED, "VirusTotal rate limit reached.")
        if response.status_code in (401, 403):
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.MISSING_CREDENTIALS, "VirusTotal rejected the API key.")
        if response.status_code == 404:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.NOT_FOUND, "VirusTotal has no record of this indicator.")
        if response.status_code != 200:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.PROVIDER_FAILURE, f"VirusTotal returned HTTP {response.status_code}.")
        if len(response.content) > MAX_RESPONSE_BYTES:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.PROVIDER_FAILURE, "VirusTotal response exceeded the size bound.")

        try:
            attributes: dict[str, Any] = response.json()["data"]["attributes"]
            raw_stats = attributes["last_analysis_stats"]
            stats = {k: int(raw_stats.get(k, 0)) for k in _STAT_KEYS}
            if any(v < 0 for v in stats.values()):
                raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError):  # OverflowError: int(float('inf'))
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.PROVIDER_FAILURE, "VirusTotal returned an unreadable response.")

        # Only integer counts are kept. Free-text fields (names, whois, comments, engine results) are never stored.
        raw: dict[str, Any] = {"last_analysis_stats": stats, "trust_class": TrustClass.TI_CONTEXT.value}
        if isinstance(attributes.get("reputation"), int) and not isinstance(attributes.get("reputation"), bool):
            raw["reputation"] = attributes["reputation"]
        return ThreatIntelResult(
            provider_name=_PROVIDER,
            observable_type=otype,
            raw_observable=request.observable,
            normalized_observable=normalized,
            status=ThreatIntelLookupStatus.SUCCESS,
            verdict=verdict_from_stats(stats),
            raw_data=raw,
            reputation_score=stats["malicious"],
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
