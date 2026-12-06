"""
AlienVault OTX threat intelligence adapter (DirectConnect API v1, ``/indicators/{type}/{value}/general``).

Like the AbuseIPDB adapter, this performs I/O only when called. It is never constructed by application code and is
queried only when the operator has enabled external lookups (``TI_EXTERNAL_ENABLED``), listed ``alienvault_otx`` in
``TI_ENABLED_SOURCES`` and supplied ``ALIENVAULT_OTX_API_KEY``; the orchestrator applies the private-network shield
and the external-disclosure gate first. The provider's terms of use are UNVERIFIED: the owner must read them before
enabling the source.

Supported: IPv4, IPv6, domain, MD5, SHA-1, SHA-256. URLs are not an ``ObservableType`` and are reported unsupported.

Verdict policy (conservative: a pulse is a community-curated collection that mentions the indicator, not a
determination that it is malicious, and pulses are often broad or stale):
* pulse_info.count > 0  -> SUSPICIOUS (never MALICIOUS from pulse count alone)
* pulse_info.count == 0 -> UNKNOWN. The absence of pulses is never reported as BENIGN.
Operational failures never produce a verdict other than UNKNOWN. The result is threat-intelligence CONTEXT
(``trust_class = ti_context``), never observed evidence or corroboration.
"""

from __future__ import annotations

import html
import re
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
from app.modules.threatintel.validation import normalize_observable

_DEFAULT_BASE_URL = "https://otx.alienvault.com/api/v1"
_PROVIDER = "alienvault_otx"
MAX_RESPONSE_BYTES = 1_000_000  # a larger body is refused, not parsed
MAX_PULSE_NAMES = 5
MAX_TEXT_CHARS = 120
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

# OTX section names for each supported observable type.
_OTX_TYPE = {
    ObservableType.IPV4: "IPv4",
    ObservableType.IPV6: "IPv6",
    ObservableType.DOMAIN: "domain",
    ObservableType.MD5: "file",
    ObservableType.SHA1: "file",
    ObservableType.SHA256: "file",
}


def bounded_text(value: Any) -> str:
    """Untrusted provider text -> short, single-line, HTML-escaped string. Never executed or interpreted."""
    text = _CONTROL_RE.sub(" ", str(value))[:MAX_TEXT_CHARS]
    return html.escape(" ".join(text.split()), quote=True)


class AlienVaultOTXProvider:
    """Asynchronous OTX ``general`` client satisfying the ThreatIntelProvider protocol."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = _DEFAULT_BASE_URL,
        client: httpx.AsyncClient | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._api_key = api_key.strip()
        self._base_url = base_url.rstrip("/")
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=timeout_seconds)

    @property
    def provider_name(self) -> str:
        return _PROVIDER

    @property
    def supported_observable_types(self) -> frozenset[ObservableType]:
        return frozenset(_OTX_TYPE)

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
                ThreatIntelLookupStatus.UNSUPPORTED_OBSERVABLE, "AlienVault OTX supports IP addresses, domains and MD5/SHA-1/SHA-256 hashes only.",
            )
        otype, normalized = observable.type, observable.normalized_value

        if not self._api_key:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.MISSING_CREDENTIALS, "No AlienVault OTX API key is configured.")

        try:
            response = await self._client.get(
                f"{self._base_url}/indicators/{_OTX_TYPE[otype]}/{normalized}/general",
                headers={"X-OTX-API-KEY": self._api_key, "Accept": "application/json"},
                timeout=request.timeout_seconds,
            )
        except httpx.TimeoutException:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.TIMEOUT, "AlienVault OTX request timed out.")
        except httpx.HTTPError:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.PROVIDER_FAILURE, "AlienVault OTX request failed.")

        if response.status_code == 429:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.RATE_LIMITED, "AlienVault OTX rate limit reached.")
        if response.status_code in (401, 403):
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.MISSING_CREDENTIALS, "AlienVault OTX rejected the API key.")
        if response.status_code == 404:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.NOT_FOUND, "AlienVault OTX has no record of this indicator.")
        if response.status_code != 200:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.PROVIDER_FAILURE, f"AlienVault OTX returned HTTP {response.status_code}.")
        if len(response.content) > MAX_RESPONSE_BYTES:
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.PROVIDER_FAILURE, "AlienVault OTX response exceeded the size bound.")

        try:
            pulse_info: dict[str, Any] = response.json()["pulse_info"]
            count = int(pulse_info["count"])
            pulses = pulse_info.get("pulses") or []
            if count < 0 or not isinstance(pulses, list):
                raise ValueError
        except (ValueError, KeyError, TypeError, OverflowError):  # OverflowError: int(float('inf')) from hostile JSON
            return self._failure(request, otype, normalized, ThreatIntelLookupStatus.PROVIDER_FAILURE, "AlienVault OTX returned an unreadable response.")

        verdict = ThreatVerdict.SUSPICIOUS if count > 0 else ThreatVerdict.UNKNOWN
        # A small fixed set of fields. Pulse names are untrusted text: bounded in number and length, and escaped.
        names = [bounded_text(p.get("name", "")) for p in pulses[:MAX_PULSE_NAMES] if isinstance(p, dict) and p.get("name")]
        raw = {"pulse_count": count, "pulse_names": names, "otx_section": _OTX_TYPE[otype], "trust_class": TrustClass.TI_CONTEXT.value}
        return ThreatIntelResult(
            provider_name=_PROVIDER,
            observable_type=otype,
            raw_observable=request.observable,
            normalized_observable=normalized,
            status=ThreatIntelLookupStatus.SUCCESS,
            verdict=verdict,
            raw_data=raw,
            reputation_score=count,
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()
