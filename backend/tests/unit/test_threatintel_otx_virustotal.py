"""AlienVault OTX and VirusTotal adapter tests. No network and no real key: every request goes through httpx.MockTransport
with recorded-shape payloads (synthetic values)."""

import asyncio
import json

import httpx
import pytest

from app.core.config import Settings
from app.modules.evidence_domains.model import TrustClass
from app.modules.threatintel.alienvault_otx.provider import MAX_PULSE_NAMES, MAX_TEXT_CHARS, AlienVaultOTXProvider
from app.modules.threatintel.models import ObservableType, ThreatIntelLookupStatus, ThreatIntelRequest, ThreatVerdict
from app.modules.threatintel.registry import SourceRegistry, SourceState
from app.modules.threatintel.resilience import TokenBucketRateLimiter
from app.modules.threatintel.virustotal.provider import VirusTotalProvider

IP = "203.0.113.9"
SHA256 = "a" * 64


def _run(coro):
    return asyncio.run(coro)


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _otx(handler, key="test-key"):
    return AlienVaultOTXProvider(key, client=_client(handler))


def _vt(handler, key="test-key", rate_limiter=None):
    return VirusTotalProvider(key, client=_client(handler), rate_limiter=rate_limiter or TokenBucketRateLimiter(100, 0))


def _otx_payload(count, pulses=None):
    return {"indicator": IP, "pulse_info": {"count": count, "pulses": pulses if pulses is not None else [{"name": f"Pulse {i}"} for i in range(count)]}}


def _vt_payload(malicious=0, suspicious=0, harmless=60, undetected=10):
    return {"data": {"id": IP, "type": "ip_address", "attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected, "timeout": 0},
        "reputation": -3, "as_owner": "Example AS"}}}


def _ok(payload):
    return lambda req: httpx.Response(200, json=payload)


def _raise(exc):
    def handler(req):
        raise exc
    return handler


# ── disabled without a key ────────────────────────────────────────────────────
@pytest.mark.parametrize("factory", [_otx, _vt])
def test_missing_key_makes_no_request(factory):
    called = []
    res = _run(factory(lambda r: called.append(r) or httpx.Response(200), key="").lookup(ThreatIntelRequest(observable=IP)))
    assert res.status == ThreatIntelLookupStatus.MISSING_CREDENTIALS and res.verdict == ThreatVerdict.UNKNOWN
    assert called == []


def test_registry_keeps_both_sources_off_without_opt_in_and_key():
    s = Settings(_env_file=None, TI_EXTERNAL_ENABLED=True, TI_ENABLED_SOURCES="alienvault_otx,virustotal")
    reg = SourceRegistry.from_settings(s)
    assert reg.state("alienvault_otx") is SourceState.NOT_CONFIGURED and reg.state("virustotal") is SourceState.NOT_CONFIGURED
    keyed = SourceRegistry.from_settings(Settings(_env_file=None, TI_EXTERNAL_ENABLED=True, TI_ENABLED_SOURCES="alienvault_otx,virustotal",
                                                  ALIENVAULT_OTX_API_KEY="synthetic", VIRUSTOTAL_API_KEY="synthetic"))
    assert keyed.state("alienvault_otx") is SourceState.ENABLED and keyed.state("virustotal") is SourceState.ENABLED
    assert SourceRegistry.from_settings(Settings(_env_file=None, VIRUSTOTAL_API_KEY="synthetic")).state("virustotal") is SourceState.DISABLED


# ── verdict mapping ───────────────────────────────────────────────────────────
@pytest.mark.parametrize("count,verdict", [(0, ThreatVerdict.UNKNOWN), (1, ThreatVerdict.SUSPICIOUS), (250, ThreatVerdict.SUSPICIOUS)])
def test_otx_pulse_count_is_never_malicious_or_benign(count, verdict):
    res = _run(_otx(_ok(_otx_payload(count, pulses=[]))).lookup(ThreatIntelRequest(observable=IP)))
    assert res.status == ThreatIntelLookupStatus.SUCCESS and res.verdict == verdict
    assert res.verdict not in (ThreatVerdict.MALICIOUS, ThreatVerdict.BENIGN)
    assert res.raw_data["pulse_count"] == count


@pytest.mark.parametrize("stats,verdict", [
    ({"malicious": 12}, ThreatVerdict.MALICIOUS),
    ({"malicious": 5}, ThreatVerdict.MALICIOUS),
    ({"malicious": 2}, ThreatVerdict.SUSPICIOUS),
    ({"suspicious": 1}, ThreatVerdict.SUSPICIOUS),
    ({"harmless": 80, "undetected": 5}, ThreatVerdict.UNKNOWN),
    ({"harmless": 0, "undetected": 0}, ThreatVerdict.UNKNOWN),
])
def test_vt_last_analysis_stats_map_to_verdict_and_harmless_is_never_benign(stats, verdict):
    res = _run(_vt(_ok(_vt_payload(**stats))).lookup(ThreatIntelRequest(observable=IP)))
    assert res.status == ThreatIntelLookupStatus.SUCCESS and res.verdict == verdict
    assert res.verdict != ThreatVerdict.BENIGN


@pytest.mark.parametrize("value,otx_path,vt_path", [
    (IP, "/indicators/IPv4/203.0.113.9/general", "/ip_addresses/203.0.113.9"),
    ("2001:db8::1", "/indicators/IPv6/2001:db8::1/general", "/ip_addresses/2001:db8::1"),
    ("Example.COM", "/indicators/domain/example.com/general", "/domains/example.com"),
    (SHA256.upper(), f"/indicators/file/{SHA256}/general", f"/files/{SHA256}"),
    ("d" * 32, f"/indicators/file/{'d' * 32}/general", f"/files/{'d' * 32}"),
])
def test_endpoints_and_key_headers(value, otx_path, vt_path):
    seen = {}

    def otx_handler(req):
        seen["otx"] = (req.url.path, req.headers.get("X-OTX-API-KEY"), str(req.url))
        return httpx.Response(200, json=_otx_payload(0))

    def vt_handler(req):
        seen["vt"] = (req.url.path, req.headers.get("x-apikey"), str(req.url))
        return httpx.Response(200, json=_vt_payload())

    _run(_otx(otx_handler, key="otx-secret").lookup(ThreatIntelRequest(observable=value)))
    _run(_vt(vt_handler, key="vt-secret").lookup(ThreatIntelRequest(observable=value)))
    assert seen["otx"][0] == "/api/v1" + otx_path and seen["otx"][1] == "otx-secret" and "otx-secret" not in seen["otx"][2]
    assert seen["vt"][0] == "/api/v3" + vt_path and seen["vt"][1] == "vt-secret" and "vt-secret" not in seen["vt"][2]


# ── failures are statuses, never exceptions ───────────────────────────────────
@pytest.mark.parametrize("factory", [_otx, _vt])
@pytest.mark.parametrize("handler,status", [
    (_raise(httpx.ReadTimeout("slow")), ThreatIntelLookupStatus.TIMEOUT),
    (_raise(httpx.ConnectError("refused")), ThreatIntelLookupStatus.PROVIDER_FAILURE),
    (lambda r: httpx.Response(429), ThreatIntelLookupStatus.RATE_LIMITED),
    (lambda r: httpx.Response(401), ThreatIntelLookupStatus.MISSING_CREDENTIALS),
    (lambda r: httpx.Response(404), ThreatIntelLookupStatus.NOT_FOUND),
    (lambda r: httpx.Response(500), ThreatIntelLookupStatus.PROVIDER_FAILURE),
    (lambda r: httpx.Response(200, content=b"<html>not json</html>"), ThreatIntelLookupStatus.PROVIDER_FAILURE),
    (lambda r: httpx.Response(200, json={"unexpected": 1}), ThreatIntelLookupStatus.PROVIDER_FAILURE),
])
def test_operational_failures_never_raise_and_never_yield_a_verdict(factory, handler, status):
    res = _run(factory(handler, key="never-logged-key").lookup(ThreatIntelRequest(observable=IP)))
    assert res.status == status and res.verdict == ThreatVerdict.UNKNOWN
    assert "never-logged-key" not in (res.error_message or "")


@pytest.mark.parametrize("factory,body", [
    (_otx, b'{"indicator": "203.0.113.9", "pulse_info": {"count": 1e999, "pulses": []}}'),
    (_vt, b'{"data": {"attributes": {"last_analysis_stats": {"malicious": 1e999, "suspicious": 0, "harmless": 0, "undetected": 0}}}}'),
])
def test_hostile_infinite_numbers_are_a_provider_failure_not_an_exception(factory, body):
    # json parses 1e999 as inf and int(inf) raises OverflowError (security review 2026-12-06).
    res = _run(factory(lambda r: httpx.Response(200, content=body)).lookup(ThreatIntelRequest(observable=IP)))
    assert res.status == ThreatIntelLookupStatus.PROVIDER_FAILURE and res.verdict == ThreatVerdict.UNKNOWN


def test_vt_public_quota_is_enforced_without_a_request():
    now = [0.0]
    limiter = TokenBucketRateLimiter(4, 4 / 60, time_func=lambda: now[0])
    calls = []
    provider = _vt(lambda r: calls.append(r) or httpx.Response(200, json=_vt_payload()), rate_limiter=limiter)
    results = [_run(provider.lookup(ThreatIntelRequest(observable=IP))) for _ in range(5)]
    assert [r.status for r in results[:4]] == [ThreatIntelLookupStatus.SUCCESS] * 4
    assert results[4].status == ThreatIntelLookupStatus.RATE_LIMITED and results[4].verdict == ThreatVerdict.UNKNOWN
    assert len(calls) == 4
    now[0] = 15.0  # one token refilled after 15 s
    assert _run(provider.lookup(ThreatIntelRequest(observable=IP))).status == ThreatIntelLookupStatus.SUCCESS


def test_vt_default_rate_limiter_is_the_public_quota():
    provider = VirusTotalProvider("k", client=_client(_ok(_vt_payload())))
    assert provider._rate_limiter.capacity == 4 and provider._rate_limiter.refill_rate == pytest.approx(4 / 60)


# ── untrusted text is bounded and escaped; oversized bodies are refused ───────
def test_otx_hostile_pulse_text_is_bounded_and_escaped():
    hostile = "<script>alert(1)</script>\x00\x1b[31m" + "A" * 10_000
    pulses = [{"name": hostile, "description": "B" * 20_000}] * 12  # ~360 KB: under the body bound, so it is parsed
    res = _run(_otx(_ok(_otx_payload(12, pulses))).lookup(ThreatIntelRequest(observable=IP)))
    assert res.status == ThreatIntelLookupStatus.SUCCESS
    names = res.raw_data["pulse_names"]
    assert len(names) == MAX_PULSE_NAMES
    for n in names:
        assert "<script>" not in n and "&lt;script&gt;" in n and "\x00" not in n and "\x1b" not in n
        assert len(n) <= MAX_TEXT_CHARS * 6  # escaping can expand each character; the source text was cut first
    assert "B" * 100 not in json.dumps(res.raw_data)


def test_vt_free_text_is_never_stored():
    payload = _vt_payload(malicious=1)
    payload["data"]["attributes"].update({"whois": "<img src=x onerror=alert(1)>" * 1000, "as_owner": "<b>x</b>"})
    res = _run(_vt(_ok(payload)).lookup(ThreatIntelRequest(observable=IP)))
    dumped = json.dumps(res.raw_data)
    assert "onerror" not in dumped and "<b>" not in dumped and "whois" not in dumped
    assert set(res.raw_data) <= {"last_analysis_stats", "reputation", "trust_class"}


@pytest.mark.parametrize("factory,limit_attr", [(_otx, "alienvault_otx"), (_vt, "virustotal")])
def test_oversized_response_is_refused(factory, limit_attr):
    huge = b'{"pulse_info": {"count": 1, "pulses": []}, "data": {"attributes": {"last_analysis_stats": {}}}, "pad": "' + b"x" * 3_000_000 + b'"}'
    res = _run(factory(lambda r: httpx.Response(200, content=huge)).lookup(ThreatIntelRequest(observable=IP)))
    assert res.status == ThreatIntelLookupStatus.PROVIDER_FAILURE and res.verdict == ThreatVerdict.UNKNOWN


# ── unsupported observables are skipped ───────────────────────────────────────
@pytest.mark.parametrize("factory", [_otx, _vt])
@pytest.mark.parametrize("value", ["https://example.com/path?q=1", "not a valid observable", "abc123"])
def test_unsupported_observable_is_skipped_without_a_request(factory, value):
    called = []
    res = _run(factory(lambda r: called.append(r) or httpx.Response(200)).lookup(ThreatIntelRequest(observable=value)))
    assert res.status == ThreatIntelLookupStatus.UNSUPPORTED_OBSERVABLE and res.verdict == ThreatVerdict.UNKNOWN
    assert called == []
    assert value not in (res.error_message or "")


def test_supported_types_match_the_registry_and_exclude_urls():
    reg = SourceRegistry()
    for provider in (AlienVaultOTXProvider("k", client=_client(_ok({}))), VirusTotalProvider("k", client=_client(_ok({})))):
        assert provider.supported_observable_types == reg.get(provider.provider_name).observable_types
    assert "url" not in {t.value for t in ObservableType}


# ── results are threat-intelligence context, never observed evidence ──────────
@pytest.mark.parametrize("factory,payload", [(_otx, _otx_payload(3)), (_vt, _vt_payload(malicious=9))])
def test_results_are_labelled_ti_context_not_evidence(factory, payload):
    res = _run(factory(_ok(payload)).lookup(ThreatIntelRequest(observable=IP)))
    assert res.raw_data["trust_class"] == TrustClass.TI_CONTEXT.value
    assert res.provider_name in ("alienvault_otx", "virustotal")
    # A ThreatIntelResult is not an Observation: it has no corroboration flag and cannot enter the sufficiency gate.
    assert not hasattr(res, "counts_for_corroboration")
