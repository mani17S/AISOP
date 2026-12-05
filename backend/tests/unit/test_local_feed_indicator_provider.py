"""
LocalFeedIndicatorProvider: the offline local feeds behind the multi-source investigation's TI enrichment.

TI is reference context (TrustClass.TI_CONTEXT): it must never change the sufficiency assessment or the ATT&CK mapping,
never invent a provenance timestamp and never look up a private address.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.modules.correlation.workflow import analyze
from app.modules.evidence_domains import scenarios as S
from app.modules.evidence_domains.ti import LocalFeedIndicatorProvider
from app.modules.threatintel.feeds.manager import LocalFeedManager
from app.modules.threatintel.feeds.parsers import FeodoTrackerParser, TorExitNodeParser
from app.modules.threatintel.local_engine import LocalThreatIntelEngine
from app.modules.threatintel.models import ObservableType, ThreatVerdict

NOW = datetime.now(timezone.utc).replace(microsecond=0)
FRESH_AT = NOW - timedelta(hours=1)
STALE_AT = NOW - timedelta(days=3)


def _manager() -> LocalFeedManager:
    m = LocalFeedManager()
    m.update_feed(FeodoTrackerParser(), "# Firstseen_UTC,DstIP,DstPort,C2Status,LastOnline,Malware\n"
                  f"2026-10-01 12:00:00,{S.C2_IP},443,online,,Emotet\n", retrieved_at=FRESH_AT, max_age_seconds=86400)
    m.update_feed(TorExitNodeParser(), f"{S.ATTACKER_IP}\n", retrieved_at=STALE_AT, max_age_seconds=86400)
    return m


class _Spy:
    """Wraps a feed manager and records every (type, value) it is asked for."""

    def __init__(self, inner) -> None:
        self.inner, self.asked = inner, []

    def get_indicators(self, t, v):
        self.asked.append((getattr(t, "value", t), v))
        return self.inner.get_indicators(t, v)

    def is_stale(self, feed):
        return self.inner.is_stale(feed)


def _record(**kw):
    base = dict(source_feed="custom_local_feed", verdict=ThreatVerdict.MALICIOUS, threat_category=None, malware_family=None,
                first_seen=None, last_seen=None, feed_retrieved_at=FRESH_AT, feed_version=None, feed_checksum=None, source_reference=None)
    base.update(kw)
    return SimpleNamespace(**base)


class _Stub:
    def __init__(self, records=(), stale=False) -> None:
        self.records, self.stale, self.asked = list(records), stale, []

    def get_indicators(self, t, v):
        self.asked.append((t, v))
        return self.records

    def is_stale(self, feed):
        return self.stale


def test_feed_record_maps_to_match_with_honest_provenance():
    [m] = LocalFeedIndicatorProvider(_manager()).lookup("ip", S.C2_IP)
    assert m.source == "Feodo Tracker (abuse.ch)" and m.source_id == "feodo_tracker" and m.lineage == ("abuse.ch",)
    assert m.retrieved_at == FRESH_AT                                               # the feed's parse time, not "now"
    assert m.source_observed_at == datetime(2026, 10, 1, 12, tzinfo=timezone.utc)    # first_seen from the feed
    assert m.source_updated_at is None                                              # the feed gave no last_seen: not invented
    assert m.freshness == "fresh" and "malicious" in m.description and "botnet_c2" in m.description and "Emotet" in m.description
    assert m.dataset_version and m.dataset_version.startswith("sha256:")


def test_stale_feed_is_marked_and_missing_timestamps_stay_absent():
    [m] = LocalFeedIndicatorProvider(_manager()).lookup("ip", S.ATTACKER_IP)
    assert m.source_id == "tor_exit_nodes" and m.freshness == "stale" and "feed is stale" in m.description
    assert m.source_observed_at is None and m.source_updated_at is None and m.retrieved_at == STALE_AT
    assert "source_observed_at" not in m.provenance_view()


def test_hash_type_by_length_and_invalid_values_are_skipped():
    stub = _Stub()
    p = LocalFeedIndicatorProvider(stub)
    for value, kind in (("A" * 32, ObservableType.MD5), ("b" * 40, ObservableType.SHA1), ("c" * 64, ObservableType.SHA256)):
        p.lookup("file_hash", value)
        assert stub.asked[-1] == (kind, value.lower())
    stub.asked.clear()
    for t, v in (("file_hash", "a" * 31), ("file_hash", "z" * 64), ("ip", "not-an-ip"), ("url", "http://x.example/a"), ("user", "bob")):
        assert p.lookup(t, v) == []
    assert stub.asked == []  # nothing invalid or unsupported reaches the feeds


def test_unknown_feed_uses_its_id_and_description_is_bounded():
    rec = _record(malware_family="X" * 500, threat_category="cat\x00\x1b[31m")
    [m] = LocalFeedIndicatorProvider(_Stub([rec])).lookup("domain", "evil.example.com")
    assert m.source == "custom_local_feed" and m.source_id == "custom_local_feed" and m.lineage == ()
    assert len(m.description) <= 200 and "\x00" not in m.description and "\x1b" not in m.description
    assert m.source_observed_at is None and m.source_updated_at is None


def test_feed_failure_yields_no_match():
    class Boom(_Stub):
        def get_indicators(self, t, v):
            raise RuntimeError("feed down")

    assert LocalFeedIndicatorProvider(Boom()).lookup("ip", S.C2_IP) == []


def test_from_engine_only_when_feeds_are_loaded():
    assert LocalFeedIndicatorProvider.from_engine(None) is None
    assert LocalFeedIndicatorProvider.from_engine(LocalThreatIntelEngine(feed_manager=LocalFeedManager())) is None
    p = LocalFeedIndicatorProvider.from_engine(LocalThreatIntelEngine(feed_manager=_manager()))
    assert isinstance(p, LocalFeedIndicatorProvider) and p.is_local_only is True


def test_verdict_and_mitre_unchanged_with_provider_and_private_ips_never_looked_up():
    recs = S.scenario_b_network_endpoint()
    spy = _Spy(_manager())
    plain = analyze(recs)
    enriched = analyze(recs, indicators=LocalFeedIndicatorProvider(spy))
    assert len(plain.incidents) == len(enriched.incidents) and plain.incidents
    for a, b in zip(plain.incidents, enriched.incidents):
        assert a.assessment.assessment_sha256 == b.assessment.assessment_sha256
        assert a.assessment.verdict == b.assessment.verdict
        assert [m.technique_id for m in a.mitre] == [m.technique_id for m in b.mitre]
        assert a.enrichments == []
    hits = [en for inc in enriched.incidents for en in inc.enrichments]
    assert any(en.entity == ("ip", S.C2_IP) and en.trust_class == "ti_context" for en in hits)
    assert all(v != "10.0.4.21" for _, v in spy.asked) and ("ipv4", S.C2_IP) in spy.asked
