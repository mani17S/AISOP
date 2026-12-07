"""Regression tests for the 2026-12-07 ingestion / threat-intelligence security review.

Each test pins one confirmed issue: a hostile record aborting a whole batch, a quadratic endpoint rule, a feed file read without
bounds or through a link, an attacker-chosen address taken from an sshd user name, and unbounded AbuseIPDB response handling.
No network, no database: HTTP goes through httpx.MockTransport.
"""

from __future__ import annotations

import asyncio
import json
import time

import httpx
import pytest

import app.modules.correlation  # noqa: F401  (import order: correlation first avoids a pre-existing circular import)
from app.modules.correlation.mitre_endpoint import ENDPOINT_RULES
from app.modules.correlation.models import CorrelationEvent
from app.modules.correlation.normalize import normalize_records
from app.modules.evidence_domains.adapters import EvidenceFormatError, import_file, parse_time
from app.modules.evidence_domains.model import TimeStatus
from app.modules.evidence_domains.suricata_eve import eve_file_to_envelopes
from app.modules.threatintel.abuseipdb.provider import AbuseIPDBProvider
from app.modules.threatintel.feeds import manager as feed_manager_module
from app.modules.threatintel.feeds.manager import LocalFeedManager
from app.modules.threatintel.models import ThreatIntelLookupStatus, ThreatIntelRequest

_ENVELOPE = {
    "schema": "aisop.evidence/1", "evidence_type": "identity.signin",
    "source": {"system": "entra", "category": "identity", "collection_method": "api_export"},
    "event_time": "2024-01-01T00:00:00Z", "data": {"user": "a@b.example", "result": "success"},
}


# -- one hostile record rejects only that record ------------------------------------------------------------------------------
@pytest.mark.parametrize("value", ["0001-01-01T00:00:00+05:00", "9999-12-31T23:59:59-05:00"])
def test_zoned_time_at_calendar_edge_is_invalid_not_a_crash(value):
    assert parse_time(value) == (None, TimeStatus.INVALID)


@pytest.mark.parametrize("field", ["event_time", "collected_at"])
def test_calendar_edge_time_does_not_abort_the_batch(field):
    bad = json.loads(json.dumps(_ENVELOPE))
    bad[field] = "0001-01-01T00:00:00+05:00"
    result = normalize_records([bad, _ENVELOPE])  # raised OverflowError for the whole batch before the fix
    assert len(result.observations) + len(result.rejected) == 2
    assert any(o.record_index == 1 for o in result.observations)


def test_eve_file_rejects_bad_lines_one_by_one(tmp_path):
    good = json.dumps({"event_type": "flow", "src_ip": "192.0.2.1", "dest_ip": "198.51.100.2", "timestamp": "2024-01-01T00:00:00Z"}).encode()
    bad_lines = [
        b"[" * 100_000,  # RecursionError in json.loads
        b'{"event_type":"flow","src_ip":"192.0.2.1","dest_ip":"198.51.100.2","flow_id":' + b"9" * 5000 + b"}",  # int digit limit
        b"\xff\xfe not utf-8",
    ]
    for i, bad in enumerate(bad_lines):
        p = tmp_path / f"eve{i}.json"
        p.write_bytes(good + b"\n" + bad + b"\n" + good + b"\n")
        envelopes, counts = eve_file_to_envelopes(p, sensor="s1")
        assert counts == {"read": 3, "converted": 2, "skipped_unsupported": 0, "rejected": 1}
        assert len(envelopes) == 2


_IMPORT_CASES = {"not_utf8": b"\xff\xfe[]", "too_deep": b"[" * 100_000, "int_digit_limit": b"[" + b"9" * 5000 + b"]"}


@pytest.mark.parametrize("case", sorted(_IMPORT_CASES))
def test_import_file_raises_only_the_fixed_code(tmp_path, case):
    p = tmp_path / "evidence.json"
    p.write_bytes(_IMPORT_CASES[case])
    with pytest.raises(EvidenceFormatError) as exc:
        import_file(p)
    assert exc.value.code == "FILE_NOT_JSON"


@pytest.mark.parametrize("system", ["ｅｎｔｒａ", "entra‮", "entra\x00"])
def test_lookalike_source_system_is_rejected_not_a_second_source(system):
    rec = json.loads(json.dumps(_ENVELOPE))
    rec["source"]["system"] = system
    result = normalize_records([rec, _ENVELOPE])
    assert [r.reason for r in result.rejected] == ["FIELD_INVALID:source.system"]
    assert {o.source_system for o in result.observations} == {"entra"}


# -- ReDoS: the endpoint rules on a 10,000-character hostile command line -------------------------------------------------------
@pytest.mark.parametrize("unit", ["user ", "user=", "user /domain ", "group ", "query ", "comsvcs.dll ", "comsvcs "])
def test_net_reg_rundll_rules_stay_linear(unit):
    cmd = "x " + unit * (10_000 // len(unit))
    names = ("net.exe", "net1.exe", "reg.exe", "rundll32.exe")
    events = [CorrelationEvent.model_construct(process_name=n, command_line=cmd, source_type="sysmon", source_event_id="1",
                                               source_fields=(), user=None, event_key=i) for i, n in enumerate(names)]
    worst = 0.0
    for rule in ENDPOINT_RULES:
        start = time.perf_counter()
        try:
            rule.match(events)
        except Exception:
            pass  # matchers needing fields model_construct does not set are not the subject here
        worst = max(worst, time.perf_counter() - start)
    assert worst < 0.05, f"slowest rule took {worst:.3f} s"  # these rules took 0.15-0.8 s before the fix


@pytest.mark.parametrize("rule_id,exe,cmd,expected", [
    ("EP-T1087.002-DOMAIN-ACCOUNTS", "net.exe", "net user /domain", True),
    ("EP-T1087.002-DOMAIN-ACCOUNTS", "net.exe", "net user bob p /add /domain", False),
    ("EP-T1087.002-DOMAIN-ACCOUNTS", "net.exe", "net user /add x user /domain", True),
    ("EP-T1087.002-DOMAIN-ACCOUNTS", "net.exe", "net user /domain /add", False),
    ("EP-T1136.001-LOCAL-ACCOUNT-ADDED", "net.exe", "net user bob P@ss /add", True),
    ("EP-T1136.001-LOCAL-ACCOUNT-ADDED", "net.exe", "net /add user bob", False),
    ("EP-T1069.002-DOMAIN-GROUPS", "net.exe", "net group \"domain admins\" /domain", True),
    ("EP-T1518-SOFTWARE-REG-QUERY", "reg.exe", "reg query hklm\\software\\microsoft\\windows\\currentversion\\uninstall", True),
    ("EP-T1518-SOFTWARE-REG-QUERY", "reg.exe", "reg add hklm\\software\\x\\uninstall", False),
    ("EP-T1003.001-DUMP-COMMAND", "rundll32.exe", "rundll32.exe C:\\windows\\system32\\comsvcs.dll, MiniDump 624 C:\\t\\l.dmp full", True),
    ("EP-T1003.001-DUMP-COMMAND", "rundll32.exe", "rundll32.exe comsvcsminidump", False),
])
def test_rewritten_rules_keep_their_meaning(rule_id, exe, cmd, expected):
    rule = next(r for r in ENDPOINT_RULES if r.rule_id == rule_id)
    ev = CorrelationEvent.model_construct(process_name=exe, command_line=cmd, source_type="sysmon", source_event_id="1",
                                          source_fields=(), user=None, event_key=1)
    assert bool(rule.match([ev])) is expected


# -- correlation: no relationship from attacker-chosen text --------------------------------------------------------------------
def test_sshd_user_name_cannot_inject_the_source_address():
    rec = {"timestamp": "2024-01-01T00:00:00Z", "program": "sshd", "host": "web1",
           "message": "Failed password for invalid user admin from 10.20.30.40 port 22 from 203.0.113.9 port 51234 ssh2"}
    (event,) = normalize_records([rec]).events
    assert event.src_ip is None
    assert not any(t == "ip" for t, _ in event.entities)


def test_sshd_single_address_is_still_extracted():
    rec = {"timestamp": "2024-01-01T00:00:00Z", "program": "sshd", "host": "web1",
           "message": "Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2"}
    (event,) = normalize_records([rec]).events
    assert event.src_ip == "203.0.113.9"


# -- local feed directory: bounded, no links ------------------------------------------------------------------------------------
_UH = '"1","2024-01-01 00:00:00","http://91.240.118.172/a.exe","online","2024-01-01 00:00:00","malware_download","exe","https://urlhaus.abuse.ch/url/1/","r"\n'


def test_oversized_feed_file_is_skipped_and_last_known_good_kept(tmp_path, monkeypatch):
    m = LocalFeedManager()
    (tmp_path / "urlhaus_recent.csv").write_text(_UH, encoding="utf-8")
    assert len(m.load_feeds_from_directory(tmp_path)["urlhaus"].records) == 1
    monkeypatch.setattr(feed_manager_module, "MAX_FEED_FILE_BYTES", 64)
    (tmp_path / "urlhaus_recent.csv").write_text(_UH * 10, encoding="utf-8")
    assert "urlhaus" not in m.load_feeds_from_directory(tmp_path)
    assert m.get_feed_metadata("urlhaus").record_count == 1


def test_feed_file_link_is_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "urlhaus_recent.csv").write_text(_UH, encoding="utf-8")
    feeds = tmp_path / "feeds"
    feeds.mkdir()
    try:
        (feeds / "urlhaus_recent.csv").symlink_to(outside / "urlhaus_recent.csv")
    except OSError as exc:
        pytest.skip(f"symlinks not permitted here: {exc}")
    assert LocalFeedManager().load_feeds_from_directory(feeds) == {}


def test_feed_checksum_is_over_the_file_bytes(tmp_path):
    import hashlib

    raw = _UH.replace("\n", "\r\n").encode()
    (tmp_path / "urlhaus_recent.csv").write_bytes(raw)
    result = LocalFeedManager().load_feeds_from_directory(tmp_path)["urlhaus"]
    assert result.metadata.checksum == hashlib.sha256(raw).hexdigest()


# -- AbuseIPDB: untrusted response handling -------------------------------------------------------------------------------------
def _abuse(handler):
    return AbuseIPDBProvider("test-key", client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def test_abuseipdb_zone_id_is_rejected_without_a_request():
    calls = []
    res = asyncio.run(_abuse(lambda r: calls.append(r) or httpx.Response(200, json={})).lookup(ThreatIntelRequest(observable="fe80::1%eth0")))
    assert res.status == ThreatIntelLookupStatus.UNSUPPORTED_OBSERVABLE
    assert calls == []


def test_abuseipdb_oversized_response_is_refused():
    body = json.dumps({"data": {"abuseConfidenceScore": 90, "isp": "x" * 2_000_000}})
    res = asyncio.run(_abuse(lambda r: httpx.Response(200, content=body.encode())).lookup(ThreatIntelRequest(observable="203.0.113.9")))
    assert res.status == ThreatIntelLookupStatus.PROVIDER_FAILURE


def test_abuseipdb_infinite_score_is_unreadable_not_a_crash():
    res = asyncio.run(_abuse(lambda r: httpx.Response(200, content=b'{"data":{"abuseConfidenceScore":1e999}}')).lookup(
        ThreatIntelRequest(observable="203.0.113.9")))
    assert res.status == ThreatIntelLookupStatus.PROVIDER_FAILURE


def test_abuseipdb_free_text_fields_are_bounded_scalars():
    data = {"abuseConfidenceScore": 10, "isp": {"nested": ["x"]}, "usageType": "a" * 500, "countryCode": "NL\u202e", "totalReports": 3}
    res = asyncio.run(_abuse(lambda r: httpx.Response(200, json={"data": data})).lookup(ThreatIntelRequest(observable="203.0.113.9")))
    assert res.status == ThreatIntelLookupStatus.SUCCESS
    assert res.raw_data["isp"] is None and res.raw_data["usageType"] is None and res.raw_data["countryCode"] is None
    assert res.raw_data["totalReports"] == 3
