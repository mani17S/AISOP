"""
Typed fields and indicators of Sysmon / Windows Security records (2026-12-07, gaps A and B).

A: flat records that name their provider explicitly (no ``Channel``/``SourceName``) keep their typed fields; a record whose source is
not stated is not guessed. New whitelist fields are bounded strings.
B: indicators already present in typed fields (Sysmon 3 DestinationIp/DestinationHostname, Sysmon 22 QueryName, Hashes/Hash, Windows
IpAddress) reach the multi-source threat-intelligence lookup, validated, and never become entities or correlation links.
Invented hosts and documentation addresses only.
"""

from __future__ import annotations

from app.modules.correlation.correlator import correlate
from app.modules.correlation.normalize import (
    _SOURCE_FIELD_LIMIT,
    MAX_EVENT_INDICATORS,
    _event_data,
    _indicators,
    normalize_records,
)
from app.modules.correlation.workflow import analyze
from app.modules.evidence_domains.ti import IndicatorMatch, StaticIndicatorSet, enrich

MD5 = "0123456789abcdef0123456789abcdef"
SHA1 = "0123456789abcdef0123456789abcdef01234567"
SHA256 = "a" * 64
PUBLIC_IP = "8.8.8.8"  # a global address (ipaddress.is_global); the documentation ranges are reserved and never looked up


def _sysmon(event_id: str, i: int = 1, **fields):
    return {"SourceName": "Microsoft-Windows-Sysmon", "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": f"ws{i}", "EventID": str(event_id),
            "UtcTime": f"2026-01-02 03:04:{i % 60:02d}.000", **fields}


def _winsec(event_id: str, i: int = 1, **fields):
    return {"Channel": "Security", "EventID": str(event_id), "Hostname": "dc1", "TimeCreated": f"2026-01-02T03:04:{i % 60:02d}Z", **fields}


def _one(record):
    norm = normalize_records([record])
    assert not norm.rejected, norm.rejected
    return norm.events[0]


def _sf(e, key):
    return dict(e.source_fields).get(key)


# ── A: flat records and the whitelist ────────────────────────────────────────────────────────────────────────────────────────


def test_flat_record_with_explicit_sysmon_provider_keeps_typed_fields():
    rec = {"provider": "microsoft-windows-sysmon", "EventID": 10, "UtcTime": "2026-01-02 03:04:05.000", "Computer": "ws1",
           "SourceImage": "C:\\t\\a.exe", "TargetImage": "C:\\Windows\\System32\\lsass.exe", "GrantedAccess": "0x1010",
           "ProcessGuid": "{00000000-0000-0000-0000-000000000001}"}
    e = _one(rec)
    assert e.source_type == "sysmon"
    assert _sf(e, "TargetImage") == "C:\\Windows\\System32\\lsass.exe" and _sf(e, "GrantedAccess") == "0x1010"
    assert e.process_guid == "00000000-0000-0000-0000-000000000001"
    assert e.time_assumed_utc is False  # Sysmon UtcTime is UTC by definition of the format


def test_source_is_never_guessed_from_the_event_id_alone():
    assert _event_data({"EventID": 10, "TargetImage": "x"}) == {}
    assert _event_data({"EventID": 10, "provider": "not-sysmon", "TargetImage": "x"}) == {}
    assert _event_data({"EventID": 10, "provider": "evil microsoft-windows-sysmon", "TargetImage": "x"}) == {}
    assert _event_data({"EventID": 10, "provider": " Microsoft-Windows-Sysmon ", "TargetImage": "x"})["TargetImage"] == "x"


def test_new_whitelist_fields_are_copied_bounded_and_inert():
    hostile = "<script>alert(1)</script>{{7*7}}$(rm -rf /)" + "A" * 5000
    e = _one(_winsec("4624", LogonType="3", LogonProcessName="NtLmSsp ", TicketEncryptionType="0x17", ShareName="\\\\*\\IPC$",
                     RelativeTargetName=hostile, TargetUserName="u"))
    assert _sf(e, "LogonProcessName") == "NtLmSsp "
    assert _sf(e, "TicketEncryptionType") == "0x17"
    assert _sf(e, "ShareName") == "\\\\*\\IPC$"
    value = _sf(e, "RelativeTargetName")
    assert isinstance(value, str) and len(value) == _SOURCE_FIELD_LIMIT and value == hostile[:_SOURCE_FIELD_LIMIT]
    s = _one(_sysmon("1", Image="C:\\t\\self.exe", CommandLine="x"))
    assert _sf(s, "Image") == "C:\\t\\self.exe"


def test_non_string_whitelist_values_are_ignored():
    e = _one(_winsec("4624", LogonProcessName={"nested": "x"}, ShareName=["a"], TargetUserName="u"))
    assert _sf(e, "LogonProcessName") is None and _sf(e, "ShareName") is None


# ── B: indicators ────────────────────────────────────────────────────────────────────────────────────────────────────────────


def test_sysmon_network_and_dns_indicators():
    net = _one(_sysmon("3", DestinationIp=PUBLIC_IP, DestinationHostname="Cdn.Example.COM.", SourceIp="10.0.0.5"))
    assert ("ip", PUBLIC_IP) in net.indicators and ("domain", "cdn.example.com") in net.indicators
    dns = _one(_sysmon("22", QueryName="c2.example.org", QueryResults="10.1.1.1"))
    assert ("domain", "c2.example.org") in dns.indicators


def test_sysmon_hashes_all_algorithms_validated_and_imphash_excluded():
    imphash = "f" * 32
    e = _one(_sysmon("1", Image="C:\\t\\a.exe", CommandLine="a", Hashes=f"MD5={MD5.upper()},SHA1={SHA1},SHA256={SHA256},IMPHASH={imphash}"))
    hashes = {v for t, v in e.indicators if t == "file_hash"}
    assert hashes == {MD5, SHA1, SHA256}
    assert ("file_hash", MD5) not in e.entities and ("file_hash", SHA1) not in e.entities  # context only, not a link
    s15 = _one(_sysmon("15", TargetFilename="C:\\t\\a.txt:Zone.Identifier", Hash=f"SHA256={SHA256}"))
    assert ("file_hash", SHA256) in s15.indicators


def test_windows_logon_ip_address_indicator():
    e = _one(_winsec("4625", IpAddress=PUBLIC_IP, TargetUserName="u"))
    assert ("ip", PUBLIC_IP) in e.indicators
    mapped = _one(_winsec("4624", i=2, IpAddress="::ffff:" + PUBLIC_IP, TargetUserName="u"))
    assert ("ip", PUBLIC_IP) in mapped.indicators  # IPv4-mapped IPv6 is the same address, looked up in its IPv4 form
    local = _one(_winsec("4624", IpAddress="-", TargetUserName="u"))
    assert not [v for t, v in local.indicators if t == "ip"]


def test_malformed_and_oversized_indicators_are_rejected_not_repaired():
    e = _one(_sysmon(
        "3", DestinationIp="999.1.1.1", DestinationHostname="evil.example.com/path?x=1", SourceIp="10.0.0.5",
        Hashes=f"MD5={'z' * 32},SHA256={'g' * 64},SHA1={SHA256},MD5{MD5}",
    ))
    assert e.indicators == () or all(t == "ip" and v == "10.0.0.5" for t, v in e.indicators)
    long_name = ("a" * 60 + ".") * 30 + "com"  # > 1,000 characters
    assert not [v for t, v in _one(_sysmon("22", QueryName=long_name)).indicators if t == "domain"]
    assert not _one(_sysmon("22", QueryName="WS01")).indicators  # single label: not an FQDN
    assert not _one(_sysmon("22", QueryName="1.2.3.4; rm -rf /")).indicators
    # an over-long Hashes field is rejected as a whole for indicators (the adapter's own SHA-256 entity is unchanged existing behaviour)
    huge = _one(_sysmon("1", Image="a.exe", CommandLine="a", Hashes=f"SHA1={SHA1}," + "MD5=" + "0" * 2000))
    assert not [v for t, v in huge.indicators if t == "file_hash"]


def test_other_sources_contribute_no_indicators_and_the_list_is_capped():
    assert _indicators("firewall_ids", {"DestinationIp": PUBLIC_IP}, {("ip", PUBLIC_IP)}) == ()
    many = {("ip", f"8.8.{i // 250}.{i % 250 + 1}") for i in range(200)}
    assert len(_indicators("sysmon", {}, many)) == MAX_EVENT_INDICATORS


def test_shared_md5_indicator_creates_no_correlation_link():
    a = _sysmon("1", 1, Image="C:\\t\\a.exe", CommandLine="a", Hashes=f"MD5={MD5}")
    b = _sysmon("1", 2, Image="C:\\t\\b.exe", CommandLine="b", Hashes=f"MD5={MD5}")
    a["Hostname"], b["Hostname"] = "hosta", "hostb"
    norm = normalize_records([a, b])
    assert all(("file_hash", MD5) in e.indicators for e in norm.events)
    corr = correlate(norm.events)
    assert not [lk for lk in corr.links if ("file_hash", MD5) in lk.shared_entities]
    assert not [lk for lk in corr.links if lk.strength in ("strong", "specific")]


def test_enrich_looks_up_event_indicators_but_never_private_addresses():
    ev = _one(_sysmon("3", DestinationIp=PUBLIC_IP, SourceIp="10.0.0.5", DestinationHostname="cdn.example.com"))
    seen: list[tuple[str, str]] = []

    class Spy:
        is_local_only = True

        def lookup(self, t, v):
            seen.append((t, v))
            return [IndicatorMatch(source="spy", description="listed")]

    out = enrich([], Spy(), events=[ev])
    assert ("ip", "10.0.0.5") not in seen and ("ip", PUBLIC_IP) in seen
    assert all(en.observed_in == (str(ev.event_key),) for en in out)


def test_workflow_enriches_sysmon_indicators_without_changing_the_assessment():
    recs = [_sysmon("1", 1, Image="C:\\t\\a.exe", CommandLine="a", ProcessGuid="{00000000-0000-0000-0000-000000000009}"),
            _sysmon("3", 2, Image="C:\\t\\a.exe", ProcessGuid="{00000000-0000-0000-0000-000000000009}", DestinationIp=PUBLIC_IP, SourceIp="10.0.0.5")]
    table = StaticIndicatorSet()
    table.add("ip", PUBLIC_IP, IndicatorMatch(source="test feed", description="listed"))
    off, on = analyze(recs), analyze(recs, indicators=table)
    assert off.incidents and len(off.incidents) == len(on.incidents)
    assert any(en.entity == ("ip", PUBLIC_IP) for i in on.incidents for en in i.enrichments)
    for a, b in zip(off.incidents, on.incidents):
        assert (a.assessment.verdict, a.assessment.reason_codes, a.assessment.assessment_sha256) == \
               (b.assessment.verdict, b.assessment.reason_codes, b.assessment.assessment_sha256)
        assert {m.technique_id for m in a.mitre} == {m.technique_id for m in b.mitre}


# ── security review 2026-12-07 ───────────────────────────────────────────────────────────────────────────────────────────────


def test_ipv6_zone_id_and_control_or_non_ascii_indicators_are_rejected():
    for bad in ("2606:4700::1111%<img src=x onerror=alert(1)>", "2606:4700::1111%eth0", "2606:4700::1111\x1b[31m", "8.8.8.8\u202e"):
        e = _one(_sysmon("3", DestinationIp=bad, SourceIp="10.0.0.5"))
        assert not [v for t, v in e.indicators if t == "ip" and v != "10.0.0.5"], bad
    kelvin = _one(_sysmon("22", QueryName="\u212aevil.com"))  # KELVIN SIGN would lower-case to 'k'
    assert not kelvin.indicators
    bidi = _one(_sysmon("22", QueryName="evil\u202e.com"))
    assert not bidi.indicators
    ok = _one(_sysmon("3", DestinationIp="2606:4700::1111", SourceIp="10.0.0.5"))
    assert ("ip", "2606:4700::1111") in ok.indicators


def test_validate_ipv6_rejects_scope_ids():
    import pytest
    from app.modules.threatintel.exceptions import InvalidObservableError
    from app.modules.threatintel.validation import validate_ipv6

    with pytest.raises(InvalidObservableError):
        validate_ipv6("fe80::1%eth0")
    assert validate_ipv6("fe80::1") == "fe80::1"


def test_non_string_provider_does_not_abort_the_batch():
    good = {"provider": "microsoft-windows-sysmon", "EventID": 1, "UtcTime": "2026-01-02 03:04:05.000", "Computer": "ws1", "Image": "a.exe"}
    norm = normalize_records([{"provider": 5, "EventID": 1}, good, {"provider": ["x"], "EventID": 1}])
    assert [e.record_index for e in norm.events] == [1]
    assert {r.record_index for r in norm.rejected} == {0, 2}
    assert all(r.reason in ("NO_ADAPTER", "TIMESTAMP_MISSING_OR_INVALID") or r.reason.startswith(("ADAPTER_ERROR:", "ADAPTER_MATCH_ERROR:"))
               for r in norm.rejected)


def test_registry_failure_is_per_record():
    class Boom:
        def adapter_name(self):
            return "boom"

        def can_adapt(self, raw):
            if raw.get("explode"):
                raise RuntimeError("secret detail")
            return False

    from app.modules.alerts.adapter_protocol import get_default_registry

    class Reg:
        def __init__(self):
            self.inner = get_default_registry()

        def find_matching_adapter(self, raw):
            Boom().can_adapt(raw)
            return self.inner.find_matching_adapter(raw)

    good = {"provider": "microsoft-windows-sysmon", "EventID": 1, "UtcTime": "2026-01-02 03:04:05.000", "Computer": "ws1", "Image": "a.exe"}
    norm = normalize_records([{"explode": True}, good], registry=Reg())
    assert len(norm.events) == 1
    assert norm.rejected[0].reason == "ADAPTER_MATCH_ERROR:RuntimeError"
    assert "secret" not in norm.rejected[0].reason


def test_flat_provider_path_logon_session_and_utc_time():
    rec = {"provider": "Microsoft-Windows-Sysmon", "EventID": 1, "UtcTime": "2026-01-02 03:04:05.000", "Computer": "WS1", "Image": "C:\t\a.exe",
           "CommandLine": "a", "LogonId": "0x3E7", "ProcessGuid": "{00000000-0000-0000-0000-000000000001}"}
    e = _one(rec)
    assert ("logon_session", "ws1:0x3e7") in e.entities  # host-scoped session id, as for a Channel-labelled record
    assert e.time_assumed_utc is False
    labelled = _one({**{k: v for k, v in rec.items() if k != "provider"}, "Channel": "Microsoft-Windows-Sysmon/Operational"})
    assert (labelled.entities, labelled.source_fields, labelled.indicators, labelled.time_assumed_utc) == \
           (e.entities, e.source_fields, e.indicators, e.time_assumed_utc)
    # without an explicit source marker nothing is read from the typed fields
    from app.modules.correlation.normalize import _event_data
    assert _event_data({k: v for k, v in rec.items() if k != "provider"}) == {}


# Pinned from the run BEFORE the flat-provider change (D:\AISOP-Backups\AISOP_Dev_Logs\fixAB_before\verdicts.json): incidents per scenario,
# each a single-cluster 'limited' incident with reason UNCORROBORATED_QUESTION. The change adds typed fields, GUIDs, a logon session and DNS
# names to these records; none of them may merge, split or re-grade an incident.
_PINNED_INCIDENTS = {
    "SCN-ADV-001": 1, "SCN-ADV-002": 1, "SCN-ADV-003": 1, "SCN-ADV-004": 1, "SCN-ADV-005": 1,
    "SCN-ATO-001": 1, "SCN-ATO-002": 1, "SCN-ATO-003": 1, "SCN-ATO-004": 1, "SCN-ATO-005": 1,
    "SCN-BEN-001": 2, "SCN-BEN-002": 1, "SCN-BEN-003": 2, "SCN-BEN-004": 1, "SCN-BEN-005": 1,
    "SCN-CHN-001": 4, "SCN-CHN-002": 2, "SCN-CHN-003": 2, "SCN-CHN-004": 2, "SCN-CHN-005": 2,
}


def test_ground_truth_scenario_verdicts_unchanged_by_the_flat_provider_path():
    import json
    from pathlib import Path

    root = Path(__file__).resolve().parents[3] / "datasets" / "ground_truth"
    seen = {}
    for path in sorted(p for d in ("atomic", "chain", "benign", "adversarial") for p in (root / d).glob("SCN-*.json")):
        sc = json.loads(path.read_text(encoding="utf-8"))
        res = analyze([{**e, "provider": "microsoft-windows-sysmon"} for e in sc["raw_telemetry_events"]])
        assert not res.normalization.rejected
        seen[sc["scenario_id"]] = len(res.incidents)
        for inc in res.incidents:
            assert inc.assessment.verdict.value == "limited"
            assert list(inc.assessment.reason_codes) == ["UNCORROBORATED_QUESTION"]
            assert len(inc.events) == 1
        assert not [lk for lk in res.correlation.links if lk.strength in ("strong", "specific")]
    assert seen == _PINNED_INCIDENTS
