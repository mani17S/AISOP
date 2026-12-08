"""
Security audit 2026-12-07, AS-11 (source finding C-03): count-based ATT&CK rules must count distinct observations.

One record forwarded several times (a different envelope field, so a different raw SHA-256) is one piece of evidence, never three. The
count-based rules (attack-map-v2: MAP-T1110-REPEATED-FAILED-LOGON, MAP-T1078-SUCCESS-AFTER-FAILURES; domain-attack-v2: MAP-T1621-MFA-PUSH-BURST)
now see one representative per evidence cluster (``correlator.build_clusters``, the duplicate / near-duplicate notion the correlator and the
sufficiency gate use). The endpoint table has no count-based rule. Synthetic records only.
"""

from __future__ import annotations

import copy

from app.modules.correlation.demo_data import _win
from app.modules.correlation.mitre import MAPPING_VERSION, RULES, map_techniques
from app.modules.correlation.mitre_endpoint import ENDPOINT_RULES
from app.modules.correlation.normalize import normalize_records
from app.modules.correlation.workflow import analyze
from app.modules.evidence_domains import scenarios as S
from app.modules.evidence_domains.domain_attack import DOMAIN_MAPPING_VERSION, RULES as DOMAIN_RULES, map_domain_techniques

IP = "45.9.148.10"


def _forwarded(record: dict, n: int) -> list[dict]:
    """``n`` copies of ONE record, each with a different forwarder envelope field (distinct raw digests, same EventRecordID)."""
    out = []
    for i in range(n):
        c = copy.deepcopy(record)
        c["ForwarderTag"] = f"fwd-{i}"
        out.append(c)
    return out


def _techniques(records: list[dict]) -> dict[str, int]:
    return {m.technique_id: m.independent_evidence_count for m in map_techniques(normalize_records(records).events)}


def test_versions_bumped_and_count_rules_listed():
    assert MAPPING_VERSION == "attack-map-v2" and DOMAIN_MAPPING_VERSION == "domain-attack-v2"
    assert {r.rule_id for r in RULES if r.count_based} == {"MAP-T1110-REPEATED-FAILED-LOGON", "MAP-T1078-SUCCESS-AFTER-FAILURES"}
    assert {r.rule_id for r in DOMAIN_RULES if r.count_based} == {"MAP-T1621-MFA-PUSH-BURST"}
    assert not any(r.count_based for r in ENDPOINT_RULES)


def test_one_failed_logon_forwarded_three_times_does_not_fire_brute_force():
    copies = _forwarded(_win(4625, 7, "2026-11-10T09:00:00Z", ip=IP), 3)
    events = normalize_records(copies).events
    assert len({e.raw_sha256 for e in events}) == 3  # the audit scenario: three distinct raw digests
    assert "T1110" not in _techniques(copies)
    for inc in analyze(copies).incidents:
        assert "T1110" not in [m.technique_id for m in inc.mitre]


def test_two_logons_each_forwarded_twice_stay_below_the_threshold():
    recs = _forwarded(_win(4625, 7, "2026-11-10T09:00:00Z", ip=IP), 2) + _forwarded(_win(4625, 8, "2026-11-10T09:00:30Z", ip=IP), 2)
    assert "T1110" not in _techniques(recs)


def test_three_distinct_failed_logons_still_fire_and_count_three():
    recs = [_win(4625, 10 + i, f"2026-11-10T09:0{i}:00Z", ip=IP) for i in range(3)]
    assert _techniques(recs).get("T1110") == 3


def test_distinct_logons_forwarded_twice_count_once_each():
    recs = [c for i in range(3) for c in _forwarded(_win(4625, 10 + i, f"2026-11-10T09:0{i}:00Z", ip=IP), 2)]
    assert _techniques(recs).get("T1110") == 3


def test_success_after_forwarded_single_failure_is_not_valid_accounts():
    recs = _forwarded(_win(4625, 7, "2026-11-10T09:00:00Z", ip=IP), 3) + [_win(4624, 9, "2026-11-10T09:01:00Z", ip=IP, logon_id="0xabc")]
    assert "T1078" not in _techniques(recs)
    distinct = [_win(4625, 10 + i, f"2026-11-10T09:0{i}:00Z", ip=IP) for i in range(3)] + [_win(4624, 20, "2026-11-10T09:04:00Z", ip=IP, logon_id="0xabc")]
    assert "T1078" in _techniques(distinct)


def _mfa(t: str) -> dict:
    return S.env("identity.mfa", "idp-a", {"user": "u.example", "ip": IP, "result": "denied"}, t=t)


def _domain(records: list[dict]) -> dict[str, int]:
    return {m.technique_id: m.independent_evidence_count for m in map_domain_techniques(normalize_records(records).observations)}


def test_one_mfa_denial_forwarded_five_times_does_not_fire_mfa_burst():
    copies = _forwarded(_mfa("2026-11-07T09:00:00Z"), 5)
    obs = normalize_records(copies).observations
    assert len(obs) == 5 and len({o.raw_sha256 for o in obs}) == 5
    assert "T1621" not in _domain(copies)


def test_five_distinct_mfa_denials_still_fire():
    recs = [_mfa(f"2026-11-07T09:0{i}:00Z") for i in range(5)]
    assert _domain(recs).get("T1621") == 5
