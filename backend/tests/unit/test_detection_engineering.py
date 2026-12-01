"""ADR-012 detection engineering: candidate Sigma rules from case evidence, validated, tested, or a reasoned abstention."""

import uuid

import pytest
import yaml

from app.modules.correlation.workflow import analyze
from app.modules.detection_engineering.sigma.generator import _domain_candidate, detection_candidates, eligibility, serialize
from app.modules.detection_engineering.validation.validator import rule_matches, validate_rule
from app.modules.evidence_domains import scenarios as S
from tests.unit.test_case_synthesis_api import app_instance, auth_settings  # noqa: F401  (fixtures)
from tests.unit.test_multisource_api import Keep, anyio_backend, bearer, setup  # noqa: F401


def _run(records, case_id="case-1"):
    result = analyze(records, digests=[None] * len(records), event_keys=[uuid.uuid4() for _ in records])
    return detection_candidates(case_id, result)


def _rule(**detection):
    return {"title": "t", "id": str(uuid.uuid4()), "status": "experimental", "level": "informational", "tags": ["attack.t1059"],
            "logsource": {"category": "dns"}, "falsepositives": [], "detection": detection}


def test_the_phishing_case_gets_two_validated_rules_and_two_reasoned_abstentions():
    out = _run(S.scenario_c_email_forensic())
    cands = {c["technique_id"]: c for c in out["candidates"]}
    assert set(cands) == {"T1547.001", "T1566.002"}
    for c in cands.values():
        assert c["state"] == "VALIDATED" and c["validation"]["passed"]
        assert all(t["passed"] for t in c["tests"]) and any(t["kind"] == "negative" for t in c["tests"])
        assert c["rule"]["level"] == "informational"  # never inferred from the investigation
        assert yaml.safe_load(c["sigma_yaml"]) == c["rule"]  # round trip
    assert {a["technique_id"]: a["reason_code"] for a in out["abstentions"]} == {"T1566.001": "IOC_HASH_ONLY", "T1055": "TOOL_ASSERTED_ONLY"}
    assert "not a measured" in out["statement"]


def test_the_registry_rule_is_portable_not_tied_to_this_victim():
    reg = next(c for c in _run(S.scenario_c_email_forensic())["candidates"] if c["technique_id"] == "T1547.001")
    text = yaml.safe_dump(reg["rule"]["detection"]).lower()  # the matching logic, not the free-text notes
    for victim_value in ("ws-hr-02", "bob", "invoice.exe", "updater"):
        assert victim_value not in text
    assert reg["false_positive_assessment"]["band"] == "LOWER_RISK_UNMEASURED"
    assert len(reg["evidence"]) == 2  # the registry record and the file record that places the program in Downloads


def test_generation_is_deterministic():
    records = S.scenario_c_email_forensic()
    keys = [uuid.uuid4() for _ in records]
    a = detection_candidates("c", analyze(records, digests=[None] * len(records), event_keys=keys))
    b = detection_candidates("c", analyze(records, digests=[None] * len(records), event_keys=keys))
    assert [c["sigma_yaml"] for c in a["candidates"]] == [c["sigma_yaml"] for c in b["candidates"]]


def test_identity_and_cloud_findings_abstain_with_reasons():
    out = _run(S.scenario_a_identity_cloud())
    assert out["candidates"] == []
    assert {a["reason_code"] for a in out["abstentions"]} == {"LOGSOURCE_NOT_CATALOGUED", "AGGREGATION_NOT_SUPPORTED"}


def test_insufficient_or_contradictory_evidence_gets_no_rule():
    assert eligibility("insufficient", []) == "INSUFFICIENT_EVIDENCE"
    assert eligibility("limited", ["CONTRADICTORY_EVIDENCE:outcome"]) == "CONTRADICTORY_EVIDENCE"
    assert eligibility("sufficient", ["IRRELEVANT_EVIDENCE_EXCLUDED"]) is None


def test_a_hostile_evidence_value_cannot_change_the_rule_structure():
    class Obs:
        evidence_type = "network.dns"
        attributes = {"query": "evil.test\ncondition: 'true'\ndetection: {}"}
    class Mapping:
        rule_id, technique_id, tactics = "MAP-T1566.002-LINK-THEN-DNS", "T1566.002", ("initial-access",)
    built, _ = _domain_candidate("c", Mapping, [Obs()], [])
    loaded = yaml.safe_load(serialize(built["rule"]))
    assert loaded == built["rule"]
    assert loaded["detection"]["condition"] == "selection_exact or selection_subdomain"


def test_matcher_modifiers_lists_and_conditions():
    rule = _rule(sel_a={"query|endswith": [".bad.test", ".worse.test"]}, sel_b={"query": "x.bad.test"},
                 condition="sel_a and not sel_b")
    assert validate_rule(rule)["passed"]
    assert rule_matches(rule, {"query": "Y.BAD.TEST"})  # case-insensitive
    assert not rule_matches(rule, {"query": "x.bad.test"})
    assert not rule_matches(rule, {"query": "bad.test.example"})
    one = _rule(sel_1={"query": "a"}, sel_2={"query": "b"}, condition="1 of sel_*")
    assert rule_matches(one, {"query": "b"}) and not rule_matches(one, {"query": "c"})


def test_the_validator_rejects_what_the_subset_does_not_support():
    bad = _rule(sel={"query|re": ".*"}, condition="sel")
    assert not validate_rule(bad)["passed"]
    unsupported = _rule(sel={"CommandLine": "x"}, condition="sel")
    assert validate_rule(unsupported)["unsupported_fields"] == ["CommandLine"]
    missing = _rule(sel={"query": "x"}, condition="sel and other")
    assert any("undefined selection" in e for e in validate_rule(missing)["errors"])
    extra = {**_rule(sel={"query": "x"}, condition="sel"), "deploy_to": "prod"}
    assert any("unknown top-level key" in e for e in validate_rule(extra)["errors"])


@pytest.mark.anyio
async def test_endpoint_requires_a_current_investigation_and_hides_the_case_from_others(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, [], prefix="detect")
    other_client, other_token, _, _ = await setup(db_session, app_instance, [], prefix="detectx")
    base = f"/api/v1/cases/{case.id}"
    url = f"{base}/detections/candidates"
    async with Keep(client), Keep(other_client):
        records = S.scenario_c_email_forensic()
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(token), json={"records": records[:5]})).status_code == 201
        assert (await client.get(url, headers=bearer(token))).status_code == 404  # no investigation yet
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(token), json={})).status_code == 201
        ok = await client.get(url, headers=bearer(token))
        assert ok.status_code == 200, ok.text
        assert {c["technique_id"] for c in ok.json()["candidates"]} == {"T1547.001", "T1566.002"}
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(token), json={"records": records[5:]})).status_code == 201
        assert (await client.get(url, headers=bearer(token))).status_code == 409  # evidence changed: re-run first
        assert (await other_client.get(url, headers=bearer(other_token))).status_code == 404
