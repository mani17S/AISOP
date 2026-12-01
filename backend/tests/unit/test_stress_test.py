"""Conclusion stress test: which findings and verdict survive losing one evidence source."""

import json
import uuid

import pytest

from app.modules.correlation.stress import stress_test
from app.modules.evidence_domains import scenarios as S
from tests.unit.test_case_synthesis_api import app_instance, auth_settings  # noqa: F401  (fixtures)
from tests.unit.test_multisource_api import Keep, anyio_backend, bearer, setup  # noqa: F401



def _run(records):
    keys = [uuid.uuid4() for _ in records]
    return stress_test(records, [None] * len(records), keys)


def test_each_finding_names_the_sources_it_depends_on():
    result = _run(S.scenario_a_identity_cloud())

    assert result["baseline"]["verdict"] == "sufficient"
    depends = {f["technique_id"]: f["depends_on"] for f in result["findings"]}
    assert depends == {"T1621": ["idp-synthetic"], "T1098.003": ["cloudaudit-synthetic"], "T1136.003": ["cloudaudit-synthetic"]}
    without = {w["source"]: w for w in result["without"]}
    assert without["idp-synthetic"]["records_removed"] == 6
    assert without["idp-synthetic"]["verdict"] == "limited" and without["idp-synthetic"]["lost"] == ["T1621"]


def test_the_input_is_not_changed_and_the_result_is_repeatable():
    records = S.scenario_a_identity_cloud()
    before = json.dumps(records, sort_keys=True, default=str)
    keys = [uuid.uuid4() for _ in records]
    first = stress_test(records, [None] * len(records), keys)
    assert stress_test(records, [None] * len(records), keys) == first
    assert json.dumps(records, sort_keys=True, default=str) == before


def test_no_usable_evidence_gives_an_empty_result():
    result = _run([])
    assert result["without"] == [] and result["findings"] == []


@pytest.mark.anyio
async def test_endpoint_returns_the_result_and_hides_cases_from_others(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, [], prefix="stress")
    other_client, other_token, _, _ = await setup(db_session, app_instance, [], prefix="stranger")
    url = f"/api/v1/cases/{case.id}/investigations/multisource/stress-test"
    async with Keep(client), Keep(other_client):
        records = {"records": S.scenario_a_identity_cloud()}
        assert (await client.post(f"/api/v1/cases/{case.id}/evidence/domain", headers=bearer(token), json=records)).status_code == 201
        ok = await client.post(url, headers=bearer(token))
        assert ok.status_code == 200, ok.text
        assert {w["source"] for w in ok.json()["without"]} == {"idp-synthetic", "cloudaudit-synthetic"}
        assert (await other_client.post(url, headers=bearer(other_token))).status_code == 404


def _with_second_identity_feed():
    """The identity records again from a second system, so no single loss removes the identity finding."""
    records = S.scenario_a_identity_cloud()
    mirrored = []
    for record in records:
        if record["source"]["system"] == "idp-synthetic":
            copy = json.loads(json.dumps(record))
            copy["source"]["system"] = "idp-mirror"
            mirrored.append(copy)
    return records + mirrored


def test_a_finding_with_two_sources_is_only_lost_when_both_are_removed():
    result = _run(_with_second_identity_feed())

    assert result["pairs"] == {"tested": True, "reason": None}
    findings = {f["technique_id"]: f for f in result["findings"]}
    assert findings["T1621"]["depends_on"] == []
    assert findings["T1621"]["lost_with_pairs"] == [["idp-mirror", "idp-synthetic"]]
    assert findings["T1621"]["support"]["sources"] == ["idp-mirror", "idp-synthetic"]
    # already lost by removing one source: pairs containing it are not repeated
    assert findings["T1098.003"]["lost_with_pairs"] == []


def test_support_counts_the_records_behind_each_finding_and_two_sources_have_no_pair_to_test():
    result = _run(S.scenario_a_identity_cloud())

    support = {f["technique_id"]: f["support"] for f in result["findings"]}
    assert support["T1621"]["sources"] == ["idp-synthetic"] and support["T1621"]["records"] >= 1
    assert result["pairs"]["tested"] is False and result["pairs"]["reason"]


def _with_forwarded_copy():
    """Identity records plus forwarded copies that DECLARE the same underlying collection: one origin, not two."""
    records = S.scenario_a_identity_cloud()
    copies = []
    for number, record in enumerate(records):
        if record["source"]["system"] == "idp-synthetic":
            record["source"]["upstream_id"] = f"idp-event-{number}"
            copy = json.loads(json.dumps(record))
            copy["source"]["system"] = "siem-forwarder"
            copies.append(copy)
    return records + copies


def test_a_declared_forwarded_copy_is_not_a_second_source():
    result = _run(_with_forwarded_copy())

    findings = {f["technique_id"]: f for f in result["findings"]}
    origin = "idp-synthetic + siem-forwarder"
    assert findings["T1621"]["depends_on"] == [origin]
    assert findings["T1621"]["support"] == {"records": findings["T1621"]["support"]["records"], "sources": [origin]}
    assert findings["T1621"]["support"]["records"] <= 6
    assert {w["source"] for w in result["without"]} == {origin, "cloudaudit-synthetic"}


def test_a_better_verdict_after_removal_is_marked_and_untested_records_are_counted():
    records = S.scenario_a_identity_cloud()
    success = next(r for r in records if r["source"]["system"] == "idp-synthetic" and r["data"].get("result") == "success")
    conflicting = json.loads(json.dumps(success))
    conflicting["source"]["system"] = "idp-b"
    conflicting["data"]["result"] = "failure"
    result = _run(records + [conflicting, {"not": "an envelope"}])

    assert result["baseline"]["verdict"] == "limited"
    without = {w["source"]: w for w in result["without"]}
    assert without["idp-b"]["verdict"] == "sufficient" and without["idp-b"]["change"] == "higher"
    assert without["idp-b"]["reasons_removed"]
    assert without["cloudaudit-synthetic"]["change"] in ("same", "lower")
    assert result["records_not_tested"] == 1



def test_the_report_labels_severity_as_source_reported_and_lists_the_rule_tactics():
    from app.modules.correlation.workflow import analyze

    records = S.scenario_c_email_forensic()
    result = analyze(records, digests=[None] * len(records), event_keys=[uuid.uuid4() for _ in records])
    md = result.incidents[0].markdown
    assert "Severity reported by the sources: informational" in md
    assert "Tactics matched by detection rules:" in md and "initial-access" in md and "persistence" in md
    assert "not this label, is the conclusion" in md
    assert ": INFORMATIONAL severity" not in md
