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
