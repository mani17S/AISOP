"""Review queue: a case lead sees every result awaiting their decision, and it leaves once decided."""

import pytest

from app.modules.evidence_domains import scenarios as S
from tests.unit.test_case_synthesis_api import app_instance, auth_settings  # noqa: F401  (fixtures)
from tests.unit.test_multisource_api import Keep, add_member, anyio_backend, bearer, setup  # noqa: F401

QUEUE = "/api/v1/cases/awaiting-review"


@pytest.mark.anyio
async def test_a_result_waits_for_the_lead_then_leaves_the_queue_and_returns_when_evidence_changes(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, [], prefix="queue")
    other_client, other_token, _, _ = await setup(db_session, app_instance, [], prefix="queuex")
    runner, _ = await add_member(db_session, case, "queuerun")  # ADR-026: the lead approves a run someone else started
    base = f"/api/v1/cases/{case.id}"
    ms = f"{base}/investigations/multisource"
    records = S.scenario_c_email_forensic()
    async with Keep(client), Keep(other_client):
        assert (await client.get(QUEUE, headers=bearer(token))).json()["items"] == []  # nothing investigated yet
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(token), json={"records": records[:5]})).status_code == 201
        run = (await client.post(ms, headers=bearer(runner), json={})).json()
        waiting = (await client.get(QUEUE, headers=bearer(token))).json()["items"]
        assert [(i["case_id"], i["review_state"], i["verdict"]) for i in waiting] == [(str(case.id), "not_reviewed", "limited")]  # ADR-028: one analyst imported every record (one submitter), so different source names are claims: capped at LIMITED
        assert (await other_client.get(QUEUE, headers=bearer(other_token))).json()["items"] == []  # not their case

        review = {"decision": "approved", "evidence_fingerprint": run["evidence_fingerprint"], "investigation_id": run["investigation_id"]}
        assert (await client.post(f"{ms}/review", headers=bearer(token), json=review)).status_code == 200
        assert (await client.get(QUEUE, headers=bearer(token))).json()["items"] == []

        assert (await client.post(f"{base}/evidence/domain", headers=bearer(token), json={"records": records[5:]})).status_code == 201
        stale = (await client.get(QUEUE, headers=bearer(token))).json()["items"]
        assert [i["review_state"] for i in stale] == ["stale"]
