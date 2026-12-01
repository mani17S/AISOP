"""Evidence integrity check: per-record digests, plus an anchor in the append-only audit log outside the evidence rows."""

import pytest
from sqlalchemy import select, update

from app.models.case import CaseEvidenceModel
from app.models.evidence import NormalizedEventModel, RawEvidence
from app.modules.evidence.hasher import compute_sha256
from app.modules.evidence_domains import scenarios as S
from app.services.evidence_integrity import classify
from tests.unit.test_case_synthesis_api import app_instance, auth_settings  # noqa: F401  (fixtures)
from tests.unit.test_multisource_api import Keep, anyio_backend, bearer, setup  # noqa: F401


def test_classification_of_one_record():
    record = {"b": 1, "a": "x"}
    assert classify(compute_sha256(record), record) == "unchanged"
    assert classify(compute_sha256(record), {**record, "a": "y"}) == "changed"
    assert classify(compute_sha256(record), None) == "missing"
    assert classify(None, record) == "missing"
    # a dict replaced by a wrapper holding its canonical text is a change, not a match
    assert classify(compute_sha256(record), {"raw": '{"a":"x","b":1}'}) == "changed"


async def _one_raw_id(db_session, case_id):
    return (await db_session.execute(
        select(RawEvidence.id).join(NormalizedEventModel, NormalizedEventModel.raw_evidence_id == RawEvidence.id)
        .join(CaseEvidenceModel, CaseEvidenceModel.evidence_id == NormalizedEventModel.id)
        .where(CaseEvidenceModel.case_id == case_id).limit(1)
    )).scalar_one()


@pytest.mark.anyio
async def test_a_changed_record_is_caught_and_a_rewritten_digest_is_caught_by_the_anchor(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, [], prefix="integ")
    other_client, other_token, _, _ = await setup(db_session, app_instance, [], prefix="integx")
    base = f"/api/v1/cases/{case.id}"
    url = f"{base}/evidence/integrity-check"
    async with Keep(client), Keep(other_client):
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(token),
                                  json={"records": S.scenario_c_email_forensic()[:3]})).status_code == 201
        before = (await client.post(url, headers=bearer(token))).json()
        assert before["unchanged"] == 3 and before["anchor"]["status"] == "no_investigation"
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(token), json={})).status_code == 201
        clean = (await client.post(url, headers=bearer(token))).json()
        assert clean["unchanged"] == 3 and clean["changed"] == [] and clean["anchor"]["status"] == "matches"

        raw_id = await _one_raw_id(db_session, case.id)
        # 1. the record alone is edited: the per-record check catches it
        await db_session.execute(update(RawEvidence).where(RawEvidence.id == raw_id).values(raw_payload={"tampered": True}))
        await db_session.commit()
        edited = (await client.post(url, headers=bearer(token))).json()
        assert edited["unchanged"] == 2 and len(edited["changed"]) == 1 and edited["anchor"]["status"] == "differs"
        assert "tampered" not in str(edited)  # raw content is never returned

        # 2. the record AND its stored digest are rewritten: the per-record check passes, the audit-log anchor does not
        await db_session.execute(update(RawEvidence).where(RawEvidence.id == raw_id).values(sha256_hash=compute_sha256({"tampered": True})))
        await db_session.commit()
        rewritten = (await client.post(url, headers=bearer(token))).json()
        assert rewritten["unchanged"] == 3 and rewritten["anchor"]["status"] == "differs"

        history = (await client.get(url, headers=bearer(token))).json()["checks"]
        assert [h["anchor"] for h in history] == ["differs", "differs", "matches", "no_investigation"]
        assert (await other_client.post(url, headers=bearer(other_token))).status_code == 404
