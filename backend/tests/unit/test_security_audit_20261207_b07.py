"""
Security audit 2026-12-07, AS-22 part B-07: approval and staleness are bound to the digests stored beside the raw records, so a raw
record rewritten without its digest still looked "approved, evidence unchanged" at export. Report and detection export now re-hash
every preserved raw record of the case first and refuse the release when one no longer matches its stored SHA-256.
"""

from __future__ import annotations

import pytest
from sqlalchemy import select, update

from app.models.case import CaseEvidenceModel
from app.models.evidence import NormalizedEventModel, RawEvidence
from app.modules.correlation.demo_data import intrusion_chain
from app.services.multisource_investigation_service import MultiSourceInvestigationService
from tests.unit.test_multisource_api import (  # noqa: F401  (fixtures and helpers)
    START,
    Keep,
    add_member,
    anyio_backend,
    app_instance,
    auth_settings,
    bearer,
    setup,
)

REVIEW = "/api/v1/cases/{cid}/investigations/multisource/review"
STATUS = "/api/v1/cases/{cid}/investigations/multisource/status"
EXPORT = "/api/v1/cases/{cid}/investigations/multisource/export"


async def _one_raw_id(db_session, case_id):
    return (await db_session.execute(
        select(RawEvidence.id)
        .join(NormalizedEventModel, NormalizedEventModel.raw_evidence_id == RawEvidence.id)
        .join(CaseEvidenceModel, CaseEvidenceModel.evidence_id == NormalizedEventModel.id)
        .where(CaseEvidenceModel.case_id == case_id)
        .limit(1)
    )).scalar_one()


@pytest.mark.anyio
async def test_export_refused_when_a_raw_record_was_rewritten_without_its_digest(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="b07exp")
    runner, _ = await add_member(db_session, case, "b07run")  # ADR-026: the lead approves a run someone else started
    async with Keep(client):
        assert (await client.post(START.format(cid=case.id), json={}, headers=bearer(runner))).status_code == 201
        status = (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()
        body = {"decision": "approved", "evidence_fingerprint": status["evidence_fingerprint"], "investigation_id": status["investigation_id"]}
        assert (await client.post(REVIEW.format(cid=case.id), json=body, headers=bearer(token))).status_code == 200
        assert (await client.get(EXPORT.format(cid=case.id), headers=bearer(token))).status_code == 200

        # A database writer rewrites one raw record and leaves sha256_hash as it was: the fingerprint cannot see it.
        raw_id = await _one_raw_id(db_session, case.id)
        await db_session.execute(update(RawEvidence).where(RawEvidence.id == raw_id).values(raw_payload={"tampered": True}))
        await db_session.commit()
        db_session._sync.expire_all()

        assert (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()["stale_evidence"] is False
        assert (await client.get(EXPORT.format(cid=case.id), headers=bearer(token))).status_code == 409


@pytest.mark.anyio
async def test_stored_digest_check_holds_for_untouched_evidence_and_fails_after_rewrite(db_session, app_instance):
    _client, _token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="b07chk")
    svc = MultiSourceInvestigationService()
    assert await svc._stored_digests_hold(db_session, case.id) is True
    raw_id = await _one_raw_id(db_session, case.id)
    await db_session.execute(update(RawEvidence).where(RawEvidence.id == raw_id).values(raw_payload={"tampered": True}))
    await db_session.commit()
    db_session._sync.expire_all()
    assert await svc._stored_digests_hold(db_session, case.id) is False


@pytest.mark.anyio
async def test_detection_export_runs_the_same_digest_check(monkeypatch, db_session, app_instance):
    """export_detection refuses on a failed re-hash even when the approval would otherwise allow it."""
    import app.services.multisource_investigation_service as svc_mod

    _client, _token, lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="b07det")
    svc = MultiSourceInvestigationService()

    class _Latest:
        id = "run-1"
        details = {"evidence_fingerprint": "fp", "use_llm": False}

    async def _latest(self, session, case_id):
        return _Latest()

    async def _pairs(self, session, case_id):
        return []

    async def _reviews(self, session, case_id):
        return [{"rule_sha256": "a" * 64}]

    async def _digests_fail(session, case_id):
        return False

    monkeypatch.setattr(MultiSourceInvestigationService, "_latest", _latest)
    monkeypatch.setattr(MultiSourceInvestigationService, "_load_fingerprint_pairs", _pairs)
    monkeypatch.setattr(MultiSourceInvestigationService, "_detection_reviews", _reviews)
    monkeypatch.setattr(MultiSourceInvestigationService, "fingerprint_from_pairs", staticmethod(lambda pairs, use_llm: "fp"))
    monkeypatch.setattr(svc_mod, "review_state", lambda *a, **k: {"state": "approved"})
    monkeypatch.setattr(svc_mod, "approved_bytes", lambda review: "title: x")
    monkeypatch.setattr(MultiSourceInvestigationService, "_stored_digests_hold", staticmethod(_digests_fail))
    with pytest.raises(svc_mod.ExportNotApproved, match="SHA-256"):
        await svc.export_detection(session=db_session, case_id=case.id, actor=lead, rule_sha256="a" * 64)
