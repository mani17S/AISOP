"""
Security audit 2026-12-07, AS-22 part C-02: normalized evidence fields were outside every persisted integrity check, yet case
synthesis reasons over them. Each case synthesis now stores its evidence snapshot fingerprint in its audit row, and the evidence
integrity check recomputes it: an edited normalized row (outcome flipped, no raw digest change) is reported as "differs" while the
raw-record checks still say unchanged.
"""

from __future__ import annotations

import uuid

import httpx
import pytest
from fastapi import FastAPI, status
from sqlalchemy import select, update

from app.models.case import CaseAuditEventModel, CaseEvidenceModel
from app.models.evidence import NormalizedEventModel
from app.services.evidence_integrity import check_case_integrity
from tests.unit.test_case_synthesis_api import (  # noqa: F401  (fixtures and helpers)
    MockCaseLLMProvider,
    app_instance,
    auth_settings,
    build_valid_llm_json,
    get_case_llm_provider,
    seed_analyst_with_token,
    seed_case_with_lead,
    seed_evidence_event,
)


async def _synthesized_case(db_session, app_instance: FastAPI, prefix: str):
    token, lead = await seed_analyst_with_token(db_session, prefix=prefix, username=prefix, global_role="analyst_tier_2")
    case = await seed_case_with_lead(db_session, lead=lead)
    event = await seed_evidence_event(db_session)
    db_session.add(CaseEvidenceModel(id=uuid.uuid4(), case_id=case.id, evidence_id=event.id, linked_by_analyst_id=lead.id))
    await db_session.commit()
    app_instance.dependency_overrides[get_case_llm_provider] = lambda: MockCaseLLMProvider(response_template=build_valid_llm_json(event_uuid=event.id))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_instance), base_url="http://test") as client:
        r = await client.post(f"/api/v1/cases/{case.id}/investigations/synthesize", json={}, headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == status.HTTP_200_OK, r.text
    return case, lead, event


@pytest.mark.anyio
async def test_synthesis_audit_row_records_the_evidence_snapshot(db_session, app_instance):
    case, _lead, _event = await _synthesized_case(db_session, app_instance, "c02rec")
    row = (await db_session.execute(
        select(CaseAuditEventModel).where(CaseAuditEventModel.case_id == case.id, CaseAuditEventModel.action == "case_investigation_synthesized")
    )).scalars().first()
    assert len(row.details["evidence_snapshot_sha256"]) == 64


@pytest.mark.anyio
async def test_integrity_check_reports_an_edited_normalized_row(db_session, app_instance):
    case, lead, event = await _synthesized_case(db_session, app_instance, "c02chk")
    before = await check_case_integrity(db_session, case.id, lead.id, lead.username)
    assert before["synthesis_anchor"]["status"] == "matches"

    # A database writer flips the outcome on the normalized row; the raw record and its digest are untouched.
    await db_session.execute(update(NormalizedEventModel).where(NormalizedEventModel.id == event.id).values(outcome="failure"))
    await db_session.commit()
    db_session._sync.expire_all()

    after = await check_case_integrity(db_session, case.id, lead.id, lead.username)
    # The raw-digest checks cannot see it (this fixture seeds a placeholder digest, so compare with the result before the edit).
    assert after["changed"] == before["changed"] and after["missing"] == before["missing"]
    assert after["synthesis_anchor"]["status"] == "differs"
    stored = (await db_session.execute(
        select(CaseAuditEventModel).where(CaseAuditEventModel.case_id == case.id, CaseAuditEventModel.action == "case_evidence_integrity_check")
        .order_by(CaseAuditEventModel.created_at.desc())
    )).scalars().first()
    assert stored.details["synthesis_anchor"]["status"] == "differs"


@pytest.mark.anyio
async def test_case_without_synthesis_says_so(db_session, app_instance):
    _token, lead = await seed_analyst_with_token(db_session, prefix="c02none", username="c02none", global_role="analyst_tier_2")
    case = await seed_case_with_lead(db_session, lead=lead)
    result = await check_case_integrity(db_session, case.id, lead.id, lead.username)
    assert result["synthesis_anchor"]["status"] == "no_synthesis"
