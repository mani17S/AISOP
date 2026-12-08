"""
Analyst review (human approval record) of a multi-source investigation. Offline, SQLite harness, real API path.

Rules under test: only the case lead can write a review; it is bound to the evidence fingerprint the reviewer saw; it is an append-only
audit row; it becomes "stale" when the case evidence changes; it never changes the investigation; the note is bounded and cleaned.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.models.case import CaseAssignmentModel, CaseAuditEventModel
from app.modules.correlation.demo_data import intrusion_chain
from tests.unit.test_multisource_api import (  # noqa: F401  (fixtures and helpers)
    START,
    Keep,
    add_member,
    anyio_backend,
    app_instance,
    auth_settings,
    bearer,
    ingest,
    link_all_events,
    seed_analyst_with_token,
    setup,
)

REVIEW = "/api/v1/cases/{cid}/investigations/multisource/review"
STATUS = "/api/v1/cases/{cid}/investigations/multisource/status"


async def run_investigation(client, token, case):
    r = await client.post(START.format(cid=case.id), json={}, headers=bearer(token))
    assert r.status_code in (200, 201), r.text
    s = await client.get(STATUS.format(cid=case.id), headers=bearer(token))
    assert s.status_code == 200
    return s.json()


def review_body(status, decision="approved"):
    return {"decision": decision, "evidence_fingerprint": status["evidence_fingerprint"], "investigation_id": status["investigation_id"]}


@pytest.mark.anyio
async def test_lead_review_flow_not_reviewed_then_approved_and_shown_in_status_and_report(db_session, app_instance):
    client, token, lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="rvA")
    runner, _ = await add_member(db_session, case, "rvArun")  # ADR-026: the lead approves a run someone else started
    async with Keep(client):
        status = await run_investigation(client, runner, case)
        assert status["review"]["state"] == "not_reviewed"
        r = await client.post(REVIEW.format(cid=case.id), json={"investigation_id": status["investigation_id"], "decision": "approved", "evidence_fingerprint": status["evidence_fingerprint"], "note": "Checked the timeline against the host log."}, headers=bearer(token))
        assert r.status_code == 200, r.text
        assert r.json()["state"] == "approved" and r.json()["reviewed_by"] == lead.username and r.json()["note"].startswith("Checked")
        after = (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()
        assert after["review"]["state"] == "approved"
        report = (await client.get(f"/api/v1/cases/{case.id}/investigations/multisource/report", headers=bearer(token))).json()
        assert report["review"]["state"] == "approved"


@pytest.mark.anyio
async def test_only_the_case_lead_can_review(db_session, app_instance):
    client, token, lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="rvB")
    tok_inv, inv = await seed_analyst_with_token(db_session, prefix="rvBi", username="rvBi", global_role="analyst_tier_2")
    tok_view, view = await seed_analyst_with_token(db_session, prefix="rvBv", username="rvBv", global_role="analyst_tier_1")
    tok_out, _ = await seed_analyst_with_token(db_session, prefix="rvBo", username="rvBo", global_role="analyst_tier_2")
    for who, role in ((inv, "investigator"), (view, "viewer")):
        db_session.add(CaseAssignmentModel(id=uuid.uuid4(), case_id=case.id, analyst_id=who.id, case_role=role, assigned_at=datetime.now(timezone.utc)))
    await db_session.commit()
    async with Keep(client):
        status = await run_investigation(client, token, case)
        body = review_body(status)
        for t in (tok_inv, tok_view):
            assert (await client.post(REVIEW.format(cid=case.id), json=body, headers=bearer(t))).status_code in (403, 404)
        assert (await client.post(REVIEW.format(cid=case.id), json=body, headers=bearer(tok_out))).status_code in (403, 404)   # not assigned at all
        assert (await client.post(REVIEW.format(cid=case.id), json=body)).status_code in (401, 403)                            # no credentials
        assert (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()["review"]["state"] == "not_reviewed"


@pytest.mark.anyio
async def test_review_must_name_the_fingerprint_the_reviewer_saw(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="rvC")
    async with Keep(client):
        status = await run_investigation(client, token, case)
        wrong = "0" * 64
        assert (await client.post(REVIEW.format(cid=case.id), json={**review_body(status), "evidence_fingerprint": wrong}, headers=bearer(token))).status_code == 409
        good = review_body(status)
        for bad in ({**good, "decision": "maybe"}, {**good, "evidence_fingerprint": "short"}, {**good, "investigation_id": "not-a-uuid"},
                    {k: v for k, v in good.items() if k != "evidence_fingerprint"}, {k: v for k, v in good.items() if k != "investigation_id"},
                    {**good, "note": "x" * 501}, {**good, "extra": 1}):
            assert (await client.post(REVIEW.format(cid=case.id), json=bad, headers=bearer(token))).status_code == 422
        assert (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()["review"]["state"] == "not_reviewed"


@pytest.mark.anyio
async def test_review_without_an_investigation_is_refused(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, [], prefix="rvD")
    async with Keep(client):
        r = await client.post(REVIEW.format(cid=case.id), json={"decision": "approved", "evidence_fingerprint": "a" * 64, "investigation_id": str(uuid.uuid4())}, headers=bearer(token))
        assert r.status_code == 404


@pytest.mark.anyio
async def test_review_goes_stale_when_evidence_changes_and_cannot_be_given_to_the_old_run(db_session, app_instance):
    client, token, lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="rvE")
    runner, _ = await add_member(db_session, case, "rvErun")
    async with Keep(client):
        status = await run_investigation(client, runner, case)
        body = review_body(status)
        assert (await client.post(REVIEW.format(cid=case.id), json=body, headers=bearer(token))).status_code == 200
        extra = {"source_type": "generic_siem", "rule_id": "R-EXTRA-REVIEW", "rule_name": "extra record", "severity": "low", "timestamp": "2026-11-07T09:30:00Z", "host": "x", "user": "y"}
        await ingest(client, [extra])
        await link_all_events(db_session, case, lead)
        after = (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()
        assert after["stale_evidence"] is True and after["review"]["state"] == "stale"
        r = await client.post(REVIEW.format(cid=case.id), json=body, headers=bearer(token))
        assert r.status_code == 409                                                                                          # the evidence moved on


@pytest.mark.anyio
async def test_reviews_are_append_only_audit_rows_the_latest_wins_and_the_note_is_cleaned(db_session, app_instance):
    client, token, lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="rvF")
    runner, _ = await add_member(db_session, case, "rvFrun")
    async with Keep(client):
        status = await run_investigation(client, runner, case)
        first = await client.post(REVIEW.format(cid=case.id), json={**review_body(status, "rejected"), "note": "ok\x07bell\x00nul <b>markup</b>"}, headers=bearer(token))
        assert first.status_code == 200 and first.json()["state"] == "rejected"
        assert "\x07" not in first.json()["note"] and "\x00" not in first.json()["note"]
        second = await client.post(REVIEW.format(cid=case.id), json=review_body(status), headers=bearer(token))
        assert second.status_code == 200 and second.json()["state"] == "approved"
        rows = (await db_session.execute(select(CaseAuditEventModel).where(CaseAuditEventModel.case_id == case.id, CaseAuditEventModel.action == "case_multisource_review"))).scalars().all()
        assert len(rows) == 2                                                                                                # both kept, none edited
        assert (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()["review"]["state"] == "approved"
        # the investigation itself is untouched by a review
        inv_rows = (await db_session.execute(select(CaseAuditEventModel).where(CaseAuditEventModel.case_id == case.id, CaseAuditEventModel.action == "case_multisource_investigation"))).scalars().all()
        assert len(inv_rows) == 1


@pytest.mark.anyio
async def test_review_cannot_attach_to_a_newer_run_the_reviewer_did_not_see(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="rvG")
    runner, _ = await add_member(db_session, case, "rvGrun")
    async with Keep(client):
        seen = await run_investigation(client, runner, case)
        forced = await client.post(START.format(cid=case.id), json={"force": True}, headers=bearer(runner))
        assert forced.status_code == 201 and forced.json()["evidence_fingerprint"] == seen["evidence_fingerprint"]
        newer = forced.json()["investigation_id"]
        assert newer != seen["investigation_id"]
        old = await client.post(REVIEW.format(cid=case.id), json=review_body(seen), headers=bearer(token))
        assert old.status_code == 409, old.text
        made_up = await client.post(REVIEW.format(cid=case.id), json={**review_body(seen), "investigation_id": str(uuid.uuid4())}, headers=bearer(token))
        assert made_up.status_code == 409
        current = (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()
        assert current["investigation_id"] == newer and current["review"]["state"] == "not_reviewed"
        assert (await client.get(f"/api/v1/cases/{case.id}/investigations/multisource/export", headers=bearer(token))).status_code == 409
        assert (await client.post(REVIEW.format(cid=case.id), json=review_body(current), headers=bearer(token))).status_code == 200
        rows = (await db_session.execute(select(CaseAuditEventModel).where(CaseAuditEventModel.case_id == case.id, CaseAuditEventModel.action == "case_multisource_review"))).scalars().all()
        assert [r.details["investigation_audit_id"] for r in rows] == [newer]
