"""
ADR-026 (APPROVED 2026-12-08, option 4): separation of duties for report and detection-rule approval.

The approver must not be the analyst who started the run under review (the run's audit row ``actor_analyst_id``). A security
admin may self-approve only with a break-glass reason, which is stored, returned and printed in the release. Offline, SQLite
harness, real API path.
"""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app.models.case import CaseAuditEventModel
from app.modules.correlation.demo_data import intrusion_chain
from app.modules.evidence_domains import scenarios as S
from tests.unit.test_multisource_api import (  # noqa: F401  (fixtures and helpers)
    START,
    Keep,
    add_member,
    anyio_backend,
    app_instance,
    auth_settings,
    bearer,
    seed_analyst_with_token,
    setup,
)

REVIEW = "/api/v1/cases/{cid}/investigations/multisource/review"
STATUS = "/api/v1/cases/{cid}/investigations/multisource/status"
EXPORT = "/api/v1/cases/{cid}/investigations/multisource/export"


async def _run(client, token, case, **body):
    r = await client.post(START.format(cid=case.id), json=body, headers=bearer(token))
    assert r.status_code in (200, 201), r.text
    return (await client.get(STATUS.format(cid=case.id), headers=bearer(token))).json()


def _body(status, decision="approved", **extra):
    return {"decision": decision, "evidence_fingerprint": status["evidence_fingerprint"], "investigation_id": status["investigation_id"], **extra}


def _refused(r):
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "SELF_APPROVAL_REFUSED"


async def _reviews(db_session, case):
    return (await db_session.execute(select(CaseAuditEventModel).where(
        CaseAuditEventModel.case_id == case.id, CaseAuditEventModel.action == "case_multisource_review"))).scalars().all()


@pytest.mark.anyio
async def test_lead_who_started_the_run_cannot_approve_it_but_may_reject_it(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="sod1")
    async with Keep(client):
        status = await _run(client, token, case)
        _refused(await client.post(REVIEW.format(cid=case.id), json=_body(status), headers=bearer(token)))
        # a break-glass reason does not help a tier-2 lead
        _refused(await client.post(REVIEW.format(cid=case.id), json=_body(status, break_glass_reason="urgent"), headers=bearer(token)))
        assert (await client.get(EXPORT.format(cid=case.id), headers=bearer(token))).status_code == 409
        assert len(await _reviews(db_session, case)) == 0                       # a refusal writes no approval
        # a rejection releases nothing, so the runner may record it
        rej = await client.post(REVIEW.format(cid=case.id), json=_body(status, "rejected"), headers=bearer(token))
        assert rej.status_code == 200 and rej.json()["state"] == "rejected"


@pytest.mark.anyio
async def test_a_different_lead_approves_and_the_review_row_and_export_name_both(db_session, app_instance):
    client, lead_token, lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="sod2")
    inv_token, inv = await add_member(db_session, case, "sod2inv")
    async with Keep(client):
        status = await _run(client, inv_token, case)                            # the investigator starts the run
        ok = await client.post(REVIEW.format(cid=case.id), json=_body(status), headers=bearer(lead_token))
        assert ok.status_code == 200, ok.text
        assert ok.json()["state"] == "approved" and ok.json()["run_by"] == inv.username and ok.json()["break_glass"] is False
        row = (await _reviews(db_session, case))[0]
        assert row.actor_username == lead.username and row.details["runner"] == inv.username
        assert row.details["self_approved"] is False and row.details["break_glass"] is False
        md = (await client.get(EXPORT.format(cid=case.id), headers=bearer(lead_token))).json()["markdown"]
        assert f"Approved by {lead.username}" in md and f"Investigation run by {inv.username}" in md and "break-glass" not in md


@pytest.mark.anyio
async def test_after_transfer_lead_the_new_lead_may_approve_the_old_leads_run(db_session, app_instance):
    client, lead_token, lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="sod3")
    new_token, new_lead = await seed_analyst_with_token(db_session, prefix="sod3new", username="sod3new", global_role="analyst_tier_2")
    async with Keep(client):
        status = await _run(client, lead_token, case)
        t = await client.post(f"/api/v1/cases/{case.id}/lead", json={"target_analyst_id": str(new_lead.id), "reason": "independent review"},
                              headers=bearer(lead_token))
        assert t.status_code == 200, t.text
        ok = await client.post(REVIEW.format(cid=case.id), json=_body(status), headers=bearer(new_token))
        assert ok.status_code == 200 and ok.json()["run_by"] == lead.username and ok.json()["reviewed_by"] == new_lead.username


@pytest.mark.anyio
async def test_a_reused_run_keeps_its_starter_and_a_forced_rerun_makes_the_lead_the_runner(db_session, app_instance):
    client, lead_token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="sod4")
    inv_token, inv = await add_member(db_session, case, "sod4inv")
    async with Keep(client):
        first = await _run(client, inv_token, case)
        reused = await client.post(START.format(cid=case.id), json={}, headers=bearer(lead_token))
        assert reused.status_code == 200 and reused.json()["reused"] is True     # no new row: the investigator stays the runner
        assert (await client.post(REVIEW.format(cid=case.id), json=_body(first), headers=bearer(lead_token))).status_code == 200
        forced = await _run(client, lead_token, case, force=True)
        assert forced["investigation_id"] != first["investigation_id"]
        _refused(await client.post(REVIEW.format(cid=case.id), json=_body(forced), headers=bearer(lead_token)))


@pytest.mark.anyio
@pytest.mark.parametrize("role", ["analyst_tier_1", "analyst_tier_2"])
async def test_break_glass_is_refused_for_tier_1_and_tier_2_leads(db_session, app_instance, role):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), role=role, prefix=f"sod5{role[-1]}")
    async with Keep(client):
        status = await _run(client, token, case)
        _refused(await client.post(REVIEW.format(cid=case.id), json=_body(status, break_glass_reason="single operator demo"), headers=bearer(token)))


@pytest.mark.anyio
async def test_security_admin_self_approval_needs_a_reason_and_is_recorded_and_disclosed(db_session, app_instance):
    client, token, admin, case = await setup(db_session, app_instance, intrusion_chain(), role="security_admin", prefix="sod6")
    async with Keep(client):
        status = await _run(client, token, case)
        _refused(await client.post(REVIEW.format(cid=case.id), json=_body(status), headers=bearer(token)))
        _refused(await client.post(REVIEW.format(cid=case.id), json=_body(status, break_glass_reason=" \x00\x07 "), headers=bearer(token)))
        assert (await client.post(REVIEW.format(cid=case.id), json=_body(status, break_glass_reason="x" * 501), headers=bearer(token))).status_code == 422
        ok = await client.post(REVIEW.format(cid=case.id), json=_body(status, break_glass_reason="Sole operator on call\x07; second lead unavailable"),
                               headers=bearer(token))
        assert ok.status_code == 200, ok.text
        assert ok.json()["break_glass"] is True and ok.json()["break_glass_reason"] == "Sole operator on call; second lead unavailable"
        row = (await _reviews(db_session, case))[0]
        assert row.details["self_approved"] is True and row.details["break_glass"] is True and row.details["runner"] == admin.username
        out = (await client.get(EXPORT.format(cid=case.id), headers=bearer(token))).json()
        assert f"Self-approved under break-glass by {admin.username}. Reason: Sole operator on call; second lead unavailable" in out["markdown"]
        assert out["review"]["break_glass"] is True
        export_row = (await db_session.execute(select(CaseAuditEventModel).where(
            CaseAuditEventModel.case_id == case.id, CaseAuditEventModel.action == "case_multisource_export"))).scalars().one()
        assert export_row.details["break_glass"] is True and export_row.details["run_by"] == admin.username


@pytest.mark.anyio
async def test_detection_rule_approval_is_refused_to_the_runner_and_allowed_to_another_lead(db_session, app_instance):
    client, lead_token, lead, case = await setup(db_session, app_instance, [], prefix="sod7")
    inv_token, inv = await add_member(db_session, case, "sod7inv")
    base = f"/api/v1/cases/{case.id}"
    async with Keep(client):
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(lead_token), json={"records": S.scenario_c_email_forensic()[:5]})).status_code == 201
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(lead_token), json={})).status_code == 201
        payload = (await client.get(f"{base}/detections/candidates", headers=bearer(lead_token))).json()
        rule = next(c for c in payload["candidates"] if c["state"] == "VALIDATED")
        body = {"rule_sha256": rule["rule_sha256"], "decision": "approved", "investigation_id": payload["investigation_id"],
                "evidence_fingerprint": payload["evidence_fingerprint"]}
        _refused(await client.post(f"{base}/detections/review", headers=bearer(lead_token), json=body))
        _refused(await client.post(f"{base}/detections/review", headers=bearer(lead_token), json={**body, "break_glass_reason": "urgent"}))
        # the investigator re-runs (forced): now the lead is not the runner and may approve the rule
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(inv_token), json={"force": True})).status_code == 201
        payload = (await client.get(f"{base}/detections/candidates", headers=bearer(lead_token))).json()
        body = {**body, "investigation_id": payload["investigation_id"]}
        ok = await client.post(f"{base}/detections/review", headers=bearer(lead_token), json=body)
        assert ok.status_code == 200 and ok.json()["state"] == "approved" and ok.json()["run_by"] == inv.username, ok.text
        out = await client.get(f"{base}/detections/{rule['rule_sha256']}/export", headers=bearer(lead_token))
        assert out.status_code == 200 and out.json()["run_by"] == inv.username and out.json()["break_glass"] is False
