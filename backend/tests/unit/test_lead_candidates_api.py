"""
GET /api/v1/cases/{case_id}/lead-candidates: who the current case lead may hand the case to.

Only the current lead may call it (non-lead member 403, as on every lead-only case route; non-member 404; an ingest account 404,
the case-route anti-enumeration convention enforced by the IDOR matrix). It returns active analysts eligible as lead under the
same predicate transfer_lead uses, excluding the caller, with only analyst_id, username and global_role. Offline (SQLite).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import func, select

from app.models.case import CaseAssignmentModel, CaseAuditEventModel
from tests.unit.test_case_api import (  # noqa: F401  (fixtures)
    app_instance,
    auth_settings,
    seed_analyst_with_token,
)

PATH = "/api/v1/cases/{cid}/lead-candidates"


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _case(client: httpx.AsyncClient, token: str) -> str:
    res = await client.post("/api/v1/cases", headers=_bearer(token), json={"title": "Lead candidates case", "severity": "medium"})
    assert res.status_code == 201, res.text
    return res.json()["id"]


@pytest.mark.anyio
async def test_lead_gets_only_active_eligible_others_with_three_fields(app_instance, db_session):
    lead_tok, lead = await seed_analyst_with_token(db_session, prefix="lcand-lead", username="lc_lead", global_role="analyst_tier_1")
    _, t2 = await seed_analyst_with_token(db_session, prefix="lcand-t2", username="lc_b_tier2", global_role="analyst_tier_2")
    _, admin = await seed_analyst_with_token(db_session, prefix="lcand-adm", username="lc_a_admin", global_role="security_admin")
    await seed_analyst_with_token(db_session, prefix="lcand-t1", username="lc_tier1", global_role="analyst_tier_1")
    await seed_analyst_with_token(db_session, prefix="lcand-ing", username="lc_ingest", global_role="ingest")
    await seed_analyst_with_token(db_session, prefix="lcand-off", username="lc_off_tier2", global_role="analyst_tier_2", is_active=False)
    transport = httpx.ASGITransport(app=app_instance)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cid = await _case(client, lead_tok)
        audit_before = (await db_session.execute(select(func.count()).select_from(CaseAuditEventModel))).scalar_one()
        res = await client.get(PATH.format(cid=cid), headers=_bearer(lead_tok))
    assert res.status_code == 200, res.text
    body = res.json()
    assert body == [
        {"analyst_id": str(admin.id), "username": "lc_a_admin", "global_role": "security_admin"},
        {"analyst_id": str(t2.id), "username": "lc_b_tier2", "global_role": "analyst_tier_2"},
    ]
    assert all(set(item) == {"analyst_id", "username", "global_role"} for item in body)
    assert "@example.com" not in res.text
    assert str(lead.id) not in res.text
    # read-only: no audit row written
    audit_after = (await db_session.execute(select(func.count()).select_from(CaseAuditEventModel))).scalar_one()
    assert audit_after == audit_before


@pytest.mark.anyio
async def test_eligible_caller_is_excluded(app_instance, db_session):
    lead_tok, lead = await seed_analyst_with_token(db_session, prefix="lcex-lead", username="lcex_lead", global_role="analyst_tier_2")
    transport = httpx.ASGITransport(app=app_instance)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cid = await _case(client, lead_tok)
        res = await client.get(PATH.format(cid=cid), headers=_bearer(lead_tok))
    assert res.status_code == 200
    assert all(item["analyst_id"] != str(lead.id) for item in res.json())


@pytest.mark.anyio
async def test_every_listed_candidate_is_accepted_by_the_transfer(app_instance, db_session):
    lead_tok, _ = await seed_analyst_with_token(db_session, prefix="lcok-lead", username="lcok_lead", global_role="analyst_tier_2")
    _, target = await seed_analyst_with_token(db_session, prefix="lcok-t2", username="lcok_t2", global_role="analyst_tier_2")
    transport = httpx.ASGITransport(app=app_instance)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cid = await _case(client, lead_tok)
        listed = (await client.get(PATH.format(cid=cid), headers=_bearer(lead_tok))).json()
        assert [c["analyst_id"] for c in listed] == [str(target.id)]
        moved = await client.post(f"/api/v1/cases/{cid}/lead", headers=_bearer(lead_tok),
                                  json={"target_analyst_id": listed[0]["analyst_id"], "reason": "Handing over for second review"})
        assert moved.status_code == 200, moved.text
        # the former lead is now an investigator and may no longer list candidates
        assert (await client.get(PATH.format(cid=cid), headers=_bearer(lead_tok))).status_code == 403


@pytest.mark.anyio
async def test_non_lead_member_403_and_non_member_404(app_instance, db_session):
    lead_tok, _ = await seed_analyst_with_token(db_session, prefix="lcacc-lead", username="lcacc_lead", global_role="analyst_tier_2")
    inv_tok, inv = await seed_analyst_with_token(db_session, prefix="lcacc-inv", username="lcacc_inv", global_role="analyst_tier_2")
    out_tok, _ = await seed_analyst_with_token(db_session, prefix="lcacc-out", username="lcacc_out", global_role="security_admin")
    transport = httpx.ASGITransport(app=app_instance)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cid = await _case(client, lead_tok)
        staffed = await client.post(f"/api/v1/cases/{cid}/assignments", headers=_bearer(lead_tok),
                                    json={"analyst_id": str(inv.id), "case_role": "investigator"})
        assert staffed.status_code == 201
        assert (await client.get(PATH.format(cid=cid), headers=_bearer(inv_tok))).status_code == 403
        real = await client.get(PATH.format(cid=cid), headers=_bearer(out_tok))
        ghost = await client.get(PATH.format(cid=uuid.uuid4()), headers=_bearer(out_tok))
        assert real.status_code == ghost.status_code == 404
        assert real.json()["detail"] == ghost.json()["detail"]
        assert (await client.get(PATH.format(cid=cid))).status_code == 401


@pytest.mark.anyio
async def test_ingest_account_is_refused_even_with_an_assignment_row(app_instance, db_session):
    lead_tok, _ = await seed_analyst_with_token(db_session, prefix="lcing-lead", username="lcing_lead", global_role="analyst_tier_2")
    ing_tok, sensor = await seed_analyst_with_token(db_session, prefix="lcing-s", username="lcing_s", global_role="ingest")
    transport = httpx.ASGITransport(app=app_instance)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        cid = await _case(client, lead_tok)
        db_session.add(CaseAssignmentModel(id=uuid.uuid4(), case_id=uuid.UUID(cid), analyst_id=sensor.id, case_role="investigator",
                                           assigned_at=datetime.now(timezone.utc)))
        await db_session.commit()
        res = await client.get(PATH.format(cid=cid), headers=_bearer(ing_tok))
    assert res.status_code == 404
    assert "lcing_lead" not in res.text
