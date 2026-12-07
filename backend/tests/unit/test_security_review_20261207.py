"""
Regression tests for the API and database security review of 2026-12-07 (offline: ASGI transport and SQLite only).

F1  POST /cases/{id}/detections/review had no request-body cap. FastAPI reads and parses the whole body BEFORE it runs the
    authentication dependency, so an unauthenticated client could make the server buffer an arbitrarily large body.
F2  GET /cases and GET /cases/{id}/evidence passed an unbounded page number straight into OFFSET; a huge page overflowed the
    database integer and became a 500 instead of an empty page.
F3  The alert triage keyword search placed the user's text inside an ILIKE pattern without escaping, so '%' and '_' acted as
    wildcards (a search for "50%off" also matched "50Xoff").
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx
import pytest

from app.main import app as real_app
from app.models.analyst import Analyst
from app.models.case import CaseAssignmentModel, CaseEvidenceModel, CaseModel
from app.models.evidence import NormalizedEventModel, RawEvidence
from app.core.rbac import CaseRole
from app.services.alert_query_service import AlertQueryService
from app.services.case_service import CaseService

MiB = 1024 * 1024
CASE = "00000000-0000-0000-0000-000000000000"
HUGE_PAGE = 10**19  # (page - 1) * limit is far beyond a signed 64-bit OFFSET


@pytest.fixture
def anyio_backend():
    return "asyncio"


# ── F1 ───────────────────────────────────────────────────────────────────────
@pytest.mark.anyio
async def test_detection_review_body_is_capped_before_authentication():
    async def streamed():
        yield b'{"note":"'
        for _ in range(3):
            yield b"x" * MiB
        yield b'"}'

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=real_app), base_url="http://t") as c:
        declared = await c.post(f"/api/v1/cases/{CASE}/detections/review", content=b"x" * (2 * MiB), headers={"content-type": "application/json"})
        chunked = await c.post(f"/api/v1/cases/{CASE}/detections/review", content=streamed(), headers={"content-type": "application/json"})
        small = await c.post(f"/api/v1/cases/{CASE}/detections/review", json={"decision": "approved"})
    for r in (declared, chunked):
        assert r.status_code == 413 and r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert small.status_code == 401  # an ordinary small body still reaches authentication


# ── F2 ───────────────────────────────────────────────────────────────────────
async def _seed_case_with_one_event(db_session) -> tuple[uuid.UUID, uuid.UUID]:
    analyst_id, case_id, raw_id, ev_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    db_session.add(Analyst(id=analyst_id, username="sr_lead", email="sr_lead@aisop.local", global_role="analyst_tier_2", is_active=True))
    db_session.add(CaseModel(id=case_id, case_number="CASE-20261207-SR01", title="Review case", severity="high", status="open"))
    db_session.add(CaseAssignmentModel(id=uuid.uuid4(), case_id=case_id, analyst_id=analyst_id, case_role="lead"))
    db_session.add(RawEvidence(id=raw_id, source_type="sysmon", source_identifier="host-1", sha256_hash="a" * 64, raw_payload={"k": "v"}))
    db_session.add(NormalizedEventModel(
        id=ev_id, raw_evidence_id=raw_id, event_id="1", event_type="process_creation",
        event_timestamp=datetime(2026, 12, 1, tzinfo=timezone.utc), normalized_payload={"k": "v"},
    ))
    db_session.add(CaseEvidenceModel(id=uuid.uuid4(), case_id=case_id, evidence_id=ev_id, linked_by_analyst_id=analyst_id))
    await db_session.commit()
    return analyst_id, case_id


@pytest.mark.anyio
async def test_case_list_page_beyond_the_end_is_empty_not_an_offset_overflow(db_session):
    analyst_id, _case_id = await _seed_case_with_one_event(db_session)
    items, total = await CaseService().list_cases_for_analyst(session=db_session, analyst_id=analyst_id, page=HUGE_PAGE, limit=50)
    assert items == [] and total == 1
    items, total = await CaseService().list_cases_for_analyst(session=db_session, analyst_id=analyst_id, page=1, limit=50)
    assert len(items) == 1 and total == 1


@pytest.mark.anyio
async def test_case_evidence_page_beyond_the_end_is_empty_not_an_offset_overflow(db_session):
    _analyst_id, case_id = await _seed_case_with_one_event(db_session)
    items, total = await CaseService().list_case_evidence(session=db_session, case_id=case_id, case_role=CaseRole.LEAD, page=HUGE_PAGE, limit=50)
    assert items == [] and total == 1
    items, total = await CaseService().list_case_evidence(session=db_session, case_id=case_id, case_role=CaseRole.LEAD, page=1, limit=50)
    assert len(items) == 1 and total == 1


# ── F3 ───────────────────────────────────────────────────────────────────────
def _alert(db_session, event_id: str, n: int) -> None:
    raw_id = uuid.uuid4()
    db_session.add(RawEvidence(id=raw_id, source_type="edr_malware", source_identifier="host-1", sha256_hash=f"{n:064x}", raw_payload={"n": n}))
    db_session.add(NormalizedEventModel(
        id=uuid.uuid4(), raw_evidence_id=raw_id, event_id=event_id, event_type="alert.malware", action="alert_triggered",
        provider="vendor", severity="high", event_timestamp=datetime(2026, 12, 1, tzinfo=timezone.utc), normalized_payload={"n": n},
    ))


@pytest.mark.anyio
@pytest.mark.parametrize("search, expected", [("50%off", {"50%off"}), ("a_b", {"a_b"}), ("50", {"50%off", "50Xoff"})])
async def test_alert_search_treats_like_wildcards_as_literal_text(db_session, search, expected):
    for n, event_id in enumerate(("50%off", "50Xoff", "a_b", "aXb"), start=1):
        _alert(db_session, event_id, n)
    await db_session.commit()
    page = await AlertQueryService().list_alerts(session=db_session, page=1, limit=50, search=search)
    assert {item.source_alert_id for item in page.items} == expected
