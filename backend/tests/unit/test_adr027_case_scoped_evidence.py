"""
ADR-027 (APPROVED 2026-12-08, option A, linking rule (i)): case-imported evidence (``source_type="aisop_evidence"``) is
case-scoped. It is never listed by the global event triage or entity search, and it can be linked to another case only by an
analyst who holds a role on a case that already links it; anyone else gets the exact answer for an unknown id. Sensor telemetry
keeps ADR-014's single global pool. Offline, SQLite harness, real API path.
"""
from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import select

from app.models.case import CaseAuditEventModel
from app.models.evidence import ExtractedEntityModel, NormalizedEventModel, RawEvidence
from app.modules.correlation.demo_data import intrusion_chain
from app.modules.evidence_domains import scenarios as S
from app.services import case_scoped_evidence
from tests.unit.test_multisource_api import (  # noqa: F401  (fixtures and helpers)
    Keep,
    anyio_backend,
    app_instance,
    auth_settings,
    bearer,
    ingest,
    seed_analyst_with_token,
    seed_case_with_lead,
    setup,
)


def _same_refusal(a, b, swap=None):
    """Status, stable code and message equal (the request id differs per request by design)."""
    ja, jb = a.json(), b.json()
    if swap:
        ja = {k: (v.replace(*swap) if isinstance(v, str) else v) for k, v in ja.items()}
        ja["error"] = {k: (v.replace(*swap) if isinstance(v, str) else v) for k, v in ja["error"].items()}
    return (a.status_code, ja["detail"], ja["error"]["code"], ja["error"]["message"]) == \
           (b.status_code, jb["detail"], jb["error"]["code"], jb["error"]["message"])


async def _imported_event(db_session, client, token, case) -> uuid.UUID:
    r = await client.post(f"/api/v1/cases/{case.id}/evidence/domain", headers=bearer(token), json={"records": S.scenario_c_email_forensic()[:2]})
    assert r.status_code == 201, r.text
    return uuid.UUID(r.json()["evidence"][0]["evidence_id"])


class _Log:
    def __init__(self):
        self.calls = []

    def warning(self, message, **kw):
        self.calls.append((message, kw))


@pytest.mark.anyio
async def test_outsider_cannot_list_or_link_case_imported_evidence_and_the_refusal_looks_like_not_found(db_session, app_instance, monkeypatch):
    log = _Log()
    monkeypatch.setattr(case_scoped_evidence, "_log", log)
    client, x_token, x, case_b = await setup(db_session, app_instance, [], prefix="iso1x")
    y_token, y = await seed_analyst_with_token(db_session, prefix="iso1y", username="iso1y", global_role="analyst_tier_1")
    case_a = await seed_case_with_lead(db_session, lead=y)
    async with Keep(client):
        event_id = await _imported_event(db_session, client, x_token, case_b)
        for token in (y_token, x_token):  # excluded from global triage for every global role, members included
            listed = await client.get("/api/v1/evidence/events", params={"source_type": "aisop_evidence"}, headers=bearer(token))
            assert listed.status_code == 200 and listed.json()["total"] == 0 and listed.json()["items"] == []
            everything = (await client.get("/api/v1/evidence/events", params={"limit": 100}, headers=bearer(token))).json()
            assert all(i["source_type"] != "aisop_evidence" for i in everything["items"])

        unknown = uuid.uuid4()
        refused = await client.post(f"/api/v1/cases/{case_a.id}/evidence", json={"evidence_id": str(event_id)}, headers=bearer(y_token))
        missing = await client.post(f"/api/v1/cases/{case_a.id}/evidence", json={"evidence_id": str(unknown)}, headers=bearer(y_token))
        assert refused.status_code == 404 and refused.json()["error"]["code"] == "EVIDENCE_NOT_FOUND"
        assert _same_refusal(refused, missing)

        c1 = await client.post("/api/v1/cases", json={"title": "Outsider case", "severity": "low", "initial_evidence_ids": [str(event_id)]}, headers=bearer(y_token))
        c2 = await client.post("/api/v1/cases", json={"title": "Outsider case", "severity": "low", "initial_evidence_ids": [str(unknown)]}, headers=bearer(y_token))
        assert c1.status_code == 404 and c1.json()["error"]["code"] == "EVIDENCE_NOT_FOUND"
        assert _same_refusal(c1, c2, swap=(str(event_id), str(unknown)))

        links = (await db_session.execute(select(CaseAuditEventModel).where(
            CaseAuditEventModel.case_id == case_a.id, CaseAuditEventModel.action == "evidence_linked"))).scalars().all()
        assert links == []                                                        # nothing linked, nothing in case A's activity
        assert [kw["reason"] for _m, kw in log.calls] == ["CASE_SCOPED_EVIDENCE_NOT_LINKABLE"] * 2
        assert {kw["evidence_id"] for _m, kw in log.calls} == {str(event_id)}


@pytest.mark.anyio
async def test_a_member_of_a_case_that_links_the_record_may_link_it_into_another_case(db_session, app_instance):
    client, x_token, x, case_b = await setup(db_session, app_instance, [], prefix="iso2x")
    case_c = await seed_case_with_lead(db_session, lead=x, title="Second case")
    async with Keep(client):
        event_id = await _imported_event(db_session, client, x_token, case_b)
        r = await client.post(f"/api/v1/cases/{case_c.id}/evidence", json={"evidence_id": str(event_id)}, headers=bearer(x_token))
        assert r.status_code == 201, r.text
        row = (await db_session.execute(select(CaseAuditEventModel).where(
            CaseAuditEventModel.case_id == case_c.id, CaseAuditEventModel.action == "evidence_linked"))).scalars().one()
        assert row.details["evidence_id"] == str(event_id) and row.details["source_type"] == "aisop_evidence"
        created = await client.post("/api/v1/cases", json={"title": "Third case", "severity": "low", "initial_evidence_ids": [str(event_id)]},
                                    headers=bearer(x_token))
        assert created.status_code == 201, created.text


@pytest.mark.anyio
async def test_sensor_telemetry_stays_in_the_global_pool(db_session, app_instance):
    client, _x_token, _x, _case = await setup(db_session, app_instance, [], prefix="iso3x")
    y_token, y = await seed_analyst_with_token(db_session, prefix="iso3y", username="iso3y", global_role="analyst_tier_1")
    case_a = await seed_case_with_lead(db_session, lead=y)
    async with Keep(client):
        await ingest(client, intrusion_chain()[:2])
        listed = (await client.get("/api/v1/evidence/events", headers=bearer(y_token))).json()
        assert listed["total"] >= 1
        sensor_id = (await db_session.execute(select(NormalizedEventModel.id).join(RawEvidence).where(
            RawEvidence.source_type != "aisop_evidence"))).scalars().first()
        r = await client.post(f"/api/v1/cases/{case_a.id}/evidence", json={"evidence_id": str(sensor_id)}, headers=bearer(y_token))
        assert r.status_code == 201, r.text


@pytest.mark.anyio
async def test_entity_search_never_returns_entities_of_case_imported_evidence(db_session, app_instance):
    client, x_token, _x, case_b = await setup(db_session, app_instance, [], prefix="iso4x")
    async with Keep(client):
        event_id = await _imported_event(db_session, client, x_token, case_b)
        raw_id = (await db_session.execute(select(NormalizedEventModel.raw_evidence_id).where(NormalizedEventModel.id == event_id))).scalar_one()
        db_session.add(ExtractedEntityModel(id=uuid.uuid4(), event_id=event_id, raw_evidence_id=raw_id, entity_type="user",
                                            entity_value="confidential.exec", role="observed", attributes={}))
        await db_session.commit()
        r = await client.get("/api/v1/evidence/entities", params={"entity_value": "confidential.exec"}, headers=bearer(x_token))
        assert r.status_code == 200 and r.json()["total"] == 0


def test_every_raw_evidence_writer_has_a_scoping_decision():
    """Guard (ADR-027 test plan): a new ``RawEvidence(`` writer must be classified here, or a case import could escape the rule."""
    root = Path(__file__).resolve().parents[2] / "app"
    writers: dict[str, int] = {}
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        n = len(re.findall(r"(?<![\w.])RawEvidence\(", text))
        n -= len(re.findall(r"class RawEvidence\(", text))
        if n:
            writers[path.relative_to(root).as_posix()] = n
    decided = {
        "services/domain_evidence_service.py": 1,   # case import: source_type="aisop_evidence" (case-scoped)
        "services/ingestion_service.py": 1,         # sensor telemetry, registered parser only (global pool, ADR-014)
        "services/alert_ingestion_service.py": 2,   # sensor alerts, registered adapter only (global pool, ADR-014)
    }
    assert writers == decided
    domain = (root / "services/domain_evidence_service.py").read_text(encoding="utf-8")
    assert f'RawEvidence(source_type="{case_scoped_evidence.CASE_SCOPED_SOURCE_TYPE}"' in domain
