"""
ADR-029 (APPROVED 2026-12-08, option 1): the 1,000-item evidence cap stays, and correlation refuses (never truncates) a run that
would build more than ``MAX_LINKS_PER_RUN`` pairwise links. A completed run is unchanged; a refused run has no verdict, stores
nothing, and says why (same 413 class as the evidence cap, a message naming links). The sufficiency gate is not involved.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.models.case import CaseAuditEventModel
from app.modules.correlation import correlator
from app.modules.correlation.correlator import MAX_LINKS_PER_RUN, LinkBudgetExceeded, correlate
from app.modules.correlation.demo_data import intrusion_chain
from app.modules.correlation.models import CorrelationEvent
from app.services import analysis_executor
from app.services.multisource_investigation_service import MAX_EVIDENCE_PER_RUN
from tests.unit.test_multisource_api import (  # noqa: F401  (fixtures and helpers)
    START,
    Keep,
    anyio_backend,
    app_instance,
    auth_settings,
    bearer,
    setup,
)

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def dense(n: int) -> list[CorrelationEvent]:
    """n distinct events one second apart sharing host, user and an internal IP: every pair links (the measured worst shape)."""
    return [
        CorrelationEvent(
            event_key=uuid.uuid5(uuid.NAMESPACE_URL, f"dense-{i}"), record_index=i, source_type="generic_siem", provider="p",
            timestamp=T0 + timedelta(seconds=i), title=f"event {i}", category="discovery", severity="low", host="ws-01", user="alice",
            src_ip="10.0.0.5", raw_sha256=hashlib.sha256(f"dense-{i}".encode()).hexdigest(),
            entities=(("host", "ws-01"), ("user", "alice"), ("ip", "10.0.0.5")),
        )
        for i in range(n)
    ]


def test_the_evidence_cap_and_the_link_budget_are_both_in_place():
    assert MAX_EVIDENCE_PER_RUN == 1000
    assert MAX_LINKS_PER_RUN == 250_000


def test_a_run_within_the_budget_is_unchanged_and_one_link_over_is_refused():
    events = dense(30)                                   # 435 pairwise links
    full = correlate(events)
    assert len(full.links) == 435
    assert correlate(events, max_links=435).model_dump() == full.model_dump()   # exactly at the budget: identical result
    with pytest.raises(LinkBudgetExceeded) as exc:
        correlate(events, max_links=434)
    assert str(exc.value).startswith("CORRELATION_LINK_BUDGET_EXCEEDED")


def test_a_dense_case_over_the_default_budget_is_refused_quickly_without_building_every_link():
    events = dense(800)                                  # 319,600 links would be needed
    started = time.perf_counter()
    with pytest.raises(LinkBudgetExceeded):
        correlate(events)
    assert time.perf_counter() - started < 60


def test_a_worker_process_refusal_is_recreated_as_the_same_refusal():
    with pytest.raises(LinkBudgetExceeded):
        analysis_executor._raise_from_envelope(("err", "LinkBudgetExceeded", "CORRELATION_LINK_BUDGET_EXCEEDED: more than 1 links"))


@pytest.mark.anyio
async def test_the_api_refuses_with_a_message_naming_links_and_stores_no_result(db_session, app_instance, monkeypatch):
    monkeypatch.setattr(correlator, "MAX_LINKS_PER_RUN", 1)
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="budget1")
    async with Keep(client):
        r = await client.post(START.format(cid=case.id), json={}, headers=bearer(token))
        assert r.status_code == 413, r.text
        assert "correlation link limit" in r.json()["detail"] and "nothing was truncated" in r.json()["detail"]
        assert "Split the case by time range or host" in r.json()["detail"]
        stored = (await db_session.execute(select(CaseAuditEventModel).where(
            CaseAuditEventModel.case_id == case.id, CaseAuditEventModel.action == "case_multisource_investigation"))).scalars().all()
        assert stored == []                                                       # no verdict, no partial result
        st = await client.post(START.format(cid=case.id) + "/stress-test", headers=bearer(token))
        assert st.status_code == 413
