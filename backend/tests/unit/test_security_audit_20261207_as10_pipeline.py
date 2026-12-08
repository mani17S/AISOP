"""
Security audit 2026-12-07, AS-10 follow-up: the global (time-window) investigation pipeline must treat undated events as undated.

An event without a usable time is stored with its INGESTION time in ``event_timestamp`` (the column is NOT NULL) and flagged in the
payload (``event_timestamp_is_ingestion_time`` from Sysmon ingest, or a non-dated ``time_status`` from the domain import). It matches a
time window by ingestion time only, so, as on the case path, it must not appear in the time-ordered context; it is disclosed as
UNDATED_OBSERVATIONS in the context and in the analyst-facing output (deterministic, LLM disabled/failing).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest

from app.models.evidence import NormalizedEventModel, RawEvidence
from app.modules.ai.llm.exceptions import LLMConnectionError
from app.schemas.investigation import InvestigationSynthesizeRequest
from app.services.investigation_service import InvestigationPipelineService
from tests.unit.test_security_review_20261207_llm_hardening import _RaisingProvider

T = datetime(2026, 10, 23, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def anyio_backend():
    return "asyncio"


async def _add(db_session, payload: dict, sha: str) -> uuid.UUID:
    raw = RawEvidence(id=uuid.uuid4(), source_type="sysmon", source_identifier="WIN-SRV-01", sha256_hash=sha, raw_payload={"EventID": 1}, ingested_at=T)
    db_session.add(raw)
    ev = NormalizedEventModel(
        id=uuid.uuid4(), raw_evidence_id=raw.id, event_id="1", event_type="process_creation", event_timestamp=T,
        provider="sysmon", action="create", outcome="success", severity="medium", normalized_payload=payload,
    )
    db_session.add(ev)
    return ev.id


@pytest.mark.anyio
async def test_time_window_pipeline_keeps_undated_events_off_the_timeline_and_discloses_them(db_session) -> None:
    dated = await _add(db_session, {"process_name": "powershell.exe", "event_timestamp_is_ingestion_time": False}, "a" * 64)
    sysmon_undated = await _add(db_session, {"process_name": "cmd.exe", "time_status": "missing", "event_timestamp_is_ingestion_time": True}, "b" * 64)
    domain_undated = await _add(db_session, {"process_name": "rundll32.exe", "time_status": "invalid"}, "c" * 64)
    await db_session.commit()

    service = InvestigationPipelineService(llm_provider=_RaisingProvider(LLMConnectionError("down")))
    req = InvestigationSynthesizeRequest(
        time_window_start=datetime(2026, 10, 23, 9, 0, 0, tzinfo=timezone.utc),
        time_window_end=datetime(2026, 10, 23, 11, 0, 0, tzinfo=timezone.utc),
    )
    result, context = await service.synthesize_investigation_with_context(db_session, req)

    ids = {e.event_uuid for e in context.events}
    assert dated in ids
    assert sysmon_undated not in ids and domain_undated not in ids
    flag = "UNDATED_OBSERVATIONS: 2 observation(s) have no usable event time and were not placed on the timeline"
    assert flag in context.uncertainty_flags
    assert flag in result.output.uncertainty_and_data_gaps
