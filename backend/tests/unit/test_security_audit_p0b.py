"""Regression tests for security-audit fixes AS-10, AS-08 and AS-46 (audit 2026-12-07).

AS-10: the Sysmon parser never substitutes the ingestion time for a missing or unparseable event time.
AS-08: the sensor/alert ingest routes reject records declaring an ``aisop.evidence/`` schema; envelopes enter only
       through the case domain-evidence import.
AS-46: threat-intelligence confidence is never invented (Feodo 100, context 0.5); absent stays absent.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from app.models.evidence import NormalizedEventModel, RawEvidence
from app.modules.ai.context_builder.context_builder import InvestigationContextBuilder
from app.modules.ai.prompt_builder.builder import InvestigationPromptBuilder
from app.modules.correlation.normalize import normalize_records
from app.modules.evidence.hasher import compute_sha256
from app.modules.evidence.sysmon_parser import SysmonParser
from app.modules.evidence_domains.adapters import DOMAIN_ENVELOPE_REJECTED, declares_domain_schema, is_domain_record
from app.modules.evidence_domains.model import stored_event_time_unknown
from app.modules.threatintel.feeds.parsers import FeodoTrackerParser
from app.schemas.alert_ingest import AlertIngestRequest
from app.schemas.ingest import IngestRequest
from app.schemas.investigation import ContextEventItem
from app.schemas.threatintel import (
    InvestigationFindingState,
    ObservableType,
    ThreatIntelFindingItem,
    ThreatIntelLookupStatus,
    ThreatVerdict,
)
from app.services.alert_ingestion_service import AlertIngestionService
from app.services.ingestion_service import IngestionService

# ── AS-10 ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "record, status",
    [
        ({"EventID": 1, "Image": "C:\\a.exe", "Provider": "Microsoft-Windows-Sysmon"}, "missing"),
        ({"EventID": 1, "UtcTime": "", "Image": "C:\\a.exe"}, "missing"),
        ({"EventID": 1, "UtcTime": "not-a-time", "Image": "C:\\a.exe"}, "invalid"),
        ({"EventID": 1, "UtcTime": 12345, "Image": "C:\\a.exe"}, "invalid"),
    ],
)
def test_as10_sysmon_missing_or_invalid_time_is_absent_not_now(record, status):
    ev = SysmonParser().parse(record)[0]
    assert ev.timestamp is None
    assert ev.time_status == status


def test_as10_sysmon_utctime_is_valid_and_other_naive_fields_are_disclosed():
    ev = SysmonParser().parse({"EventID": 1, "UtcTime": "2026-09-10 10:00:00.000", "Image": "C:\\a.exe"})[0]
    assert ev.timestamp == datetime(2026, 9, 10, 10, 0, tzinfo=timezone.utc)
    assert ev.time_status == "valid"
    ev2 = SysmonParser().parse({"EventID": 1, "timestamp": "2026-09-10T10:00:00", "Image": "C:\\a.exe"})[0]
    assert ev2.timestamp == datetime(2026, 9, 10, 10, 0, tzinfo=timezone.utc)
    assert ev2.time_status == "naive_assumed_utc"


@pytest.mark.anyio
async def test_as10_undated_sysmon_is_stored_flagged_as_ingestion_time(db_session):
    undated = {"EventID": 1, "Image": "C:\\Windows\\System32\\cmd.exe", "Computer": "HOST-01", "ProcessId": 7}
    dated = {**undated, "ProcessId": 8, "UtcTime": "2026-09-10 10:00:00.000"}
    resp = await IngestionService().ingest_batch(
        db_session, IngestRequest(source_type="sysmon", source_identifier="HOST-01", events=[undated, dated])
    )
    assert resp.total_normalized == 2 and not resp.errors
    rows = (await db_session.execute(select(NormalizedEventModel))).scalars().all()
    by_pid = {r.normalized_payload["process"]["pid"]: r for r in rows}
    u, d = by_pid[7], by_pid[8]
    assert u.normalized_payload["timestamp"] is None
    assert u.normalized_payload["time_status"] == "missing"
    assert u.normalized_payload["event_timestamp_is_ingestion_time"] is True
    assert stored_event_time_unknown(u.normalized_payload) is True
    # The NOT NULL column holds the recorded ingestion time, never presented as an event time.
    raw = (await db_session.execute(select(RawEvidence).where(RawEvidence.id == u.raw_evidence_id))).scalars().one()
    assert u.event_timestamp.replace(tzinfo=None) == raw.ingested_at.replace(tzinfo=None)
    assert d.normalized_payload["event_timestamp_is_ingestion_time"] is False
    assert stored_event_time_unknown(d.normalized_payload) is False


def test_as10_correlation_rejects_undated_sysmon_instead_of_placing_it_now():
    rec = {"EventID": 1, "Image": "C:\\a.exe", "Computer": "H1", "Provider": "Microsoft-Windows-Sysmon"}
    result = normalize_records([rec])
    assert result.events == []
    assert [r.reason for r in result.rejected] in (["TIMESTAMP_MISSING_OR_INVALID"], ["NO_ADAPTER"])


# ── AS-08 ────────────────────────────────────────────────────────────────────

ENVELOPE = {
    "schema": "aisop.evidence/1",
    "rule_name": "looks like a SIEM alert",
    "evidence_type": "identity.signin",
    "source": {"system": "entra"},
}
SIEM_ALERT = {
    "rule_name": "Suspicious logon",
    "severity": "high",
    "timestamp": "2026-09-10T10:00:00Z",
    "host": "HOST-01",
    "alert_id": "A-1",
}


def test_as08_declares_domain_schema_matches_any_envelope_version():
    assert declares_domain_schema(ENVELOPE)
    assert declares_domain_schema({**ENVELOPE, "schema": "aisop.evidence/99"})
    assert not declares_domain_schema(SIEM_ALERT)
    assert not declares_domain_schema({"schema": "ecs/8"})


@pytest.mark.anyio
@pytest.mark.parametrize("chunked", [True, False])
async def test_as08_alert_ingest_rejects_envelope_per_record(db_session, chunked):
    service = AlertIngestionService()
    service.chunked = chunked
    resp = await service.ingest_batch(
        db_session, AlertIngestRequest(source_type="generic_siem", source_identifier="siem-1", alerts=[ENVELOPE, SIEM_ALERT])
    )
    assert [e.alert_index for e in resp.errors] == [0]
    assert resp.errors[0].error.startswith(DOMAIN_ENVELOPE_REJECTED)
    assert resp.total_normalized == 1
    stored = (await db_session.execute(select(RawEvidence))).scalars().all()
    assert all(not is_domain_record(r.raw_payload) for r in stored)
    assert all(r.sha256_hash != compute_sha256(ENVELOPE) for r in stored)


@pytest.mark.anyio
async def test_as08_telemetry_ingest_rejects_envelope_per_record(db_session):
    sysmon = {"EventID": 1, "UtcTime": "2026-09-10 10:00:00.000", "Image": "C:\\a.exe", "Computer": "H1"}
    resp = await IngestionService().ingest_batch(
        db_session, IngestRequest(source_type="sysmon", source_identifier="H1", events=[ENVELOPE, sysmon])
    )
    assert [e.event_index for e in resp.errors] == [0]
    assert resp.errors[0].error.startswith(DOMAIN_ENVELOPE_REJECTED)
    assert resp.total_normalized == 1
    stored = (await db_session.execute(select(RawEvidence))).scalars().all()
    assert len(stored) == 1 and not declares_domain_schema(stored[0].raw_payload)


def test_as08_domain_import_path_still_accepts_envelopes():
    # The domain-evidence import/analysis parser still reads a valid envelope as a domain observation (the accepted route).
    from app.modules.evidence_domains import scenarios as S

    records = S.scenario_a_identity_cloud()
    assert declares_domain_schema(records[0])
    result = normalize_records(records[:1])
    assert result.observations and not result.rejected


# ── AS-46 ────────────────────────────────────────────────────────────────────


def test_as46_feodo_records_carry_no_invented_confidence():
    res = FeodoTrackerParser().parse(
        "# Firstseen_UTC,DstIP,DstPort,C2Status,LastOnline,Malware\n2026-10-01 12:00:00,203.0.113.9,443,online,,Emotet\n"
    )
    assert res.records and all(r.confidence is None for r in res.records)
    assert all(r.verdict == ThreatVerdict.MALICIOUS for r in res.records)  # verdict unchanged


def _event() -> ContextEventItem:
    return ContextEventItem(
        event_uuid=uuid.UUID(int=1),
        raw_evidence_sha256="a" * 64,
        event_id="1",
        event_type="process_creation",
        timestamp_utc=datetime(2026, 9, 10, 10, 0, tzinfo=timezone.utc),
        action="started",
        outcome="success",
        severity="informational",
        source_identifier="HOST-01",
        summary="process_creation started on HOST-01",
        attributes={},
    )


def test_as46_context_and_prompt_say_confidence_not_provided():
    finding = ThreatIntelFindingItem(
        observable_type=ObservableType.IPV4,
        raw_observable="203.0.113.9",
        normalized_observable="203.0.113.9",
        status=ThreatIntelLookupStatus.SUCCESS,
        verdict=ThreatVerdict.MALICIOUS,
        integration_state=InvestigationFindingState.FRESH_MATCH,
        tags=["botnet_c2"],
    )
    ctx = InvestigationContextBuilder().build_structured_context(events=[_event()], threat_intel=[finding])
    assert ctx.threat_intel[0].confidence is None
    assert ctx.threat_intel[0].verdict.value == "malicious"
    content = InvestigationPromptBuilder().build_user_message(ctx).content
    assert 'confidence="not provided"' in content
    assert 'confidence="0.5"' not in content
