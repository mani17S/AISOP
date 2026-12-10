"""
Security audit 2026-12-07, AS-28 (source finding A-07): telemetry ingest returned raw exception text, so a database error put
the SQL statement and its parameters into the 200 response. The per-event error now goes through ``safe_exception_text``, as the
alert path already did; the alert hashing error does the same.
"""

from __future__ import annotations

import pytest
from sqlalchemy.exc import DataError

import app.services.alert_ingestion_service as alert_ingestion_module
import app.services.ingestion_service as ingestion_module
from app.schemas.alert_ingest import AlertIngestRequest
from app.schemas.ingest import IngestRequest
from app.services.alert_ingestion_service import AlertIngestionService
from app.services.ingestion_service import IngestionService

_DB_ERROR = DataError(
    "INSERT INTO normalized_events (event_id) VALUES (%(event_id)s)", {"event_id": "X" * 60}, Exception("value too long")
)

_EVENT = {
    "EventID": 1,
    "UtcTime": "2026-09-10 10:00:00.000",
    "Image": "C:\\Windows\\System32\\cmd.exe",
    "CommandLine": "cmd.exe /c whoami",
    "Computer": "HOST-01",
    "User": "CORP\\alice",
    "ProcessId": 1001,
}


def _assert_no_internals(text: str) -> None:
    assert "[SQL:" not in text and "INSERT INTO" not in text and "parameters" not in text and "XXXX" not in text


@pytest.mark.anyio
async def test_telemetry_ingest_error_does_not_echo_sql_or_parameters(db_session, monkeypatch):
    def _boom(_canonical):
        raise _DB_ERROR

    monkeypatch.setattr(ingestion_module, "extract_entities", _boom)
    response = await IngestionService().ingest_batch(
        db_session, IngestRequest(source_type="sysmon", source_identifier="HOST-01", events=[_EVENT])
    )
    assert len(response.errors) == 1
    _assert_no_internals(response.errors[0].error)
    assert response.errors[0].error == "Ingestion failed: the event could not be processed."


@pytest.mark.anyio
async def test_developer_authored_message_still_shown(db_session, monkeypatch):
    def _plain(_canonical):
        raise ValueError("entity list is empty")

    monkeypatch.setattr(ingestion_module, "extract_entities", _plain)
    response = await IngestionService().ingest_batch(
        db_session, IngestRequest(source_type="sysmon", source_identifier="HOST-01", events=[_EVENT])
    )
    assert response.errors[0].error == "Ingestion failed: entity list is empty"


@pytest.mark.anyio
async def test_alert_hash_error_does_not_echo_exception_internals(db_session, monkeypatch):
    def _boom(_alert):
        raise _DB_ERROR

    monkeypatch.setattr(alert_ingestion_module, "compute_sha256", _boom)
    response = await AlertIngestionService().ingest_batch(
        db_session, AlertIngestRequest(source_type="generic_siem", source_identifier="siem-1", alerts=[{"a": 1}])
    )
    assert response.errors, response
    for err in response.errors:
        _assert_no_internals(err.error)
