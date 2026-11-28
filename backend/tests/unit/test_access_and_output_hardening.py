"""
Report output neutralisation, re-checks after a long run, case access by role, rate-limit identity, model allowlist and the
security-event row cap. Offline (SQLite harness, scripted model).
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, select, update
from starlette.requests import Request

from app.middleware.rate_limit import RateLimitMiddleware
from app.models.case import CaseAssignmentModel, CaseAuditEventModel, CaseModel
from app.models.security_event import SecurityEventModel
from app.modules.ai.prompt_builder import validate_local_model_override
from app.modules.ai.reporting.synthesizer import DeterministicReportSynthesizer
from app.modules.correlation.demo_data import intrusion_chain
from app.services import multisource_investigation_service as MS
from app.services import security_event_service as SES
from app.core.security_events import SecurityEventBuffer
from tests.unit.test_case_synthesis_api import build_valid_llm_json  # noqa: F401
from tests.unit.test_deterministic_report_synthesizer import _make_sample_context, _make_sample_validation_result
from tests.unit.test_multisource_api import (  # noqa: F401  (fixtures and helpers)
    START,
    Keep,
    ScriptedProvider,
    anyio_backend,
    app_instance,
    auth_settings,
    bearer,
    seed_analyst_with_token,
    setup,
)

HOSTILE = "![t](http://evil.example/p) <img src=x> [go](http://evil.example)"


def _no_active_markup(markdown: str) -> None:
    markdown = re.sub(r"(`+)[^\n]*?\1", "", markdown)  # text inside a code span is shown, never rendered
    assert "<img" not in markdown and "![t](" not in markdown and "[go](" not in markdown


# ── report output ───────────────────────────────────────────────────────────
def test_case_report_neutralises_untrusted_values():
    inv, ev = uuid.uuid4(), uuid.uuid4()
    ctx = _make_sample_context(inv, ev)
    hostile_event = ctx.events[0].model_copy(update={"source_identifier": HOSTILE + "\n# Injected heading"})
    result = _make_sample_validation_result(inv, ev, ctx.reproducibility.context_sha256, actions=[HOSTILE], uncertainty_gaps=[HOSTILE])
    output = result.output.model_copy(update={"investigation_summary": HOSTILE, "model_identifier": "m`\n# Injected heading"})
    bundle = DeterministicReportSynthesizer().synthesize_bundle(
        result.model_copy(update={"output": output}), None, events=[hostile_event])
    for markdown in (bundle.markdown_executive, bundle.markdown_technical, bundle.markdown_detection):
        _no_active_markup(markdown)
        assert "\n# Injected heading" not in markdown


class HostileSummary(ScriptedProvider):
    async def generate(self, request):
        import json

        response = await super().generate(request)
        body = json.loads(response.content)
        body["investigation_summary"] = HOSTILE
        return response.model_copy(update={"content": json.dumps(body)})


@pytest.mark.anyio
async def test_multisource_report_neutralises_the_model_summary(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), provider=HostileSummary(), prefix="hoA")
    async with Keep(client):
        created = await client.post(START.format(cid=case.id), json={"use_llm": True}, headers=bearer(token))
    assert created.status_code == 201, created.text
    reports = [i["report_markdown"] for i in created.json()["incidents"] if i["llm"] is not None]
    assert reports and any("evil.example" in r for r in reports)
    for markdown in reports:
        _no_active_markup(markdown)


# ── re-check after the run ──────────────────────────────────────────────────
@pytest.mark.parametrize("change, expected", [("close_case", 409), ("remove_assignment", 404), ("downgrade_to_viewer", 404)])
@pytest.mark.anyio
async def test_a_run_is_not_stored_when_case_or_access_changed_meanwhile(db_session, app_instance, monkeypatch, change, expected):
    client, token, lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix=f"ho{change[:3]}")
    case_id, lead_id = case.id, lead.id
    real = MS.run_workflow

    async def changing(*args, **kwargs):
        result = await real(*args, **kwargs)
        statement = {
            "close_case": update(CaseModel).where(CaseModel.id == case_id).values(status="closed"),
            "remove_assignment": delete(CaseAssignmentModel).where(CaseAssignmentModel.analyst_id == lead_id),
            "downgrade_to_viewer": update(CaseAssignmentModel).where(CaseAssignmentModel.analyst_id == lead_id).values(case_role="viewer"),
        }[change]
        await db_session.execute(statement)
        await db_session.commit()
        return result

    monkeypatch.setattr(MS, "run_workflow", changing)
    monkeypatch.setattr(MS.analysis_executor, "enabled", lambda: False)
    async with Keep(client):
        response = await client.post(START.format(cid=case_id), json={}, headers=bearer(token))
    assert response.status_code == expected, response.text
    rows = (await db_session.execute(select(CaseAuditEventModel).where(
        CaseAuditEventModel.case_id == case_id, CaseAuditEventModel.action == "case_multisource_investigation"))).scalars().all()
    assert rows == []


# ── case access by global role ──────────────────────────────────────────────
@pytest.mark.anyio
async def test_an_ingest_account_cannot_be_staffed_or_read_a_case(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="hoI")
    sensor_token, sensor = await seed_analyst_with_token(db_session, prefix="hoIs", username="hoIs", global_role="ingest")
    async with Keep(client):
        refused = await client.post(f"/api/v1/cases/{case.id}/assignments", headers=bearer(token),
                                    json={"analyst_id": str(sensor.id), "case_role": "viewer"})
        assert refused.status_code == 400, refused.text
        # an assignment that already exists gives no access either
        db_session.add(CaseAssignmentModel(id=uuid.uuid4(), case_id=case.id, analyst_id=sensor.id, case_role="viewer",
                                           assigned_at=datetime.now(timezone.utc)))
        await db_session.commit()
        for path in ("", "/evidence", "/activity"):
            assert (await client.get(f"/api/v1/cases/{case.id}{path}", headers=bearer(sensor_token))).status_code == 404, path


# ── rate-limit identity ─────────────────────────────────────────────────────
def test_respelling_the_credential_header_does_not_change_the_rate_limit_bucket():
    limiter = RateLimitMiddleware(app=None)
    token = "aisop_live_" + "a" * 16 + "_" + "b" * 64

    def identify(name: bytes, value: str) -> str:
        return limiter._resolve_client_identifier(Request({"type": "http", "method": "GET", "path": "/", "headers": [(name, value.encode())]}))

    expected = identify(b"authorization", f"Bearer {token}")
    for value in (f"bearer {token}", f"BEARER    {token}", f"Bearer\t{token}"):
        assert identify(b"authorization", value) == expected, value
    assert identify(b"x-api-key", token) == expected


# ── model allowlist ─────────────────────────────────────────────────────────
def test_model_override_must_be_an_approved_model():
    assert validate_local_model_override("qwen3:4b", "llama3.1:8b") == "qwen3:4b"
    assert validate_local_model_override("configured-model", "configured-model") == "configured-model"
    with pytest.raises(ValueError, match="Invalid model override"):
        validate_local_model_override("some-other-model:70b", "llama3.1:8b")


@pytest.mark.anyio
async def test_case_synthesis_refuses_an_unapproved_model(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), provider=ScriptedProvider(), prefix="hoM")
    async with Keep(client):
        response = await client.post(f"/api/v1/cases/{case.id}/reports/synthesize", headers=bearer(token),
                                     json={"model_override": "some-other-model:70b"})
    assert response.status_code == 422, response.text


# ── security event rows ─────────────────────────────────────────────────────
@pytest.mark.anyio
async def test_security_event_rows_are_capped_and_the_oldest_go_first(db_session, monkeypatch):
    monkeypatch.setattr(SES, "MAX_ROWS_STORED", 3)
    buffer = SecurityEventBuffer()
    start = datetime(2026, 11, 28, 9, 0, tzinfo=timezone.utc)
    for i in range(5):
        buffer.record("auth_failed", f"203.0.113.{i}", "GET", "/api/v1/cases", 401, "agent", when=start + timedelta(minutes=i))
    await SES.flush_security_events(buffer, db_session)
    rows = (await db_session.execute(select(SecurityEventModel))).scalars().all()
    assert sorted(r.source_ip for r in rows) == ["203.0.113.2", "203.0.113.3", "203.0.113.4"]
