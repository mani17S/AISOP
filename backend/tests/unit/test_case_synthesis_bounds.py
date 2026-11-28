"""
Case synthesis stays bounded: an evidence limit, a contradiction detector that does not build one object per record pair, context pruning
that does not re-measure once per dropped event, analysis kept off the event loop, and report severity from rule matches over the stored
records. Offline (SQLite harness, scripted model).
"""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.api.v1.endpoints.cases import get_case_llm_provider
from app.models.case import CaseAuditEventModel, CaseEvidenceModel
from app.models.evidence import NormalizedEventModel
from app.modules.ai.context_builder import context_builder as CB
from app.modules.correlation.demo_data import intrusion_chain
from app.modules.evidence_domains import contradictions as C
from app.modules.evidence_domains import scenarios as S
from app.schemas.investigation import ContextEventItem
from app.services import case_service as CS
from tests.unit.test_case_synthesis_api import MockCaseLLMProvider, build_valid_llm_json
from tests.unit.test_multisource_api import (  # noqa: F401  (fixtures and helpers)
    Keep,
    anyio_backend,
    app_instance,
    auth_settings,
    bearer,
    setup,
)

REPORT = "/api/v1/cases/{cid}/reports/synthesize"
T0 = datetime(2026, 11, 7, 9, 0, tzinfo=timezone.utc)


def _stamp(seconds: int) -> str:
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ── contradiction detector ──────────────────────────────────────────────────
def _temporal_rows(n: int):
    """n records of one stated request, 10 s apart: every pair is a temporal candidate."""
    return [(uuid.UUID(int=i + 1), S.env("identity.signin", "idp-a", {"user": "u.example", "ip": "203.0.113.5", "result": "success"},
                                         t=_stamp(10 * i), eid=f"e{i}", correlation={"issuer": "gw", "id": "c-1"}), f"{i:064x}") for i in range(n)]


def _outcome_rows(n: int):
    """n sign-ins of one user and address at the same instant, alternating result and source: many outcome candidates."""
    return [(uuid.UUID(int=i + 1), S.env("identity.signin", f"idp-{i % 2}", {"user": "u.example", "ip": "203.0.113.5",
                                                                           "result": "success" if i % 2 else "failure"},
                                         t=_stamp(0), eid=f"o{i}"), f"{i:064x}") for i in range(n)]


@pytest.mark.parametrize("rows, wanted_pairs", [
    (_temporal_rows(200), lambda i, j: True),
    (_outcome_rows(200), lambda i, j: (i % 2) != (j % 2)),
], ids=["temporal", "outcome"])
def test_detector_returns_the_first_candidates_without_building_one_per_pair(monkeypatch, rows, wanted_pairs):
    built = {"n": 0}
    real = C.ContradictionCandidate

    def counting(*a, **k):
        built["n"] += 1
        return real(*a, **k)

    monkeypatch.setattr(C, "ContradictionCandidate", counting)
    obs = C.observations_from_stored(rows)
    assert len(obs) == len(rows)
    found = C.detect_contradictions(obs)
    # the same findings as before: all candidate pairs, sorted by their ids, first MAX_CANDIDATES
    ordered = sorted(obs, key=lambda o: (o.event_time, str(o.key)))
    expected = sorted(((str(a.key), str(b.key)) for i, a in enumerate(ordered) for j, b in enumerate(ordered) if j > i and wanted_pairs(i, j)))
    assert [(str(c.evidence_ids[0]), str(c.evidence_ids[1])) for c in found] == expected[: C.MAX_CANDIDATES]
    assert built["n"] == C.MAX_CANDIDATES


# ── context pruning ─────────────────────────────────────────────────────────
def _context_events(n: int) -> list[ContextEventItem]:
    return [ContextEventItem(event_uuid=uuid.UUID(int=i + 1), raw_evidence_sha256=f"{i:064x}", event_id="1", event_type="process_creation",
                             timestamp_utc=T0 + timedelta(seconds=i), action="start", outcome="success", severity="low",
                             source_identifier="host-1", summary="x" * 200) for i in range(n)]


def test_pruning_drops_the_same_events_with_few_measurements(monkeypatch):
    events = _context_events(300)
    root = events[0]
    optional = events[1:]
    # room for the root and the 39 events nearest to it
    limit = CB.measure_evidence_payload(events[:40], CB.aggregate_context_entities(events[:40], []), [], [])[1]
    calls = {"n": 0}
    real = CB.measure_evidence_payload

    def counting(*a, **k):
        calls["n"] += 1
        return real(*a, **k)

    monkeypatch.setattr(CB, "measure_evidence_payload", counting)
    kept, _entities, _ti, _kc, omitted = CB.prune_to_evidence_budget([root], optional, [], [], [], root, max_chars=limit)
    assert [e.event_uuid for e in kept] == [e.event_uuid for e in events[:40]]
    assert omitted == [e.event_uuid for e in reversed(events[40:])]  # farthest from the root is dropped first
    assert calls["n"] <= 15


# ── case synthesis service ──────────────────────────────────────────────────
async def _provider_without_hypotheses(db_session, case_id) -> MockCaseLLMProvider:
    """A scripted model with one claim grounded in the case's earliest record and no ATT&CK hypothesis."""
    stmt = (select(NormalizedEventModel).join(CaseEvidenceModel, NormalizedEventModel.id == CaseEvidenceModel.evidence_id)
            .where(CaseEvidenceModel.case_id == case_id).order_by(NormalizedEventModel.event_timestamp.asc()))
    first = (await db_session.execute(stmt)).scalars().first()
    body = json.loads(build_valid_llm_json(event_uuid=first.id, summary="Activity was recorded.",
                                           claim_text=f"A {first.event_type} event with action {first.action} was recorded."))
    body["mitre_attack_hypotheses"] = []
    return MockCaseLLMProvider(response_template=json.dumps(body))


@pytest.mark.anyio
async def test_synthesis_refuses_more_evidence_than_the_limit(db_session, app_instance, monkeypatch):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="sbA")
    provider = await _provider_without_hypotheses(db_session, case.id)
    app_instance.dependency_overrides[get_case_llm_provider] = lambda: provider
    monkeypatch.setattr(CS, "MAX_EVIDENCE_PER_SYNTHESIS", 3)
    async with Keep(client):
        refused = await client.post(REPORT.format(cid=case.id), json={}, headers=bearer(token))
        assert refused.status_code == 413, refused.text
        assert provider.calls == []
        rows = (await db_session.execute(select(CaseAuditEventModel).where(CaseAuditEventModel.case_id == case.id,
                                                                          CaseAuditEventModel.action == "case_report_synthesized"))).scalars().all()
        assert rows == []
        # the limit applies to the requested time window, so a narrower window still works
        narrow = await client.post(REPORT.format(cid=case.id), headers=bearer(token),
                                   json={"time_window_start": "2026-11-10T09:00:00Z", "time_window_end": "2026-11-10T09:00:15Z"})
        assert narrow.status_code == 200, narrow.text


@pytest.mark.anyio
async def test_analysis_runs_off_the_event_loop(db_session, app_instance, monkeypatch):
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="sbB")
    provider = await _provider_without_hypotheses(db_session, case.id)
    app_instance.dependency_overrides[get_case_llm_provider] = lambda: provider
    loop_thread = threading.get_ident()
    seen: dict[str, int] = {}
    real_detect = CS.detect_contradictions
    real_build = CS.InvestigationContextBuilder.build_structured_context

    def detect(observations):
        seen["detect"] = threading.get_ident()
        return real_detect(observations)

    def build(self, *args, **kwargs):
        seen["build"] = threading.get_ident()
        return real_build(self, *args, **kwargs)

    monkeypatch.setattr(CS, "detect_contradictions", detect)
    monkeypatch.setattr(CS.InvestigationContextBuilder, "build_structured_context", build)
    async with Keep(client):
        r = await client.post(REPORT.format(cid=case.id), json={}, headers=bearer(token))
    assert r.status_code == 200, r.text
    assert seen["detect"] != loop_thread and seen["build"] != loop_thread


@pytest.mark.anyio
async def test_report_severity_comes_from_rules_over_the_stored_records(db_session, app_instance, monkeypatch):
    """The model offers no ATT&CK hypothesis; the success-after-failed-logons rule alone sets the tier."""
    client, token, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="sbC")
    provider = await _provider_without_hypotheses(db_session, case.id)
    app_instance.dependency_overrides[get_case_llm_provider] = lambda: provider
    # A truncated context is always INCONCLUSIVE, so the budget is raised to let all ten records reach the report.
    real_build = CS.InvestigationContextBuilder.build_structured_context
    monkeypatch.setattr(CS.InvestigationContextBuilder, "build_structured_context",
                        lambda self, *a, **k: real_build(self, *a, **k, max_context_chars=200_000))
    async with Keep(client):
        r = await client.post(REPORT.format(cid=case.id), json={}, headers=bearer(token))
    assert r.status_code == 200, r.text
    assert r.json()["is_fallback_active"] is False
    brief = r.json()["executive_brief"]
    assert brief["incident_severity"] in ("high", "critical"), brief
    assert "MAP-T1078-SUCCESS-AFTER-FAILURES" in brief["severity_justification"]
