"""
ADR-024 triage priority for single queue alerts (extends ADR-022): bounds, determinism, source-asserted ATT&CK labels ignored, TI cap,
severity and stored rows unchanged, and the additive API field. Offline: SQLite test session and synthetic sample alerts only.
"""

from __future__ import annotations

import copy
import itertools
import json
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, status
from sqlalchemy import select

from app.core.auth import AuthenticatedClient, verify_api_key
from app.core.config import Settings, get_settings
from app.core.rbac import AuthenticatedAnalyst, GlobalRole
from app.db.session import get_db_session
from app.main import create_app
from app.models.evidence import NormalizedEventModel, RawEvidence
from app.modules.correlation.priority import SEVERITY_POINTS, TACTIC_POINTS, TI_POINTS
from app.modules.correlation.triage_priority import (
    LABEL,
    MAX_TRIAGE_SCORE,
    TRIAGE_VERSION,
    TriageInputs,
    compute_triage_priority,
    triage_inputs,
    triage_priority,
)
from app.modules.evidence_domains.ti import IndicatorMatch, StaticIndicatorSet
from app.schemas.alert_ingest import AlertIngestRequest
from app.services.alert_ingestion_service import AlertIngestionService
from app.services.alert_query_service import AlertQueryService

SAMPLES = Path(__file__).resolve().parents[3] / "datasets" / "samples" / "alerts"
KEY = uuid.UUID(int=7)


def _sample(name: str) -> dict[str, Any]:
    return json.loads((SAMPLES / name).read_text(encoding="utf-8"))


def _contrib(p: dict, factor: str) -> int:
    return next(f["contribution"] for f in p["factors"] if f["factor"] == factor)


@pytest.mark.parametrize("sev,tactic,ti", list(itertools.product(
    [*SEVERITY_POINTS, "unknown", ""], [None, *TACTIC_POINTS], [0, 2])))
def test_score_is_bounded_and_p1_is_not_reachable_before_investigation(sev, tactic, ti):
    p = compute_triage_priority(TriageInputs(upstream_severity=sev, tactics=(tactic,) if tactic else (), ti_entities=ti))
    assert 0 <= p["score"] <= MAX_TRIAGE_SCORE == 70
    assert p["band"] in ("P2", "P3", "P4")
    assert p["score"] == sum(f["contribution"] for f in p["factors"])


def test_maximum_and_factor_weights_match_adr_022():
    p = compute_triage_priority(TriageInputs(upstream_severity="critical", tactics=("impact", "discovery"), ti_entities=1))
    assert p["score"] == 70 and p["band"] == "P2"
    assert _contrib(p, "upstream_severity") == SEVERITY_POINTS["critical"]
    assert _contrib(p, "attack_tactic") == TACTIC_POINTS["impact"]
    assert _contrib(p, "threat_intel") == TI_POINTS


def test_investigation_factors_are_listed_as_unknown_with_zero_points():
    p = compute_triage_priority(TriageInputs(upstream_severity="high"))
    by = {f["factor"]: f for f in p["factors"]}
    for name in ("sufficiency_verdict", "independent_sources", "contradictions"):
        assert by[name]["contribution"] == 0
        assert by[name]["source"] == "unknown_before_investigation"
        assert by[name]["detail"].startswith("Unknown before investigation")
    assert p["label"] == LABEL == "Triage priority (before investigation)"
    assert p["priority_version"] == TRIAGE_VERSION == "triage-v1"
    assert "not the incident priority" in p["statement"]


def test_factors_ordered_by_contribution_then_fixed_order():
    p = compute_triage_priority(TriageInputs(upstream_severity="low", tactics=("credential-access",)))
    assert [f["factor"] for f in p["factors"]][:2] == ["attack_tactic", "upstream_severity"]


def test_deterministic_on_a_real_sample():
    raw = _sample("windows_sysmon_alert.json")
    first = triage_priority(raw, None, KEY, "high")
    for _ in range(3):
        assert triage_priority(copy.deepcopy(raw), None, KEY, "high") == first
    # Encoded hidden-window PowerShell: three evidence-backed rules fire on this one record; defense-evasion is the highest tactic.
    assert _contrib(first, "attack_tactic") == TACTIC_POINTS["defense-evasion"]
    assert first["score"] == 42 and first["band"] == "P3"


def test_source_asserted_technique_labels_are_not_scored():
    # The SIEM asserts T1110.003 and T1078.002 (credential access, initial access); no rule can fire on this one record.
    raw = _sample("generic_siem_correlation_alert.json")
    inp = triage_inputs(raw, None, KEY, "critical")
    assert inp.tactics == ()
    assert inp.asserted_labels_ignored == 2
    p = compute_triage_priority(inp)
    assert _contrib(p, "attack_tactic") == 0
    assert "asserted by the source are not scored" in next(f["detail"] for f in p["factors"] if f["factor"] == "attack_tactic")
    assert "source_asserted_attack_labels" in p["not_used"]
    assert p["score"] == SEVERITY_POINTS["critical"]


def test_ti_points_never_move_the_band():
    # 18 + 3 = 21 (P4); TI would make it 26 (P3): band stays P4.
    p = compute_triage_priority(TriageInputs(upstream_severity="medium", tactics=("reconnaissance",), ti_entities=1))
    assert p["score"] == 26 and p["band"] == "P4" and p["ti_band_cap_applied"] is True
    # 40 + 5 = 45 (P3); TI would make it 50 (P2): band stays P3.
    p = compute_triage_priority(TriageInputs(upstream_severity="critical", tactics=("discovery",), ti_entities=3))
    assert p["score"] == 50 and p["band"] == "P3" and p["ti_band_cap_applied"] is True
    # TI alone: 5, P4.
    p = compute_triage_priority(TriageInputs(upstream_severity="informational", ti_entities=1))
    assert p["score"] == TI_POINTS and p["band"] == "P4"
    # TI inside a band: points count, no cap.
    p = compute_triage_priority(TriageInputs(upstream_severity="high", ti_entities=1))
    assert p["score"] == 35 and p["band"] == "P3" and p["ti_band_cap_applied"] is False


def _ti_set(entity_type: str, value: str) -> StaticIndicatorSet:
    s = StaticIndicatorSet()
    s.add(entity_type, value, IndicatorMatch(source="synthetic feed", description="Listed in a synthetic test feed"))
    return s


def test_offline_ti_match_on_the_alert_entities_is_counted_and_external_providers_are_ignored():
    raw = _sample("edr_malware_alert.json")
    sha = raw["sha256"]
    local = _ti_set("file_hash", sha)
    p = triage_priority(raw, None, KEY, "critical", local)
    assert _contrib(p, "threat_intel") == TI_POINTS
    assert sha not in json.dumps(p)  # counts only, never the indicator value

    class External:
        is_local_only = False

        def lookup(self, entity_type: str, value: str):  # pragma: no cover - must never be called
            raise AssertionError("an external provider must not be consulted")

    assert _contrib(triage_priority(raw, None, KEY, "critical", External()), "threat_intel") == 0


@pytest.fixture
def analyst() -> AuthenticatedAnalyst:
    return AuthenticatedAnalyst(analyst_id=uuid.uuid4(), username="t1", global_role=GlobalRole.ANALYST_TIER_1, is_active=True)


@pytest.fixture
def api_app(db_session, analyst) -> FastAPI:
    app = create_app()

    async def override_get_db():
        yield db_session
        await db_session.commit()

    settings = Settings(_env_file=None, API_AUTH_ENABLED=True, API_AUTH_ALLOW_LEGACY_KEYS=True, API_AUTH_KEYS=["c:test-secret-key-12345"])
    app.dependency_overrides[get_db_session] = override_get_db
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[verify_api_key] = lambda: AuthenticatedClient(client_id="t1", authenticated=True, analyst=analyst)
    return app


async def _snapshot(session) -> list[tuple]:
    rows = (await session.execute(select(NormalizedEventModel))).scalars().all()
    raws = (await session.execute(select(RawEvidence))).scalars().all()
    return sorted((str(r.id), r.severity, json.dumps(r.normalized_payload, sort_keys=True, default=str)) for r in rows) + sorted(
        (str(r.id), r.sha256_hash, json.dumps(r.raw_payload, sort_keys=True)) for r in raws)


@pytest.mark.anyio
async def test_service_adds_triage_priority_and_changes_nothing(db_session):
    await AlertIngestionService().ingest_batch(
        db_session, AlertIngestRequest(source_type="sysmon", alerts=[_sample("windows_sysmon_alert.json")]))
    before = await _snapshot(db_session)
    svc = AlertQueryService()
    page = await svc.list_alerts(db_session, page=1, limit=10)
    item = page.items[0]
    tp = item.triage_priority
    assert tp["priority_version"] == "triage-v1" and tp["label"] == LABEL
    assert tp["score"] == SEVERITY_POINTS[item.severity] + TACTIC_POINTS["defense-evasion"]
    detail = await svc.get_alert_detail(db_session, item.id)
    assert detail.triage_priority == tp and detail.severity == item.severity
    assert await _snapshot(db_session) == before  # never stored, severity and payload unchanged


@pytest.mark.anyio
async def test_api_list_and_detail_carry_the_field(api_app, db_session):
    await AlertIngestionService().ingest_batch(
        db_session, AlertIngestRequest(source_type="windows_security", alerts=[_sample("windows_security_event_alert.json")]))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api_app), base_url="http://test") as client:
        resp = await client.get("/api/v1/alerts?limit=10")
        assert resp.status_code == status.HTTP_200_OK
        item = resp.json()["items"][0]
        tp = item["triage_priority"]
        assert tp["band"] in ("P2", "P3", "P4") and tp["scope"] == "single_alert_before_investigation"
        assert tp["score"] == SEVERITY_POINTS[item["severity"]]  # one failed logon: no rule can fire on one record
        detail = (await client.get(f"/api/v1/alerts/{item['id']}")).json()
        assert detail["triage_priority"] == tp
