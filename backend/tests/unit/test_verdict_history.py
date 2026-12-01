"""Verdict history: how a case's evidence verdict moved between investigation runs, and why (from stored runs only)."""

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.modules.correlation.workflow import analyze
from app.modules.evidence_domains import scenarios as S
from app.services.multisource_investigation_service import MultiSourceInvestigationService
from app.services.verdict_history import describe_history, run_digest
from tests.unit.test_case_synthesis_api import app_instance, auth_settings  # noqa: F401  (fixtures)
from tests.unit.test_multisource_api import Keep, anyio_backend, bearer, setup  # noqa: F401


def _stored(records):
    result = analyze(records, digests=[None] * len(records), event_keys=[uuid.uuid4() for _ in records])
    return json.loads(json.dumps(MultiSourceInvestigationService().build_payload(result, "f" * 64, False), default=str))


def test_a_digest_keeps_only_the_verdict_and_what_explains_it():
    d = run_digest(_stored(S.scenario_c_email_forensic()))
    assert d["verdict"] == "sufficient"
    assert d["records"] == 5 and d["sources"]["mailgw-synthetic"] == 1  # the analyst note is not a machine event
    assert {"T1566.001", "T1055"} <= set(d["techniques"])


def test_the_history_explains_why_the_verdict_moved_between_runs():
    disputed = S.negative_contradiction()
    resolved = disputed[:1]
    t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    runs = [
        {"investigation_id": "r1", "created_at": t0, "actor": "viva_analyst", "details": _stored(resolved)},
        {"investigation_id": "r2", "created_at": t0 + timedelta(hours=1), "actor": "viva_lead", "details": _stored(disputed)},
    ]
    history = describe_history(runs)

    assert [h["investigation_id"] for h in history] == ["r2", "r1"]  # newest first
    latest, first = history
    assert first["change"] is None  # nothing to compare the first run with
    assert latest["verdict"] == "limited" and latest["change"]["verdict"] in ("lower", "same")
    assert latest["change"]["records_added"] == 1
    assert any(c.startswith("CONTRADICTORY_EVIDENCE") for c in latest["change"]["reasons_added"])
    assert latest["change"]["sources_added"] == ["idp-b"]


def test_runs_that_cannot_be_read_are_shown_as_unknown_not_guessed():
    t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
    history = describe_history([{"investigation_id": "bad", "created_at": t0, "actor": None, "details": {"incidents": "garbled"}}])
    assert history[0]["verdict"] is None and history[0]["change"] is None


@pytest.mark.anyio
async def test_endpoint_lists_each_run_and_hides_the_case_from_others(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, [], prefix="hist")
    other_client, other_token, _, _ = await setup(db_session, app_instance, [], prefix="histx")
    base = f"/api/v1/cases/{case.id}"
    async with Keep(client), Keep(other_client):
        records = {"records": S.negative_contradiction()[:1]}
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(token), json=records)).status_code == 201
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(token), json={})).status_code == 201
        more = {"records": S.negative_contradiction()[1:]}
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(token), json=more)).status_code == 201
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(token), json={})).status_code == 201

        r = await client.get(f"{base}/investigations/multisource/history", headers=bearer(token))
        assert r.status_code == 200, r.text
        runs = r.json()["runs"]
        assert len(runs) == 2 and runs[0]["change"]["records_added"] == 1
        assert (await other_client.get(f"{base}/investigations/multisource/history", headers=bearer(other_token))).status_code == 404
