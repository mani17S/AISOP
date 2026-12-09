"""
Assurance API (GET /api/v1/assurance, GET /api/v1/assurance/gate-check): read-only facts from the running code, for the panel.

Unit level (SQLite, no live services). The LLM probe is replaced by a fake in every test, so no request reaches Ollama.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

import app.api.v1.endpoints.assurance as A
from app.core.config import Settings, get_settings
from app.core.rbac import (
    CaseRole,
    GlobalRole,
    can_create_case,
    can_ingest_telemetry,
    can_update_case_metadata,
    can_view_security_monitoring,
)
from app.db.session import get_db_session
from app.main import create_app
from app.schemas.sufficiency import SUFFICIENCY_RULE_VERSION, ReasonCode
from app.services.assurance_scan import scan_no_automation
from app.services.audit_chain import ChainReport
from tests.unit.test_case_api import seed_analyst_with_token

ROOT = Path(__file__).resolve().parents[3]
URL, GATE_URL = "/api/v1/assurance", "/api/v1/assurance/gate-check"
FAKE_DETAIL = "connect failed to http://internal-llm-host.corp:11434"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture(autouse=True)
def fake_llm_probe(monkeypatch):
    state = {"status": "healthy"}

    async def probe(settings):
        return {"status": state["status"], "provider": "ollama", "model": settings.OLLAMA_MODEL, "detail": FAKE_DETAIL}

    monkeypatch.setattr(A, "probe_llm_provider", probe)
    return state


@pytest.fixture
def app_instance(db_session) -> FastAPI:
    app = create_app()

    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db_session] = override_get_db
    app.dependency_overrides[get_settings] = lambda: Settings(_env_file=None, API_AUTH_ENABLED=True, API_AUTH_ALLOW_LEGACY_KEYS=True,
                                                              API_AUTH_KEYS=["legacy-machine:legacy-machine-key-999"])
    return app


def _client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def _bearer(tok):
    return {"Authorization": f"Bearer {tok}"}


async def _tokens(db_session):
    out = {}
    for role in ("analyst_tier_1", "analyst_tier_2", "security_admin", "ingest"):
        out[role], _ = await seed_analyst_with_token(db_session, prefix=f"assur-{role}", username=f"assur_{role}", global_role=role)
    return out


# ── access ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.anyio
async def test_access_401_without_key_403_for_ingest_and_machine_key_200_for_human_roles(app_instance, db_session, monkeypatch):
    async def fake_report(session):
        return ChainReport(status="intact", chained=3, pre_chain=1, head_seq=3, head_hash="a" * 64)

    monkeypatch.setattr(A, "audit_chain_report", fake_report)
    tok = await _tokens(db_session)
    async with _client(app_instance) as c:
        for url in (URL, GATE_URL):
            assert (await c.get(url)).status_code == 401
            for bad in (tok["ingest"], "legacy-machine-key-999"):
                r = await c.get(url, headers=_bearer(bad))
                assert r.status_code == 403
                assert r.json()["error"]["code"] and "detail" in r.json()
        for role in ("analyst_tier_1", "analyst_tier_2", "security_admin"):
            r = await c.get(URL, headers=_bearer(tok[role]))
            assert r.status_code == 200, role
            body = r.json()
            assert set(body) >= {"generated_at", "gate", "llm", "controls", "roles", "audit_chain", "no_automation", "evaluation", "limits"}
            if role == "security_admin":
                assert body["audit_chain"] == {"visible": True, "status": "intact", "chained_rows": 3, "pre_chain_rows": 1,
                                               "first_break": None, "head_seq": 3}
            else:
                assert body["audit_chain"] == {"visible": False, "status": None, "chained_rows": None, "pre_chain_rows": None,
                                               "first_break": None}


@pytest.mark.anyio
async def test_non_admin_never_runs_the_audit_verifier(app_instance, db_session, monkeypatch):
    calls = []

    async def spy(session):
        calls.append(1)
        return ChainReport(status="intact")

    monkeypatch.setattr(A, "audit_chain_report", spy)
    tok = await _tokens(db_session)
    async with _client(app_instance) as c:
        for role in ("analyst_tier_1", "analyst_tier_2"):
            assert (await c.get(URL, headers=_bearer(tok[role]))).status_code == 200
    assert calls == []


@pytest.mark.anyio
async def test_response_has_no_secret_or_infrastructure_values(app_instance, db_session):
    tok = await _tokens(db_session)
    async with _client(app_instance) as c:
        texts = [(await c.get(u, headers=_bearer(tok["security_admin"]))).text for u in (URL, GATE_URL)]
    for text in texts:
        low = text.lower()
        for marker in ("postgres", "password", "aisop_live_", "aisop_test_", "legacy-machine-key", "11434", "internal-llm-host",
                       "database_url", "secret_value"):
            assert marker not in low, marker
        assert tok["security_admin"] not in text


# ── content ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def test_every_gate_reason_code_has_a_meaning():
    codes = {c.value for c in ReasonCode}
    assert set(A.REASON_MEANINGS) == codes, "add a plain meaning for each new gate reason code (and drop removed ones)"
    assert all(len(m) > 20 and m.endswith(".") for m in A.REASON_MEANINGS.values())
    gate = A._gate_section()
    assert gate["rule_version"] == SUFFICIENCY_RULE_VERSION and gate["llm_required"] is False
    assert [r["code"] for r in gate["reason_codes"]] == [c.value for c in ReasonCode]


def test_roles_reflect_the_rbac_functions():
    roles = {r["role"]: r["permissions"] for r in A._roles_section()}
    assert set(roles) == {r.value for r in GlobalRole}
    for role in GlobalRole:
        p = roles[role.value]
        assert p["create_case"] == can_create_case(role)
        assert p["approve_report"] == can_update_case_metadata(role, CaseRole.LEAD)
        assert p["view_security"] == can_view_security_monitoring(role)
        assert p["ingest_alerts"] == can_ingest_telemetry(role)
    assert roles["ingest"]["ingest_alerts"] and not roles["ingest"]["create_case"]
    assert roles["security_admin"]["view_security"] and not roles["analyst_tier_1"]["view_security"]


@pytest.mark.anyio
async def test_llm_reachability_follows_the_probe_and_never_echoes_its_detail(app_instance, db_session, fake_llm_probe):
    tok = await _tokens(db_session)
    async with _client(app_instance) as c:
        for state, want in (("healthy", True), ("degraded", True), ("unavailable", False), ("disabled", None), ("error", None)):
            fake_llm_probe["status"] = state
            r = await c.get(URL, headers=_bearer(tok["analyst_tier_1"]))
            llm = r.json()["llm"]
            assert llm["reachable"] is want and llm["probe_status"] == state and llm["fallback"] == "deterministic"
            assert FAKE_DETAIL not in r.text


@pytest.mark.anyio
async def test_controls_come_from_live_settings_and_code(app_instance, db_session):
    tok = await _tokens(db_session)
    async with _client(app_instance) as c:
        body = (await c.get(URL, headers=_bearer(tok["analyst_tier_2"]))).json()
    ctl = {x["id"]: x for x in body["controls"]}
    assert ctl["auth_required"]["value"] == "on" and ctl["legacy_keys"]["value"] == "allowed"   # the overridden test settings
    assert ctl["link_budget"]["raw"] == 250_000
    assert ctl["self_approval_refused"]["value"] == "on" and ctl["self_approval_refused"]["check"] == "executed"
    assert ctl["case_create_per_hour"]["raw"] == Settings(_env_file=None).CASE_CREATE_MAX_PER_HOUR
    assert ctl["hosted_llm_ack"]["value"] == "refused"
    assert all(x["source"].startswith("backend/app/") and (ROOT / x["source"]).is_file() for x in body["controls"])
    assert 6 <= len(body["limits"]) <= 10 and all((ROOT / x["doc"]).is_file() for x in body["limits"])


def test_evaluation_reads_committed_files_with_their_sha256():
    import hashlib

    ev = {e["id"]: e for e in A._evaluation_section()}
    g = ev["gate_vs_baselines"]
    assert g["status"] == "measured" and [r[0] for r in g["rows"]] == ["AISOP gate", "B0", "B1", "qwen2.5:1.5b run1", "llama3.2:3b run1"]
    assert g["rows"][0] == ["AISOP gate", "10/65 (15.4%)", "49.3%"]
    assert g["sha256"] == hashlib.sha256((ROOT / g["source_file"]).read_bytes()).hexdigest()
    assert "one annotator" in g["note"] and "held-out" in g["note"]
    a = ev["annotation_comparison"]
    assert a["status"] == "exploratory" and a["note"] == "AI-generated annotations (Claude 17, GPT-6 67). Not human inter-rater reliability."
    assert ["owner vs gate", 67, 33, 0.0039] in a["rows"]


def test_missing_result_file_is_reported_unavailable(monkeypatch, tmp_path):
    monkeypatch.setattr(A, "REPO_ROOT", tmp_path)
    for e in A._evaluation_section():
        assert e["status"] == "unavailable" and e["rows"] == [] and e["sha256"] is None


def test_no_automation_scan_is_clean_and_matches_panel_proof_p15():
    r = scan_no_automation()
    assert (r["shell_calls"], r["action_functions"], r["action_routes"], r["playbooks_executable"]) == (0, 0, 0, 0)
    assert r["outbound_http_unexpected"] == [] and r["playbooks_markdown"] >= 1
    assert all(m.startswith("app/") for m in r["outbound_http_modules"])
    spec = importlib.util.spec_from_file_location("panel_proof_for_test", ROOT / "scripts" / "panel_proof.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    text = mod.p15(None)  # raises ProofFail on any hit
    assert re.search(r"scanned (\d+) ", text).group(1) == str(r["modules_scanned"])
    assert f"{len(r['outbound_http_modules'])} allow-listed" in text


# ── gate-check ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
EXPECTED = {
    "independent_sources": ("SUFFICIENT", []),
    "relayed_copies": ("LIMITED", ["DUPLICATE_EVIDENCE_COLLAPSED", "UNCORROBORATED_QUESTION"]),
    "same_submitter": ("LIMITED", ["SAME_SUBMITTER_ONLY"]),
    "contradiction": ("LIMITED", ["CONTRADICTORY_EVIDENCE:outcome"]),
    "threat_intel_only": ("SUFFICIENT", []),
    "analyst_note_only": ("LIMITED", ["UNCORROBORATED_QUESTION"]),
    "no_relevant_evidence": ("INSUFFICIENT", ["IRRELEVANT_EVIDENCE_EXCLUDED", "NO_RELEVANT_EVIDENCE"]),
}


@pytest.mark.anyio
async def test_gate_check_scenarios_are_computed_and_match_expected(app_instance, db_session):
    tok = await _tokens(db_session)
    async with _client(app_instance) as c:
        r = await c.get(GATE_URL, headers=_bearer(tok["analyst_tier_1"]))
    assert r.status_code == 200
    body = r.json()
    assert body["rule_version"] == SUFFICIENCY_RULE_VERSION and body["duration_ms"] >= 0
    got = {s["id"]: s for s in body["scenarios"]}
    assert list(got) == list(EXPECTED)
    for sid, (verdict, codes) in EXPECTED.items():
        s = got[sid]
        assert (s["verdict"], s["reason_codes"]) == (verdict, codes), sid
        assert s["expected_verdict"] == verdict and s["matches_expected"] is True, sid
        assert s["setup"] and s["what_it_shows"] and s["title"]
    assert got["relayed_copies"]["counts"] == {"records": 4, "evidence_units": 1, "corroborating": 0}
    assert got["same_submitter"]["compared_verdict"] == "SUFFICIENT"
    assert got["contradiction"]["compared_verdict"] == "SUFFICIENT"
    ti = got["threat_intel_only"]
    assert ti["compared_with"] == "independent_sources" and ti["identical_assessment"] is True and ti["ti_enrichments"] >= 1


def test_gate_check_matches_expected_flag_turns_false_when_the_gate_disagrees(monkeypatch):
    from app.schemas.sufficiency import SufficiencyVerdict

    real = A.evaluate_sufficiency

    def wrong(ctx, *a, **k):
        return real(ctx).model_copy(update={"verdict": SufficiencyVerdict.SUFFICIENT})

    monkeypatch.setattr(A, "evaluate_sufficiency", wrong)
    nr = next(s for s in A.run_gate_scenarios() if s["id"] == "no_relevant_evidence")
    assert nr["verdict"] == "SUFFICIENT" and nr["matches_expected"] is False


def test_no_relevant_context_agrees_with_the_evaluation_case_builder():
    """The endpoint cannot import the evaluation module (architecture rule); its context must give the same verdict as that builder."""
    import hashlib

    from app.modules.ai.guardrails.sufficiency_gate import evaluate_sufficiency
    from app.modules.evaluation.sufficiency_evaluator import build_context_from_case

    case = {"case_id": "assurance-nr", "base_time_utc": "2026-11-08T10:00:00+00:00",
            "events": [{"key": "e1", "raw_evidence_sha256": hashlib.sha256(b"aisop-assurance-logon").hexdigest(), "event_id": "4624",
                        "event_type": "authentication", "timestamp_offset_s": 60, "action": "logon", "outcome": "success",
                        "source_identifier": "ws-other-09.corp.example", "summary": "Synthetic logon"}],
            "window": {"start_offset_s": 0, "end_offset_s": 3600}, "question": {"target_hosts": ["ws-target-01.corp.example"]}}
    a, b = evaluate_sufficiency(build_context_from_case(case)), evaluate_sufficiency(A._no_relevant_context())
    assert (a.verdict, a.reason_codes) == (b.verdict, b.reason_codes)


def test_endpoint_module_writes_nothing():
    src = Path(A.__file__).read_text(encoding="utf-8")
    for forbidden in ("session.add", "session.commit", "session.execute", ".flush(", "insert(", "update(", "delete("):
        assert forbidden not in src, forbidden
    json.dumps(A.LIMITS_LIST)
