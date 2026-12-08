"""ADR-012 DE-5: the case lead approves one exact rule text; only that, with unchanged evidence, can be exported."""

import hashlib

import pytest

from app.modules.evidence_domains import scenarios as S
from app.services.detection_review import approved_bytes, clean_note, review_state
from tests.unit.test_case_synthesis_api import app_instance, auth_settings, seed_analyst_with_token  # noqa: F401
from tests.unit.test_multisource_api import Keep, add_member, anyio_backend, bearer, setup  # noqa: F401


def _review(decision, text="title: x\n", inv="i1", fp="f1", **extra):
    return {"decision": decision, "rule_sha256": hashlib.sha256(text.encode()).hexdigest(), "sigma_yaml": text,
            "investigation_audit_id": inv, "evidence_fingerprint": fp, "actor": "lead", "created_at": "2026-12-02T10:00:00Z", **extra}


def test_review_state_follows_the_exact_rule_and_goes_stale_when_evidence_changes():
    r = _review("approved")
    sha = r["rule_sha256"]
    assert review_state([], sha, "i1", "f1")["state"] == "not_reviewed"
    assert review_state([r], sha, "i1", "f1")["state"] == "approved"
    assert review_state([r], sha, "i2", "f1")["state"] == "stale"
    assert review_state([r], sha, "i1", "f2")["state"] == "stale"
    assert review_state([r], "0" * 64, "i1", "f1")["state"] == "not_reviewed"  # a different rule text is never covered


def test_only_approved_untampered_text_is_released():
    assert approved_bytes(_review("approved")) == "title: x\n"
    assert approved_bytes(_review("rejected")) is None
    tampered = {**_review("approved"), "sigma_yaml": "title: y\n"}
    assert approved_bytes(tampered) is None


def test_notes_are_bounded_and_stripped_of_control_characters():
    assert clean_note("ok\x00\x1b[31m") == "ok[31m"
    assert len(clean_note("a" * 5000)) == 1000
    assert clean_note("   ") is None


@pytest.mark.anyio
async def test_lead_approves_then_exports_exact_bytes_and_evidence_change_voids_it(db_session, app_instance):
    client, lead_token, lead, case = await setup(db_session, app_instance, [], prefix="dreview")
    runner, _ = await add_member(db_session, case, "dreviewrun")  # ADR-026: the lead approves a run someone else started
    base = f"/api/v1/cases/{case.id}"
    records = S.scenario_c_email_forensic()
    async with Keep(client):
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(lead_token), json={"records": records[:5]})).status_code == 201
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(runner), json={})).status_code == 201
        cands = (await client.get(f"{base}/detections/candidates", headers=bearer(lead_token))).json()["candidates"]
        rule = next(c for c in cands if c["technique_id"] == "T1547.001")
        assert rule["review"]["state"] == "not_reviewed"
        export = f"{base}/detections/{rule['rule_sha256']}/export"
        assert (await client.get(export, headers=bearer(lead_token))).status_code == 409  # not approved yet

        payload = (await client.get(f"{base}/detections/candidates", headers=bearer(lead_token))).json()
        seen = {"investigation_id": payload["investigation_id"], "evidence_fingerprint": payload["evidence_fingerprint"]}
        body = {"rule_sha256": rule["rule_sha256"], "decision": "approved", "note": "Reviewed against the case.", **seen}
        stale_view = {**body, "investigation_id": "00000000-0000-0000-0000-000000000001"}
        assert (await client.post(f"{base}/detections/review", headers=bearer(lead_token), json=stale_view)).status_code == 409
        assert (await client.post(f"{base}/detections/review", headers=bearer(lead_token), json={**body, "rule_sha256": "0" * 64})).status_code == 409
        ok = await client.post(f"{base}/detections/review", headers=bearer(lead_token), json=body)
        assert ok.status_code == 200, ok.text
        assert ok.json()["state"] == "approved"

        got = await client.get(export, headers=bearer(lead_token))
        assert got.status_code == 200
        assert got.json()["sigma_yaml"] == rule["sigma_yaml"]
        assert hashlib.sha256(got.json()["sigma_yaml"].encode()).hexdigest() == rule["rule_sha256"]

        # new evidence: the approval no longer covers the case, so export is refused until reviewed again
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(lead_token), json={"records": records[5:]})).status_code == 201
        assert (await client.get(export, headers=bearer(lead_token))).status_code == 409


@pytest.mark.anyio
async def test_a_case_investigator_cannot_approve_and_strangers_see_nothing(db_session, app_instance):
    client, lead_token, lead, case = await setup(db_session, app_instance, [], prefix="dreview2")
    other_client, other_token, _, _ = await setup(db_session, app_instance, [], prefix="dreview3")
    base = f"/api/v1/cases/{case.id}"
    async with Keep(client), Keep(other_client):
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(lead_token),
                                  json={"records": S.scenario_c_email_forensic()[:5]})).status_code == 201
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(lead_token), json={})).status_code == 201
        body = {"rule_sha256": "a" * 64, "decision": "approved", "investigation_id": "00000000-0000-0000-0000-000000000001",
                "evidence_fingerprint": "a" * 64}
        assert (await other_client.post(f"{base}/detections/review", headers=bearer(other_token), json=body)).status_code == 404
        assert (await other_client.get(f"{base}/detections/{'a' * 64}/export", headers=bearer(other_token))).status_code == 404


@pytest.mark.anyio
async def test_a_rule_that_failed_a_check_cannot_be_approved_even_through_the_api(db_session, app_instance, monkeypatch):
    from app.modules.detection_engineering.sigma import generator
    client, lead_token, lead, case = await setup(db_session, app_instance, [], prefix="dreview4")
    base = f"/api/v1/cases/{case.id}"
    async with Keep(client):
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(lead_token),
                                  json={"records": S.scenario_c_email_forensic()[:5]})).status_code == 201
        assert (await client.post(f"{base}/investigations/multisource", headers=bearer(lead_token), json={})).status_code == 201
        monkeypatch.setattr(generator, "rule_matches", lambda rule, event: False)  # every positive test now fails: state DRAFT
        payload = (await client.get(f"{base}/detections/candidates", headers=bearer(lead_token))).json()
        draft = payload["candidates"][0]
        assert draft["state"] == "DRAFT"
        body = {"rule_sha256": draft["rule_sha256"], "decision": "approved",
                "investigation_id": payload["investigation_id"], "evidence_fingerprint": payload["evidence_fingerprint"]}
        assert (await client.post(f"{base}/detections/review", headers=bearer(lead_token), json=body)).status_code == 409

