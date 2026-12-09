"""
SIEM integration guide examples (docs/11_Deployment/SIEM_Integration_Guide.md), checked against the real FastAPI app.

Every example request body lives once, as a JSON fixture under backend/tests/fixtures/siem_examples/; the guide embeds the same
JSON (checked here). Each body is POSTed to /api/v1/alerts/ingest through the in-process app with a database-backed
``ingest``-role key, and the stored normalised event must name the adapter that parsed it. No network, no live services.
These tests prove the payload shapes; they do not prove that a live Splunk, Sentinel, Wazuh or rsyslog sends them.
"""

from __future__ import annotations

import importlib.util
import json
import re
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app.models.evidence import NormalizedEventModel, RawEvidence
from tests.unit.test_case_synthesis_api import app_instance, auth_settings, seed_analyst_with_token  # noqa: F401

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "backend" / "tests" / "fixtures" / "siem_examples"
GUIDE = REPO / "docs" / "11_Deployment" / "SIEM_Integration_Guide.md"
FORWARDER = REPO / "deploy" / "integrations" / "wazuh_aisop_forwarder.py"
INGEST = "/api/v1/alerts/ingest"

#: fixture -> (adapter that must parse it, provider it must record)
ACCEPTED = {
    "splunk_custom_alert_action.json": ("generic_siem", "Splunk Enterprise Security"),
    "sentinel_logic_app.json": ("generic_siem", "Microsoft Sentinel"),
    "suricata_eve_alert.json": ("firewall_ids", "firewall_ids"),
    "syslog_linux_auth.json": ("linux_auth", "Linux-Syslog-Auth"),
}


@pytest.fixture
def anyio_backend():
    return "asyncio"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _forwarder():
    spec = importlib.util.spec_from_file_location("wazuh_aisop_forwarder", FORWARDER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


async def _ingest_key(db_session, name: str = "siem-guide") -> dict[str, str]:
    token, _ = await seed_analyst_with_token(db_session, prefix=name, username=name.replace("-", ""), global_role="ingest")
    return {"Authorization": f"Bearer {token}"}


async def _post(app, headers, body=None, **kw) -> httpx.Response:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        return await client.post(INGEST, headers=headers, json=body, **kw) if body is not None else await client.post(INGEST, headers=headers, **kw)


async def _stored_event(db_session, alert_id: str) -> NormalizedEventModel:
    db_session._sync.expire_all()
    return (await db_session.execute(select(NormalizedEventModel).where(NormalizedEventModel.id == uuid.UUID(alert_id)))).scalars().one()


# ── the guide shows exactly the fixtures ─────────────────────────────────────────────────────────────────────────────────
def test_guide_embeds_every_fixture_verbatim():
    text = GUIDE.read_text(encoding="utf-8")
    blocks = dict(re.findall(r"<!-- fixture: ([\w.]+) -->\s*```json\n(.*?)\n```", text, flags=re.S))
    expected = sorted(p.name for p in FIXTURES.glob("*.json"))
    assert sorted(blocks) == expected
    for name, body in blocks.items():
        assert json.loads(body) == _load(name), name


# ── each accepted example is stored and parsed by the documented adapter ─────────────────────────────────────────────────
@pytest.mark.anyio
@pytest.mark.parametrize("name", sorted(ACCEPTED))
async def test_example_is_accepted_and_normalised_by_the_expected_adapter(db_session, app_instance, name):
    adapter, provider = ACCEPTED[name]
    body = _load(name)
    r = await _post(app_instance, await _ingest_key(db_session), body)
    assert r.status_code == 200, r.text
    out = r.json()
    assert (out["total_received"], out["total_normalized"], out["total_skipped_duplicates"], out["errors"]) == (1, 1, 0, [])
    event = await _stored_event(db_session, out["alert_ids"][0])
    assert event.normalized_payload["source_type"] == adapter
    assert event.provider == provider
    raw = (await db_session.execute(select(RawEvidence).where(RawEvidence.id == event.raw_evidence_id))).scalars().one()
    assert raw.raw_payload == body["alerts"][0]  # stored unchanged
    assert raw.source_identifier == body["source_identifier"]
    assert raw.submitted_by_label == "siemguide-client" and raw.submitted_by_client_id is not None  # ADR-028 submitter
    assert raw.submission_path == "alert_ingest"


@pytest.mark.anyio
async def test_reposting_the_same_alert_is_reported_as_duplicate(db_session, app_instance):
    headers = await _ingest_key(db_session)
    body = _load("splunk_custom_alert_action.json")
    first = (await _post(app_instance, headers, body)).json()
    second = await _post(app_instance, headers, body)
    assert second.status_code == 200
    out = second.json()
    assert (out["total_normalized"], out["total_skipped_duplicates"], out["alert_ids"]) == (0, 1, [])
    stored = (await _stored_event(db_session, first["alert_ids"][0])).raw_evidence_id
    assert out["existing_evidence_ids"] == [str(stored)]  # same SHA-256 -> the existing evidence is reused


@pytest.mark.anyio
async def test_timestampless_example_is_rejected_with_the_documented_reason(db_session, app_instance):
    r = await _post(app_instance, await _ingest_key(db_session), _load("splunk_webhook_without_timestamp.json"))
    assert r.status_code == 200, r.text  # per-alert rejection; the request itself is valid
    out = r.json()
    assert (out["total_normalized"], out["alert_ids"]) == (0, [])
    assert len(out["errors"]) == 1 and out["errors"][0]["alert_index"] == 0
    assert "ALERT_TIMESTAMP_MISSING_OR_INVALID" in out["errors"][0]["error"]
    db_session._sync.expire_all()
    assert (await db_session.execute(select(RawEvidence))).scalars().all() == []  # nothing stored


# ── documented HTTP refusals ─────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.anyio
async def test_missing_key_is_401_and_analyst_key_is_403(db_session, app_instance):
    body = _load("splunk_custom_alert_action.json")
    r = await _post(app_instance, {}, body)
    assert r.status_code == 401 and r.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"
    token, _ = await seed_analyst_with_token(db_session, prefix="siem-guide-t2", username="siemguidet2", global_role="analyst_tier_2")
    r = await _post(app_instance, {"Authorization": f"Bearer {token}"}, body)
    assert r.status_code == 403 and r.json()["error"]["code"] == "PERMISSION_DENIED"


@pytest.mark.anyio
async def test_oversized_body_is_413_and_too_many_alerts_is_422(db_session, app_instance):
    headers = await _ingest_key(db_session)
    r = await _post(app_instance, {**headers, "content-type": "application/json"}, content=b"x" * (16 * 1024 * 1024 + 1))
    assert r.status_code == 413 and r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    alert = _load("splunk_custom_alert_action.json")["alerts"][0]
    r = await _post(app_instance, headers, {"source_type": "generic_siem", "alerts": [alert] * 1001})
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_FAILED"


# ── Wazuh forwarder: mapping and request, no network ─────────────────────────────────────────────────────────────────────
def test_wazuh_mapping_uses_only_values_present_in_the_alert():
    fwd = _forwarder()
    alert = _load("wazuh_alert_sample.json")
    rec = fwd.map_alert(alert)
    assert rec == {
        "provider": "Wazuh",
        "rule_id": "5712",
        "rule_name": "sshd: brute force trying to get access to the system. Non existent user.",
        "severity": "medium",
        "timestamp": "2026-12-08T13:21:09.442+0000",
        "host": "web-02",
        "user": "oracle",
        "src_ip": "203.0.113.91",
        "mitre_techniques": ["T1110"],
        "wazuh_alert": alert,
    }
    bare = fwd.map_alert({"rule": {"id": "1"}})
    assert "timestamp" not in bare and "severity" not in bare  # never invented
    assert [fwd._severity(x) for x in (3, 7, 12, 15, "x")] == ["low", "medium", "high", "critical", None]


@pytest.mark.anyio
async def test_wazuh_forwarder_body_is_accepted_by_aisop(db_session, app_instance):
    fwd = _forwarder()
    body = fwd.build_body(_load("wazuh_alert_sample.json"), "wazuh-manager-01")
    r = await _post(app_instance, await _ingest_key(db_session), body)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["total_normalized"] == 1 and out["errors"] == []
    event = await _stored_event(db_session, out["alert_ids"][0])
    assert event.normalized_payload["source_type"] == "generic_siem" and event.provider == "Wazuh"
    assert event.severity == "medium"


def test_wazuh_forwarder_main_posts_once_with_key_from_file(tmp_path, monkeypatch):
    fwd = _forwarder()
    alert_file = tmp_path / "alert.json"
    alert_file.write_text((FIXTURES / "wazuh_alert_sample.json").read_text(encoding="utf-8"), encoding="utf-8")
    key_file = tmp_path / "key"
    key_file.write_text("test-ingest-key\n", encoding="utf-8")
    monkeypatch.delenv("AISOP_INGEST_KEY", raising=False)
    monkeypatch.delenv("AISOP_INGEST_URL", raising=False)
    monkeypatch.setenv("AISOP_INGEST_KEY_FILE", str(key_file))
    calls = []
    monkeypatch.setattr(fwd, "post", lambda url, body, key, timeout=10: calls.append((url, body, key)) or 200)
    url = "https://aisop.secops.internal/api/v1/alerts/ingest"
    assert fwd.main(["fwd", str(alert_file), "", url]) == 0
    assert len(calls) == 1 and calls[0][0] == url and calls[0][2] == "test-ingest-key"
    assert calls[0][1]["alerts"][0]["rule_id"] == "5712"


def test_wazuh_forwarder_refuses_http_oversize_and_missing_key(tmp_path, monkeypatch, capsys):
    fwd = _forwarder()
    monkeypatch.setattr(fwd, "post", lambda *a, **k: pytest.fail("must not post"))
    monkeypatch.delenv("AISOP_INGEST_URL", raising=False)
    alert_file = tmp_path / "alert.json"
    alert_file.write_text(json.dumps(_load("wazuh_alert_sample.json")), encoding="utf-8")
    monkeypatch.setenv("AISOP_INGEST_KEY", "secret-value-not-printed")
    assert fwd.main(["fwd", str(alert_file), "", "http://aisop.internal/api/v1/alerts/ingest"]) == 1  # plain HTTP refused
    big = tmp_path / "big.json"
    big.write_text(json.dumps({"full_log": "x" * (fwd.MAX_ALERT_BYTES + 10)}), encoding="utf-8")
    assert fwd.main(["fwd", str(big), "", "https://aisop.internal/api/v1/alerts/ingest"]) == 1  # oversize refused, not truncated
    monkeypatch.delenv("AISOP_INGEST_KEY")
    monkeypatch.setenv("AISOP_INGEST_KEY_FILE", str(tmp_path / "missing"))
    assert fwd.main(["fwd", str(alert_file), "", "https://aisop.internal/api/v1/alerts/ingest"]) == 1
    assert "secret-value-not-printed" not in capsys.readouterr().err
