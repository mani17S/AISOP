"""
A security admin acknowledges a platform security alert, with a reason (migration 0009, POST /security/alerts/{id}/acknowledge).

Unit level (SQLite, no live services): the endpoint RBAC and validation, the stored row, the overview marking, re-raising on newer
activity, the reason kept out of the log, and the migration source and offline SQL. The PostgreSQL triggers and grants are checked by
tests/integration/test_postgres_security_alert_acks.py (marked ``postgres``).
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi import FastAPI
from loguru import logger
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.db.session import get_db_session
from app.main import create_app
from app.models.security_event import SecurityAlertAcknowledgementModel, SecurityEventModel
from tests.unit.test_case_api import seed_analyst_with_token

BACKEND = Path(__file__).resolve().parents[2]
REVISION = "0009_security_alert_acks"
MIGRATION = BACKEND / "app" / "db" / "migrations" / "versions" / "20261211_0009_security_alert_acknowledgements.py"
IP = "203.0.113.9"
ALERT_ID = hashlib.sha256(f"key_guessing|{IP}".encode()).hexdigest()[:12]
URL = f"/api/v1/security/alerts/{ALERT_ID}/acknowledge"
REASON = "Known pentest from the red team, ticket SEC-42"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def app_instance(db_session) -> FastAPI:
    app = create_app()

    async def override_get_db():
        try:
            yield db_session
            await db_session.commit()
        except Exception:
            await db_session.rollback()
            raise

    app.dependency_overrides[get_db_session] = override_get_db
    app.dependency_overrides[get_settings] = lambda: Settings(_env_file=None, API_AUTH_ENABLED=True, API_AUTH_ALLOW_LEGACY_KEYS=False,
                                                              RATE_LIMIT_ENABLED=False)
    return app


def _client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def _guessing(db_session, minutes_ago: int, count: int = 12) -> None:
    """Rejected keys from IP: enough for a key_guessing alert."""
    db_session.add(SecurityEventModel(bucket_minute=(datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).replace(second=0, microsecond=0),
                                      kind="auth_failed", source_ip=IP, method="GET", path_sample="/api/v1/cases", status_code=401,
                                      event_count=count))
    await db_session.commit()


async def _admin(db_session, n: str = "1"):
    return await seed_analyst_with_token(db_session, prefix=f"ack-adm{n}", username=f"ack_admin{n}", global_role="security_admin")


def _bearer(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


async def _alert(c, tok) -> dict:
    body = (await c.get("/api/v1/security/overview", headers=_bearer(tok))).json()
    return body, next(a for a in body["alerts"] if a["id"] == ALERT_ID)


# ── endpoint ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.anyio
async def test_admin_acknowledges_and_the_row_is_stored_with_database_fields(app_instance, db_session):
    await _guessing(db_session, minutes_ago=30)
    tok, analyst = await _admin(db_session)
    async with _client(app_instance) as c:
        _, before = await _alert(c, tok)
        assert before["acknowledged"] is None
        r = await c.post(URL, json={"reason": f"   {REASON}   "}, headers=_bearer(tok))
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["alert_id"] == ALERT_ID and out["rule"] == "key_guessing" and out["reason"] == REASON and out["by"] == "ack_admin1"
    rows = (await db_session.execute(select(SecurityAlertAcknowledgementModel))).scalars().all()
    assert len(rows) == 1
    row = rows[0]
    assert (row.alert_id, row.rule, row.subject, row.severity, row.alert_count) == (ALERT_ID, "key_guessing", IP, "high", 12)
    assert row.reason == REASON, "the reason is trimmed"
    assert row.acknowledged_by_analyst_id == analyst.id and row.acknowledged_by_username == "ack_admin1"
    assert row.acknowledged_at is not None, "set by the database default"
    assert out["alert_last_seen"] == before["last_seen"]


@pytest.mark.anyio
async def test_overview_marks_the_alert_acknowledged(app_instance, db_session):
    await _guessing(db_session, minutes_ago=30)
    tok, _ = await _admin(db_session, "2")
    async with _client(app_instance) as c:
        body0, _ = await _alert(c, tok)
        assert body0["acknowledged_count"] == 0
        assert (await c.post(URL, json={"reason": REASON}, headers=_bearer(tok))).status_code == 201
        body, alert = await _alert(c, tok)
    assert body["acknowledged_count"] == 1
    assert alert["acknowledged"]["by"] == "ack_admin2" and alert["acknowledged"]["reason"] == REASON and alert["acknowledged"]["at"]
    assert [a["id"] for a in body["alerts"]] == [a["id"] for a in body0["alerts"]], "order is unchanged"
    assert alert["severity"] == "high"


@pytest.mark.anyio
async def test_newer_activity_raises_the_alert_again(app_instance, db_session):
    await _guessing(db_session, minutes_ago=30)
    tok, _ = await _admin(db_session, "3")
    async with _client(app_instance) as c:
        assert (await c.post(URL, json={"reason": REASON}, headers=_bearer(tok))).status_code == 201
        await _guessing(db_session, minutes_ago=2, count=3)  # the same address keeps guessing: a later last_seen
        body, alert = await _alert(c, tok)
    assert alert["acknowledged"] is None and body["acknowledged_count"] == 0
    stored = (await db_session.execute(select(SecurityAlertAcknowledgementModel))).scalars().all()
    assert len(stored) == 1, "the acknowledgement stays (append-only); it simply no longer covers the alert"


@pytest.mark.anyio
async def test_other_roles_are_refused(app_instance, db_session):
    await _guessing(db_session, minutes_ago=30)
    t1, _ = await seed_analyst_with_token(db_session, prefix="ack-t1", username="ack_t1", global_role="analyst_tier_1")
    t2, _ = await seed_analyst_with_token(db_session, prefix="ack-t2", username="ack_t2", global_role="analyst_tier_2")
    ing, _ = await seed_analyst_with_token(db_session, prefix="ack-ing", username="ack_ing", global_role="ingest")
    async with _client(app_instance) as c:
        assert (await c.post(URL, json={"reason": REASON})).status_code == 401
        for tok in (t1, t2, ing):
            assert (await c.post(URL, json={"reason": REASON}, headers=_bearer(tok))).status_code == 403
            # refused before validation: a malformed request does not reveal anything either
            assert (await c.post("/api/v1/security/alerts/NOT-AN-ID/acknowledge", json={}, headers=_bearer(tok))).status_code == 403
    assert (await db_session.execute(select(SecurityAlertAcknowledgementModel))).scalars().all() == []


@pytest.mark.anyio
async def test_bad_id_short_reason_and_unknown_alert(app_instance, db_session):
    await _guessing(db_session, minutes_ago=30)
    tok, _ = await _admin(db_session, "4")
    async with _client(app_instance) as c:
        for bad in ("ABCDEF123456", "abc", "0123456789abc", "g" * 12):
            assert (await c.post(f"/api/v1/security/alerts/{bad}/acknowledge", json={"reason": REASON}, headers=_bearer(tok))).status_code == 422, bad
        for reason in ("abc", "   ab   ", "x" * 501):
            assert (await c.post(URL, json={"reason": reason}, headers=_bearer(tok))).status_code == 422, reason
        assert (await c.post(URL, json={"reason": REASON, "by": "someone"}, headers=_bearer(tok))).status_code == 422
        r = await c.post("/api/v1/security/alerts/0123456789ab/acknowledge", json={"reason": REASON}, headers=_bearer(tok))
        assert r.status_code == 404 and "No current alert with that id" in r.text
    assert (await db_session.execute(select(SecurityAlertAcknowledgementModel))).scalars().all() == []


@pytest.mark.anyio
async def test_one_info_line_is_logged_without_the_reason(app_instance, db_session):
    await _guessing(db_session, minutes_ago=30)
    tok, _ = await _admin(db_session, "5")
    messages = []
    sink = logger.add(lambda m: messages.append(m), level="INFO")
    try:
        async with _client(app_instance) as c:
            assert (await c.post(URL, json={"reason": "SECRET-REASON-MARKER for test"}, headers=_bearer(tok))).status_code == 201
    finally:
        logger.remove(sink)
    acks = [m for m in messages if "Security alert acknowledged" in m.record["message"]]
    assert len(acks) == 1 and acks[0].record["level"].name == "INFO" and acks[0].record["extra"].get("alert_id") == ALERT_ID
    assert not any("SECRET-REASON-MARKER" in str(m) or "SECRET-REASON-MARKER" in str(m.record["extra"]) for m in messages)


def test_the_application_never_updates_or_deletes_acknowledgements():
    offenders = []
    pattern = re.compile(r"\b(update|delete)\(\s*SecurityAlertAcknowledgementModel\b")
    for path in (BACKEND / "app").rglob("*.py"):
        if pattern.search(path.read_text(encoding="utf-8")):
            offenders.append(str(path))
    assert offenders == []


# ── migration ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _alembic() -> Config:
    ini = BACKEND / "alembic.ini"
    return Config(str(ini if ini.exists() else BACKEND.parent / "alembic.ini"))


def test_migration_is_chained_on_0008_and_followed_by_0010():
    script = ScriptDirectory.from_config(_alembic())
    assert script.get_revision(REVISION).nextrev == {"0010_analyst_totp"}  # 0010 (TOTP step-up, 2026-12-11) follows; 0009 itself is unchanged
    assert script.get_revision(REVISION).down_revision == "0008_adr025_audit_hash_chain"
    assert len(REVISION) <= 32
    spec = importlib.util.spec_from_file_location("mig0009", MIGRATION)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert callable(mod.upgrade) and callable(mod.downgrade) and mod.revision == REVISION
    for name in (mod.FK_ANALYST, mod.CK_REASON):
        assert len(name) <= 63, name


def test_offline_sql_creates_an_append_only_table(capsys):
    command.upgrade(_alembic(), "0008_adr025_audit_hash_chain:head", sql=True)
    sql = capsys.readouterr().out
    for needle in ("CREATE TABLE security_alert_acknowledgements", "alert_id VARCHAR(12) NOT NULL", "reason VARCHAR(500) NOT NULL",
                   "CHECK (length(reason) >= 5)", "ON DELETE RESTRICT", "acknowledged_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL",
                   "ix_security_alert_acknowledgements_alert_id", "BEFORE UPDATE OR DELETE ON security_alert_acknowledgements",
                   "BEFORE TRUNCATE ON security_alert_acknowledgements", "trg_security_alert_acknowledgements_server_time",
                   "REVOKE UPDATE, DELETE, TRUNCATE ON security_alert_acknowledgements FROM aisop_app",
                   "GRANT SELECT, INSERT ON security_alert_acknowledgements TO aisop_app"):
        assert needle in sql, needle
    assert "GRANT UPDATE" not in sql and "GRANT DELETE" not in sql


def test_offline_sql_downgrade_drops_the_table(capsys):
    command.downgrade(_alembic(), f"{REVISION}:0008_adr025_audit_hash_chain", sql=True)
    sql = capsys.readouterr().out
    for needle in ("DROP TRIGGER IF EXISTS trg_security_alert_acknowledgements_immutable",
                   "DROP FUNCTION IF EXISTS fn_prevent_security_alert_acknowledgements_mutation",
                   "DROP TABLE security_alert_acknowledgements"):
        assert needle in sql, needle
