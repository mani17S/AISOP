"""
ADR-025 step 2: tamper-evident hash chain on case_audit_events (migration 0008) and its verifier.

Unit level (SQLite, no live services): the canonical formula, the verifier (intact, changed row, deleted row, reordered rows,
pre-chain rows, trigger bypass, anchors), the anchor file format, the migration source and offline SQL, and the endpoint RBAC.
The trigger itself is exercised on PostgreSQL by tests/integration/test_postgres_adr025_audit_hash_chain.py (marked ``postgres``).
"""

from __future__ import annotations

import importlib.util
import json
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi import FastAPI

from app.core.config import Settings, get_settings
from app.db.session import get_db_session
from app.main import create_app
from app.models.case import CaseAuditEventModel, CaseModel
from app.services.audit_chain import (
    GENESIS_HASH,
    Anchor,
    ChainRow,
    canonical_text,
    canonical_timestamp,
    compute_row_hash,
    fallback_details_text,
    format_anchor_line,
    read_anchors,
    verify_chain,
)
from tests.unit.test_case_api import seed_analyst_with_token

BACKEND = Path(__file__).resolve().parents[2]
REVISION = "0008_adr025_audit_hash_chain"
MIGRATION = BACKEND / "app" / "db" / "migrations" / "versions" / "20261209_0008_adr025_audit_hash_chain.py"


@pytest.fixture
def anyio_backend():
    return "asyncio"


# ── helpers ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _row(i: int, **kw) -> ChainRow:
    base = dict(chain_seq=None, prev_hash=None, row_hash=None, id=str(uuid.UUID(int=i)), case_id=str(uuid.UUID(int=1000)),
                actor_analyst_id=None, actor_username=f"user{i}", action="case_created", context_sha256=None,
                created_at=f"2026-12-09T10:00:{i:02d}.000000Z", details_text=json.dumps({"n": i, "who": "Alice"}))
    base.update(kw)
    return ChainRow(**base)


def _chain(n: int, start: int = 1) -> list[ChainRow]:
    rows, prev = [], GENESIS_HASH
    for seq in range(start, start + n):
        r = _row(seq, chain_seq=seq, prev_hash=prev)
        r = replace(r, row_hash=compute_row_hash(r, chain_seq=seq, prev_hash=prev))
        rows.append(r)
        prev = r.row_hash
    return rows


# ── canonical formula ──────────────────────────────────────────────────────────────────────────────────────────────────────
def test_canonical_text_is_length_prefixed_and_distinguishes_null_from_empty():
    r = _row(1, actor_username="a\nb", context_sha256="")
    text = canonical_text(r, chain_seq=7, prev_hash=GENESIS_HASH)
    lines = text.split("\n")
    assert lines[0] == "20:aisop-audit-chain-v1" and lines[1] == "1:7" and lines[2] == f"64:{GENESIS_HASH}"
    assert "3:a\nb" in text            # a newline inside a field cannot shift the next field: its length is stated
    assert "\n0:\n" in text            # empty context_sha256
    assert "\n-\n" in text             # NULL actor_analyst_id
    assert "Alice" not in text         # only the details digest is hashed, never the clear details (ADR-023)


def test_row_hash_depends_on_every_hashed_field():
    r = _row(1)
    h = compute_row_hash(r, chain_seq=1, prev_hash=GENESIS_HASH)
    for change in (dict(id=str(uuid.uuid4())), dict(case_id=str(uuid.uuid4())), dict(actor_analyst_id=str(uuid.uuid4())),
                   dict(actor_username="mallory"), dict(action="case_closed"), dict(context_sha256="ab"),
                   dict(created_at="2027-01-01T00:00:00.000000Z"), dict(details_text='{"n": 2}')):
        assert compute_row_hash(replace(r, **change), chain_seq=1, prev_hash=GENESIS_HASH) != h, change
    assert compute_row_hash(r, chain_seq=2, prev_hash=GENESIS_HASH) != h
    assert compute_row_hash(r, chain_seq=1, prev_hash="1" * 64) != h


def test_canonical_timestamp_is_utc_with_microseconds():
    ist = timezone(timedelta(hours=5, minutes=30))
    assert canonical_timestamp(datetime(2026, 12, 9, 15, 30, 0, 12, tzinfo=ist)) == "2026-12-09T10:00:00.000012Z"
    assert canonical_timestamp(datetime(2026, 12, 9, 10, 0, 0)) == "2026-12-09T10:00:00.000000Z"  # naive = UTC


# ── verifier ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
def test_empty_and_only_pre_chain_rows():
    assert verify_chain([]).status == "empty"
    rep = verify_chain([_row(1), _row(2)])
    assert rep.status == "empty" and rep.pre_chain == 2 and rep.chained == 0 and rep.first_break is None


def test_intact_chain_with_pre_chain_rows_tolerated():
    rows = [_row(90), _row(91)] + _chain(5)
    rep = verify_chain(rows)
    assert rep.status == "intact" and rep.chained == 5 and rep.pre_chain == 2
    assert rep.head_seq == 5 and rep.head_hash == rows[-1].row_hash and rep.first_break is None


def test_input_order_does_not_matter():
    rows = _chain(4)
    assert verify_chain(list(reversed(rows))).status == "intact"


def test_changed_payload_is_detected():
    rows = _chain(4)
    rows[2] = replace(rows[2], details_text='{"n": 3, "who": "Mallory"}')
    rep = verify_chain(rows)
    assert rep.status == "broken" and rep.first_break["seq"] == 3 and "row changed" in rep.first_break["reason"]
    assert "Mallory" not in json.dumps(rep.as_dict())


def test_deleted_row_is_detected_as_a_gap():
    rows = _chain(5)
    del rows[2]
    rep = verify_chain(rows)
    assert rep.status == "broken" and rep.first_break["seq"] == 4 and "gap" in rep.first_break["reason"]


def test_deleted_first_row_is_detected():
    rep = verify_chain(_chain(3)[1:])
    assert rep.status == "broken" and rep.first_break["seq"] == 2


def test_reordered_rows_are_detected():
    rows = _chain(4)
    a, b = rows[1], rows[2]
    rows[1], rows[2] = replace(b, chain_seq=2), replace(a, chain_seq=3)  # swap positions, keep stored hashes
    rep = verify_chain(rows)
    assert rep.status == "broken" and rep.first_break["seq"] == 2


def test_row_rehashed_after_edit_still_breaks_the_next_link():
    rows = _chain(4)
    edited = replace(rows[1], details_text='{"forged": true}')
    rows[1] = replace(edited, row_hash=compute_row_hash(edited, chain_seq=2, prev_hash=edited.prev_hash))
    rep = verify_chain(rows)
    assert rep.status == "broken" and rep.first_break["seq"] == 3 and "prev_hash" in rep.first_break["reason"]


def test_rows_written_without_a_chain_after_it_started_are_reported():
    rep = verify_chain(_chain(2), unchained_after_start=1)
    assert rep.status == "broken" and rep.first_break["seq"] is None and "trigger bypassed" in rep.first_break["reason"]


def test_anchors_detect_a_fully_rewritten_history_and_a_cut_tail():
    original = _chain(5)
    anchors = [Anchor(3, original[2].row_hash, "2026-12-09T10:00:00Z"), Anchor(5, original[4].row_hash, "2026-12-09T11:00:00Z")]
    good = verify_chain(original, anchors=anchors)
    assert good.status == "intact" and good.anchors_checked == 2 and good.last_anchor_at == "2026-12-09T11:00:00Z"
    assert not any("No external anchor" in n for n in good.notes)

    # The owner disables the trigger and rebuilds a self-consistent chain with one row changed: only the anchor notices.
    rebuilt, prev = [], GENESIS_HASH
    for r in original:
        r2 = replace(r, prev_hash=prev, details_text='{"rewritten": 1}' if r.chain_seq == 2 else r.details_text)
        r2 = replace(r2, row_hash=compute_row_hash(r2, chain_seq=r2.chain_seq, prev_hash=prev))
        rebuilt.append(r2)
        prev = r2.row_hash
    assert verify_chain(rebuilt).status == "intact"
    rep = verify_chain(rebuilt, anchors=anchors)
    assert rep.status == "broken" and rep.first_break["seq"] == 3 and "history rewritten" in rep.first_break["reason"]

    cut = verify_chain(original[:4], anchors=anchors)
    assert cut.status == "broken" and cut.first_break["seq"] == 5 and "missing" in cut.first_break["reason"]


def test_without_anchors_the_report_says_so():
    assert any("No external anchor" in n for n in verify_chain(_chain(1)).notes)


def test_anchor_file_round_trip(tmp_path):
    rep = verify_chain(_chain(3))
    line = format_anchor_line(rep, now=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc))
    assert line.startswith("2026-12-09T12:00:00Z seq=3 hash=" + rep.head_hash)
    f = tmp_path / "anchors.log"
    f.write_text("# comment\ngarbage line\n" + line + "\n", encoding="utf-8")
    assert read_anchors(f) == [Anchor(3, rep.head_hash, "2026-12-09T12:00:00Z")]
    assert read_anchors(tmp_path / "missing.log") == []
    empty_line = format_anchor_line(verify_chain([]))
    assert f"seq=0 hash={GENESIS_HASH}" in empty_line
    assert verify_chain(_chain(1), anchors=read_anchors(f.with_name("x"))).anchors_checked == 0


# ── migration ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _alembic() -> Config:
    ini = BACKEND / "alembic.ini"
    return Config(str(ini if ini.exists() else BACKEND.parent / "alembic.ini"))


def test_migration_is_the_single_head_chained_on_0007():
    script = ScriptDirectory.from_config(_alembic())
    assert script.get_revision(REVISION).nextrev == {"0009_security_alert_acks"}  # 0009 (2026-12-11) follows; 0008 itself is unchanged
    assert script.get_revision(REVISION).down_revision == "0007_adr025_adr028_provenance"
    assert len(REVISION) <= 32


def test_migration_source_matches_the_python_formula_and_trigger_order():
    spec = importlib.util.spec_from_file_location("mig0008", MIGRATION)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert callable(mod.upgrade) and callable(mod.downgrade)
    # BEFORE ROW triggers fire in name order: the server-time trigger (0007) must run before the chain trigger.
    assert sorted(["trg_case_audit_events_server_time", mod.CHAIN_TRIGGER])[-1] == mod.CHAIN_TRIGGER
    src = MIGRATION.read_text(encoding="utf-8")
    order = ["'aisop-audit-chain-v1'", "NEW.chain_seq::text", "NEW.prev_hash", "NEW.id::text", "NEW.case_id::text",
             "NEW.actor_analyst_id::text", "NEW.actor_username", "NEW.action", "NEW.context_sha256", "to_char(NEW.created_at",
             "encode(sha256(convert_to(NEW.details::text"]
    positions = [src.index(f"fn_audit_chain_field({needle}") for needle in order]
    assert positions == sorted(positions)


def test_offline_sql_has_columns_trigger_lock_and_grants(capsys):
    command.upgrade(_alembic(), "0007_adr025_adr028_provenance:head", sql=True)
    sql = capsys.readouterr().out
    for needle in ("chain_seq BIGINT", "prev_hash VARCHAR(64)", "row_hash VARCHAR(64)", "uq_case_audit_events_chain_seq",
                   "trg_case_audit_events_zz_hash_chain", "pg_advisory_xact_lock(250008)", "repeat('0', 64)",
                   "encode(sha256(convert_to(canonical, 'UTF8')), 'hex')", "GRANT SELECT, INSERT ON case_audit_events TO aisop_app",
                   "REVOKE UPDATE, DELETE, TRUNCATE ON case_audit_events FROM aisop_app"):
        assert needle in sql, needle
    assert "UPDATE case_audit_events" not in sql  # existing rows are never rewritten


def test_offline_sql_downgrade_drops_trigger_functions_and_columns(capsys):
    command.downgrade(_alembic(), f"{REVISION}:0007_adr025_adr028_provenance", sql=True)
    sql = capsys.readouterr().out
    for needle in ("DROP TRIGGER IF EXISTS trg_case_audit_events_zz_hash_chain", "DROP FUNCTION IF EXISTS fn_case_audit_events_hash_chain",
                   "DROP FUNCTION IF EXISTS fn_audit_chain_field", "DROP COLUMN row_hash", "DROP COLUMN prev_hash", "DROP COLUMN chain_seq"):
        assert needle in sql, needle


# ── endpoint ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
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


async def _case(db_session) -> CaseModel:
    now = datetime.now(timezone.utc)
    case = CaseModel(id=uuid.uuid4(), case_number="CASE-20261209-0008", title="chain", description="d", severity="low",
                     status="open", created_at=now, updated_at=now)
    db_session.add(case)
    await db_session.commit()
    return case


@pytest.mark.anyio
async def test_only_a_security_admin_can_verify_the_chain(app_instance, db_session):
    admin, _ = await seed_analyst_with_token(db_session, prefix="chain-admin", username="chain_admin", global_role="security_admin")
    t1, _ = await seed_analyst_with_token(db_session, prefix="chain-t1", username="chain_t1", global_role="analyst_tier_1")
    t2, _ = await seed_analyst_with_token(db_session, prefix="chain-t2", username="chain_t2", global_role="analyst_tier_2")
    ing, _ = await seed_analyst_with_token(db_session, prefix="chain-ing", username="chain_ing", global_role="ingest")
    url = "/api/v1/security/audit-chain"
    async with _client(app_instance) as c:
        assert (await c.get(url)).status_code == 401
        for tok in (t1, t2, ing):
            assert (await c.get(url, headers={"Authorization": f"Bearer {tok}"})).status_code == 403
        assert (await c.get(url, headers={"Authorization": "Bearer legacy-machine-key-999"})).status_code == 403
        r = await c.get(url, headers={"Authorization": f"Bearer {admin}"})
    assert r.status_code == 200
    assert set(r.json()) == {"status", "chained", "pre_chain", "head_seq", "head_hash", "first_break", "notes"}


@pytest.mark.anyio
async def test_endpoint_reports_pre_chain_then_intact_then_broken_without_payload(app_instance, db_session):
    admin, analyst = await seed_analyst_with_token(db_session, prefix="chain-admin2", username="chain_admin2", global_role="security_admin")
    case = await _case(db_session)
    t0 = datetime(2026, 12, 9, 9, 0, tzinfo=timezone.utc)
    db_session.add(CaseAuditEventModel(id=uuid.uuid4(), case_id=case.id, actor_analyst_id=analyst.id, actor_username="chain_admin2",
                                       action="case_created", details={"secret_note": "PAYLOAD-MARKER"}, created_at=t0))
    await db_session.commit()
    url, hdr = "/api/v1/security/audit-chain", {"Authorization": f"Bearer {admin}"}
    async with _client(app_instance) as c:
        body = (await c.get(url, headers=hdr)).json()
        assert body["status"] == "empty" and body["pre_chain"] == 1 and body["chained"] == 0

        # SQLite has no trigger: write a chained row the way the trigger would (fallback details text, Python time format).
        rid, at, details = uuid.uuid4(), t0 + timedelta(minutes=1), {"secret_note": "PAYLOAD-MARKER", "k": [1, 2]}
        r = ChainRow(1, GENESIS_HASH, None, str(rid), str(case.id), str(analyst.id), "chain_admin2", "case_updated", None,
                     canonical_timestamp(at), fallback_details_text(details))
        h = compute_row_hash(r, chain_seq=1, prev_hash=GENESIS_HASH)
        db_session.add(CaseAuditEventModel(id=rid, case_id=case.id, actor_analyst_id=analyst.id, actor_username="chain_admin2",
                                           action="case_updated", details=details, created_at=at, chain_seq=1, prev_hash=GENESIS_HASH,
                                           row_hash=h))
        await db_session.commit()
        body = (await c.get(url, headers=hdr)).json()
        assert body["status"] == "intact" and body["chained"] == 1 and body["pre_chain"] == 1
        assert body["head_seq"] == 1 and body["head_hash"] == h and body["first_break"] is None

        db_session.add(CaseAuditEventModel(id=uuid.uuid4(), case_id=case.id, actor_analyst_id=analyst.id, actor_username="x",
                                           action="case_updated", details={"secret_note": "PAYLOAD-MARKER"}, created_at=at,
                                           chain_seq=2, prev_hash=h, row_hash="f" * 64))
        await db_session.commit()
        resp = await c.get(url, headers=hdr)
        body = resp.json()
        assert body["status"] == "broken" and body["first_break"]["seq"] == 2
        assert "PAYLOAD-MARKER" not in resp.text and "secret_note" not in resp.text
