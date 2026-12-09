"""
ADR-025 step 2 on live PostgreSQL (migration 0008): the BEFORE INSERT trigger builds the audit hash chain, overwrites values the
writer sends, matches the Python formula in app/services/audit_chain.py, serialises appends with the advisory lock, and the runtime
role stays append-only. Marked ``postgres``: runs only against the authorised disposable test database, never by default.
Every insert happens in a transaction that is rolled back, so the disposable database keeps no rows from this test.
"""

from __future__ import annotations

import uuid

import pytest

CHAIN_LOCK_KEY = 250008


def _insert_case(conn, text) -> uuid.UUID:
    case_id = uuid.uuid4()
    conn.execute(text("INSERT INTO cases (id, case_number, title, severity, status, created_at, updated_at) "
                      "VALUES (:id, :n, 'chain test', 'low', 'open', now(), now())"),
                 {"id": case_id, "n": f"CASE-CHAIN-{case_id.hex[:8]}"})
    return case_id


def _insert_audit(conn, text, case_id, **extra) -> uuid.UUID:
    rid = uuid.uuid4()
    cols = {"id": rid, "case_id": case_id, "actor_username": "chain_tester", "action": "case_updated",
            "details": '{"b": [1, 2.50, "x\\u00e9"], "a": {"z": null, "yy": true}}', **extra}
    names = ", ".join(cols)
    values = ", ".join(f"CAST(:{k} AS jsonb)" if k == "details" else f":{k}" for k in cols)
    conn.execute(text(f"INSERT INTO case_audit_events ({names}) VALUES ({values})"), cols)
    return rid


@pytest.mark.postgres
def test_postgres_trigger_builds_a_chain_the_python_verifier_accepts(postgres_sync_engine):
    from sqlalchemy import text

    from app.services.audit_chain import GENESIS_HASH, ChainRow, compute_row_hash, verify_chain

    with postgres_sync_engine.connect() as conn:
        triggers = set(conn.execute(text("SELECT tgname FROM pg_trigger WHERE tgrelid = 'case_audit_events'::regclass "
                                         "AND NOT tgisinternal")).scalars())
        assert {"trg_case_audit_events_server_time", "trg_case_audit_events_zz_hash_chain", "trg_case_audit_events_immutable"} <= triggers
        conn.rollback()  # end the autobegun read-only transaction
        trans = conn.begin()
        try:
            case_id = _insert_case(conn, text)
            before = conn.execute(text("SELECT coalesce(max(chain_seq), 0) FROM case_audit_events")).scalar()
            ids = [_insert_audit(conn, text, case_id) for _ in range(2)]
            # A writer that tries to choose its own chain values and a future time is overridden.
            ids.append(_insert_audit(conn, text, case_id, chain_seq=999999, prev_hash="a" * 64, row_hash="b" * 64,
                                     created_at="2099-01-01T00:00:00Z"))
            got = conn.execute(text(
                "SELECT chain_seq, prev_hash, row_hash, id, case_id, actor_analyst_id, actor_username, action, context_sha256, "
                "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), details::text, created_at < now() + interval '1 hour' "
                "FROM case_audit_events WHERE id = ANY(:ids) ORDER BY chain_seq"), {"ids": ids}).all()
            assert [r[0] for r in got] == [before + 1, before + 2, before + 3]
            assert got[2][2] != "b" * 64 and got[2][11] is True  # forged hash and future time replaced
            prev = conn.execute(text("SELECT row_hash FROM case_audit_events WHERE chain_seq = :s"), {"s": before}).scalar() \
                if before else GENESIS_HASH
            rows = []
            for r in got:
                row = ChainRow(r[0], r[1], r[2], str(r[3]), str(r[4]), None if r[5] is None else str(r[5]), r[6], r[7], r[8], r[9], r[10])
                assert row.prev_hash == prev
                assert row.row_hash == compute_row_hash(row, chain_seq=row.chain_seq, prev_hash=prev), "trigger and Python disagree"
                prev = row.row_hash
                rows.append(row)
            if before == 0:
                assert verify_chain(rows).status == "intact"
        finally:
            trans.rollback()


@pytest.mark.postgres
def test_postgres_runtime_role_appends_through_the_trigger_and_cannot_rewrite(postgres_sync_engine):
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    with postgres_sync_engine.connect() as conn:
        if not conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = 'aisop_app'")).scalar():
            pytest.skip("runtime role aisop_app not present in this cluster")
        for priv in ("UPDATE", "DELETE", "TRUNCATE"):
            assert conn.execute(text("SELECT has_table_privilege('aisop_app', 'case_audit_events', :p)"), {"p": priv}).scalar() is False
        assert conn.execute(text("SELECT has_any_column_privilege('aisop_app', 'case_audit_events', 'UPDATE')")).scalar() is False
        assert conn.execute(text("SELECT has_table_privilege('aisop_app', 'case_audit_events', 'INSERT')")).scalar() is True
        conn.rollback()  # end the autobegun read-only transaction
        trans = conn.begin()
        try:
            case_id = _insert_case(conn, text)
            conn.execute(text("SET LOCAL ROLE aisop_app"))
            rid = _insert_audit(conn, text, case_id)
            seq, row_hash = conn.execute(text("SELECT chain_seq, row_hash FROM case_audit_events WHERE id = :i"), {"i": rid}).one()
            assert seq is not None and len(row_hash) == 64
            conn.execute(text("SAVEPOINT s"))
            with pytest.raises(DBAPIError):
                conn.execute(text("UPDATE case_audit_events SET row_hash = repeat('0', 64) WHERE id = :i"), {"i": rid})
            conn.execute(text("ROLLBACK TO SAVEPOINT s"))
            # Only the table owner (or a superuser) may switch triggers off; the runtime role is neither.
            owner = conn.execute(text("SELECT tableowner FROM pg_tables WHERE tablename = 'case_audit_events'")).scalar()
            assert owner != "aisop_app"
            assert conn.execute(text("SELECT rolsuper FROM pg_roles WHERE rolname = 'aisop_app'")).scalar() is False
        finally:
            trans.rollback()


@pytest.mark.postgres
def test_postgres_appends_are_serialised_by_the_advisory_lock(postgres_sync_engine):
    from sqlalchemy import text

    with postgres_sync_engine.connect() as a, postgres_sync_engine.connect() as b:
        ta = a.begin()
        try:
            _insert_audit(a, text, _insert_case(a, text))  # holds the chain lock until A ends
            tb = b.begin()
            assert b.execute(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": CHAIN_LOCK_KEY}).scalar() is False
            tb.rollback()
        finally:
            ta.rollback()
        tb = b.begin()
        assert b.execute(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": CHAIN_LOCK_KEY}).scalar() is True
        tb.rollback()
