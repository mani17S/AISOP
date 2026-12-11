"""
Migration 0010 on live PostgreSQL: analyst_totp has the expected columns and the runtime role may read, insert and update rows but
never delete them. Marked ``postgres``: runs only against the authorised disposable test database, never by default. Catalog reads only.
"""

from __future__ import annotations

import pytest


@pytest.mark.postgres
def test_postgres_analyst_totp_columns_and_runtime_grants(postgres_sync_engine):
    from sqlalchemy import inspect, text

    with postgres_sync_engine.connect() as conn:
        cols = {c["name"]: c for c in inspect(conn).get_columns("analyst_totp")}
        assert set(cols) == {"analyst_id", "secret_ciphertext", "enabled", "created_at", "confirmed_at", "last_used_step"}
        assert {n for n, c in cols.items() if c["nullable"]} == {"confirmed_at", "last_used_step"}
        fks = inspect(conn).get_foreign_keys("analyst_totp")
        assert [(f["referred_table"], f["options"].get("ondelete")) for f in fks] == [("analysts", "RESTRICT")]
        if conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = 'aisop_app'")).scalar():
            privs = {p: conn.execute(text("SELECT has_table_privilege('aisop_app', 'analyst_totp', :p)"), {"p": p}).scalar()
                     for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")}
            assert privs == {"SELECT": True, "INSERT": True, "UPDATE": True, "DELETE": False, "TRUNCATE": False}, privs
