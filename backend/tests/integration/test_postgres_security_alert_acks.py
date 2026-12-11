"""
Migration 0009 on live PostgreSQL: security_alert_acknowledgements is append-only (triggers) and the runtime role may only read and
append. Marked ``postgres``: runs only against the authorised disposable test database, never by default. Catalog reads only.
"""

from __future__ import annotations

import pytest


@pytest.mark.postgres
def test_postgres_security_alert_acknowledgements_are_append_only(postgres_sync_engine):
    from sqlalchemy import inspect, text

    with postgres_sync_engine.connect() as conn:
        cols = {c["name"]: c for c in inspect(conn).get_columns("security_alert_acknowledgements")}
        assert not any(c["nullable"] for c in cols.values())
        triggers = set(conn.execute(text(
            "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid = 'security_alert_acknowledgements'::regclass")).scalars())
        assert triggers == {"trg_security_alert_acknowledgements_immutable", "trg_security_alert_acknowledgements_prevent_truncate",
                            "trg_security_alert_acknowledgements_server_time"}
        if conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = 'aisop_app'")).scalar():
            privs = {p: conn.execute(text("SELECT has_table_privilege('aisop_app', 'security_alert_acknowledgements', :p)"), {"p": p}).scalar()
                     for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")}
            assert privs == {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False, "TRUNCATE": False}, privs
