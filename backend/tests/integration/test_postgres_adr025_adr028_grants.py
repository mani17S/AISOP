"""
ADR-025 step 1 / ADR-028 on live PostgreSQL (migration 0007): runtime role append-only on raw_evidence, normalized_events and
case_audit_events; server-set row time; nullable submitter columns. Marked ``postgres``: runs only against the authorised disposable
test database, never by default.
"""

from __future__ import annotations

import pytest


# ── PostgreSQL: grants, triggers and columns (authorised disposable database only; not run by default) ─────────────────────
@pytest.mark.postgres
def test_postgres_runtime_role_is_append_only_and_row_time_is_server_set(postgres_sync_engine):
    from sqlalchemy import inspect, text

    with postgres_sync_engine.connect() as conn:
        cols = {c["name"]: c for c in inspect(conn).get_columns("raw_evidence")}
        assert {"submitted_by_client_id", "submitted_by_label", "submission_path"} <= set(cols)
        assert all(cols[c]["nullable"] for c in ("submitted_by_client_id", "submitted_by_label", "submission_path"))
        triggers = set(conn.execute(text("SELECT tgname FROM pg_trigger WHERE NOT tgisinternal")).scalars())
        assert {"trg_case_audit_events_server_time", "trg_raw_evidence_server_time"} <= triggers
        if conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = 'aisop_app'")).scalar():
            for table in ("raw_evidence", "normalized_events", "case_audit_events"):
                privs = {p: conn.execute(text("SELECT has_table_privilege('aisop_app', :t, :p)"), {"t": table, "p": p}).scalar()
                         for p in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")}
                assert privs == {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False, "TRUNCATE": False}, (table, privs)
