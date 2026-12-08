"""ADR-025 step 1 (runtime role append-only on evidence and audit, DB-set row time) and ADR-028 (submitter-bound provenance).

Revision ID: 0007_adr025_grants_adr028_submitter
Revises: 0006_api_key_sightings
Create Date: 2026-12-08 12:00:00.000000

ADR-025 step 1, options (a) + (b) only (the hash chain, HMAC and external anchoring are later steps, not in this revision):
- (a) If the runtime role ``aisop_app`` exists (``scripts/demo_up.ps1`` creates it) and does not own the tables, it keeps only
  ``SELECT, INSERT`` on ``raw_evidence``, ``normalized_events`` and ``case_audit_events`` (``UPDATE, DELETE, TRUNCATE`` revoked).
  The migration/owner role keeps full rights. When the role does not exist (single-owner setups such as Render or the default
  configuration) this step is a no-op: the residual risk is that the one role used for migrations AND runtime can still update or
  delete evidence and disable the audit triggers (ADR-025, "Roles in use").
- (b) ``case_audit_events.created_at`` and ``raw_evidence.ingested_at`` get ``DEFAULT now()`` and a BEFORE INSERT trigger that
  overwrites any value the application sends with ``clock_timestamp()`` (distinct, ordered times inside one transaction), so a writer
  cannot future-date a row to make it "latest". Existing rows are unchanged.

ADR-028:
- Three nullable columns on ``raw_evidence``: ``submitted_by_client_id`` (UUID, FK ``analyst_api_clients.id`` ON DELETE RESTRICT,
  indexed), ``submitted_by_label`` (String(100)), ``submission_path`` (String(32)). Historical rows stay NULL = unknown; no backfill.

PostgreSQL-only statements (triggers, grants) are skipped on SQLite. Upgrade is idempotent where practical (columns, index and FK
are only added when missing; functions use CREATE OR REPLACE; triggers are dropped before being created).
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0007_adr025_grants_adr028_submitter"
down_revision: Union[str, None] = "0006_api_key_sightings"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: The runtime role of the local demo (``scripts/demo_up.ps1``). A fixed identifier, never taken from input.
RUNTIME_ROLE = "aisop_app"
APPEND_ONLY_TABLES = ("raw_evidence", "normalized_events", "case_audit_events")
SUBMITTER_FK = "fk_raw_evidence_submitted_by_client_id_analyst_api_clients"
SUBMITTER_INDEX = "ix_raw_evidence_submitted_by_client_id"


def _grant_block(*statements: str) -> str:
    """A DO block that runs ``statements`` only if the runtime role exists and does not own ``raw_evidence`` (else a no-op)."""
    tables = ", ".join(APPEND_ONLY_TABLES)
    body = " ".join(s.format(tables=tables, role=RUNTIME_ROLE) + ";" for s in statements)
    return f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{RUNTIME_ROLE}')
               AND NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'raw_evidence'
                               AND tableowner = '{RUNTIME_ROLE}') THEN
                {body}
            END IF;
        END
        $$;
    """


def upgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind.dialect.name == "postgresql"
    offline = op.get_context().as_sql

    # ── ADR-028: submitter columns (nullable; old rows stay unknown) ────────────────────────────────────────────────
    existing = set() if offline else {c["name"] for c in sa.inspect(bind).get_columns("raw_evidence")}
    with op.batch_alter_table("raw_evidence") as batch:
        if "submitted_by_client_id" not in existing:
            batch.add_column(sa.Column("submitted_by_client_id", sa.Uuid(), nullable=True))
            batch.create_foreign_key(SUBMITTER_FK, "analyst_api_clients", ["submitted_by_client_id"], ["id"], ondelete="RESTRICT")
            batch.create_index(SUBMITTER_INDEX, ["submitted_by_client_id"], unique=False)
        if "submitted_by_label" not in existing:
            batch.add_column(sa.Column("submitted_by_label", sa.String(length=100), nullable=True))
        if "submission_path" not in existing:
            batch.add_column(sa.Column("submission_path", sa.String(length=32), nullable=True))
        # ADR-025 (b): server default for the row time (the trigger below makes it authoritative on PostgreSQL).
        batch.alter_column("ingested_at", existing_type=sa.DateTime(timezone=True), existing_nullable=False, server_default=sa.func.now())
    with op.batch_alter_table("case_audit_events") as batch:
        batch.alter_column("created_at", existing_type=sa.DateTime(timezone=True), existing_nullable=False, server_default=sa.func.now())

    if not is_postgres:
        return

    # ── ADR-025 (b): the database clock decides the row time ────────────────────────────────────────────────────────
    op.execute("""
        CREATE OR REPLACE FUNCTION fn_case_audit_events_server_time()
        RETURNS trigger AS $$
        BEGIN
            NEW.created_at := clock_timestamp();
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;

        DROP TRIGGER IF EXISTS trg_case_audit_events_server_time ON case_audit_events;
        CREATE TRIGGER trg_case_audit_events_server_time
        BEFORE INSERT ON case_audit_events
        FOR EACH ROW EXECUTE FUNCTION fn_case_audit_events_server_time();

        CREATE OR REPLACE FUNCTION fn_raw_evidence_server_time()
        RETURNS trigger AS $$
        BEGIN
            NEW.ingested_at := clock_timestamp();
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;

        DROP TRIGGER IF EXISTS trg_raw_evidence_server_time ON raw_evidence;
        CREATE TRIGGER trg_raw_evidence_server_time
        BEFORE INSERT ON raw_evidence
        FOR EACH ROW EXECUTE FUNCTION fn_raw_evidence_server_time();
    """)

    # ── ADR-025 (a): runtime role append-only on evidence and audit (no-op when the role does not exist) ─────────────
    op.execute(_grant_block(
        "REVOKE UPDATE, DELETE, TRUNCATE ON {tables} FROM {role}",
        "GRANT SELECT, INSERT ON {tables} TO {role}",
    ))


def downgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind.dialect.name == "postgresql"

    if is_postgres:
        # Restore the rights scripts/demo_up.ps1 grants (SELECT, INSERT, UPDATE, DELETE; TRUNCATE was never granted).
        op.execute(_grant_block("GRANT UPDATE, DELETE ON {tables} TO {role}"))
        op.execute("""
            DROP TRIGGER IF EXISTS trg_raw_evidence_server_time ON raw_evidence;
            DROP FUNCTION IF EXISTS fn_raw_evidence_server_time();
            DROP TRIGGER IF EXISTS trg_case_audit_events_server_time ON case_audit_events;
            DROP FUNCTION IF EXISTS fn_case_audit_events_server_time();
        """)

    with op.batch_alter_table("case_audit_events") as batch:
        batch.alter_column("created_at", existing_type=sa.DateTime(timezone=True), existing_nullable=False, server_default=None)
    with op.batch_alter_table("raw_evidence") as batch:
        batch.alter_column("ingested_at", existing_type=sa.DateTime(timezone=True), existing_nullable=False, server_default=None)
        batch.drop_index(SUBMITTER_INDEX)
        batch.drop_constraint(SUBMITTER_FK, type_="foreignkey")
        batch.drop_column("submission_path")
        batch.drop_column("submitted_by_label")
        batch.drop_column("submitted_by_client_id")
