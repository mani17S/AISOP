"""Security alert acknowledgements: a security admin records, with a reason, that a platform security alert was reviewed.

Revision ID: 0009_security_alert_acks
Revises: 0008_adr025_audit_hash_chain
Create Date: 2026-12-11 12:00:00.000000

Table Created:
- security_alert_acknowledgements: one row per acknowledgement. It copies the alert as it was when acknowledged (alert_id, rule,
  subject, severity, alert_last_seen, alert_count), the reason (5 to 500 characters) and the admin (analyst id, FK ON DELETE RESTRICT,
  and username). ``acknowledged_at`` is database time (``DEFAULT now()``; on PostgreSQL a BEFORE INSERT trigger overwrites any value
  the application sends). An alert whose activity continues past ``alert_last_seen`` is raised again; the row itself never changes.

Append-only (same pattern as case_audit_events, migrations 0004/0007/0008), PostgreSQL only:
- a row trigger rejects UPDATE and DELETE and a statement trigger rejects TRUNCATE;
- if the runtime role ``aisop_app`` exists and does not own the table, it gets only ``SELECT, INSERT`` (``UPDATE, DELETE, TRUNCATE``
  revoked). When the role does not exist (single-owner setups) the grant step is a no-op.

SQLite (unit tests) gets the table, the CHECK constraint and the indexes only.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0009_security_alert_acks"
down_revision: Union[str, None] = "0008_adr025_audit_hash_chain"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: The runtime role of the local demo (``scripts/demo_up.ps1``). A fixed identifier, never taken from input.
RUNTIME_ROLE = "aisop_app"
TABLE = "security_alert_acknowledgements"
FK_ANALYST = "fk_security_alert_acks_analyst_id_analysts"  # PostgreSQL identifiers are at most 63 bytes
CK_REASON = "ck_security_alert_acknowledgements_reason_min_length"


def upgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind.dialect.name == "postgresql"

    op.create_table(
        TABLE,
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("alert_id", sa.String(length=12), nullable=False),
        sa.Column("rule", sa.String(length=64), nullable=False),
        sa.Column("subject", sa.String(length=256), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("alert_last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("alert_count", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column("acknowledged_by_analyst_id", sa.Uuid(), nullable=False),
        sa.Column("acknowledged_by_username", sa.String(length=64), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("length(reason) >= 5", name=CK_REASON),
        sa.ForeignKeyConstraint(["acknowledged_by_analyst_id"], ["analysts.id"], name=FK_ANALYST, ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_security_alert_acknowledgements")),
    )
    op.create_index(op.f("ix_security_alert_acknowledgements_id"), TABLE, ["id"], unique=False)
    op.create_index(op.f("ix_security_alert_acknowledgements_alert_id"), TABLE, ["alert_id"], unique=False)

    if not is_postgres:
        return

    op.execute(f"""
        CREATE OR REPLACE FUNCTION fn_security_alert_acknowledgements_server_time()
        RETURNS trigger AS $$
        BEGIN
            NEW.acknowledged_at := clock_timestamp();
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER trg_security_alert_acknowledgements_server_time
        BEFORE INSERT ON {TABLE}
        FOR EACH ROW EXECUTE FUNCTION fn_security_alert_acknowledgements_server_time();

        CREATE OR REPLACE FUNCTION fn_prevent_security_alert_acknowledgements_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION '{TABLE} records are append-only and immutable; UPDATE, DELETE, or TRUNCATE is prohibited.';
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER trg_security_alert_acknowledgements_immutable
        BEFORE UPDATE OR DELETE ON {TABLE}
        FOR EACH ROW EXECUTE FUNCTION fn_prevent_security_alert_acknowledgements_mutation();

        CREATE TRIGGER trg_security_alert_acknowledgements_prevent_truncate
        BEFORE TRUNCATE ON {TABLE}
        FOR EACH STATEMENT EXECUTE FUNCTION fn_prevent_security_alert_acknowledgements_mutation();
    """)

    # Runtime role: read and append only (no-op when the role does not exist or owns the table).
    op.execute(f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{RUNTIME_ROLE}')
               AND NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = '{TABLE}'
                               AND tableowner = '{RUNTIME_ROLE}') THEN
                REVOKE UPDATE, DELETE, TRUNCATE ON {TABLE} FROM {RUNTIME_ROLE};
                GRANT SELECT, INSERT ON {TABLE} TO {RUNTIME_ROLE};
            END IF;
        END
        $$;
    """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(f"""
            DROP TRIGGER IF EXISTS trg_security_alert_acknowledgements_prevent_truncate ON {TABLE};
            DROP TRIGGER IF EXISTS trg_security_alert_acknowledgements_immutable ON {TABLE};
            DROP TRIGGER IF EXISTS trg_security_alert_acknowledgements_server_time ON {TABLE};
            DROP FUNCTION IF EXISTS fn_prevent_security_alert_acknowledgements_mutation();
            DROP FUNCTION IF EXISTS fn_security_alert_acknowledgements_server_time();
        """)
    op.drop_index(op.f("ix_security_alert_acknowledgements_alert_id"), table_name=TABLE)
    op.drop_index(op.f("ix_security_alert_acknowledgements_id"), table_name=TABLE)
    op.drop_table(TABLE)
