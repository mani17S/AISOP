"""Step-up second factor (ADR-015 option 1): one TOTP enrolment per analyst.

Revision ID: 0010_analyst_totp
Revises: 0009_security_alert_acks
Create Date: 2026-12-11 18:00:00.000000

Table Created:
- analyst_totp: analyst_id (UUID, primary key, FK analysts ON DELETE RESTRICT), secret_ciphertext (AES-GCM ciphertext of the base32
  secret, never the secret; empty string = no secret held), enabled (default false until the analyst confirms a code), created_at
  (database time), confirmed_at, last_used_step (newest accepted 30-second step, for replay refusal).

Rows change (enrolment, confirmation, the accepted step, disable) but are never removed. PostgreSQL only: if the runtime role
``aisop_app`` exists and does not own the table, it gets ``SELECT, INSERT, UPDATE`` (``DELETE, TRUNCATE`` revoked). When the role does
not exist (single-owner setups) the grant step is a no-op.

SQLite (unit tests) gets the table only.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0010_analyst_totp"
down_revision: Union[str, None] = "0009_security_alert_acks"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: The runtime role of the local demo (``scripts/demo_up.ps1``). A fixed identifier, never taken from input.
RUNTIME_ROLE = "aisop_app"
TABLE = "analyst_totp"
FK_ANALYST = "fk_analyst_totp_analyst_id_analysts"


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        TABLE,
        sa.Column("analyst_id", sa.Uuid(), nullable=False),
        sa.Column("secret_ciphertext", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_step", sa.BigInteger(), nullable=True),
        sa.ForeignKeyConstraint(["analyst_id"], ["analysts.id"], name=FK_ANALYST, ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("analyst_id", name=op.f("pk_analyst_totp")),
    )

    if bind.dialect.name != "postgresql":
        return

    # Runtime role: read, create and change rows; never delete them (no-op when the role does not exist or owns the table).
    op.execute(f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{RUNTIME_ROLE}')
               AND NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = '{TABLE}'
                               AND tableowner = '{RUNTIME_ROLE}') THEN
                REVOKE DELETE, TRUNCATE ON {TABLE} FROM {RUNTIME_ROLE};
                GRANT SELECT, INSERT, UPDATE ON {TABLE} TO {RUNTIME_ROLE};
            END IF;
        END
        $$;
    """)


def downgrade() -> None:
    op.drop_table(TABLE)
