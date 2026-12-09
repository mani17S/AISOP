"""ADR-025 step 2: tamper-evident hash chain on case_audit_events, computed in the database.

Revision ID: 0008_adr025_audit_hash_chain
Revises: 0007_adr025_adr028_provenance
Create Date: 2026-12-09 12:00:00.000000

ADR-025 options (c) + (e) (owner approval and migration authorisation 2026-12-09):
- Three nullable columns on ``case_audit_events``: ``chain_seq`` (BIGINT, unique), ``prev_hash`` and ``row_hash`` (VARCHAR(64), hex).
- A BEFORE INSERT trigger (PostgreSQL only) fills them for every new row, so no writer can skip or choose them: it takes a
  transaction-level advisory lock with the fixed key ``CHAIN_LOCK_KEY`` (one global chain, inserts serialised), reads the latest
  ``row_hash`` (genesis = 64 zeros), sets ``chain_seq = previous + 1``, ``prev_hash = previous row_hash`` and
  ``row_hash = SHA-256(canonical text)``. Values sent by the application are overwritten.
- Trigger order: PostgreSQL fires BEFORE ROW triggers in name order. ``trg_case_audit_events_server_time`` (0007, sets
  ``created_at``) sorts before ``trg_case_audit_events_zz_hash_chain``, so the hash covers the server time.
- Canonical text (version ``aisop-audit-chain-v1``; ``backend/app/services/audit_chain.py`` computes the identical value):
  the fields below, each encoded as ``-`` when NULL, else ``<character length>:<value>``, joined by a newline (``\\n``):
  version tag, chain_seq, prev_hash, id, case_id, actor_analyst_id, actor_username, action, context_sha256,
  created_at as ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` in UTC, and SHA-256 hex of ``details::text`` (PostgreSQL's canonical jsonb text).
  Hashing the details digest rather than the clear details follows ADR-025 option (c) and ADR-023.
- Existing rows are NOT modified (the 0004 immutability trigger forbids UPDATE and stays): they keep NULL chain columns and are
  reported as "pre-chain". The chain starts at the first insert after this migration (chain_seq 1, prev_hash = genesis).
- The runtime role ``aisop_app`` keeps only ``SELECT, INSERT`` on ``case_audit_events`` (re-asserted below; table-level grants cover
  the new columns). It cannot disable the trigger (it owns no tables). The owner role can: external anchoring (``scripts/anchor_audit_chain.ps1``)
  is what detects a rewrite made that way, up to the last anchor.

SQLite (unit tests) gets the columns and the unique index only; no trigger, so chain columns stay NULL there.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0008_adr025_audit_hash_chain"
down_revision: Union[str, None] = "0007_adr025_adr028_provenance"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RUNTIME_ROLE = "aisop_app"
#: Fixed advisory-lock key that serialises chain appends (an arbitrary constant: ADR 025, migration 0008).
CHAIN_LOCK_KEY = 25_0008
CHAIN_SEQ_INDEX = "uq_case_audit_events_chain_seq"
CHAIN_TRIGGER = "trg_case_audit_events_zz_hash_chain"


def upgrade() -> None:
    bind = op.get_bind()
    is_postgres = bind.dialect.name == "postgresql"

    with op.batch_alter_table("case_audit_events") as batch:
        batch.add_column(sa.Column("chain_seq", sa.BigInteger(), nullable=True))
        batch.add_column(sa.Column("prev_hash", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("row_hash", sa.String(length=64), nullable=True))
        batch.create_index(CHAIN_SEQ_INDEX, ["chain_seq"], unique=True)

    if not is_postgres:
        return

    op.execute(f"""
        CREATE OR REPLACE FUNCTION fn_audit_chain_field(v text)
        RETURNS text AS $$
            SELECT CASE WHEN v IS NULL THEN '-' ELSE length(v)::text || ':' || v END;
        $$ LANGUAGE sql IMMUTABLE;

        CREATE OR REPLACE FUNCTION fn_case_audit_events_hash_chain()
        RETURNS trigger AS $$
        DECLARE
            last_seq bigint;
            last_hash text;
            canonical text;
        BEGIN
            PERFORM pg_advisory_xact_lock({CHAIN_LOCK_KEY});
            SELECT chain_seq, row_hash INTO last_seq, last_hash
              FROM case_audit_events
             WHERE chain_seq IS NOT NULL
             ORDER BY chain_seq DESC
             LIMIT 1;
            IF last_seq IS NULL THEN
                last_seq := 0;
                last_hash := repeat('0', 64);
            END IF;
            NEW.chain_seq := last_seq + 1;
            NEW.prev_hash := last_hash;
            canonical := concat_ws(E'\\n',
                fn_audit_chain_field('aisop-audit-chain-v1'),
                fn_audit_chain_field(NEW.chain_seq::text),
                fn_audit_chain_field(NEW.prev_hash),
                fn_audit_chain_field(NEW.id::text),
                fn_audit_chain_field(NEW.case_id::text),
                fn_audit_chain_field(NEW.actor_analyst_id::text),
                fn_audit_chain_field(NEW.actor_username),
                fn_audit_chain_field(NEW.action),
                fn_audit_chain_field(NEW.context_sha256),
                fn_audit_chain_field(to_char(NEW.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')),
                fn_audit_chain_field(encode(sha256(convert_to(NEW.details::text, 'UTF8')), 'hex'))
            );
            NEW.row_hash := encode(sha256(convert_to(canonical, 'UTF8')), 'hex');
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;

        DROP TRIGGER IF EXISTS {CHAIN_TRIGGER} ON case_audit_events;
        CREATE TRIGGER {CHAIN_TRIGGER}
        BEFORE INSERT ON case_audit_events
        FOR EACH ROW EXECUTE FUNCTION fn_case_audit_events_hash_chain();
    """)

    # Runtime role stays append-only on the audit table (no-op when the role does not exist or owns the table).
    op.execute(f"""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{RUNTIME_ROLE}')
               AND NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'case_audit_events'
                               AND tableowner = '{RUNTIME_ROLE}') THEN
                REVOKE UPDATE, DELETE, TRUNCATE ON case_audit_events FROM {RUNTIME_ROLE};
                GRANT SELECT, INSERT ON case_audit_events TO {RUNTIME_ROLE};
            END IF;
        END
        $$;
    """)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(f"""
            DROP TRIGGER IF EXISTS {CHAIN_TRIGGER} ON case_audit_events;
            DROP FUNCTION IF EXISTS fn_case_audit_events_hash_chain();
            DROP FUNCTION IF EXISTS fn_audit_chain_field(text);
        """)
    with op.batch_alter_table("case_audit_events") as batch:
        batch.drop_index(CHAIN_SEQ_INDEX)
        batch.drop_column("row_hash")
        batch.drop_column("prev_hash")
        batch.drop_column("chain_seq")
