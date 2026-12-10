"""
Per-integration ingest key command (backend/scripts/provision_ingest_key.py). Isolated SQLite test session only; no real database.

Verifies: one ingest identity per name, key printed once and stored only as prefix + SHA-256, duplicates refused, --dry-run and a
declined confirmation write nothing, --rotate invalidates the old key and keeps the IDs, --revoke disables it, and neither touches
a non-ingest identity.
"""

from __future__ import annotations

from contextlib import asynccontextmanager

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.core.auth import verify_api_key as verify_api_key_fn
from app.core.config import Settings
from app.core.rbac import GlobalRole, hash_canonical_token, is_canonical_token
from app.models.analyst import Analyst, AnalystApiClient
from backend.scripts import provision_ingest_key as cmd
from backend.scripts.provision_demo_identities import provision_identities

_SETTINGS = Settings(_env_file=None, API_AUTH_ENABLED=True)


async def _auth(session, token):
    return await verify_api_key_fn(x_api_key=token, settings=_SETTINGS, session=session)


def _use_session(monkeypatch, session):
    @asynccontextmanager
    async def ctx():
        yield session

    monkeypatch.setattr(cmd, "get_session_factory", lambda: ctx)


async def _counts(session) -> tuple[int, int]:
    return (len((await session.execute(select(Analyst))).scalars().all()),
            len((await session.execute(select(AnalystApiClient))).scalars().all()))


@pytest.mark.parametrize("bad", ["", "a", "Splunk", "-x", "x-", "a_b", "x" * 49, "a b", "a;drop"])
def test_invalid_names_are_refused(bad):
    with pytest.raises(ValueError):
        cmd.identity_for(bad)


@pytest.mark.anyio
class TestIngestKeyCommand:
    async def test_create_stores_only_prefix_and_hash_and_the_key_authenticates_as_ingest(self, db_session):
        item = await cmd.create_ingest_key(db_session, "splunk-prod", expires_in_days=90)
        token = item["raw_token"]
        assert is_canonical_token(token) and token.startswith("aisop_live_")
        client = (await db_session.execute(select(AnalystApiClient).where(AnalystApiClient.client_name == "splunk-prod"))).scalar_one()
        assert client.token_prefix == token[11:27] and client.hashed_secret == hash_canonical_token(token)
        assert token not in (client.hashed_secret, client.token_prefix) and client.expires_at is not None
        auth = await _auth(db_session, token)
        assert auth.analyst.username == "ingest-splunk-prod" and auth.analyst.global_role == GlobalRole.INGEST

    async def test_duplicate_name_is_refused_even_after_revoke(self, db_session):
        await cmd.create_ingest_key(db_session, "splunk-prod")
        with pytest.raises(RuntimeError, match="already exists"):
            await cmd.create_ingest_key(db_session, "splunk-prod")
        await cmd.revoke_ingest_key(db_session, "splunk-prod")
        with pytest.raises(RuntimeError, match="already exists"):
            await cmd.create_ingest_key(db_session, "splunk-prod")
        assert await _counts(db_session) == (1, 1)

    async def test_two_integrations_get_independent_keys(self, db_session):
        a = await cmd.create_ingest_key(db_session, "splunk-prod")
        b = await cmd.create_ingest_key(db_session, "elastic-lab")
        await cmd.revoke_ingest_key(db_session, "splunk-prod")
        with pytest.raises(HTTPException):
            await _auth(db_session, a["raw_token"])
        assert (await _auth(db_session, b["raw_token"])).analyst.username == "ingest-elastic-lab"

    async def test_rotate_invalidates_the_old_key_and_keeps_ids(self, db_session):
        old = await cmd.create_ingest_key(db_session, "splunk-prod")
        new = await cmd.rotate_ingest_key(db_session, "splunk-prod", expires_in_days=None)
        assert new["raw_token"] != old["raw_token"]
        assert (new["analyst_id"], new["client_id"]) == (old["analyst_id"], old["client_id"]) and new["expires_at"] == "Never"
        with pytest.raises(HTTPException):
            await _auth(db_session, old["raw_token"])
        assert (await _auth(db_session, new["raw_token"])).authenticated

    async def test_rotate_and_revoke_refuse_unknown_and_non_ingest_identities(self, db_session):
        with pytest.raises(RuntimeError, match="No ingest identity"):
            await cmd.rotate_ingest_key(db_session, "nope")
        with pytest.raises(RuntimeError, match="No ingest identity"):
            await cmd.revoke_ingest_key(db_session, "nope")
        # An analyst identity that happens to look like an integration must never be changed by this command.
        await provision_identities(db_session)
        analyst = (await db_session.execute(select(Analyst).where(Analyst.username == "viva_analyst"))).scalar_one()
        analyst.username = "ingest-viva-tier1-workstation"
        await db_session.commit()
        with pytest.raises(RuntimeError, match="ingest role"):
            await cmd.revoke_ingest_key(db_session, "viva-tier1-workstation")
        assert analyst.is_active is True

    async def test_dry_run_writes_nothing_and_prints_no_key(self, db_session, monkeypatch, capsys):
        _use_session(monkeypatch, db_session)
        assert await cmd.main_async(["--name", "splunk-prod", "--dry-run"]) == 0
        out = capsys.readouterr().out
        assert "DRY RUN" in out and "aisop_live_" not in out and "aisop_test_" not in out
        assert await _counts(db_session) == (0, 0)

    async def test_declined_confirmation_writes_nothing(self, db_session, monkeypatch, capsys):
        _use_session(monkeypatch, db_session)
        monkeypatch.setattr("builtins.input", lambda _prompt: "no")
        assert await cmd.main_async(["--name", "splunk-prod"]) == 0
        assert "ABORTED" in capsys.readouterr().out and await _counts(db_session) == (0, 0)

    async def test_cli_create_prints_the_key_exactly_once_then_refuses_a_duplicate(self, db_session, monkeypatch, capsys):
        _use_session(monkeypatch, db_session)
        assert await cmd.main_async(["--name", "splunk-prod", "--yes"]) == 0
        out = capsys.readouterr().out
        client = (await db_session.execute(select(AnalystApiClient))).scalar_one()
        token = next(w for w in out.split() if w.startswith("aisop_live_"))
        assert out.count(token) == 1 and hash_canonical_token(token) == client.hashed_secret
        assert await cmd.main_async(["--name", "splunk-prod", "--yes"]) == 1

    async def test_cli_rotate_and_revoke(self, db_session, monkeypatch, capsys):
        _use_session(monkeypatch, db_session)
        assert await cmd.main_async(["--name", "nope", "--revoke", "--yes"]) == 1
        await cmd.create_ingest_key(db_session, "splunk-prod")
        assert await cmd.main_async(["--name", "splunk-prod", "--rotate", "--yes"]) == 0
        assert await cmd.main_async(["--name", "splunk-prod", "--revoke", "--yes"]) == 0
        client = (await db_session.execute(select(AnalystApiClient))).scalar_one()
        assert client.is_active is False


def test_rotate_and_revoke_together_are_rejected():
    import asyncio

    with pytest.raises(SystemExit):
        asyncio.run(cmd.main_async(["--name", "splunk-prod", "--rotate", "--revoke"]))
