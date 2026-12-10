#!/usr/bin/env python3
"""
AISOP per-integration ingest key provisioning (one key per sensor or SIEM forwarder).

Creates ONE ingest-role identity for a named integration (for example ``--name splunk-prod``), or rotates or revokes it.
Use it instead of sharing the demo ``viva_sensor`` key between integrations: each integration then has its own key that can
be rotated or revoked without touching the others, and the audit trail names the integration.

Identity layout for ``--name NAME``:
- analyst ``username = ingest-NAME``, ``email = ingest-NAME@ingest.aisop.local``, ``global_role = ingest``
- API client ``client_name = NAME``

Security invariants (the same as ``provision_demo_identities.py``, whose credential generator is reused):
- The key comes from the ``secrets`` module in the canonical format ``aisop_<env>_<16hex>_<64hex>``.
- Only the token prefix and the SHA-256 digest of the full token are stored; the plaintext is printed exactly once and never logged.
- Every write needs an interactive ``yes`` unless ``--yes`` is given; ``--dry-run`` runs the read-only checks and writes nothing.
- A name that already exists (active or revoked) is refused: rotate it instead. Rotate and revoke touch only an identity whose
  role is ``ingest`` and whose client belongs to it, never an analyst identity.
- One transaction per operation, rolled back on any error.

Usage:
    python backend/scripts/provision_ingest_key.py --name splunk-prod [--expires-in-days 90] [--dry-run] [--yes]
    python backend/scripts/provision_ingest_key.py --name splunk-prod --rotate
    python backend/scripts/provision_ingest_key.py --name splunk-prod --revoke
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

SCRIPT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = SCRIPT_DIR.parent
REPO_ROOT = BACKEND_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.rbac import GlobalRole
from app.db.session import get_session_factory
from app.models.analyst import Analyst, AnalystApiClient
from backend.scripts.provision_demo_identities import generate_canonical_credential

#: Lower-case letters, digits and inner hyphens, 2 to 48 characters (the username ``ingest-NAME`` stays within 64).
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,46}[a-z0-9]$")
DEFAULT_EXPIRES_IN_DAYS = 90


def validate_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError("Integration name must be 2 to 48 lower-case letters, digits or inner hyphens (e.g. splunk-prod).")
    return name


def identity_for(name: str) -> dict[str, str]:
    validate_name(name)
    return {
        "username": f"ingest-{name}",
        "email": f"ingest-{name}@ingest.aisop.local",
        "global_role": GlobalRole.INGEST.value,
        "client_name": name,
    }


async def find_existing(session: AsyncSession, name: str) -> dict[str, Any]:
    """Read-only: the analyst with the integration's username and every API client with the integration's client name."""
    ident = identity_for(name)
    analyst = (await session.execute(select(Analyst).where(Analyst.username == ident["username"]))).scalars().first()
    clients = list((await session.execute(select(AnalystApiClient).where(AnalystApiClient.client_name == name))).scalars().all())
    return {"analyst": analyst, "clients": clients}


async def _owned_ingest_client(session: AsyncSession, name: str) -> tuple[Analyst, AnalystApiClient]:
    """The integration's identity, verified: exists, role ingest, exactly one client with this name and it belongs to it."""
    found = await find_existing(session, name)
    analyst, clients = found["analyst"], found["clients"]
    if analyst is None or not clients:
        raise RuntimeError(f"No ingest identity exists for integration '{name}'. Create it first.")
    if analyst.global_role != GlobalRole.INGEST.value:
        raise RuntimeError(f"Identity for '{name}' does not have the ingest role; refusing to change it.")
    if len(clients) != 1 or clients[0].analyst_id != analyst.id:
        raise RuntimeError(f"API clients named '{name}' are inconsistent (missing, duplicated or owned by another identity).")
    return analyst, clients[0]


def _expiry(now: datetime, expires_in_days: int | None) -> datetime | None:
    return now + timedelta(days=expires_in_days) if expires_in_days else None


async def _new_unique_credential(session: AsyncSession, env: str, *, exclude_client_id: uuid.UUID | None = None) -> tuple[str, str, str]:
    full_token, prefix, hashed = generate_canonical_credential(env=env)
    stmt = select(AnalystApiClient).where(AnalystApiClient.token_prefix == prefix)
    if exclude_client_id is not None:
        stmt = stmt.where(AnalystApiClient.id != exclude_client_id)
    if (await session.execute(stmt)).scalars().first() is not None:
        raise RuntimeError("Unexpected token prefix collision; nothing was written. Run the command again.")
    return full_token, prefix, hashed


def _result(analyst: Analyst, client: AnalystApiClient, full_token: str, expires_at: datetime | None) -> dict[str, Any]:
    return {
        "username": analyst.username,
        "global_role": analyst.global_role,
        "client_name": client.client_name,
        "analyst_id": str(analyst.id),
        "client_id": str(client.id),
        "token_prefix": client.token_prefix,
        "raw_token": full_token,
        "expires_at": expires_at.isoformat() if expires_at else "Never",
    }


async def create_ingest_key(
    session: AsyncSession, name: str, *, env: str = "live", expires_in_days: int | None = DEFAULT_EXPIRES_IN_DAYS
) -> dict[str, Any]:
    """Create one ingest identity and its key. Refuses an existing name (active or revoked)."""
    ident = identity_for(name)
    found = await find_existing(session, name)
    email_taken = (await session.execute(select(Analyst).where(Analyst.email == ident["email"]))).scalars().first()
    if found["analyst"] is not None or found["clients"] or email_taken is not None:
        raise RuntimeError(f"Integration '{name}' already exists. Use --rotate for a new key or --revoke to disable it.")
    now = datetime.now(timezone.utc)
    expires_at = _expiry(now, expires_in_days)
    try:
        full_token, prefix, hashed = await _new_unique_credential(session, env)
        analyst = Analyst(id=uuid.uuid4(), username=ident["username"], email=ident["email"], global_role=ident["global_role"],
                          is_active=True, created_at=now, updated_at=now)
        session.add(analyst)
        await session.flush()
        client = AnalystApiClient(id=uuid.uuid4(), analyst_id=analyst.id, client_name=name, token_prefix=prefix,
                                  hashed_secret=hashed, is_active=True, expires_at=expires_at, created_at=now)
        session.add(client)
        await session.commit()
        return _result(analyst, client, full_token, expires_at)
    except Exception:
        await session.rollback()
        raise


async def rotate_ingest_key(
    session: AsyncSession, name: str, *, env: str = "live", expires_in_days: int | None = DEFAULT_EXPIRES_IN_DAYS
) -> dict[str, Any]:
    """Replace the integration's key in place (IDs and history kept); the old key stops working at once."""
    analyst, client = await _owned_ingest_client(session, name)
    now = datetime.now(timezone.utc)
    expires_at = _expiry(now, expires_in_days)
    try:
        full_token, prefix, hashed = await _new_unique_credential(session, env, exclude_client_id=client.id)
        client.token_prefix, client.hashed_secret, client.is_active, client.expires_at = prefix, hashed, True, expires_at
        analyst.is_active, analyst.updated_at = True, now
        await session.commit()
        return _result(analyst, client, full_token, expires_at)
    except Exception:
        await session.rollback()
        raise


async def revoke_ingest_key(session: AsyncSession, name: str) -> dict[str, str]:
    """Deactivate the integration's identity and key without deleting any record."""
    analyst, client = await _owned_ingest_client(session, name)
    try:
        analyst.is_active, analyst.updated_at = False, datetime.now(timezone.utc)
        client.is_active = False
        await session.commit()
        return {"username": analyst.username, "client_name": client.client_name, "token_prefix": client.token_prefix}
    except Exception:
        await session.rollback()
        raise


def format_key_output(item: dict[str, Any], *, action: str) -> str:
    return "\n".join([
        "",
        "=" * 88,
        f"  AISOP INGEST KEY ({action}) - SHOWN EXACTLY ONCE, NOT RECOVERABLE FROM THE DATABASE",
        "=" * 88,
        f"  Integration: {item['client_name']}",
        f"  Identity:    {item['username']} ({item['global_role']})",
        f"  Expires At:  {item['expires_at']}",
        f"  Key Prefix:  {item['token_prefix']}",
        f"  API KEY:     {item['raw_token']}",
        "-" * 88,
        "  Store it in the integration's secret store only. Send it as the X-API-Key header (or Bearer token).",
        "  This key may only ingest alerts and telemetry; it cannot read cases or reports.",
        "=" * 88,
        "",
    ])


def _confirm(prompt: str) -> bool:
    return input(f"\n{prompt} (yes/no): ").strip().lower() == "yes"


async def main_async(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create, rotate or revoke ONE ingest key for a named integration.")
    parser.add_argument("--name", required=True, help="Integration name, e.g. splunk-prod (2-48 chars: a-z, 0-9, inner '-').")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--rotate", action="store_true", help="Issue a new key for an existing integration; the old key stops working.")
    action.add_argument("--revoke", action="store_true", help="Deactivate the integration's identity and key (no record is deleted).")
    parser.add_argument("--expires-in-days", type=int, default=DEFAULT_EXPIRES_IN_DAYS,
                        help=f"Key lifetime in days (default {DEFAULT_EXPIRES_IN_DAYS}); 0 = never expires.")
    parser.add_argument("--env", default="live", choices=["live", "test"], help="Canonical token environment (default live).")
    parser.add_argument("--dry-run", action="store_true", help="Run the read-only checks and show the plan; write nothing.")
    parser.add_argument("--yes", "-y", action="store_true", help="Skip the interactive confirmation.")
    args = parser.parse_args(argv)

    try:
        ident = identity_for(args.name)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    if args.expires_in_days < 0:
        print("[ERROR] --expires-in-days must be 0 or more.", file=sys.stderr)
        return 1
    expires = args.expires_in_days or None
    operation = "revoke" if args.revoke else "rotate" if args.rotate else "create"

    settings = get_settings()
    target_db = settings.DATABASE_URL.split("@")[-1] if "@" in settings.DATABASE_URL else settings.DATABASE_URL
    session_factory = get_session_factory()
    async with session_factory() as session:
        found = await find_existing(session, args.name)
        exists = found["analyst"] is not None or bool(found["clients"])
        if operation == "create" and exists:
            print(f"[ERROR] Integration '{args.name}' already exists. Use --rotate or --revoke.", file=sys.stderr)
            return 1
        if operation != "create":
            try:
                owned_analyst, _owned_client = await _owned_ingest_client(session, args.name)
            except RuntimeError as exc:
                print(f"[ERROR] {exc}", file=sys.stderr)
                return 1

        print(f"\nPlan: {operation} ingest key for integration '{args.name}'")
        print(f"  Target database: {target_db}")
        print(f"  Identity:        {ident['username']} ({ident['global_role']}), client '{ident['client_name']}'")
        if operation != "revoke":
            print(f"  Expires:         {f'{expires} days' if expires else 'never'}")
        if operation == "rotate" and not owned_analyst.is_active:
            print("  Note:            this integration is revoked; rotating re-enables it with the new key.")
        if args.dry_run:
            print("[DRY RUN] Checks passed. Nothing was written and no key was generated.")
            return 0
        if not args.yes and not _confirm(f"Confirm {operation} for '{args.name}'?"):
            print("[ABORTED] Not confirmed. Nothing was written.")
            return 0

        if operation == "revoke":
            done = await revoke_ingest_key(session, args.name)
            print(f"[REVOKED] {done['username']} and its key (prefix {done['token_prefix']}) are deactivated.")
            return 0
        if operation == "rotate":
            item = await rotate_ingest_key(session, args.name, env=args.env, expires_in_days=expires)
        else:
            item = await create_ingest_key(session, args.name, env=args.env, expires_in_days=expires)
        print(format_key_output(item, action=operation.upper()))
        return 0


def main() -> None:
    try:
        sys.exit(asyncio.run(main_async()))
    except KeyboardInterrupt:
        print("\n[CANCELLED]")
        sys.exit(130)
    except Exception as exc:  # noqa: BLE001 - the message never contains a key
        print(f"\n[FATAL ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
