#!/usr/bin/env python3
"""
Turn off two-step verification (TOTP step-up, ADR-015 option 1) for one analyst who lost their authenticator.

    .venv\\Scripts\\python.exe backend\\scripts\\reset_mfa.py --username jdoe --dry-run
    .venv\\Scripts\\python.exe backend\\scripts\\reset_mfa.py --username jdoe            (asks for confirmation)
    .venv\\Scripts\\python.exe backend\\scripts\\reset_mfa.py --username jdoe --yes

The database is whichever DATABASE_URL points at. The stored (encrypted) secret is cleared and the enrolment is turned off; the row
stays (the runtime role holds no DELETE). The analyst can then enrol again. Nothing secret is printed. Confirm the person's identity
out of band before resetting: a reset lets whoever holds their API key enrol a new authenticator.

A new TOTP_ENCRYPTION_KEY (base64 of 32 random bytes) can be generated with:
    python -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode())"
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
from pathlib import Path

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.db.session import get_session_factory  # noqa: E402
from app.services.mfa_service import reset_mfa  # noqa: E402

_USERNAME = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")


def describe(username: str, result: dict, dry_run: bool) -> str:
    if not result["found"]:
        return f"No analyst named {username} exists in this database."
    if not result["had_totp"]:
        return f"{username} has no two-step verification set up; nothing to reset."
    state = "on" if result.get("enabled") else "set up but not confirmed"
    if dry_run:
        return f"Dry run: {username} has two-step verification {state}. It would be turned off and the stored secret cleared."
    return f"Two-step verification for {username} was {state} and is now off. They can enrol again."


async def run(session, username: str, *, dry_run: bool) -> tuple[int, str]:
    result = await reset_mfa(session, username, dry_run=dry_run)
    return (0 if result["found"] else 1), describe(username, result, dry_run)


async def main_async(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Turn off two-step verification for one analyst.")
    ap.add_argument("--username", required=True)
    ap.add_argument("--dry-run", action="store_true", help="show what would change; change nothing")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = ap.parse_args(argv)
    if not _USERNAME.fullmatch(args.username):
        print("That is not a valid username.", file=sys.stderr)
        return 1
    if not args.dry_run and not args.yes:
        answer = input(f"Turn off two-step verification for {args.username}? Type the username to confirm: ").strip()
        if answer != args.username:
            print("Not confirmed; nothing changed.")
            return 1
    async with get_session_factory()() as session:
        code, message = await run(session, args.username, dry_run=args.dry_run)
    print(message)
    return code


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main_async()))
