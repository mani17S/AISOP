#!/usr/bin/env python3
"""
Verify the tamper-evident audit hash chain (ADR-025 step 2) and optionally record an external anchor.

Connects with the application's normal settings (``DATABASE_URL``); read-only except for the anchor file. Prints counts, the head
and the first break, never audit payload contents or the connection string.

  python backend/scripts/verify_audit_chain.py [--anchors FILE] [--append-anchor FILE] [--json]

--anchors FILE        check every (seq, hash) recorded in FILE against the current chain (detects a rewritten or cut history)
--append-anchor FILE  if the chain verifies, append "UTC-time seq=<head> hash=<head hash> ..." to FILE (created if missing)
Exit code: 0 intact or empty, 2 broken (nothing is appended), 1 error.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.db.session import get_engine, get_session_factory  # noqa: E402
from app.services.audit_chain import audit_chain_report, format_anchor_line, read_anchors  # noqa: E402


async def _run(args: argparse.Namespace) -> int:
    anchors = read_anchors(Path(args.anchors)) if args.anchors else []
    try:
        async with get_session_factory()() as session:
            report = await audit_chain_report(session, anchors)
    finally:
        await get_engine().dispose()
    data = report.as_dict()
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(f"status        {data['status']}")
        print(f"chained rows  {data['chained']}")
        print(f"pre-chain     {data['pre_chain']}  (written before migration 0008; protected by the triggers and grants only)")
        print(f"head          seq={data['head_seq']} hash={data['head_hash']}")
        print(f"anchors       {data['anchors_checked']} checked; last recorded {data['last_anchor_at'] or 'never'}")
        if data["first_break"]:
            print(f"FIRST BREAK   seq={data['first_break']['seq']}: {data['first_break']['reason']}")
        for note in data["notes"]:
            print(f"note          {note}")
    if report.status == "broken":
        return 2
    if args.append_anchor:
        out = Path(args.append_anchor)
        out.parent.mkdir(parents=True, exist_ok=True)
        line = format_anchor_line(report)
        with out.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        print(f"anchor appended: {line}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--anchors")
    parser.add_argument("--append-anchor")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        return asyncio.run(_run(args))
    except Exception as exc:  # report the kind of failure without echoing connection details
        print(f"error: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
