"""
ADR-025 step 2: verify the tamper-evident hash chain on ``case_audit_events``.

The chain is computed by a BEFORE INSERT trigger in PostgreSQL (migration 0008); this module recomputes it with the identical
canonical formula and reports the first break. It never returns audit payload contents: only sequence numbers, hashes, counts and
fixed reason strings.

Canonical text, version ``aisop-audit-chain-v1``: these fields, each encoded as ``-`` when NULL, else ``<character length>:<value>``,
joined by ``\\n``: version tag, chain_seq, prev_hash, id, case_id, actor_analyst_id, actor_username, action, context_sha256,
created_at (UTC, ``YYYY-MM-DDTHH:MM:SS.ffffffZ``), SHA-256 hex of the details text. ``row_hash`` = SHA-256 hex of that text (UTF-8).
On PostgreSQL the details text is ``details::text`` (canonical jsonb output) and the time is formatted by the database, exactly as the
trigger does. On other databases (SQLite tests, where no trigger exists) a compact sorted JSON dump and Python formatting are used.

What a result means: "intact" = every chained row recomputes and links to its predecessor, and every anchor given still matches.
It does not prove that nothing was appended by someone able to insert rows (they get a valid link), nor that a tail cut after the
last anchor did not happen: only external anchors bound that (ADR-025 options (c) + (e)).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import Text, func, select

from app.models.case import CaseAuditEventModel

CHAIN_VERSION = "aisop-audit-chain-v1"
GENESIS_HASH = "0" * 64


def _field(value: str | None) -> str:
    return "-" if value is None else f"{len(value)}:{value}"


def canonical_timestamp(value: datetime) -> str:
    """UTC time with microseconds, the same text as the trigger's ``to_char(... AT TIME ZONE 'UTC', ...)``. Naive = UTC."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def fallback_details_text(details: Any) -> str:
    """Details text for databases without jsonb (tests). PostgreSQL rows are always verified with ``details::text`` instead."""
    return json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainRow:
    """The hashed fields of one audit row, already in canonical text form (``created_at`` and ``details_text`` as strings)."""

    chain_seq: int | None
    prev_hash: str | None
    row_hash: str | None
    id: str
    case_id: str
    actor_analyst_id: str | None
    actor_username: str | None
    action: str | None
    context_sha256: str | None
    created_at: str
    details_text: str


def canonical_text(row: ChainRow, *, chain_seq: int, prev_hash: str) -> str:
    return "\n".join(_field(v) for v in (
        CHAIN_VERSION,
        str(chain_seq),
        prev_hash,
        row.id,
        row.case_id,
        row.actor_analyst_id,
        row.actor_username,
        row.action,
        row.context_sha256,
        row.created_at,
        sha256_hex(row.details_text),
    ))


def compute_row_hash(row: ChainRow, *, chain_seq: int, prev_hash: str) -> str:
    return sha256_hex(canonical_text(row, chain_seq=chain_seq, prev_hash=prev_hash))


@dataclass(frozen=True)
class Anchor:
    """A (seq, hash) pair written outside the database at some time (``scripts/anchor_audit_chain.ps1``)."""

    seq: int
    hash: str
    recorded_at: str | None = None


@dataclass
class ChainReport:
    status: str  # "intact" | "broken" | "empty"
    chained: int = 0
    pre_chain: int = 0
    head_seq: int | None = None
    head_hash: str | None = None
    first_break: dict[str, Any] | None = None
    anchors_checked: int = 0
    last_anchor_at: str | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "chained": self.chained,
            "pre_chain": self.pre_chain,
            "head_seq": self.head_seq,
            "head_hash": self.head_hash,
            "first_break": self.first_break,
            "anchors_checked": self.anchors_checked,
            "last_anchor_at": self.last_anchor_at,
            "notes": list(self.notes),
        }


def verify_chain(
    rows: Iterable[ChainRow],
    *,
    unchained_after_start: int = 0,
    anchors: Iterable[Anchor] = (),
) -> ChainReport:
    """
    Walk the rows in ``chain_seq`` order and recompute each hash. Rows with NULL ``chain_seq`` are counted as pre-chain.
    ``unchained_after_start`` = rows without a chain written after the first chained row (the trigger was bypassed or disabled).
    Each anchor must name a seq that still exists with the same hash (detects a rewritten history or a cut tail).
    """
    all_rows = list(rows)
    chained = sorted((r for r in all_rows if r.chain_seq is not None), key=lambda r: r.chain_seq)
    report = ChainReport(status="empty", pre_chain=len(all_rows) - len(chained), chained=len(chained))

    def brk(seq: int | None, reason: str) -> None:
        if report.first_break is None:
            report.first_break = {"seq": seq, "reason": reason}

    prev_seq, prev_hash = 0, GENESIS_HASH
    by_seq: dict[int, str] = {}
    for row in chained:
        seq = row.chain_seq
        if seq != prev_seq + 1:
            brk(seq, f"sequence gap: expected {prev_seq + 1}, found {seq} (row deleted or reordered)")
        if row.prev_hash != prev_hash:
            brk(seq, "prev_hash does not match the previous row_hash (row deleted, inserted or reordered)")
        if row.row_hash != compute_row_hash(row, chain_seq=seq, prev_hash=row.prev_hash or ""):
            brk(seq, "row_hash does not match the row content (row changed)")
        by_seq[seq] = row.row_hash or ""
        prev_seq, prev_hash = seq, row.row_hash or ""

    if chained:
        report.head_seq, report.head_hash = chained[-1].chain_seq, chained[-1].row_hash
    if unchained_after_start:
        brk(None, f"{unchained_after_start} row(s) written without a chain after the chain started (trigger bypassed)")

    for anchor in anchors:
        report.anchors_checked += 1
        if anchor.recorded_at:
            report.last_anchor_at = anchor.recorded_at
        if anchor.seq == 0:
            continue  # anchored before any chained row existed: nothing to compare
        current = by_seq.get(anchor.seq)
        if current is None:
            brk(anchor.seq, "anchored row is missing from the chain (history cut or rewritten)")
        elif current != anchor.hash:
            brk(anchor.seq, "anchored hash differs from the current chain (history rewritten)")

    if report.first_break is not None:
        report.status = "broken"
    elif chained:
        report.status = "intact"
    if report.anchors_checked == 0:
        report.notes.append("No external anchor checked: a rewrite of the whole chain by the database owner would not be detected.")
    return report


# ── database access ────────────────────────────────────────────────────────────────────────────────────────────────────────
def _uuid_text(value: Any) -> str | None:
    return None if value is None else str(value)


async def load_chain_rows(session: Any) -> tuple[list[ChainRow], int]:
    """Read every audit row's hashed fields (no payload leaves this module). Returns (rows, unchained rows after chain start)."""
    m = CaseAuditEventModel
    bind = session.get_bind() if hasattr(session, "get_bind") else None
    is_postgres = bind is not None and bind.dialect.name == "postgresql"
    if is_postgres:
        ts = func.to_char(func.timezone("UTC", m.created_at), 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
        stmt = select(m.chain_seq, m.prev_hash, m.row_hash, m.id, m.case_id, m.actor_analyst_id, m.actor_username, m.action,
                      m.context_sha256, ts.label("ts"), m.details.cast(Text).label("dt"), m.created_at)
    else:
        stmt = select(m.chain_seq, m.prev_hash, m.row_hash, m.id, m.case_id, m.actor_analyst_id, m.actor_username, m.action,
                      m.context_sha256, m.created_at, m.details, m.created_at)
    result = await session.execute(stmt)
    rows: list[ChainRow] = []
    times: list[tuple[datetime, bool]] = []
    for r in result.all():
        ts_text = r[9] if is_postgres else canonical_timestamp(r[9])
        details_text = r[10] if is_postgres else fallback_details_text(r[10])
        rows.append(ChainRow(r[0], r[1], r[2], str(r[3]), str(r[4]), _uuid_text(r[5]), r[6], r[7], r[8], ts_text, details_text))
        created = r[11] if r[11].tzinfo else r[11].replace(tzinfo=timezone.utc)
        times.append((created, r[0] is not None))
    chained_times = [t for t, is_chained in times if is_chained]
    start = min(chained_times) if chained_times else None
    unchained_after = 0 if start is None else sum(1 for t, is_chained in times if not is_chained and t > start)
    return rows, unchained_after


async def audit_chain_report(session: Any, anchors: Iterable[Anchor] = ()) -> ChainReport:
    rows, unchained_after = await load_chain_rows(session)
    return verify_chain(rows, unchained_after_start=unchained_after, anchors=anchors)


# ── external anchors (a plain append-only text file the owner keeps outside the repository) ──────────────────────────────────
_ANCHOR_LINE = re.compile(r"^(?P<at>\S+)\s+seq=(?P<seq>\d+)\s+hash=(?P<hash>[0-9a-f]{64})\b")


def read_anchors(path: Path) -> list[Anchor]:
    if not path.exists():
        return []
    anchors = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = _ANCHOR_LINE.match(line.strip())
        if m:
            anchors.append(Anchor(int(m["seq"]), m["hash"], m["at"]))
    return anchors


def format_anchor_line(report: ChainReport, now: datetime | None = None) -> str:
    at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    seq = report.head_seq or 0
    head = report.head_hash or GENESIS_HASH
    return f"{at} seq={seq} hash={head} chained={report.chained} pre_chain={report.pre_chain}"
