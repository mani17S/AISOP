"""
Evidence integrity check for a case.

Two checks, both recomputed now from the preserved raw records linked to the case:
1. Per record: the record still hashes (canonical JSON, SHA-256) to the digest stored with it at ingestion. This catches
   accidental or partial changes. It cannot catch a party who rewrites both a record and its stored digest, because both
   live in the same row.
2. Anchor: the recomputed digests are combined into the evidence fingerprint and compared with the fingerprint the last
   multi-source investigation stored in the append-only case audit log, outside the evidence rows. A rewritten record and
   digest changes it. Evidence legitimately added or removed since that investigation changes it too, so the result says
   which investigation it was compared with.

Normalized fields (event type, timestamps, the normalized payload) are not covered: analysis re-derives observations from
the raw records. Raw payloads are never returned. Every check writes one audit row (who, when, counts, failing ids).
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.case import CaseAuditEventModel, CaseEvidenceModel
from app.models.evidence import NormalizedEventModel, RawEvidence
from app.modules.evidence.hasher import compute_sha256

INTEGRITY_ACTION = "case_evidence_integrity_check"
MAX_RECORDS = 5000
LIMITATION = ("Each stored record still matches the SHA-256 recorded with it at ingestion. That catches accidental or partial "
              "changes, not someone able to rewrite both a record and its stored digest; the comparison with the last "
              "investigation's audit-logged fingerprint is the check that covers that. Normalized fields are not covered, and "
              "nothing here shows whether the source itself was truthful.")


def classify(recorded: str | None, payload: Any) -> str:
    if payload is None or not recorded:
        return "missing"
    return "unchanged" if compute_sha256(payload) == recorded else "changed"


def _evaluate(rows: list[Any]) -> tuple[dict[str, list[str]], list[tuple[str, str]], int]:
    results: dict[str, list[str]] = {"unchanged": [], "changed": [], "missing": []}
    pairs: list[tuple[str, str]] = []
    seen: set[uuid.UUID] = set()
    for event_id, recorded, payload in rows:
        if event_id in seen:
            continue
        seen.add(event_id)
        results[classify(recorded, payload)].append(str(event_id))
        pairs.append((str(event_id), compute_sha256(payload) if payload is not None else ""))
    return results, pairs, len(seen)


async def _anchor(session: AsyncSession, case_id: uuid.UUID, pairs: list[tuple[str, str]], truncated: bool) -> dict[str, Any]:
    from app.services.multisource_investigation_service import MultiSourceInvestigationService

    service = MultiSourceInvestigationService()
    latest = await service._latest(session, case_id)
    if latest is None:
        return {"status": "no_investigation", "investigation_id": None, "investigated_at": None}
    if truncated:
        return {"status": "not_checked_truncated", "investigation_id": str(latest.id), "investigated_at": latest.created_at.isoformat()}
    stored = latest.details or {}
    current = service.fingerprint_from_pairs(pairs, bool(stored.get("use_llm")))
    # The fingerprint also carries the analysis versions; rebuild it under the versions that investigation used, so a
    # rule-table update is not reported as changed evidence.
    as_stored = current if current == stored.get("evidence_fingerprint") else service.fingerprint_as_stored(pairs, stored)
    return {"status": "matches" if as_stored == stored.get("evidence_fingerprint") else "differs",
            "analysis_version_changed": current != stored.get("evidence_fingerprint") and as_stored == stored.get("evidence_fingerprint"),
            "investigation_id": str(latest.id), "investigated_at": latest.created_at.isoformat() if latest.created_at else None}


async def check_case_integrity(session: AsyncSession, case_id: uuid.UUID, actor_id: uuid.UUID | None, actor_name: str | None) -> dict[str, Any]:
    rows = (await session.execute(
        select(NormalizedEventModel.id, RawEvidence.sha256_hash, RawEvidence.raw_payload)
        .select_from(CaseEvidenceModel)
        .join(NormalizedEventModel, NormalizedEventModel.id == CaseEvidenceModel.evidence_id)
        .outerjoin(RawEvidence, NormalizedEventModel.raw_evidence_id == RawEvidence.id)
        .where(CaseEvidenceModel.case_id == case_id)
        .order_by(NormalizedEventModel.id)
        .limit(MAX_RECORDS + 1)
    )).all()
    truncated = len(rows) > MAX_RECORDS
    results, pairs, count = await asyncio.to_thread(_evaluate, rows[:MAX_RECORDS])
    anchor = await _anchor(session, case_id, pairs, truncated)
    checked_at = datetime.now(timezone.utc)
    summary = {
        "schema": "evidence-integrity-v2",
        "checked_at": checked_at.isoformat(),
        "checked_by": actor_name,
        "records": count,
        "unchanged": len(results["unchanged"]),
        "changed": results["changed"],
        "missing": results["missing"],
        "truncated": truncated,
        "anchor": anchor,
        "limitation": LIMITATION,
    }
    session.add(CaseAuditEventModel(
        id=uuid.uuid4(), case_id=case_id, actor_analyst_id=actor_id, actor_username=actor_name, action=INTEGRITY_ACTION,
        details={k: summary[k] for k in ("schema", "records", "unchanged", "changed", "missing", "truncated", "anchor")}, created_at=checked_at,
    ))
    await session.commit()
    return summary


async def integrity_history(session: AsyncSession, case_id: uuid.UUID, limit: int = 10) -> list[dict[str, Any]]:
    rows = (await session.execute(
        select(CaseAuditEventModel)
        .where(CaseAuditEventModel.case_id == case_id, CaseAuditEventModel.action == INTEGRITY_ACTION)
        .order_by(CaseAuditEventModel.created_at.desc())
        .limit(limit)
    )).scalars().all()
    out = []
    for r in rows:
        d = r.details or {}
        out.append({"checked_at": r.created_at.isoformat() if r.created_at else None, "checked_by": r.actor_username,
                    "records": d.get("records"), "unchanged": d.get("unchanged"), "truncated": bool(d.get("truncated")),
                    "changed": len(d.get("changed") or []), "missing": len(d.get("missing") or []),
                    "anchor": (d.get("anchor") or {}).get("status")})
    return out
