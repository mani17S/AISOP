"""
Review queue for a case lead: open cases they lead whose latest multi-source result has no current decision (never
reviewed, or the decision went stale because the run or evidence changed). Read-only; it reuses the same review-state
logic as the case screen, so the two always agree.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.case import CaseAssignmentModel, CaseModel, CaseStatus

MAX_CASES = 50


async def awaiting_review(session: AsyncSession, analyst_id: uuid.UUID) -> dict[str, Any]:
    from app.services.multisource_investigation_service import MultiSourceInvestigationService, _verdict_core

    service = MultiSourceInvestigationService()
    cases = (await session.execute(
        select(CaseModel)
        .join(CaseAssignmentModel, CaseAssignmentModel.case_id == CaseModel.id)
        .where(CaseAssignmentModel.analyst_id == analyst_id, CaseAssignmentModel.case_role == "lead",
               CaseModel.status.in_([CaseStatus.OPEN.value, CaseStatus.IN_PROGRESS.value]))
        .order_by(CaseModel.updated_at.desc())
        .limit(MAX_CASES)
    )).scalars().all()
    items: list[dict[str, Any]] = []
    for case in cases:
        latest = await service._latest(session, case.id)
        if latest is None:
            continue
        stored = latest.details or {}
        current = service.fingerprint_from_pairs(await service._load_fingerprint_pairs(session, case.id), bool(stored.get("use_llm")))
        stale = current != stored.get("evidence_fingerprint")
        review = await service._review_view(session, case.id, latest, stale)
        if review["state"] in ("approved", "rejected"):
            continue
        core = _verdict_core(stored)
        items.append({
            "case_id": str(case.id), "case_number": case.case_number, "title": case.title, "severity": case.severity,
            "review_state": review["state"], "verdict": core["verdict"].value if core else None,
            "investigated_at": latest.created_at.isoformat() if latest.created_at else None,
        })
    return {"items": items, "cases_checked": len(cases), "limit": MAX_CASES}
