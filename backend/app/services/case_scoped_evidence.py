"""
Case-imported evidence isolation (ADR-027, option A, linking rule (i); amends ADR-014).

Evidence imported INTO a case through ``POST /cases/{id}/evidence/domain`` is stored with
``raw_evidence.source_type == "aisop_evidence"`` (its only writer is ``DomainEvidenceService._create``). Such a record is
case-scoped:

* it is excluded from the global event list and entity search for every global role (``exclude_case_scoped_*``);
* it may be linked to another case (``link_evidence_to_case``, ``create_case(initial_evidence_ids)``) only by an analyst who
  holds a role on a case that already links it; anyone else gets exactly the answer for an unknown id (404
  ``EVIDENCE_NOT_FOUND``), so the refusal is not an existence oracle. The refusal is recorded in the restricted server log
  with a fixed reason code (not in a case activity feed the caller can read, which would itself disclose existence).

Sensor telemetry (every other ``source_type``) is unchanged: one global pool (ADR-014 option A).
The rule rests on the ``source_type`` convention; ``test_adr027_case_scoped_evidence.py`` lists every RawEvidence constructor call
so a new case-import path cannot be added without a scoping decision.
"""

from __future__ import annotations

import uuid
from typing import Any, Iterable

from loguru import logger
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.case import CaseAssignmentModel, CaseEvidenceModel
from app.models.evidence import ExtractedEntityModel, NormalizedEventModel, RawEvidence

CASE_SCOPED_SOURCE_TYPE = "aisop_evidence"
REFUSAL_REASON = "CASE_SCOPED_EVIDENCE_NOT_LINKABLE"

_log = logger.bind(component="case_scoped_evidence")


def exclude_case_scoped_events() -> Any:
    """Condition on ``NormalizedEventModel``: not derived from a case-imported raw record."""
    scoped = select(RawEvidence.id).where(RawEvidence.source_type == CASE_SCOPED_SOURCE_TYPE)
    return NormalizedEventModel.raw_evidence_id.not_in(scoped)


def exclude_case_scoped_entities() -> Any:
    """Condition on ``ExtractedEntityModel``: not extracted from a case-imported raw record."""
    scoped = select(RawEvidence.id).where(RawEvidence.source_type == CASE_SCOPED_SOURCE_TYPE)
    return ExtractedEntityModel.raw_evidence_id.not_in(scoped)


def is_case_scoped(event: NormalizedEventModel) -> bool:
    raw = event.raw_evidence
    return raw is not None and raw.source_type == CASE_SCOPED_SOURCE_TYPE


async def linkable_by(session: AsyncSession, analyst_id: uuid.UUID, event_ids: Iterable[uuid.UUID]) -> set[uuid.UUID]:
    """Of ``event_ids``, those already linked to a case on which ``analyst_id`` holds a role (rule (i))."""
    ids = list(event_ids)
    if not ids:
        return set()
    rows = await session.execute(
        select(CaseEvidenceModel.evidence_id)
        .join(CaseAssignmentModel, CaseAssignmentModel.case_id == CaseEvidenceModel.case_id)
        .where(CaseAssignmentModel.analyst_id == analyst_id, CaseEvidenceModel.evidence_id.in_(ids))
    )
    return set(rows.scalars().all())


async def refused_case_scoped(session: AsyncSession, analyst_id: uuid.UUID, events: Iterable[NormalizedEventModel],
                              target_case_id: uuid.UUID | None) -> set[uuid.UUID]:
    """
    Ids of case-scoped events in ``events`` the analyst may NOT link. Each refusal is logged with the fixed reason code, the
    analyst, the event and the target case (ids only, never content). The caller answers as for an unknown id.
    """
    scoped = [e.id for e in events if is_case_scoped(e)]
    if not scoped:
        return set()
    refused = set(scoped) - await linkable_by(session, analyst_id, scoped)
    for event_id in sorted(refused, key=str):
        _log.warning("Case-scoped evidence link refused", reason=REFUSAL_REASON, analyst_id=str(analyst_id),
                     evidence_id=str(event_id), target_case_id=str(target_case_id) if target_case_id else None)
    return refused


__all__ = [
    "CASE_SCOPED_SOURCE_TYPE",
    "REFUSAL_REASON",
    "exclude_case_scoped_entities",
    "exclude_case_scoped_events",
    "is_case_scoped",
    "linkable_by",
    "refused_case_scoped",
]
