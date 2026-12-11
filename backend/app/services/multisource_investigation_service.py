"""
AISOP Case-Scoped Multi-Source Investigation Service (Stage 4, ADR-010).

Integrates the multi-source engine (``app.modules.correlation``) with the existing case, evidence and
audit architecture:

  case evidence (existing ``case_evidence`` -> ``normalized_events`` -> ``raw_evidence``)
    -> re-normalization of the PRESERVED raw payloads through the ADR-007 adapters
    -> correlation, timeline, deterministic ATT&CK mapping, sufficiency gate (ADR-008)
    -> optional gated LLM + claim verification
    -> analyst report
    -> one append-only ``case_audit_events`` row (action ``case_multisource_investigation``) whose
       ``details`` JSON holds the result (no new table, no migration).

Design points (all verified by tests in ``test_multisource_api.py``):
* Case isolation: evidence is read only through ``case_evidence`` for the given case id; callers are
  authorized by the router's existing ``require_case_role`` dependencies.
* Provenance: the stored SHA-256 of each raw record is used as the event digest and the persisted
  normalized-event id is the correlated event id, so every timeline row maps to a stored evidence row.
* Idempotency: a run is identified by a fingerprint of (evidence ids, stored raw hashes, options,
  engine versions). Repeating the request for the same evidence returns the stored result and writes
  nothing; ``force`` appends a new audit row. Evidence that changes while the engine runs aborts with
  a conflict (mirrors the SEC-D24 mutation checks of case synthesis).
* The database transaction is ended before any LLM call (no connection held during inference).
* The result carries no raw payloads or command lines; errors surfaced to callers are generic.
* The audit row is the persistence layer: PARTIAL by design (not queryable by section, one row per run,
  size-capped); see ADR-010 for the migration alternative that was deliberately not executed.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from loguru import logger
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core.rbac import AuthenticatedAnalyst, GlobalRole, can_link_case_evidence
from app.models.analyst import Analyst
from app.models.case import CaseAssignmentModel, CaseAuditEventModel, CaseEvidenceModel, CaseModel, CaseStatus
from app.models.evidence import NormalizedEventModel, RawEvidence
from app.services.verdict_history import describe_history
from app.services.pseudonymize import NOTE as PRIVACY_NOTE, names_from_payload, pseudonymize
from app.services.detection_review import (
    DETECTION_EXPORT_ACTION,
    DETECTION_REVIEW_ACTION,
    approved_bytes,
    clean_note,
    review_state,
)
from app.modules.ai.guardrails.sufficiency_trace import RATIONALE_SCHEMA, build_rationale
from app.modules.correlation.mitre import MAPPING_VERSION
from app.modules.correlation.report import REASON_EXPLANATIONS
from app.modules.correlation.stress import stress_test as run_stress_test
from app.modules.correlation.correlator import LinkBudgetExceeded
from app.modules.detection_engineering.sigma.generator import detection_candidates as build_detection_candidates
from app.modules.correlation.workflow import WORKFLOW_VERSION, IncidentAnalysis, WorkflowResult, run_workflow
from app.services import analysis_executor
from app.services.attack_reference_service import resolve_attack_reference
from app.modules.correlation.mitre import MAPPING_VERSION as _LEGACY_MAPPING_VERSION  # noqa: F401
from app.modules.evidence.hasher import compute_sha256
from app.modules.evidence_domains.bridge import is_dated, is_machine
from app.modules.evidence_domains.model import submitter_key
from app.modules.evidence_domains.ti import IndicatorProvider
from app.modules.correlation.mitre_endpoint import ENDPOINT_MAPPING_VERSION
from app.modules.evidence_domains.domain_attack import DOMAIN_MAPPING_VERSION
from app.schemas.multisource import MultiSourceSection
from app.modules.correlation.management_view import management_view
from app.modules.correlation.report import non_weak_links
from app.modules.correlation.priority import incident_priority
from app.schemas.sufficiency import SUFFICIENCY_RULE_VERSION, SufficiencyVerdict

svc_logger = logger.bind(component="multisource_investigation_service")

MULTISOURCE_ACTION = "case_multisource_investigation"
MULTISOURCE_REVIEW_ACTION = "case_multisource_review"   # append-only analyst review of one stored investigation (human approval record)
MAX_REVIEW_NOTE_CHARS = 500
MULTISOURCE_EXPORT_ACTION = "case_multisource_export"
PAYLOAD_SCHEMA = "multisource-v1"
MAX_TIMELINE_ENTRIES = 200
MAX_LINKS = 100
MAX_REPORT_CHARS = 60_000
MAX_EVIDENCE_IDS = 100
MAX_OBSERVATIONS_LISTED = 500
#: Stage 5 bounds (measured with ``backend/scripts/benchmark_investigation.py``): correlation is quadratic in
#: evidence clusters; 1,000 events took about 2.5 s and 155 MB in the worst (single large incident) shape and the
#: cost grows roughly four-fold per doubling, so larger case evidence sets are refused rather than risking memory
#: exhaustion. The stored-result caps keep one audit row (and the activity feed that lists it) bounded.
#: ADR-029: on the densest shape (shared host/user/IP) 1,000 events give 499,500 links in about 9.4 s, so the correlator also
#: refuses a run above ``correlator.MAX_LINKS_PER_RUN`` links (``CorrelationTooDense``, same 413 class), never truncating.
MAX_EVIDENCE_PER_RUN = 1000
MAX_EVIDENCE_PER_STRESS_TEST = 300  # every source costs one more full run
_STRESS_SLOT = asyncio.Semaphore(1)
MAX_STORED_INCIDENTS = 25
MAX_REJECTED_LISTED = 200
MAX_CONTRADICTIONS_LISTED = 200
_TOO_DENSE = ("The case evidence is too densely connected for one investigation (correlation link limit reached); nothing was "
              "truncated. Split the case by time range or host.")

#: One investigation per case at a time (in-process). A second concurrent request waits, then finds the stored
#: result by fingerprint and reuses it instead of running and storing a duplicate. Does not coordinate separate
#: worker processes (a PostgreSQL advisory lock would; PROPOSED, not validated).
_CASE_LOCKS: dict[uuid.UUID, asyncio.Lock] = {}


class MultiSourceError(Exception):
    """Base class: ``code`` is mapped to an HTTP status by the router; messages are safe to return."""

    code = "error"


class CaseNotFound(MultiSourceError):
    code = "not_found"


class CaseClosed(MultiSourceError):
    code = "conflict_closed"


class EvidenceChanged(MultiSourceError):
    code = "conflict_evidence_changed"


class EvidenceTooLarge(MultiSourceError):
    code = "evidence_too_large"


class PersistenceFailed(MultiSourceError):
    code = "persistence_failed"


class NoInvestigation(MultiSourceError):
    code = "no_investigation"


class ExportNotApproved(MultiSourceError):
    """The export is released only for a result the case lead has approved and whose evidence has not changed since."""

    code = "export_requires_approval"


class RuleNotValidated(MultiSourceError):
    pass


class InvestigationMismatch(MultiSourceError):
    """The reviewer saw a different investigation than the current stored one (or the evidence changed since the run)."""

    code = "conflict_investigation_changed"


class SelfApprovalRefused(MultiSourceError):
    """ADR-026: the approver started the run under review. Only a security admin may override, with a recorded break-glass reason."""

    code = "self_approval_refused"


class CorrelationTooDense(EvidenceTooLarge):
    """ADR-029: the case evidence would need more correlation links than one run may build; refused, never truncated."""


def _separation_of_duties(actor: AuthenticatedAnalyst, run: CaseAuditEventModel, decision: str,
                          break_glass_reason: Optional[str]) -> dict[str, Any]:
    """
    ADR-026 (option 4). The approver must not be the analyst who started the run (``actor_analyst_id`` of the run's audit row; a
    reused run keeps its original starter, a forced re-run makes its starter the runner). A security admin may approve their own
    run only with a break-glass reason, which is stored and printed in the release. A rejection releases nothing, so it is not
    restricted. Returns the keys added to the review row; raises ``SelfApprovalRefused`` otherwise.
    """
    self_review = run.actor_analyst_id is not None and run.actor_analyst_id == actor.analyst_id
    out: dict[str, Any] = {"runner": run.actor_username, "self_approved": False, "break_glass": False, "break_glass_reason": None}
    if decision != "approved" or not self_review:
        return out
    reason = clean_note(break_glass_reason)
    if actor.global_role != GlobalRole.SECURITY_ADMIN or reason is None:
        raise SelfApprovalRefused("You started this investigation run, so another case lead must approve it.")
    return {**out, "self_approved": True, "break_glass": True, "break_glass_reason": reason[:MAX_REVIEW_NOTE_CHARS]}


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()


class MultiSourceInvestigationService:
    """Stateless service; all state lives in the case evidence tables and the audit trail."""

    # ── evidence ────────────────────────────────────────────────────────────
    async def _load_rows(self, session: AsyncSession, case_id: uuid.UUID) -> list[NormalizedEventModel]:
        stmt = (
            select(NormalizedEventModel)
            .join(CaseEvidenceModel, NormalizedEventModel.id == CaseEvidenceModel.evidence_id)
            .options(joinedload(NormalizedEventModel.raw_evidence))
            .where(CaseEvidenceModel.case_id == case_id)
            .order_by(NormalizedEventModel.event_timestamp.asc(), NormalizedEventModel.id.asc())
        )
        return list((await session.execute(stmt)).unique().scalars().all())

    @staticmethod
    def _inputs(rows: list[NormalizedEventModel]) -> tuple[list[Any], list[Optional[str]], list[uuid.UUID]]:
        records: list[Any] = []
        digests: list[Optional[str]] = []
        keys: list[uuid.UUID] = []
        for ev in rows:
            raw = ev.raw_evidence
            payload = raw.raw_payload if raw is not None else None
            records.append(payload if isinstance(payload, dict) else None)
            digests.append(raw.sha256_hash if raw is not None else None)
            keys.append(ev.id)
        return records, digests, keys

    async def _load_inputs(
        self, session: AsyncSession, case_id: uuid.UUID
    ) -> tuple[list[Any], list[Optional[str]], list[uuid.UUID], list[tuple[str, str]], list[str]]:
        """
        Proposal A2: ``_load_rows`` + ``_inputs`` + the fingerprint pairs from ONE column-only SELECT (no ORM entities).
        Returns (records, digests, keys, fingerprint pairs, submitters) with the exact semantics of the old two-step path: the same ORDER BY
        (event_timestamp, id; the analysis depends on record order), the same visibility (join on ``case_evidence.case_id`` only), the
        outer join keeps a row whose raw record is missing (record None, digest None, fingerprint digest ""), and a payload that is not
        a dict gives record None with the real digest. The Python de-duplication by event id mirrors ``.unique()`` in ``_load_rows``.
        ADR-028: ``submitters`` holds each record's ``submitter_key`` (``unknown`` for records stored before ADR-028); it is not part
        of the fingerprint (a version bump of the rule table makes older runs stale instead).
        """
        stmt = (
            select(NormalizedEventModel.id, RawEvidence.raw_payload, RawEvidence.sha256_hash,
                   RawEvidence.submitted_by_client_id, RawEvidence.submitted_by_label)
            .select_from(NormalizedEventModel)
            .join(CaseEvidenceModel, NormalizedEventModel.id == CaseEvidenceModel.evidence_id)
            .outerjoin(RawEvidence, NormalizedEventModel.raw_evidence_id == RawEvidence.id)
            .where(CaseEvidenceModel.case_id == case_id)
            .order_by(NormalizedEventModel.event_timestamp.asc(), NormalizedEventModel.id.asc())
        )
        records: list[Any] = []
        digests: list[Optional[str]] = []
        keys: list[uuid.UUID] = []
        pairs: list[tuple[str, str]] = []
        submitters: list[str] = []
        seen: set[uuid.UUID] = set()
        for event_id, payload, digest, client_id, label in (await session.execute(stmt)).all():
            if event_id in seen:
                continue
            seen.add(event_id)
            records.append(payload if isinstance(payload, dict) else None)
            digests.append(digest)
            keys.append(event_id)
            pairs.append((str(event_id), digest or ""))
            submitters.append(submitter_key(client_id, label))
        return records, digests, keys, pairs, submitters

    async def _load_fingerprint_pairs(self, session: AsyncSession, case_id: uuid.UUID) -> list[tuple[str, str]]:
        """
        Column-only read of what ``fingerprint`` needs: (event id, stored raw SHA-256) per linked evidence row, no ORM entities.
        Same visibility as ``_load_rows`` (the join on ``case_evidence.case_id`` only); the outer join keeps a row whose raw record is
        missing (digest ""); the Python de-duplication by event id mirrors ``.unique()`` there (``case_evidence`` is also unique per
        (case, evidence)). The fingerprint sorts, so no ORDER BY.
        """
        stmt = (
            select(NormalizedEventModel.id, RawEvidence.sha256_hash)
            .select_from(NormalizedEventModel)
            .join(CaseEvidenceModel, NormalizedEventModel.id == CaseEvidenceModel.evidence_id)
            .outerjoin(RawEvidence, NormalizedEventModel.raw_evidence_id == RawEvidence.id)
            .where(CaseEvidenceModel.case_id == case_id)
        )
        pairs: dict[uuid.UUID, tuple[str, str]] = {}
        for event_id, digest in (await session.execute(stmt)).all():
            pairs.setdefault(event_id, (str(event_id), digest or ""))
        return list(pairs.values())

    @staticmethod
    async def _stored_digests_hold(session: AsyncSession, case_id: uuid.UUID) -> bool:
        """
        B-07: the fingerprint is built from the digests stored beside the raw records, so a raw record rewritten without its digest
        would still look unchanged. Before a release, every preserved raw record of the case is re-hashed and compared with its
        stored digest (the same computation as the evidence integrity check). Read-only; writes no audit row of its own.
        """
        rows = (await session.execute(
            select(RawEvidence.sha256_hash, RawEvidence.raw_payload)
            .select_from(NormalizedEventModel)
            .join(CaseEvidenceModel, NormalizedEventModel.id == CaseEvidenceModel.evidence_id)
            .join(RawEvidence, NormalizedEventModel.raw_evidence_id == RawEvidence.id)
            .where(CaseEvidenceModel.case_id == case_id)
        )).all()
        return await asyncio.to_thread(lambda: all(compute_sha256(payload) == digest for digest, payload in rows))

    @staticmethod
    def fingerprint(rows: list[NormalizedEventModel], use_llm: bool) -> str:
        return MultiSourceInvestigationService.fingerprint_from_pairs(
            ((str(ev.id), (ev.raw_evidence.sha256_hash if ev.raw_evidence else "") or "") for ev in rows), use_llm
        )

    @staticmethod
    def fingerprint_from_pairs(pairs: Iterable[tuple[str, str]], use_llm: bool) -> str:
        """The one fingerprint computation; ``pairs`` are (str(event id), raw SHA-256 or "") exactly as ``fingerprint`` builds them."""
        # ADR-019: a change to either rule table must make a stored investigation stale, like a change to the original table.
        return MultiSourceInvestigationService._fingerprint_for_versions(
            pairs, use_llm, {"workflow": WORKFLOW_VERSION, "mapping": MAPPING_VERSION, "endpoint_mapping": ENDPOINT_MAPPING_VERSION,
                             "domain_mapping": DOMAIN_MAPPING_VERSION, "rules": SUFFICIENCY_RULE_VERSION})

    @staticmethod
    def _fingerprint_for_versions(pairs: Iterable[tuple[str, str]], use_llm: bool, versions: dict[str, Any]) -> str:
        blob = json.dumps({"evidence": sorted(pairs), "use_llm": use_llm, **versions}, sort_keys=True)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    @staticmethod
    def fingerprint_as_stored(pairs: Iterable[tuple[str, str]], stored: dict[str, Any]) -> str | None:
        """
        The fingerprint these pairs would have had under the analysis versions a stored investigation records, so an
        evidence check can tell "the evidence changed" from "only the analysis version changed". Investigations stored
        before the endpoint and domain table versions joined the fingerprint (ADR-019) are rebuilt in that older form.
        None when the stored run does not record its versions.
        """
        base = {"workflow": stored.get("workflow_version"), "mapping": stored.get("mapping_version"), "rules": stored.get("rule_version")}
        if not all(base.values()):
            return None
        items = list(pairs)
        use_llm = bool(stored.get("use_llm"))
        fp = stored.get("evidence_fingerprint")
        if stored.get("endpoint_attack_rules") and stored.get("domain_attack_rules"):
            current_form = MultiSourceInvestigationService._fingerprint_for_versions(
                items, use_llm, {**base, "endpoint_mapping": stored["endpoint_attack_rules"], "domain_mapping": stored["domain_attack_rules"]})
            if current_form == fp:
                return current_form
        return MultiSourceInvestigationService._fingerprint_for_versions(items, use_llm, base)

    async def _latest(self, session: AsyncSession, case_id: uuid.UUID) -> Optional[CaseAuditEventModel]:
        stmt = (
            select(CaseAuditEventModel)
            .where(CaseAuditEventModel.case_id == case_id, CaseAuditEventModel.action == MULTISOURCE_ACTION)
            .order_by(CaseAuditEventModel.created_at.desc())
            .limit(1)
        )
        return (await session.execute(stmt)).scalars().first()

    @staticmethod
    async def _may_write(session: AsyncSession, case_id: uuid.UUID, analyst_id: uuid.UUID) -> bool:
        """Whether the account is active and still an investigator or lead of the case."""
        row = (await session.execute(
            select(Analyst.global_role, Analyst.is_active, CaseAssignmentModel.case_role)
            .join(CaseAssignmentModel, CaseAssignmentModel.analyst_id == Analyst.id)
            .where(CaseAssignmentModel.case_id == case_id, Analyst.id == analyst_id)
        )).first()
        return row is not None and bool(row.is_active) and can_link_case_evidence(row.global_role, row.case_role)

    # ── stress test (read-only) ─────────────────────────────────────────────
    async def stress_test(self, *, session: AsyncSession, case_id: uuid.UUID) -> dict[str, Any]:
        """Which findings and verdict survive losing one source. Deterministic; nothing is written."""
        linked = (await session.execute(
            select(func.count()).select_from(CaseEvidenceModel).where(CaseEvidenceModel.case_id == case_id)
        )).scalar_one()
        if linked > MAX_EVIDENCE_PER_STRESS_TEST:
            raise EvidenceTooLarge(f"The case has {linked} evidence items; the limit for a stress test is {MAX_EVIDENCE_PER_STRESS_TEST}.")
        records, digests, keys, _pairs, submitters = await self._load_inputs(session, case_id)
        await session.rollback()  # no connection is held while the runs are computed
        async with _STRESS_SLOT:  # many full runs each: one stress test at a time, so they cannot pile up
            try:
                return await asyncio.to_thread(run_stress_test, records, digests, keys, submitters)
            except LinkBudgetExceeded:
                raise CorrelationTooDense(_TOO_DENSE) from None

    # ── start ───────────────────────────────────────────────────────────────
    async def start(
        self,
        *,
        session: AsyncSession,
        case_id: uuid.UUID,
        actor: AuthenticatedAnalyst,
        use_llm: bool,
        force: bool,
        llm_provider: Any,
        indicators: Optional[IndicatorProvider] = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Run (or reuse) the investigation. Returns (created, stored payload). Serialised per case in-process."""
        lock = _CASE_LOCKS.setdefault(case_id, asyncio.Lock())
        try:
            async with lock:
                return await self._start_locked(
                    session=session, case_id=case_id, actor=actor, use_llm=use_llm, force=force, llm_provider=llm_provider,
                    indicators=indicators,
                )
        finally:
            if not lock.locked() and not getattr(lock, "_waiters", None):
                _CASE_LOCKS.pop(case_id, None)

    async def _start_locked(
        self,
        *,
        session: AsyncSession,
        case_id: uuid.UUID,
        actor: AuthenticatedAnalyst,
        use_llm: bool,
        force: bool,
        llm_provider: Any,
        indicators: Optional[IndicatorProvider] = None,
    ) -> tuple[bool, dict[str, Any]]:
        case = (await session.execute(select(CaseModel).where(CaseModel.id == case_id))).scalars().first()
        if case is None:
            raise CaseNotFound("Case not found or access denied.")
        if case.status in (CaseStatus.CLOSED.value, CaseStatus.ARCHIVED.value):
            raise CaseClosed("The case is closed or archived; a new investigation cannot be started.")

        linked = (await session.execute(
            select(func.count()).select_from(CaseEvidenceModel).where(CaseEvidenceModel.case_id == case_id)
        )).scalar_one()
        if linked > MAX_EVIDENCE_PER_RUN:
            raise EvidenceTooLarge(f"The case has {linked} evidence items; the limit per investigation is {MAX_EVIDENCE_PER_RUN}.")

        records, digests, keys, pairs, submitters = await self._load_inputs(session, case_id)
        fp = self.fingerprint_from_pairs(pairs, use_llm)

        latest = await self._latest(session, case_id)
        if latest is not None and not force and (latest.details or {}).get("evidence_fingerprint") == fp:
            payload = dict(latest.details)
            payload["created_at"] = _iso(latest.created_at)
            payload["reused"] = True
            payload["investigation_id"] = str(latest.id)
            return False, payload

        could_write = await self._may_write(session, case_id, actor.analyst_id)
        await session.rollback()  # end the read transaction: no connection is held during inference

        # The optional local ATT&CK catalogue is only needed when a model is invoked; resolved lazily, loaded at most once.
        payload = None
        try:
            if not use_llm and indicators is None and analysis_executor.enabled():
                # ANALYSIS_WORKER_PROCESSES > 0: the same analyze + build_payload run in a worker process (falls back to a thread if the pool breaks).
                # The worker receives no indicator provider, so with local TI feeds loaded the run stays in-process: the result never
                # depends on the execution mode (worker mode would otherwise silently drop the TI enrichment).
                payload = await analysis_executor.run_deterministic(records, digests, keys, fp, submitters)
            else:
                result = await run_workflow(records, None, llm_provider if use_llm else None, digests, keys, indicators=indicators,
                                            attack_reference=resolve_attack_reference() if use_llm else None, submitters=submitters)
        except LinkBudgetExceeded:
            # ADR-029: refused before any verdict exists; nothing is stored and nothing reaches the sufficiency gate.
            raise CorrelationTooDense(_TOO_DENSE) from None

        if self.fingerprint_from_pairs(await self._load_fingerprint_pairs(session, case_id), use_llm) != fp:
            await session.rollback()
            raise EvidenceChanged("Case evidence changed while the investigation was running; the result was discarded.")
        # The run can take long: the case may have closed, or the starter lost the role that allows writing to it.
        status_now = (await session.execute(select(CaseModel.status).where(CaseModel.id == case_id))).scalar_one_or_none()
        if status_now in (CaseStatus.CLOSED.value, CaseStatus.ARCHIVED.value):
            await session.rollback()
            raise CaseClosed("The case was closed while the investigation was running; the result was discarded.")
        if could_write and not await self._may_write(session, case_id, actor.analyst_id):
            await session.rollback()
            raise CaseNotFound("Case not found or access denied.")

        if payload is None:
            payload = self.build_payload(result, fp, use_llm)
        now = datetime.now(timezone.utc)
        payload["created_at"] = _iso(now)
        payload["started_by"] = actor.username
        first_context = next((i["context_sha256"] for i in payload["incidents"]), None)
        run_id = uuid.uuid4()
        audit = CaseAuditEventModel(
            id=run_id,
            case_id=case_id,
            actor_analyst_id=actor.analyst_id,
            actor_username=actor.username,
            action=MULTISOURCE_ACTION,
            context_sha256=first_context,
            details=payload,
            created_at=now,
        )
        session.add(audit)
        try:
            await session.commit()
        except Exception as exc:  # noqa: BLE001
            await session.rollback()
            svc_logger.error("Multi-source audit write failed: result suppressed", error_type=type(exc).__name__)
            raise PersistenceFailed("Audit logging failed; the investigation result was not stored.") from None
        # The run id is the audit row id; it is added to what is returned, not to the stored document.
        return True, {**payload, "reused": False, "investigation_id": str(run_id)}

    # ── retrieval ───────────────────────────────────────────────────────────
    async def _detection_reviews(self, session: AsyncSession, case_id: uuid.UUID) -> list[dict[str, Any]]:
        rows = (await session.execute(
            select(CaseAuditEventModel)
            .where(CaseAuditEventModel.case_id == case_id, CaseAuditEventModel.action == DETECTION_REVIEW_ACTION)
            .order_by(CaseAuditEventModel.created_at.desc())
            .limit(200)
        )).scalars().all()
        return [{**(r.details or {}), "actor": r.actor_username, "created_at": _iso(r.created_at)} for r in rows]

    async def detection_candidates(self, *, session: AsyncSession, case_id: uuid.UUID) -> dict[str, Any]:
        """Candidates (each with the lead's review state for that exact rule text) and abstentions for the case."""
        out = await self._detection_payload(session, case_id)
        reviews = await self._detection_reviews(session, case_id)
        for c in out["candidates"]:
            c["review"] = review_state(reviews, c["rule_sha256"], out["investigation_id"], out["evidence_fingerprint"])
        return out

    async def review_detection(self, *, session: AsyncSession, case_id: uuid.UUID, actor: AuthenticatedAnalyst,
                               rule_sha256: str, decision: str, note: Optional[str],
                               investigation_id: uuid.UUID, evidence_fingerprint: str,
                               break_glass_reason: Optional[str] = None, mfa: Optional[str] = None) -> dict[str, Any]:
        """The case lead's decision on one exact candidate rule text (ADR-012 DE-5). Append-only audit row.
        ADR-026: rules are derived from the run, so the approver must not be the analyst who started it (break-glass excepted)."""
        case = (await session.execute(select(CaseModel).where(CaseModel.id == case_id))).scalars().first()
        if case is None:
            raise CaseNotFound("Case not found or access denied.")
        if case.status in (CaseStatus.CLOSED.value, CaseStatus.ARCHIVED.value):
            raise CaseClosed("The case is closed or archived; it can no longer be reviewed.")
        run = await self._latest(session, case_id)
        if run is None:
            raise NoInvestigation("No multi-source investigation has been started for this case.")
        if run.id != investigation_id:
            raise InvestigationMismatch("The investigation or its evidence changed; reload the candidates and review again.")
        duties = _separation_of_duties(actor, run, decision, break_glass_reason)  # before the analysis: a refusal costs nothing
        out = await self._detection_payload(session, case_id)
        if str(investigation_id) != out["investigation_id"] or evidence_fingerprint != out["evidence_fingerprint"]:
            raise InvestigationMismatch("The investigation or its evidence changed; reload the candidates and review again.")
        cand = next((c for c in out["candidates"] if c["rule_sha256"] == rule_sha256), None)
        if cand is None:
            raise InvestigationMismatch("That rule is not a current candidate; reload the candidates and review again.")
        if cand["state"] != "VALIDATED":
            raise RuleNotValidated("Only a rule that passed every validation and test can be reviewed.")
        session.add(CaseAuditEventModel(
            id=uuid.uuid4(), case_id=case_id, actor_analyst_id=actor.analyst_id, actor_username=actor.username,
            action=DETECTION_REVIEW_ACTION,
            details={"rule_sha256": rule_sha256, "rule_id": cand["rule"]["id"], "technique_id": cand["technique_id"],
                     "decision": decision, "note": clean_note(note), "sigma_yaml": cand["sigma_yaml"],
                     "investigation_audit_id": out["investigation_id"], "evidence_fingerprint": out["evidence_fingerprint"], **duties,
                     **_mfa_detail(mfa)},
            created_at=datetime.now(timezone.utc),
        ))
        try:
            await session.commit()
        except Exception as exc:  # noqa: BLE001
            await session.rollback()
            svc_logger.error("Detection review audit write failed", error_type=type(exc).__name__)
            raise PersistenceFailed("Audit logging failed; the review was not stored.") from None
        return review_state(await self._detection_reviews(session, case_id), rule_sha256, out["investigation_id"], out["evidence_fingerprint"])

    async def export_detection(self, *, session: AsyncSession, case_id: uuid.UUID, actor: AuthenticatedAnalyst, rule_sha256: str,
                               mfa: Optional[str] = None) -> dict[str, Any]:
        """The exact approved rule bytes, only while the approval covers the current run and evidence. Audited."""
        latest = await self._latest(session, case_id)
        if latest is None:
            raise NoInvestigation("No multi-source investigation has been started for this case.")
        stored = latest.details or {}
        fingerprint = stored.get("evidence_fingerprint")
        current = self.fingerprint_from_pairs(await self._load_fingerprint_pairs(session, case_id), bool(stored.get("use_llm")))
        reviews = await self._detection_reviews(session, case_id)
        state = review_state(reviews, rule_sha256, str(latest.id), fingerprint)
        mine = next((r for r in reviews if r.get("rule_sha256") == rule_sha256), None)
        text = approved_bytes(mine) if mine else None
        if current != fingerprint or state["state"] != "approved" or text is None:
            raise ExportNotApproved("Export refused: the case lead has not approved this rule for the current evidence.")
        if not await self._stored_digests_hold(session, case_id):  # B-07
            raise ExportNotApproved("Export refused: a preserved raw record no longer matches its recorded SHA-256.")
        session.add(CaseAuditEventModel(
            id=uuid.uuid4(), case_id=case_id, actor_analyst_id=actor.analyst_id, actor_username=actor.username,
            action=DETECTION_EXPORT_ACTION, details={"rule_sha256": rule_sha256, "investigation_audit_id": str(latest.id),
                                                     "run_by": mine.get("runner"), "break_glass": bool(mine.get("break_glass")),
                                                     **_mfa_detail(mfa)},
            created_at=datetime.now(timezone.utc),
        ))
        try:
            await session.commit()
        except Exception as exc:  # noqa: BLE001
            await session.rollback()
            svc_logger.error("Detection export audit write failed", error_type=type(exc).__name__)
            raise PersistenceFailed("Audit logging failed; the rule was not released.") from None
        return {"filename": f"aisop-{str(mine.get('technique_id', 'rule')).lower()}-{rule_sha256[:12]}.yml", "sigma_yaml": text,
                "rule_sha256": rule_sha256, "approved_by": state["reviewed_by"], "approved_at": state["reviewed_at"],
                "run_by": state.get("run_by"), "break_glass": state.get("break_glass", False), "break_glass_reason": state.get("break_glass_reason")}

    async def _detection_payload(self, session: AsyncSession, case_id: uuid.UUID) -> dict[str, Any]:
        """
        Candidate Sigma rules and abstentions for the case (ADR-012). Only from a stored, current investigation: the
        observations are re-derived from the preserved raw records by the same deterministic analysis. Nothing is stored.
        """
        latest = await self._latest(session, case_id)
        if latest is None:
            raise NoInvestigation("No multi-source investigation has been started for this case.")
        linked = (await session.execute(
            select(func.count()).select_from(CaseEvidenceModel).where(CaseEvidenceModel.case_id == case_id)
        )).scalar_one()
        if linked > MAX_EVIDENCE_PER_RUN:
            raise EvidenceTooLarge(f"The case has {linked} evidence items; the limit is {MAX_EVIDENCE_PER_RUN}.")
        records, digests, keys, pairs, submitters = await self._load_inputs(session, case_id)
        stored = latest.details or {}
        if self.fingerprint_from_pairs(pairs, bool(stored.get("use_llm"))) != stored.get("evidence_fingerprint"):
            raise InvestigationMismatch("Evidence changed since the last investigation; re-run it first.")
        investigation_id = str(latest.id)
        await session.rollback()  # no connection is held while the analysis runs
        from app.modules.correlation.workflow import analyze
        try:
            result = await asyncio.to_thread(analyze, records, digests=digests, event_keys=keys, submitters=submitters)
        except LinkBudgetExceeded:
            raise CorrelationTooDense(_TOO_DENSE) from None
        return {"investigation_id": investigation_id, "evidence_fingerprint": stored.get("evidence_fingerprint"),
                **build_detection_candidates(str(case_id), result)}

    async def verdict_history(self, *, session: AsyncSession, case_id: uuid.UUID, limit: int = 20) -> dict[str, Any]:
        """How the case verdict moved across its most recent stored runs, and why (a diff of stored runs; nothing recomputed)."""
        rows = (await session.execute(
            select(CaseAuditEventModel.id, CaseAuditEventModel.created_at, CaseAuditEventModel.details, Analyst.username)
            .outerjoin(Analyst, Analyst.id == CaseAuditEventModel.actor_analyst_id)
            .where(CaseAuditEventModel.case_id == case_id, CaseAuditEventModel.action == MULTISOURCE_ACTION)
            .order_by(CaseAuditEventModel.created_at.desc())
            .limit(limit)
        )).all()
        runs = [{"investigation_id": r.id, "created_at": r.created_at, "actor": r.username, "details": r.details} for r in rows]
        return {"schema": "verdict-history-v1", "limit": limit, "runs": describe_history(runs)}

    async def get_section(
        self, *, session: AsyncSession, case_id: uuid.UUID, section: MultiSourceSection
    ) -> dict[str, Any]:
        latest = await self._latest(session, case_id)
        if latest is None:
            raise NoInvestigation("No multi-source investigation has been started for this case.")
        payload = dict(latest.details or {})
        payload["created_at"] = _iso(latest.created_at)
        current = self.fingerprint_from_pairs(await self._load_fingerprint_pairs(session, case_id), bool(payload.get("use_llm")))
        stale = current != payload.get("evidence_fingerprint")
        view = self.section_view(payload, section, stale)
        if section in (MultiSourceSection.STATUS, MultiSourceSection.REPORT):
            view["investigation_id"] = str(latest.id)
            view["review"] = await self._review_view(session, case_id, latest, stale)
        return view

    # ── analyst review (human approval record) ──────────────────────────────
    async def _review_view(self, session: AsyncSession, case_id: uuid.UUID, latest: CaseAuditEventModel, stale: bool) -> dict[str, Any]:
        """Review state of the CURRENT stored investigation: not_reviewed, approved, rejected, or stale (evidence changed since the run)."""
        rows = (await session.execute(
            select(CaseAuditEventModel)
            .where(CaseAuditEventModel.case_id == case_id, CaseAuditEventModel.action == MULTISOURCE_REVIEW_ACTION)
            .order_by(CaseAuditEventModel.created_at.desc())
            .limit(25)
        )).scalars().all()
        mine = next((r for r in rows if (r.details or {}).get("investigation_audit_id") == str(latest.id)), None)
        if mine is None:
            return {"state": "stale" if stale else "not_reviewed", "decision": None, "reviewed_by": None, "reviewed_at": None, "note": None,
                    "run_by": latest.actor_username, "break_glass": False, "break_glass_reason": None}
        d = mine.details or {}
        return {"state": "stale" if stale else d.get("decision"), "decision": d.get("decision"), "reviewed_by": mine.actor_username,
                "reviewed_at": _iso(mine.created_at), "note": d.get("note"), "run_by": latest.actor_username,
                "break_glass": bool(d.get("break_glass")), "break_glass_reason": d.get("break_glass_reason")}

    async def review(
        self,
        *,
        session: AsyncSession,
        case_id: uuid.UUID,
        actor: AuthenticatedAnalyst,
        decision: str,
        evidence_fingerprint: str,
        investigation_id: uuid.UUID,
        note: Optional[str],
        break_glass_reason: Optional[str] = None,
        mfa: Optional[str] = None,
    ) -> dict[str, Any]:
        """Record the lead's decision on the latest stored investigation, which must be the run the lead names. Append-only.
        ADR-026: the approver must not be the analyst who started that run (security-admin break-glass excepted, recorded)."""
        case = (await session.execute(select(CaseModel).where(CaseModel.id == case_id))).scalars().first()
        if case is None:
            raise CaseNotFound("Case not found or access denied.")
        if case.status in (CaseStatus.CLOSED.value, CaseStatus.ARCHIVED.value):
            raise CaseClosed("The case is closed or archived; it can no longer be reviewed.")
        latest = await self._latest(session, case_id)
        if latest is None:
            raise NoInvestigation("No multi-source investigation has been started for this case.")
        stored_fp = (latest.details or {}).get("evidence_fingerprint")
        current_fp = self.fingerprint_from_pairs(await self._load_fingerprint_pairs(session, case_id), bool((latest.details or {}).get("use_llm")))
        if investigation_id != latest.id or evidence_fingerprint != stored_fp or current_fp != stored_fp:
            raise InvestigationMismatch("The investigation or its evidence changed; reload it and review the current result.")
        duties = _separation_of_duties(actor, latest, decision, break_glass_reason)
        clean_note = None
        if note:
            clean_note = "".join(ch for ch in note if ch.isprintable() or ch in " \n")[:MAX_REVIEW_NOTE_CHARS].strip() or None
        now = datetime.now(timezone.utc)
        session.add(CaseAuditEventModel(
            id=uuid.uuid4(), case_id=case_id, actor_analyst_id=actor.analyst_id, actor_username=actor.username,
            action=MULTISOURCE_REVIEW_ACTION, context_sha256=latest.context_sha256,
            details={"decision": decision, "note": clean_note, "evidence_fingerprint": stored_fp, "investigation_audit_id": str(latest.id),
                     **duties, **_mfa_detail(mfa)},
            created_at=now,
        ))
        try:
            await session.commit()
        except Exception as exc:  # noqa: BLE001
            await session.rollback()
            svc_logger.error("Multi-source review audit write failed", error_type=type(exc).__name__)
            raise PersistenceFailed("Audit logging failed; the review was not stored.") from None
        return await self._review_view(session, case_id, latest, False)

    async def export_report(self, *, session: AsyncSession, case_id: uuid.UUID, actor: AuthenticatedAnalyst, privacy_safe: bool = False,
                            mfa: Optional[str] = None) -> dict[str, Any]:
        """
        Released report bundle (markdown) for the latest stored investigation. Refused unless the case lead has APPROVED this exact result
        and the evidence is unchanged. Each release is an append-only audit row. The markdown is the stored deterministic report; the
        approval header only states who approved what, it adds no claim.
        """
        latest = await self._latest(session, case_id)
        if latest is None:
            raise NoInvestigation("No multi-source investigation has been started for this case.")
        payload = dict(latest.details or {})
        stored_fp = payload.get("evidence_fingerprint")
        stale = self.fingerprint_from_pairs(await self._load_fingerprint_pairs(session, case_id), bool(payload.get("use_llm"))) != stored_fp
        review = await self._review_view(session, case_id, latest, stale)
        if review["state"] != "approved":
            raise ExportNotApproved(f"Export refused: review state is {review['state']}.")
        if not await self._stored_digests_hold(session, case_id):  # B-07
            raise ExportNotApproved("Export refused: a preserved raw record no longer matches its recorded SHA-256.")
        parts = [
            "# AISOP investigation report (approved)",
            f"Approved by {review['reviewed_by']} at {review['reviewed_at']}. Investigation run by {review.get('run_by')}. Evidence fingerprint {stored_fp}.",
            "The approval records a human decision about this result. It does not make any claim in the report more certain.",
        ]
        if review.get("break_glass"):  # ADR-026: a self-approval is only possible under break-glass and is always disclosed
            parts.append(f"Self-approved under break-glass by {review['reviewed_by']}. Reason: "
                         + " ".join(str(review.get("break_glass_reason") or "").split()))
        if review.get("note"):
            parts.append("Reviewer note: " + str(review["note"]).replace("\n", " "))
        if payload.get("batch_report_markdown"):
            parts.append(str(payload["batch_report_markdown"])[:MAX_REPORT_CHARS])
        for inc in payload.get("incidents", []):
            parts.append(str(inc.get("report_markdown", ""))[:MAX_REPORT_CHARS])
        markdown = "\n\n".join(parts)
        replaced: dict[str, int] = {}
        if privacy_safe:
            users, hosts = names_from_payload(payload)
            markdown, replaced = pseudonymize(markdown, users=users, hosts=hosts)
            markdown = PRIVACY_NOTE + "\n\n" + markdown
        session.add(CaseAuditEventModel(
            id=uuid.uuid4(), case_id=case_id, actor_analyst_id=actor.analyst_id, actor_username=actor.username,
            action=MULTISOURCE_EXPORT_ACTION, context_sha256=latest.context_sha256,
            details={"evidence_fingerprint": stored_fp, "investigation_audit_id": str(latest.id), "approved_by": review["reviewed_by"],
                     "run_by": review.get("run_by"), "break_glass": review.get("break_glass", False),
                     "privacy_safe": privacy_safe, "replaced": replaced, **_mfa_detail(mfa)},
            created_at=datetime.now(timezone.utc),
        ))
        try:
            await session.commit()
        except Exception as exc:  # noqa: BLE001
            await session.rollback()
            svc_logger.error("Multi-source export audit write failed", error_type=type(exc).__name__)
            raise PersistenceFailed("Audit logging failed; the report was not released.") from None
        suffix = "-privacy-safe" if privacy_safe else ""
        return {"filename": f"aisop-report-{str(case_id)[:8]}{suffix}.md", "markdown": markdown, "evidence_fingerprint": stored_fp,
                "review": review, "privacy_safe": privacy_safe, "replaced": replaced}

    @staticmethod
    def _observation_view(o: Any, placed: set[Any]) -> dict[str, Any]:
        return {
            "evidence_id": str(o.key), "record_index": o.record_index, "source_evidence_id": o.evidence_id,
            "evidence_type": o.evidence_type, "family": o.family.value, "classification": o.classification,
            "source_system": o.source_system, "source_category": o.source_category, "collection_method": o.collection_method,
            "adapter": f"{o.adapter}@{o.adapter_version}", "time_status": o.time_status.value, "event_time": _iso(o.event_time),
            "collected_at": _iso(o.collected_at), "raw_sha256": o.raw_sha256, "integrity": o.integrity,
            "trust_class": o.trust_class.value, "counts_for_corroboration": o.counts_for_corroboration, "outcome": o.outcome,
            "title": o.title, "on_timeline": o.key in placed, "entity_count": len(o.entities), "relationship_count": len(o.relations),
        }

    @staticmethod
    def _domain_payload(result: WorkflowResult) -> dict[str, Any]:
        placed = {e.event_key for e in result.normalization.events}
        views = [MultiSourceInvestigationService._observation_view(o, placed) for o in result.observations]
        classes: dict[str, int] = {}
        for o in result.observations:
            classes[o.classification] = classes.get(o.classification, 0) + 1
        return {
            "observations": views[:MAX_OBSERVATIONS_LISTED],
            "observation_counts": {"total": len(views), "listed": min(len(views), MAX_OBSERVATIONS_LISTED), "by_classification": classes,
                                   "undated": sum(1 for o in result.observations if is_machine(o) and not is_dated(o)),
                                   "analyst_statements": sum(1 for o in result.observations if not o.counts_for_corroboration and o.family.value == "analyst")},
            "batch_graph": result.batch_graph.to_view() if (result.batch_graph is not None and not result.incidents) else None,
            "domain_attack_rules": DOMAIN_MAPPING_VERSION,
            "endpoint_attack_rules": ENDPOINT_MAPPING_VERSION,
        }

    @staticmethod
    def section_view(payload: dict[str, Any], section: MultiSourceSection, stale: bool) -> dict[str, Any]:
        inc = payload.get("incidents", [])
        head = {"status": payload.get("status"), "created_at": payload.get("created_at"), "stale_evidence": stale}
        if section == MultiSourceSection.GRAPH:
            return {**head, "batch_graph": payload.get("batch_graph"),
                    "incidents": [{"incident_id": i["incident_id"], "graph": i.get("graph"), "enrichments": i.get("enrichments", []),
                                   "analyst_statements": i.get("analyst_statements", [])} for i in inc]}
        if section == MultiSourceSection.EVIDENCE:
            return {**head, "observation_counts": payload.get("observation_counts"), "observations": payload.get("observations", []),
                    "rejected": payload.get("rejected")}
        if section == MultiSourceSection.STATUS:
            return {
                **head, "use_llm": payload.get("use_llm"), "workflow_version": payload.get("workflow_version"),
                "evidence_fingerprint": payload.get("evidence_fingerprint"), "counts": payload.get("counts"),
                "sources": payload.get("sources"), "ledger": payload.get("ledger"),
                "incidents": [{k: i[k] for k in ("incident_id", "severity", "event_count", "llm_status")}
                              | {"verdict": i["sufficiency"]["verdict"], "priority": i.get("priority")} for i in inc],
                "batch_sufficiency": payload.get("batch_sufficiency"), "rejected": payload.get("rejected"),
                "truncation": payload.get("truncation"),
            }
        if section == MultiSourceSection.TIMELINE:
            return {**head, "incidents": [{"incident_id": i["incident_id"], "timeline": i["timeline"]} for i in inc]}
        if section == MultiSourceSection.CORRELATION:
            return {
                **head, "sources": payload.get("sources"), "contradictions": payload.get("contradictions"),
                "rejected": payload.get("rejected"), "counts": payload.get("counts"),
                "incidents": [{k: i[k] for k in ("incident_id", "severity", "hosts", "users", "stages", "escalated",
                                                  "link_counts", "weakly_related", "links", "weak_link_count")}
                              | {"priority": i.get("priority")} for i in inc],
            }
        if section == MultiSourceSection.ATTACK:
            return {**head, "mapping_version": payload.get("mapping_version"),
                    "incidents": [{"incident_id": i["incident_id"], "mitre": i["mitre"], "asserted_only": i["asserted_only"]} for i in inc]}
        if section == MultiSourceSection.SUFFICIENCY:
            return {**head, "rule_version": payload.get("rule_version"), "batch_sufficiency": payload.get("batch_sufficiency"),
                    "incidents": [{"incident_id": i["incident_id"], "sufficiency": i["sufficiency"], "llm_status": i["llm_status"],
                           "contradictions": i.get("contradictions", [])} for i in inc]}
        return {  # REPORT
            **head, "batch_report_markdown": payload.get("batch_report_markdown"), "ledger": payload.get("ledger"),
            "incidents": [{"incident_id": i["incident_id"], "verdict": i["sufficiency"]["verdict"], "llm_status": i["llm_status"],
                           "llm": i["llm"], "report_markdown": i["report_markdown"]} for i in inc],
        }

    # ── payload ─────────────────────────────────────────────────────────────
    @staticmethod
    def _assessment_view(a: Any) -> dict[str, Any]:
        return {
            "verdict": a.verdict.value,
            "rule_version": a.rule_version,
            "reason_codes": list(a.reason_codes),
            "reasons": [{"code": c, "meaning": REASON_EXPLANATIONS.get(c.split(":")[0], c)} for c in a.reason_codes],
            "assessment_sha256": a.assessment_sha256,
            "abstain": a.abstain,
            "counts": {"events": a.total_events, "evidence_units": a.effective_events, "relevant": a.relevant_events,
                       "attested": a.attested_events, "corroborating": a.corroborating_events},
            "evidence_ids": list(a.evidence_ids)[:MAX_EVIDENCE_IDS],
        }

    @staticmethod
    def _sufficiency_view(a: Any, trace: Any, llm_status: str) -> dict[str, Any]:
        """
        Sprint 1: the existing assessment view plus the additive same-pass ``rationale``. ONE canonical serialiser (``build_rationale``) feeds both
        the run response and the stored audit document, because ``build_payload`` is what is returned and what is stored. A rationale failure
        degrades only the rationale (disclosed), never the verdict or the persistence of the result. Entity values are never part of it.
        """
        view = MultiSourceInvestigationService._assessment_view(a)
        try:
            if trace is None:
                view["rationale"] = {"schema": RATIONALE_SCHEMA, "completeness": "unavailable", "trace_error": None}
            else:
                view["rationale"] = build_rationale(trace, a, llm_status=llm_status)
        except Exception as exc:  # noqa: BLE001 - never break the result for an explanation
            view["rationale"] = {"schema": RATIONALE_SCHEMA, "completeness": "unavailable", "trace_error": type(exc).__name__}
        return view

    @staticmethod
    def _contradiction_view(c: Any) -> dict[str, Any]:
        """ADR-013 finding as stored/returned: fixed vocabulary, evidence ids, source names and times only (no payload text)."""
        from app.modules.evidence_domains.contradictions import HINT_TEXT

        return {
            "kind": c.kind.value, "proposition": c.proposition, "materiality": c.materiality.value, "relation": c.relation.value,
            "affects_verdict": c.affects_verdict, "evidence_ids": [str(i) for i in c.evidence_ids], "sources": list(c.sources),
            "times": [_iso(t) for t in c.times], "time_quality": list(c.time_quality), "claims": list(c.claims),
            "link_strength": c.link_strength, "independence": c.independence, "overlap_seconds": c.overlap_seconds,
            "reliability": list(c.reliability), "explanation": c.explanation.value if c.explanation else None,
            "resolution_hint": c.resolution_hint, "resolution_text": HINT_TEXT.get(c.resolution_hint, ""),
        }

    def _incident_view(self, result: WorkflowResult, a: IncidentAnalysis, events_by_key: Optional[dict[Any, Any]] = None) -> dict[str, Any]:
        inc = a.incident
        members = {*inc.core_clusters, *inc.weak_context_clusters}
        links = sorted(
            (lk for lk in non_weak_links(result)
             if lk.cluster_a in members and lk.cluster_b in members),
            key=lambda lk: (lk.strength != "strong", lk.cluster_a, lk.cluster_b),
        )
        llm = None
        if a.llm_result is not None:
            out = a.llm_result.output
            llm = {
                "decision": a.llm_result.decision.value, "is_valid": a.llm_result.is_valid,
                "summary": out.investigation_summary, "grounding_score": out.overall_grounding_score,
                "claims": [{"claim_id": str(c.claim_id), "text": c.claim_text, "category": c.category.value,
                            "grounding": c.grounding_status.value, "confidence": c.confidence,
                            "supporting_event_ids": [str(u) for u in c.supporting_evidence_ids],
                            # Task 1: additive. Absent for claims without structured assertions (= not machine-verifiable).
                            "verification": c.verification.model_dump(mode="json") if c.verification is not None else None} for c in out.claims],
                "uncertainty_and_data_gaps": list(out.uncertainty_and_data_gaps),
                "violations": [v.rule_id for v in a.llm_result.violations],
            }
        return {
            "incident_id": str(inc.incident_id),
            "severity": inc.severity,
            # ADR-022: AISOP's own deterministic triage priority, alongside (never replacing) the upstream severity. Additive field.
            "priority": incident_priority(a, result.correlation, events_by_key),
            "event_count": len(a.events),
            "first_seen": _iso(inc.first_seen), "last_seen": _iso(inc.last_seen),
            "hosts": list(inc.hosts), "users": list(inc.users), "stages": list(inc.stages), "escalated": inc.escalated,
            "link_counts": dict(inc.link_counts),
            "weakly_related": [str(i) for i in inc.weakly_related],
            "context_sha256": a.context.reproducibility.context_sha256,
            "sufficiency": self._sufficiency_view(a.assessment, a.trace, a.llm_status),
            "contradictions": [self._contradiction_view(c) for c in a.assessment.contradictions[:50]],
            "timeline": [
                {"position": t.position, "timestamp": _iso(t.timestamp), "source_type": t.source_type, "host": t.host,
                 "user": t.user, "title": t.title, "stage": t.stage, "severity": t.severity, "outcome": t.outcome,
                 "raw_sha256_prefix": t.raw_sha256_prefix, "membership": t.membership,
                 "duplicates_collapsed": t.duplicates_collapsed, "event_id": str(t.event_key),
                 "contradicts": [str(x) for x in t.contradicts]}
                for t in a.timeline[:MAX_TIMELINE_ENTRIES]
            ],
            "links": [{"strength": lk.strength, "clusters": [lk.cluster_a, lk.cluster_b],
                       "entities": [[t, v] for t, v in lk.shared_entities[:4]]} for lk in links[:MAX_LINKS]],
            "weak_link_count": inc.link_counts.get("weak", 0),
            "mitre": [{"technique_id": m.technique_id, "technique_name": m.technique_name, "tactics": list(m.tactics),
                       "rule_id": m.rule_id, "independent_evidence_count": m.independent_evidence_count,
                       "vendor_asserted": m.vendor_asserted, "limitation": m.limitation,
                       "evidence_event_ids": [str(k) for k in m.evidence_keys][:MAX_EVIDENCE_IDS]} for m in a.mitre],
            "asserted_only": list(a.asserted_only),
            "llm_status": a.llm_status,
            "llm": llm,
            "report_markdown": a.markdown[:MAX_REPORT_CHARS],
            "graph": a.graph.to_view() if a.graph is not None else None,
            "enrichments": [en.view() for en in a.enrichments],
            "analyst_statements": [
                {"evidence_id": str(n.key), "time": _iso(n.event_time), "statement": str(n.attributes.get("statement", n.title))[:500],
                 "analyst": str(n.attributes.get("analyst", ""))[:60], "entities": [f"{t}:{v}" for t, v in n.entities[:6]],
                 "trust_class": n.trust_class.value, "counts_for_corroboration": False}
                for n in a.analyst_notes[:50]
            ],
        }

    def build_payload(self, result: WorkflowResult, fingerprint: str, use_llm: bool) -> dict[str, Any]:
        by_source: dict[str, dict[str, Any]] = {}
        for e in result.normalization.events:
            s = by_source.setdefault(e.source_type, {"source_type": e.source_type, "events": 0, "raws": set()})
            s["events"] += 1
            s["raws"].add(e.raw_sha256)
        summary = result.summary()
        batch = result.batch_assessment
        events_by_key = {e.event_key: e for e in result.correlation.events}
        payload: dict[str, Any] = {
            "schema": PAYLOAD_SCHEMA,
            "status": "completed",
            "workflow_version": WORKFLOW_VERSION,
            "mapping_version": MAPPING_VERSION,
            "rule_version": SUFFICIENCY_RULE_VERSION,
            "evidence_fingerprint": fingerprint,
            "use_llm": use_llm,
            "counts": {"records_normalized": summary["records_normalized"], "records_rejected": summary["records_rejected"],
                       "evidence_clusters": summary["evidence_clusters"], "duplicates_collapsed": summary["duplicates_collapsed"],
                       "contradictions": len(result.correlation.contradictions), "incidents": len(result.incidents)},
            "management": management_view(result),
            "sources": [{"source_type": k, "events": v["events"], "distinct_raw_records": len(v["raws"])}
                        for k, v in sorted(by_source.items())],
            "rejected": [{"record_index": r.record_index, "reason": r.reason, "raw_sha256_prefix": r.raw_sha256[:12]}
                         for r in result.normalization.rejected[:MAX_REJECTED_LISTED]],
            "contradictions": [{"event_ids": [str(k) for k in c.event_keys], "reason": c.reason}
                               for c in result.correlation.contradictions[:MAX_CONTRADICTIONS_LISTED]],
            "truncation": {
                "incidents_total": len(result.incidents),
                "incidents_listed": min(len(result.incidents), MAX_STORED_INCIDENTS),
                "rejected_total": len(result.normalization.rejected),
                "rejected_listed": min(len(result.normalization.rejected), MAX_REJECTED_LISTED),
                "contradictions_total": len(result.correlation.contradictions),
                "contradictions_listed": min(len(result.correlation.contradictions), MAX_CONTRADICTIONS_LISTED),
            },
            "batch_sufficiency": self._sufficiency_view(batch, result.batch_trace, "not_requested") if batch is not None else None,
            "batch_report_markdown": result.batch_markdown[:MAX_REPORT_CHARS] if result.batch_markdown else None,
            "incidents": [self._incident_view(result, a, events_by_key) for a in result.incidents[:MAX_STORED_INCIDENTS]],
            **self._domain_payload(result),
            "ledger": {"head": result.ledger_head, "verified": result.ledger_ok,
                       "steps": [{"seq": e["seq"], "step": e["step"], "entry_hash": e["entry_hash"]} for e in result.ledger]},
        }
        out = json.loads(json.dumps(payload, default=str))
        out["verdict_summary"] = _compact_verdict(out)   # the case list reads only this (about 100 bytes) instead of the whole result
        return out


def _mfa_detail(mfa: Optional[str]) -> dict[str, str]:
    """ADR-015 option 1: {"mfa": "totp"} when the action was done with a verified step-up code, otherwise nothing (details unchanged).
    Only the method is recorded, never the code."""
    return {"mfa": mfa} if mfa else {}


def activity_summary(details: dict[str, Any]) -> dict[str, Any]:
    """
    Bounded view of a stored result for the case activity feed (which any case role may list). The full document
    is available only through the section endpoints; the feed must not carry up to megabytes per run.
    """
    incidents = details.get("incidents") if isinstance(details.get("incidents"), list) else []
    batch = details.get("batch_sufficiency") if isinstance(details.get("batch_sufficiency"), dict) else None
    ledger = details.get("ledger") if isinstance(details.get("ledger"), dict) else {}
    return {
        "summary_only": True,
        "schema": details.get("schema"),
        "evidence_fingerprint": details.get("evidence_fingerprint"),
        "use_llm": details.get("use_llm"),
        "counts": details.get("counts"),
        "verdicts": [
            {"incident_id": i.get("incident_id"), "verdict": (i.get("sufficiency") or {}).get("verdict"),
             "reason_codes": (i.get("sufficiency") or {}).get("reason_codes")}
            for i in incidents if isinstance(i, dict)
        ] or ([{"incident_id": None, "verdict": batch.get("verdict"), "reason_codes": batch.get("reason_codes")}] if batch else []),
        "ledger_head": ledger.get("head"),
        "ledger_verified": ledger.get("verified"),
    }


#: Worst-first order used to reduce several stored incident verdicts to one case-level verdict.
_VERDICT_SEVERITY = {SufficiencyVerdict.INSUFFICIENT: 0, SufficiencyVerdict.LIMITED: 1, SufficiencyVerdict.SUFFICIENT: 2}


def _verdict_core(details: Any) -> dict[str, Any] | None:
    """
    Reduce one stored run to its case-level verdict, or None: ``{"verdict": SufficiencyVerdict, "rule_version": str | None,
    "truncated": bool | None}``. Pure read of what the gate already stored: nothing is recomputed and nothing is guessed. A
    malformed row, a missing or unrecognised verdict yields None for the whole run. The ONE reducer behind both the write
    path (``_compact_verdict``) and the read path (``_case_sufficiency_from_row``), so their outputs agree by construction.
    """
    if not isinstance(details, dict):
        return None
    incidents = details.get("incidents")
    if incidents is None or incidents == []:
        views: list[Any] = [details.get("batch_sufficiency")]          # no incident formed: the batch assessment is the verdict
    elif isinstance(incidents, list):
        views = [i.get("sufficiency") if isinstance(i, dict) else None for i in incidents]
    else:
        return None
    worst: tuple[SufficiencyVerdict, Any] | None = None
    for view in views:
        if not isinstance(view, dict):
            return None
        try:
            verdict = SufficiencyVerdict(view.get("verdict"))
        except ValueError:
            return None
        if worst is None or _VERDICT_SEVERITY[verdict] < _VERDICT_SEVERITY[worst[0]]:
            worst = (verdict, view.get("rule_version"))
    if worst is None:
        return None
    truncation = details.get("truncation")
    total = truncation.get("incidents_total") if isinstance(truncation, dict) else None
    truncated = (total > len(incidents or [])) if isinstance(total, int) and not isinstance(total, bool) else None
    return {"verdict": worst[0], "rule_version": worst[1] if isinstance(worst[1], str) else None, "truncated": truncated}


def _api_fields(core: dict[str, Any], created_at: datetime) -> dict[str, Any]:
    assessed_at = created_at if created_at.tzinfo else created_at.replace(tzinfo=timezone.utc)
    return {
        "sufficiency_verdict": core["verdict"],
        "sufficiency_rule_version": core["rule_version"],
        "sufficiency_assessed_at": assessed_at.astimezone(timezone.utc),
        "sufficiency_incidents_truncated": core["truncated"],
    }


def _case_sufficiency_from_row(details: Any, created_at: datetime) -> dict[str, Any] | None:
    """The case-level API summary of one stored run (``_verdict_core`` plus the row's ``created_at``), or None."""
    core = _verdict_core(details)
    return None if core is None else _api_fields(core, created_at)


#: Stored on every new investigation row as ``details["verdict_summary"]`` (see ``_compact_verdict``).
VERDICT_SUMMARY_SCHEMA = 1


def _compact_verdict(stored: dict[str, Any]) -> dict[str, Any]:
    """
    The small summary stored beside the full result so the case list need not load it. Computed ONLY from the
    assessments already inside ``stored`` (never the gate). When the run cannot be summarised the same shape is stored
    with ``verdict`` None: a recorded marker, distinguishable from an old row that has no key at all.
    """
    core = _verdict_core(stored)
    if core is None:
        return {"schema": VERDICT_SUMMARY_SCHEMA, "verdict": None, "rule_version": None, "truncated": None}
    return {"schema": VERDICT_SUMMARY_SCHEMA, "verdict": core["verdict"].value, "rule_version": core["rule_version"],
            "truncated": core["truncated"]}


def _core_from_summary(summary: Any) -> tuple[bool, dict[str, Any] | None]:
    """(valid, core). Valid only for the exact current shape; anything else makes the caller fall back to the full row."""
    if not isinstance(summary, dict) or not all(k in summary for k in ("schema", "verdict", "rule_version", "truncated")):
        return False, None
    schema, verdict, rule_version, truncated = (summary[k] for k in ("schema", "verdict", "rule_version", "truncated"))
    if type(schema) is not int or schema != VERDICT_SUMMARY_SCHEMA:
        return False, None
    if not (rule_version is None or isinstance(rule_version, str)) or not (truncated is None or isinstance(truncated, bool)):
        return False, None
    if verdict is None:
        return True, None                                              # recorded "could not be summarised": not assessed
    if not isinstance(verdict, str):
        return False, None
    try:
        return True, {"verdict": SufficiencyVerdict(verdict), "rule_version": rule_version, "truncated": truncated}
    except ValueError:
        return False, None


#: Audit rows are immutable (append-only, enforced by database triggers), so the reduction of a legacy row (one without a
#: valid ``verdict_summary``) never changes: remembered per audit-row id, bounded, oldest evicted first.
_LEGACY_MEMO: dict[uuid.UUID, dict[str, Any] | None] = {}
_LEGACY_MEMO_MAX = 1024


def _remember_legacy(audit_id: uuid.UUID, core: dict[str, Any] | None) -> None:
    if audit_id not in _LEGACY_MEMO and len(_LEGACY_MEMO) >= _LEGACY_MEMO_MAX:
        del _LEGACY_MEMO[next(iter(_LEGACY_MEMO))]
    _LEGACY_MEMO[audit_id] = core


def _latest_verdict_query(case_ids: list[uuid.UUID]):
    """Query A: the latest investigation row per case (ids only, as before) with ONLY the small ``verdict_summary`` path value."""
    ranked = (
        select(
            CaseAuditEventModel.id.label("audit_id"),
            func.row_number().over(
                partition_by=CaseAuditEventModel.case_id,
                order_by=(CaseAuditEventModel.created_at.desc(), CaseAuditEventModel.id.desc()),
            ).label("rn"),
        )
        .where(CaseAuditEventModel.case_id.in_(case_ids), CaseAuditEventModel.action == MULTISOURCE_ACTION)
        .subquery()
    )
    return (
        select(CaseAuditEventModel.case_id, CaseAuditEventModel.id, CaseAuditEventModel.created_at,
               CaseAuditEventModel.details["verdict_summary"])
        .join(ranked, ranked.c.audit_id == CaseAuditEventModel.id)
        .where(ranked.c.rn == 1)
    )


async def case_sufficiency_summaries(session: AsyncSession, case_ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, Any]]:
    """
    Stored evidence-sufficiency verdict per case for the cases API. Query A: latest run per case (``created_at`` then
    ``id`` descending) with only the small ``details["verdict_summary"]`` path value. Rows without a valid summary (written
    before it existed, or unreadable) fall back to Query B, which loads the full ``details`` of just those rows and uses the
    same reducer; that result is memoised per immutable audit-row id. Cases with no run, or whose latest run cannot be read
    safely, are absent from the result (the caller reports None, meaning not assessed). The verdict is the worst across the
    stored incidents (insufficient, then limited, then sufficient); ``rule_version`` comes from that assessment. This never
    calls the gate. Access scoping is the caller's responsibility (pass only visible cases).
    """
    if not case_ids:
        return {}
    rows = await session.execute(_latest_verdict_query(case_ids))
    out: dict[uuid.UUID, dict[str, Any]] = {}
    legacy: dict[uuid.UUID, tuple[uuid.UUID, datetime]] = {}           # audit id -> (case id, created_at)
    for case_id, audit_id, created_at, summary in rows.all():
        valid, core = _core_from_summary(summary)
        if not valid:
            if audit_id not in _LEGACY_MEMO:
                legacy[audit_id] = (case_id, created_at)
                continue
            core = _LEGACY_MEMO[audit_id]
        if core is not None:
            out[case_id] = _api_fields(core, created_at)
    if legacy:
        full = await session.execute(
            select(CaseAuditEventModel.id, CaseAuditEventModel.details).where(CaseAuditEventModel.id.in_(list(legacy)))
        )
        for audit_id, details in full.all():
            core = _verdict_core(details)
            _remember_legacy(audit_id, core)
            if core is not None:
                case_id, created_at = legacy[audit_id]
                out[case_id] = _api_fields(core, created_at)
    return out


__all__ = [
    "EvidenceTooLarge", "activity_summary", "case_sufficiency_summaries",
    "CaseClosed", "CaseNotFound", "EvidenceChanged", "MULTISOURCE_ACTION", "MultiSourceError",
    "MultiSourceInvestigationService", "NoInvestigation", "PersistenceFailed",
]
