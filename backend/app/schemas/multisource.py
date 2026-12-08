"""
AISOP multi-source investigation API schemas (Stage 4, ADR-010).

The stored/returned investigation result is a JSON document (``dict``) whose shape is produced by
``MultiSourceInvestigationService.build_payload`` and documented in
``docs/05_Backend/Multi_Source_Investigation_API.md``. Only the request and the section selector are
strict models: everything the analyst submits is validated here.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal, Optional
import uuid

from pydantic import BaseModel, ConfigDict, Field


class MultiSourceReviewRequest(BaseModel):
    """Body of POST /cases/{case_id}/investigations/multisource/review (case lead only).

    The review names the stored run the reviewer actually saw (``investigation_id``) and its evidence fingerprint. A forced run keeps
    the fingerprint, so the id is what stops a review from attaching to a different or newer run.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision: Literal["approved", "rejected"]
    evidence_fingerprint: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$", description="The evidence_fingerprint shown with the investigation under review.")
    investigation_id: uuid.UUID = Field(description="The investigation_id shown with the investigation under review.")
    note: Optional[str] = Field(default=None, max_length=500, description="Optional reviewer note (untrusted text; always shown escaped).")
    break_glass_reason: Optional[str] = Field(default=None, max_length=500, description="ADR-026: required only when a security admin approves a run they started themselves (untrusted text; stored and shown escaped).")


class MultiSourceInvestigationRequest(BaseModel):
    """Body of POST /cases/{case_id}/investigations/multisource (human-initiated)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    use_llm: bool = Field(
        default=False,
        description="Also run the optional gated LLM investigation. Default false: the deterministic workflow needs no model.",
    )
    force: bool = Field(
        default=False,
        description="Run again even if an investigation for the identical evidence set already exists (appends a new audit record).",
    )


class DomainEvidenceImportRequest(BaseModel):
    """Body of POST /cases/{case_id}/evidence/domain: ``aisop.evidence/1`` envelopes (validated per record by the adapters)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    records: list[dict] = Field(min_length=1, max_length=500, description="Evidence envelopes; malformed ones are quarantined, not stored")


class MultiSourceSection(StrEnum):
    """Retrievable views of the latest stored investigation."""

    STATUS = "status"
    TIMELINE = "timeline"
    CORRELATION = "correlation"
    ATTACK = "attack"
    SUFFICIENCY = "sufficiency"
    REPORT = "report"
    GRAPH = "graph"        # ADR-011: entity graph, correlation rationale, TI context, analyst statements
    EVIDENCE = "evidence"  # ADR-011: per-record classification, source identity, time status, trust class


class DetectionReviewRequest(BaseModel):
    """Body of POST /cases/{case_id}/detections/review (case lead only, ADR-012 DE-5). Names the exact rule text by its SHA-256."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_sha256: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$", description="rule_sha256 of the candidate under review.")
    investigation_id: uuid.UUID = Field(description="The investigation_id shown with the candidates under review.")
    evidence_fingerprint: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$", description="The evidence_fingerprint shown with the candidates.")
    decision: Literal["approved", "rejected"]
    note: Optional[str] = Field(default=None, max_length=1000, description="Optional reviewer note (untrusted text; always shown escaped).")
    break_glass_reason: Optional[str] = Field(default=None, max_length=500, description="ADR-026: required only when a security admin approves a rule from a run they started themselves (untrusted text; stored and shown escaped).")
