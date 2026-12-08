"""
AISOP Evidence & Telemetry ORM Models.

Implements the Evidence-First Principle:
- RawEvidence: Immutable store of raw telemetry records with cryptographic SHA-256 hashes.
- NormalizedEventModel: Structured, canonical representation of observed events.
- ExtractedEntityModel: Atomic, queryable entities (IP, Host, User, Process, Hash, Domain).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from app.db.base import Base, UUIDPrimaryKeyMixin
from sqlalchemy import JSON, DateTime, ForeignKey, Index, String, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column, relationship


class RawEvidence(Base, UUIDPrimaryKeyMixin):
    """
    Immutable raw telemetry record.
    """

    __tablename__ = "raw_evidence"

    source_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    source_identifier: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    sha256_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, index=True
    )
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    # ADR-025 (b): the database sets the ingestion time. On PostgreSQL a BEFORE INSERT trigger (migration 0007) overwrites any value the
    # application sends with the server clock; the Python default only serves SQLite tests and the in-memory object before a refresh.
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
    )
    # ADR-028: who SUBMITTED the record (an observed fact about the submission), as opposed to ``source_identifier`` (a claim made by the
    # payload). Metadata about the submission, never part of ``sha256_hash`` or the evidence fingerprint. NULL = unknown (records stored
    # before ADR-028, or ingestion with authentication disabled); never back-filled or guessed.
    submitted_by_client_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("analyst_api_clients.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    submitted_by_label: Mapped[str | None] = mapped_column(String(100), nullable=True)
    submission_path: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # Relationships
    normalized_events: Mapped[list[NormalizedEventModel]] = relationship(
        "NormalizedEventModel",
        back_populates="raw_evidence",
        cascade="all, delete-orphan",
    )


class NormalizedEventModel(Base, UUIDPrimaryKeyMixin):
    """
    Canonical normalized security event.
    """

    __tablename__ = "normalized_events"

    raw_evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("raw_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_id: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(
        String(100), nullable=False, default="unknown"
    )
    action: Mapped[str] = mapped_column(String(50), nullable=False, default="observed")
    outcome: Mapped[str] = mapped_column(String(50), nullable=False, default="success")
    severity: Mapped[str] = mapped_column(
        String(50), nullable=False, default="informational"
    )
    normalized_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)

    # Relationships
    raw_evidence: Mapped[RawEvidence] = relationship(
        "RawEvidence", back_populates="normalized_events"
    )
    entities: Mapped[list[ExtractedEntityModel]] = relationship(
        "ExtractedEntityModel",
        back_populates="event",
        cascade="all, delete-orphan",
    )


class ExtractedEntityModel(Base, UUIDPrimaryKeyMixin):
    """
    Atomic entity extracted from an event for rapid graph correlation.
    """

    __tablename__ = "extracted_entities"

    event_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("normalized_events.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    raw_evidence_id: Mapped[uuid.UUID] = mapped_column(
        Uuid,
        ForeignKey("raw_evidence.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    entity_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    entity_value: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(50), nullable=False, default="observed")
    attributes: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )

    # Relationships
    event: Mapped[NormalizedEventModel] = relationship(
        "NormalizedEventModel", back_populates="entities"
    )


# Composite indexes for fast timeline & entity correlation queries
Index(
    "ix_normalized_events_type_time",
    NormalizedEventModel.event_type,
    NormalizedEventModel.event_timestamp,
)
Index(
    "ix_normalized_events_time_id",
    NormalizedEventModel.event_timestamp.desc(),
    NormalizedEventModel.id.desc(),
)
Index(
    "ix_extracted_entities_type_value",
    ExtractedEntityModel.entity_type,
    ExtractedEntityModel.entity_value,
)
