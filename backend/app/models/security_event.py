"""
Security events: suspicious responses the server observed, aggregated per minute, source address and kind.

One row is a count, not a request. No credential, body or header value is stored (see app/core/security_events.py).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from app.db.base import Base, UUIDPrimaryKeyMixin
from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, UniqueConstraint, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column


class SecurityEventModel(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "security_events"

    bucket_minute: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    method: Mapped[str] = mapped_column(String(8), nullable=False)
    path_sample: Mapped[str] = mapped_column(String(160), nullable=False)
    user_agent_sample: Mapped[str | None] = mapped_column(String(160), nullable=True)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )


class ApiKeySightingModel(UUIDPrimaryKeyMixin, Base):
    """Where each valid API key has been used from. A non-secret key identifier, the account name and an address; never the key."""

    __tablename__ = "api_key_sightings"
    __table_args__ = (UniqueConstraint("token_prefix", "source_ip", name="uq_api_key_sightings_prefix_ip"),)

    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    client_name: Mapped[str] = mapped_column(String(64), nullable=False)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    request_count: Mapped[int] = mapped_column(Integer, nullable=False)


class SecurityAlertAcknowledgementModel(UUIDPrimaryKeyMixin, Base):
    """A security admin's acknowledgement of a platform security alert, with a reason. Append-only (migration 0009).

    The alert fields are copied as they were when acknowledged. ``acknowledged_at`` is set by the database, never by the application.
    """

    __tablename__ = "security_alert_acknowledgements"
    __table_args__ = (CheckConstraint("length(reason) >= 5", name="ck_security_alert_acknowledgements_reason_min_length"),)

    alert_id: Mapped[str] = mapped_column(String(12), nullable=False, index=True)
    rule: Mapped[str] = mapped_column(String(64), nullable=False)
    subject: Mapped[str] = mapped_column(String(256), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    alert_last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    acknowledged_by_analyst_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("analysts.id", ondelete="RESTRICT", name="fk_security_alert_acks_analyst_id_analysts"), nullable=False
    )
    acknowledged_by_username: Mapped[str] = mapped_column(String(64), nullable=False)
    acknowledged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
