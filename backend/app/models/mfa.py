"""
Step-up second factor (ADR-015 option 1): one TOTP enrolment per analyst (migration 0010).

``secret_ciphertext`` is the AES-GCM ciphertext of the base32 secret (app/core/totp.py), never the secret itself; an empty string
means no secret is held (after disable or an operator reset). ``last_used_step`` is the newest accepted 30-second step, so a code
can be used once. Rows are never deleted (the runtime role holds no DELETE).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from app.db.base import Base
from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Text, Uuid, false, func
from sqlalchemy.orm import Mapped, mapped_column


class AnalystTotpModel(Base):
    __tablename__ = "analyst_totp"

    analyst_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("analysts.id", ondelete="RESTRICT", name="fk_analyst_totp_analyst_id_analysts"), primary_key=True
    )
    secret_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
