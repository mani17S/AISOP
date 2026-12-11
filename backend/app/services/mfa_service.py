"""
Step-up second factor (ADR-015 option 1): TOTP enrolment, confirmation, disable, and the check made before a sensitive action.

Enforcement (MFA_STEP_UP_ENFORCEMENT):
- ``off``: no check.
- ``enrolled`` (default): an analyst who enabled TOTP must send a valid code; everybody else is unaffected (no key needed).
- ``required``: every human analyst must have enabled TOTP (403 MFA_ENROLMENT_REQUIRED otherwise) and send a code.

A code is accepted once: the accepted 30-second step is written with a conditional UPDATE (``last_used_step`` must be older), which
is atomic, and committed at once so a business-rule refusal later in the same request (for example self-approval, 409) cannot undo
it. Wrong or replayed codes count toward an in-memory per-analyst throttle (5 in 5 minutes, then 429 with Retry-After).

Never logged or returned: a code, the key, or a secret (the secret is returned only by enrolment start, while unconfirmed).
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import status
from loguru import logger
from sqlalchemy import or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.errors import CodedHTTPException
from app.core.rbac import AuthenticatedAnalyst
from app.core.totp import (
    MfaFailureThrottle,
    MfaNotConfigured,
    SecretUnreadable,
    decrypt_secret,
    encrypt_secret,
    load_key,
    matching_step,
    new_secret,
    otpauth_uri,
)
from app.models.mfa import AnalystTotpModel

#: Actions that need a step-up code when enforcement applies. The names are what GET /mfa/status reports.
SENSITIVE_ACTIONS: tuple[str, ...] = ("multisource_review", "multisource_export", "detection_review", "detection_export", "lead_transfer")
#: The request header that carries the 6-digit code.
CODE_HEADER = "X-AISOP-TOTP"
#: The value recorded in the audit details of an action done with a verified code. Never the code itself.
AUDIT_VALUE = "totp"

mfa_logger = logger.bind(component="mfa")


def _now() -> float:
    """Wall clock for code checks (a seam for tests)."""
    return time.time()


def _not_configured(message: str = "Two-step verification is not configured on this server. Ask the operator to set it up.") -> CodedHTTPException:
    return CodedHTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=message, code="MFA_NOT_CONFIGURED")


def _code_invalid() -> CodedHTTPException:
    return CodedHTTPException(status_code=status.HTTP_401_UNAUTHORIZED, code="MFA_CODE_INVALID",
                              detail="The verification code is wrong, expired or already used. Wait for a new code and try again.")


def _key(settings: Settings) -> bytes:
    raw = settings.TOTP_ENCRYPTION_KEY.get_secret_value() if settings.TOTP_ENCRYPTION_KEY is not None else None
    try:
        return load_key(raw)
    except MfaNotConfigured as exc:
        mfa_logger.warning("Two-step verification needed but not configured: {}", str(exc))  # the message never holds the value
        raise _not_configured() from None


def key_configured(settings: Settings) -> bool:
    raw = settings.TOTP_ENCRYPTION_KEY.get_secret_value() if settings.TOTP_ENCRYPTION_KEY is not None else None
    try:
        load_key(raw)
        return True
    except MfaNotConfigured:
        return False


def _has_secret(row: Optional[AnalystTotpModel]) -> bool:
    return row is not None and bool(row.secret_ciphertext)


def _is_enabled(row: Optional[AnalystTotpModel]) -> bool:
    return _has_secret(row) and bool(row.enabled)


async def _row(session: AsyncSession, analyst_id: uuid.UUID) -> Optional[AnalystTotpModel]:
    # populate_existing: the conditional UPDATE below bypasses the identity map, so always read the row as stored.
    stmt = select(AnalystTotpModel).where(AnalystTotpModel.analyst_id == analyst_id).execution_options(populate_existing=True)
    return (await session.execute(stmt)).scalars().first()


async def _verify_and_consume(
    session: AsyncSession,
    analyst: AuthenticatedAnalyst,
    row: AnalystTotpModel,
    settings: Settings,
    throttle: MfaFailureThrottle,
    code: str,
    *,
    purpose: str,
    require_enabled: bool,
    values: Optional[dict[str, Any]] = None,
) -> int:
    """Check a code against the stored secret and atomically record its step (plus ``values``). Returns the step; raises otherwise."""
    wait = throttle.retry_after(analyst.analyst_id)
    if wait > 0:
        raise CodedHTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, code="MFA_TOO_MANY_ATTEMPTS",
                                 detail="Too many wrong verification codes. Wait a few minutes and try again.",
                                 headers={"Retry-After": str(wait)})
    key = _key(settings)
    try:
        secret = decrypt_secret(key, analyst.analyst_id, row.secret_ciphertext)
    except SecretUnreadable:
        mfa_logger.error("Stored TOTP secret could not be read", username=analyst.username, purpose=purpose)
        raise _not_configured("Your two-step verification could not be read on this server. Ask an operator to reset it.") from None
    step = matching_step(secret, code.replace(" ", ""), last_used_step=row.last_used_step, now=_now())
    if step is not None:
        stmt = (
            update(AnalystTotpModel)
            .where(AnalystTotpModel.analyst_id == analyst.analyst_id,
                   AnalystTotpModel.secret_ciphertext == row.secret_ciphertext,
                   AnalystTotpModel.enabled.is_(require_enabled),
                   or_(AnalystTotpModel.last_used_step.is_(None), AnalystTotpModel.last_used_step < step))
            .values(last_used_step=step, **(values or {}))
            .execution_options(synchronize_session=False)
        )
        if (await session.execute(stmt)).rowcount != 1:
            step = None  # a concurrent request used this step (or the enrolment changed) first
    if step is None:  # nothing was written: the conditional UPDATE matched no row or did not run
        throttle.record_failure(analyst.analyst_id)
        mfa_logger.warning("Verification code refused", username=analyst.username, purpose=purpose)
        raise _code_invalid()
    await session.commit()
    throttle.record_success(analyst.analyst_id)
    return step


class MfaService:
    async def status(self, *, session: AsyncSession, analyst: AuthenticatedAnalyst, settings: Settings) -> dict[str, Any]:
        row = await _row(session, analyst.analyst_id)
        enabled = _is_enabled(row)
        mode = settings.MFA_STEP_UP_ENFORCEMENT
        required = mode == "required" or (mode == "enrolled" and enabled)
        return {
            "enrolled": _has_secret(row),
            "enabled": enabled,
            "enforcement": mode,
            "required_for": list(SENSITIVE_ACTIONS) if required else [],
            "server_configured": key_configured(settings),
        }

    async def start_enrolment(self, *, session: AsyncSession, analyst: AuthenticatedAnalyst, settings: Settings) -> dict[str, Any]:
        """Create or replace an unconfirmed secret. The secret leaves the server only here, and only while unconfirmed."""
        row = await _row(session, analyst.analyst_id)
        if _is_enabled(row):
            raise CodedHTTPException(status_code=status.HTTP_409_CONFLICT, code="MFA_ALREADY_ENABLED",
                                     detail="Two-step verification is already on. Turn it off first to set up a new authenticator.")
        key = _key(settings)
        secret = new_secret()
        sealed = encrypt_secret(key, analyst.analyst_id, secret)
        if row is None:
            session.add(AnalystTotpModel(analyst_id=analyst.analyst_id, secret_ciphertext=sealed, enabled=False))
        else:
            row.secret_ciphertext = sealed
            row.enabled = False
            row.confirmed_at = None
            row.last_used_step = None
        await session.commit()
        mfa_logger.info("Two-step verification enrolment started", username=analyst.username)
        return {"secret": secret, "otpauth_uri": otpauth_uri(analyst.username, secret), "digits": 6, "period": 30, "algorithm": "SHA1"}

    async def confirm(self, *, session: AsyncSession, analyst: AuthenticatedAnalyst, settings: Settings,
                      throttle: MfaFailureThrottle, code: str) -> dict[str, Any]:
        row = await _row(session, analyst.analyst_id)
        if _is_enabled(row):
            raise CodedHTTPException(status_code=status.HTTP_409_CONFLICT, code="MFA_ALREADY_ENABLED",
                                     detail="Two-step verification is already on.")
        if not _has_secret(row):
            raise CodedHTTPException(status_code=status.HTTP_409_CONFLICT, code="MFA_NOT_ENROLLED",
                                     detail="Start the set-up first, then enter a code from your authenticator.")
        await _verify_and_consume(session, analyst, row, settings, throttle, code, purpose="enrol_confirm", require_enabled=False,
                                  values={"enabled": True, "confirmed_at": datetime.now(timezone.utc)})
        mfa_logger.info("Two-step verification enabled", username=analyst.username)
        return await self.status(session=session, analyst=analyst, settings=settings)

    async def disable(self, *, session: AsyncSession, analyst: AuthenticatedAnalyst, settings: Settings,
                      throttle: MfaFailureThrottle, code: str) -> dict[str, Any]:
        row = await _row(session, analyst.analyst_id)
        if not _is_enabled(row):
            raise CodedHTTPException(status_code=status.HTTP_409_CONFLICT, code="MFA_NOT_ENROLLED",
                                     detail="Two-step verification is not on for this account.")
        await _verify_and_consume(session, analyst, row, settings, throttle, code, purpose="disable", require_enabled=True,
                                  values={"enabled": False, "secret_ciphertext": "", "confirmed_at": None})
        mfa_logger.info("Two-step verification turned off", username=analyst.username)
        return await self.status(session=session, analyst=analyst, settings=settings)

    async def check_step_up(self, *, session: AsyncSession, analyst: AuthenticatedAnalyst, settings: Settings,
                            throttle: MfaFailureThrottle, code: Optional[str], action: str) -> Optional[str]:
        """``AUDIT_VALUE`` when a code was verified for ``action``, None when enforcement does not apply. Raises otherwise."""
        mode = settings.MFA_STEP_UP_ENFORCEMENT
        if mode == "off":
            return None
        row = await _row(session, analyst.analyst_id)
        if not _is_enabled(row):
            if mode == "required":
                raise CodedHTTPException(status_code=status.HTTP_403_FORBIDDEN, code="MFA_ENROLMENT_REQUIRED",
                                         detail="This action needs two-step verification. Set it up under Two-step verification first.")
            return None
        if not code or not code.strip():
            raise CodedHTTPException(status_code=status.HTTP_401_UNAUTHORIZED, code="MFA_CODE_REQUIRED",
                                     detail="This action needs the 6-digit code from your authenticator app.")
        await _verify_and_consume(session, analyst, row, settings, throttle, code.strip(), purpose=action, require_enabled=True)
        mfa_logger.info("Step-up verified", username=analyst.username, action=action)
        return AUDIT_VALUE


async def reset_mfa(session: AsyncSession, username: str, *, dry_run: bool) -> dict[str, Any]:
    """Operator recovery (backend/scripts/reset_mfa.py): turn off TOTP for one analyst without a code. Returns what was (or would be) done."""
    from app.models.analyst import Analyst

    analyst = (await session.execute(select(Analyst).where(Analyst.username == username))).scalars().first()
    if analyst is None:
        return {"found": False, "had_totp": False, "changed": False}
    row = await _row(session, analyst.id)
    had = _has_secret(row)
    if not had or dry_run:
        return {"found": True, "had_totp": had, "enabled": _is_enabled(row), "changed": False}
    was_enabled = _is_enabled(row)
    row.enabled = False
    row.secret_ciphertext = ""
    row.confirmed_at = None
    await session.commit()
    mfa_logger.info("Two-step verification reset by an operator", username=username)
    return {"found": True, "had_totp": True, "enabled": was_enabled, "changed": True}


__all__ = ["SENSITIVE_ACTIONS", "CODE_HEADER", "AUDIT_VALUE", "MfaService", "key_configured", "reset_mfa"]
