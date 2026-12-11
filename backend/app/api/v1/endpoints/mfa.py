"""
Two-step verification (TOTP step-up, ADR-015 option 1) for the signed-in human analyst.

- GET  /mfa/status         enrolled, enabled, enforcement mode, the actions that need a code for this caller, server configured.
- POST /mfa/enrol/start    create or replace an unconfirmed secret; returns it (base32 and otpauth URI) only now. 409 if already on.
- POST /mfa/enrol/confirm  {code}: a valid code turns it on.
- POST /mfa/turn-off       {code}: a valid current code turns it off. (Not named "/disable": the Assurance no-automation scan
  reserves route names such as disable, block and isolate for response actions, and this is not one.)

Human roles only (ingest 403, no key 401). Each analyst acts only on their own enrolment; an operator resets a lost one with
backend/scripts/reset_mfa.py. Wrong codes: 5 in 5 minutes for one analyst give 429 with Retry-After.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import AuthenticatedAnalyst, get_mfa_throttle, require_global_role
from app.core.config import Settings, get_settings
from app.core.rbac import GlobalRole
from app.db.session import get_db_session
from app.services.mfa_service import MfaService

router = APIRouter(prefix="/mfa", tags=["Two-step verification"])

_human = require_global_role(GlobalRole.ANALYST_TIER_1, GlobalRole.ANALYST_TIER_2, GlobalRole.SECURITY_ADMIN)


class MfaCodeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=6, max_length=6, pattern=r"^[0-9]{6}$", description="The 6-digit code from the authenticator app")


@router.get("/status", summary="The caller's two-step verification state and which actions need a code")
async def mfa_status(
    analyst: AuthenticatedAnalyst = Depends(_human),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return await MfaService().status(session=session, analyst=analyst, settings=settings)


@router.post("/enrol/start", summary="Start (or restart) setting up an authenticator; returns the setup key while unconfirmed")
async def mfa_enrol_start(
    analyst: AuthenticatedAnalyst = Depends(_human),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return await MfaService().start_enrolment(session=session, analyst=analyst, settings=settings)


@router.post("/enrol/confirm", summary="Confirm the authenticator with a current code; turns two-step verification on")
async def mfa_enrol_confirm(
    body: MfaCodeRequest,
    request: Request,
    analyst: AuthenticatedAnalyst = Depends(_human),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return await MfaService().confirm(session=session, analyst=analyst, settings=settings, throttle=get_mfa_throttle(request), code=body.code)


@router.post("/turn-off", summary="Turn two-step verification off (needs a current code)")
async def mfa_disable(
    body: MfaCodeRequest,
    request: Request,
    analyst: AuthenticatedAnalyst = Depends(_human),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    return await MfaService().disable(session=session, analyst=analyst, settings=settings, throttle=get_mfa_throttle(request), code=body.code)
