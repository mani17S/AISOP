"""
Security page API: what the server observed being done to it (failed logins, lockouts, probes, oversized requests).

Readable only by a security admin identified from the database. A key with no analyst behind it (a legacy machine key) is
refused, so this endpoint fails closed. Responses are counts and cleaned samples; no credential is ever stored.
"""

from __future__ import annotations

from typing import Any

from app.core.auth import AuthenticatedClient, verify_api_key
from app.core.rbac import can_view_security_monitoring
from app.db.session import get_db_session
from app.services.audit_chain import audit_chain_report
from app.services.security_event_service import overview
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

router = APIRouter(prefix="/security", tags=["Security monitoring"])


@router.get("/overview", summary="Attacks observed on this server in a recent window")
async def security_overview(
    request: Request,
    hours: int = Query(24, ge=1, le=168, description="Window length in hours, 1 to 168"),
    session: Any = Depends(get_db_session),
    client: AuthenticatedClient = Depends(verify_api_key),
) -> dict[str, Any]:
    if client.analyst is None or not can_view_security_monitoring(client.analyst.global_role):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Security monitoring is limited to the security admin role.",
        )
    buffer = getattr(request.app.state, "security_events", None)
    return await overview(
        session,
        hours=hours,
        not_recorded_since_start=getattr(buffer, "dropped_total", 0),
    )


@router.get("/audit-chain", summary="Verify the tamper-evident audit hash chain (ADR-025 step 2)")
async def audit_chain_status(
    session: Any = Depends(get_db_session),
    client: AuthenticatedClient = Depends(verify_api_key),
) -> dict[str, Any]:
    """Recomputes every chained audit row. Returns counts, the head and the first break; never any audit payload content.

    External anchors are checked by ``scripts/verify_audit_chain.ps1`` (they live outside the server, by design).
    """
    if client.analyst is None or not can_view_security_monitoring(client.analyst.global_role):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Audit chain verification is limited to the security admin role.",
        )
    report = (await audit_chain_report(session)).as_dict()
    return {k: report[k] for k in ("status", "chained", "pre_chain", "head_seq", "head_hash", "first_break", "notes")}
