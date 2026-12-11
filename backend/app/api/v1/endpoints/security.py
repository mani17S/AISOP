"""
Security page API: what the server observed being done to it (failed logins, lockouts, probes, oversized requests).

Readable only by a security admin identified from the database. A key with no analyst behind it (a legacy machine key) is
refused, so this endpoint fails closed. Responses are counts and cleaned samples; no credential is ever stored.
"""

from __future__ import annotations

from typing import Annotated, Any

from app.core.auth import AuthenticatedClient, verify_api_key
from app.core.rbac import can_view_security_monitoring
from app.db.session import get_db_session
from app.services.audit_chain import audit_chain_report
from app.services.security_event_service import acknowledge_alert, find_current_alert, overview
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, status
from loguru import logger
from pydantic import BaseModel, ConfigDict, StringConstraints

router = APIRouter(prefix="/security", tags=["Security monitoring"])
security_logger = logger.bind(component="security_api")


class AlertAcknowledgeRequest(BaseModel):
    """Why the security admin considers this alert reviewed. Stored as text and shown as text only."""

    model_config = ConfigDict(extra="forbid")

    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=500)]


async def require_security_admin(client: AuthenticatedClient = Depends(verify_api_key)) -> AuthenticatedClient:
    """Dependency form of the Security page check, so a refused caller gets 403 before any body or path validation."""
    if client.analyst is None or not can_view_security_monitoring(client.analyst.global_role):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Security monitoring is limited to the security admin role.",
        )
    return client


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


@router.post(
    "/alerts/{alert_id}/acknowledge",
    status_code=status.HTTP_201_CREATED,
    summary="Acknowledge a current platform security alert, with a reason",
)
async def acknowledge_security_alert(
    body: AlertAcknowledgeRequest,
    alert_id: str = Path(..., pattern=r"^[0-9a-f]{12}$", description="The alert id shown on the Security page"),
    session: Any = Depends(get_db_session),
    client: AuthenticatedClient = Depends(require_security_admin),
) -> dict[str, Any]:
    """Appends one acknowledgement. Newer activity on the alert raises it again; acknowledgements are never edited or removed."""
    alert = await find_current_alert(session, alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No current alert with that id")
    analyst = client.analyst
    result = await acknowledge_alert(session, alert, body.reason, analyst.analyst_id, analyst.username)
    security_logger.info("Security alert acknowledged", alert_id=alert_id, rule=alert["rule"], analyst=analyst.username)
    return result


@router.get("/audit-chain",summary="Verify the tamper-evident audit hash chain (ADR-025 step 2)")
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
