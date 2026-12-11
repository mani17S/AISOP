"""
Security events: write the in-memory counts to the database, purge old rows, and summarise them for the Security page.

Aggregation is done in Python over a bounded number of rows so it behaves the same on PostgreSQL and SQLite. Everything
returned is a count or a cleaned, truncated sample; nothing here can reveal a credential because none is ever stored.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from app.core.security_events import SecurityEventBuffer
from app.models.case import CaseAuditEventModel
from app.models.security_event import ApiKeySightingModel, SecurityAlertAcknowledgementModel, SecurityEventModel
from app.services.security_alert_service import derive_alerts
from sqlalchemy import delete, func, select

#: At most this many rows are read to build one overview (a window under attack could hold more; the page says so).
MAX_ROWS_READ = 20_000
RECENT_LIMIT = 50
TOP_LIMIT = 10

ALERTS_NOTE = (
    "These alerts are about AISOP itself: attempts to guess keys, probing for secrets, a key used from a new address. They are "
    "separate from the Alerts page, which holds telemetry from your own sources. They detect and do not prove: a valid key from a "
    "new address may be its owner on a new network."
)

NOTES = (
    "This page shows what this server process observed. It does not prove that nothing else happened: traffic stopped "
    "before it reached the application is never seen, and counts are lost if the server restarts before they are written.",
    "A source address is the nearest address the server could trust. Behind a proxy it is the proxy address unless the "
    "proxy is configured as trusted.",
    "Nothing here blocks anything. Blocking is done by the lockout, the rate limits and the request size caps.",
)


#: Retention is by age; this also bounds the table, so requests that need no key cannot grow it without limit.
MAX_ROWS_STORED = 100_000


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _iso(value: datetime) -> str:
    return _aware(value).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


async def flush_security_events(buffer: SecurityEventBuffer, session: Any) -> int:
    """Write what the buffer holds as rows. Returns the number of rows written."""
    buckets, _ = buffer.drain()
    sightings = buffer.drain_sightings()
    if not buckets and not sightings:
        return 0
    now = datetime.now(timezone.utc)
    for sg in sightings:
        existing = (
            await session.execute(
                select(ApiKeySightingModel).where(
                    ApiKeySightingModel.token_prefix == sg.token_prefix, ApiKeySightingModel.source_ip == sg.source_ip
                )
            )
        ).scalars().first()
        if existing is None:
            session.add(
                ApiKeySightingModel(
                    token_prefix=sg.token_prefix, client_name=sg.client_name, username=sg.username, source_ip=sg.source_ip,
                    first_seen=sg.first_seen, last_seen=sg.last_seen, request_count=sg.count,
                )
            )
        else:
            existing.last_seen = max(_aware(existing.last_seen), sg.last_seen)
            existing.request_count = int(existing.request_count) + sg.count
            existing.username = sg.username
            existing.client_name = sg.client_name
    for b in buckets:
        session.add(
            SecurityEventModel(
                bucket_minute=b.bucket_minute,
                kind=b.kind,
                source_ip=b.source_ip,
                method=b.method,
                path_sample=b.path,
                user_agent_sample=b.user_agent or None,
                status_code=b.status_code,
                event_count=b.count,
                recorded_at=now,
            )
        )
    try:
        await session.commit()
    except Exception:
        await session.rollback()
        buffer.restore(buckets)  # keep the counts for the next attempt: a refused write must not erase evidence of an attack
        buffer.restore_sightings(sightings)
        raise
    excess = (await session.execute(select(func.count()).select_from(SecurityEventModel))).scalar_one() - MAX_ROWS_STORED
    if excess > 0:
        oldest = select(SecurityEventModel.id).order_by(SecurityEventModel.bucket_minute.asc(), SecurityEventModel.recorded_at.asc()).limit(excess)
        await session.execute(delete(SecurityEventModel).where(SecurityEventModel.id.in_(oldest)))
        await session.commit()
    return len(buckets)


async def purge_older_than(session: Any, days: int, now: datetime | None = None) -> int:
    """Delete rows older than ``days``. Returns how many were deleted."""
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=days)
    result = await session.execute(delete(SecurityEventModel).where(SecurityEventModel.bucket_minute < cutoff))
    await session.commit()
    return int(result.rowcount or 0)


async def current_alerts(session: Any, hours: int = 1, now: datetime | None = None) -> list[dict[str, Any]]:
    """The platform security alerts for the last ``hours`` hours: the same derivation, over the same rows, as the Security page (one definition of an alert)."""
    end = now or datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    rows = (
        (await session.execute(select(SecurityEventModel).where(SecurityEventModel.bucket_minute >= start).limit(MAX_ROWS_READ))).scalars().all()
    )
    return derive_alerts(rows, await _sightings_for_active_keys(session, start), await _case_creations(session, end), end, start)


async def overview(session: Any, hours: int, not_recorded_since_start: int, now: datetime | None = None) -> dict[str, Any]:
    end = now or datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    rows = (
        (
            await session.execute(
                select(SecurityEventModel)
                .where(SecurityEventModel.bucket_minute >= start)
                .order_by(SecurityEventModel.bucket_minute.desc())
                .limit(MAX_ROWS_READ)
            )
        )
        .scalars()
        .all()
    )
    by_kind: Counter[str] = Counter()
    by_source: Counter[str] = Counter()
    kinds_by_source: dict[str, Counter[str]] = {}
    by_path: Counter[tuple[str, str]] = Counter()
    by_hour: Counter[datetime] = Counter()
    for r in rows:
        n = int(r.event_count)
        minute = _aware(r.bucket_minute)
        by_kind[r.kind] += n
        by_source[r.source_ip] += n
        kinds_by_source.setdefault(r.source_ip, Counter())[r.kind] += n
        by_path[(r.kind, r.path_sample)] += n
        by_hour[minute.replace(minute=0, second=0, microsecond=0)] += n

    timeline = []
    cursor = start.replace(minute=0, second=0, microsecond=0)
    while cursor <= end:
        timeline.append({"hour": _iso(cursor), "count": by_hour.get(cursor, 0)})
        cursor += timedelta(hours=1)

    alerts = derive_alerts(rows, await _sightings_for_active_keys(session, start), await _case_creations(session, end), end, start)
    acknowledged_count = await _mark_acknowledged(session, alerts)

    return {
        "alerts": alerts,
        "acknowledged_count": acknowledged_count,
        "alerts_note": ALERTS_NOTE,
        "window_hours": hours,
        "window_start": _iso(start),
        "window_end": _iso(end),
        "total_events": sum(by_kind.values()),
        "totals_by_kind": [{"kind": k, "count": c} for k, c in by_kind.most_common()],
        "timeline": timeline,
        "top_sources": [
            {"source_ip": ip, "count": c, "kinds": [{"kind": k, "count": kc} for k, kc in kinds_by_source[ip].most_common(3)]}
            for ip, c in by_source.most_common(TOP_LIMIT)
        ],
        "top_paths": [{"kind": k, "path": p, "count": c} for (k, p), c in by_path.most_common(TOP_LIMIT)],
        "recent": [
            {
                "time": _iso(r.bucket_minute),
                "kind": r.kind,
                "status_code": r.status_code,
                "method": r.method,
                "path": r.path_sample,
                "source_ip": r.source_ip,
                "user_agent": r.user_agent_sample,
                "count": int(r.event_count),
            }
            for r in rows[:RECENT_LIMIT]
        ],
        "rows_read": len(rows),
        "truncated": len(rows) >= MAX_ROWS_READ,
        "not_recorded_since_start": not_recorded_since_start,
        "notes": list(NOTES),
    }


#: Window searched when an admin acknowledges an alert: the longest window the Security page can show.
ACKNOWLEDGE_WINDOW_HOURS = 168


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


async def find_current_alert(session: Any, alert_id: str, now: datetime | None = None) -> dict[str, Any] | None:
    """The alert with this id in the current derivation over the last week, or None."""
    alerts = await current_alerts(session, hours=ACKNOWLEDGE_WINDOW_HOURS, now=now)
    return next((a for a in alerts if a["id"] == alert_id), None)


async def acknowledge_alert(session: Any, alert: dict[str, Any], reason: str, analyst_id: Any, username: str) -> dict[str, Any]:
    """Append one acknowledgement row (the database sets the time) and return it."""
    row = SecurityAlertAcknowledgementModel(
        alert_id=alert["id"],
        rule=alert["rule"],
        subject=alert["subject"],
        severity=alert["severity"],
        alert_last_seen=_parse_iso(alert["last_seen"]),
        alert_count=int(alert["count"]),
        reason=reason,
        acknowledged_by_analyst_id=analyst_id,
        acknowledged_by_username=username,
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return {
        "id": str(row.id),
        "alert_id": row.alert_id,
        "rule": row.rule,
        "subject": row.subject,
        "severity": row.severity,
        "alert_last_seen": _iso(row.alert_last_seen),
        "alert_count": row.alert_count,
        "reason": row.reason,
        "by": row.acknowledged_by_username,
        "at": _iso(row.acknowledged_at),
    }


async def _mark_acknowledged(session: Any, alerts: list[dict[str, Any]]) -> int:
    """Set ``acknowledged`` on each alert: the latest acknowledgement, if it covers the alert's current last_seen; else None.

    Newer activity (a later last_seen than the acknowledged one) raises the alert again. Returns how many are acknowledged.
    """
    latest: dict[str, Any] = {}
    ids = {a["id"] for a in alerts}
    if ids:
        rows = (
            await session.execute(
                select(SecurityAlertAcknowledgementModel)
                .where(SecurityAlertAcknowledgementModel.alert_id.in_(ids))
                .order_by(SecurityAlertAcknowledgementModel.acknowledged_at.asc(), SecurityAlertAcknowledgementModel.alert_last_seen.asc())
            )
        ).scalars().all()
        for r in rows:
            latest[r.alert_id] = r
    count = 0
    for a in alerts:
        ack = latest.get(a["id"])
        if ack is not None and _aware(ack.alert_last_seen) >= _parse_iso(a["last_seen"]):
            a["acknowledged"] = {"by": ack.acknowledged_by_username, "at": _iso(ack.acknowledged_at), "reason": ack.reason}
            count += 1
        else:
            a["acknowledged"] = None
    return count


async def _sightings_for_active_keys(session: Any, window_start: datetime) -> list[Any]:
    """Every address seen for any key that was used in the window, so a key's earlier addresses are known."""
    active = (
        (await session.execute(select(ApiKeySightingModel.token_prefix).where(ApiKeySightingModel.last_seen >= window_start)))
        .scalars()
        .all()
    )
    if not active:
        return []
    return list((await session.execute(select(ApiKeySightingModel).where(ApiKeySightingModel.token_prefix.in_(set(active))))).scalars().all())


async def _case_creations(session: Any, now: datetime) -> list[tuple[str, datetime]]:
    rows = (
        await session.execute(
            select(CaseAuditEventModel.actor_username, CaseAuditEventModel.created_at).where(
                CaseAuditEventModel.action == "case_created", CaseAuditEventModel.created_at >= now - timedelta(hours=1)
            )
        )
    ).all()
    return [(r[0], r[1]) for r in rows]
