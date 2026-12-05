"""
AISOP Windows PowerShell event-log adapter (ADR-021, option 2: a narrow reader).

Reads three records only:
- "Microsoft-Windows-PowerShell/Operational" 4104 (script block text) and 4103 (pipeline execution: the command and its
  parameter bindings),
- "Windows PowerShell" 800 (pipeline execution details).
Lifecycle and other PowerShell events (400, 403, 600, 4105, 4106, ...) are deliberately not read and stay rejected as
NO_ADAPTER.

Evidence rules applied here:
- The script or pipeline text is attacker-controlled. It is kept only as a bounded observable (``powershell_script``,
  relevance "context"), never as a command line, never as a process, never parsed or executed. The full record stays in the
  raw evidence with its SHA-256.
- These records do not name a process image. No process is invented, so the ATT&CK rules that need a process name do not
  fire on them.
- No ATT&CK reference is attached: AISOP maps techniques from evidence-backed rules, not from a log channel.
- The time comes only from a zoned field (``System/TimeCreated/@SystemTime``, ``@timestamp``, ``timestamp``). A forwarder's
  ``EventTime`` is local time without a zone; using it as UTC would invent a time, so a record that has only that is rejected.
- The host is the record's ``Hostname`` (or ``System/Computer``), never a collector's ``host`` field.
"""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from app.modules.alerts.adapter_protocol import require_event_time
from app.modules.evidence.hasher import compute_sha256
from app.schemas.alert import AlertCategory, AlertEntity, AlertObservable, AlertSeverity, CanonicalAlert
from app.schemas.entities import HostEntity, UserEntity

CHANNELS = {"microsoft-windows-powershell/operational": {"4103", "4104"}, "windows powershell": {"800"}}
#: Upper bound on the script text kept in the observable. The raw record keeps the full text.
MAX_SCRIPT_CHARS = 2000
_TEXT_FIELD = {"4104": "ScriptBlockText", "4103": "Payload", "800": "Message"}
_TITLES = {
    "4104": "PowerShell 4104: script block recorded",
    "4103": "PowerShell 4103: pipeline execution",
    "800": "PowerShell 800: pipeline execution details",
}


def _system(data: dict[str, Any]) -> dict[str, Any]:
    event = data.get("Event")
    if isinstance(event, dict) and isinstance(event.get("System"), dict):
        return event["System"]
    return {}


def _event_data(data: dict[str, Any]) -> dict[str, Any]:
    event = data.get("Event")
    if isinstance(event, dict) and isinstance(event.get("EventData"), dict):
        return event["EventData"]
    if isinstance(data.get("EventData"), dict):  # same order as correlation/normalize.py _event_data
        return data["EventData"]
    return data


def _channel_and_id(data: dict[str, Any]) -> tuple[str, str]:
    system = _system(data)
    channel = str(system.get("Channel") or data.get("Channel") or "").strip().lower()
    raw_id = system.get("EventID")
    if isinstance(raw_id, dict):  # some XML-to-JSON exports nest the value
        raw_id = raw_id.get("#text") or raw_id.get("@value")
    event_id = str(raw_id if raw_id is not None else data.get("EventID", "")).strip()
    return channel, event_id


def bounded_script_text(value: Any) -> str:
    """The script text as an inert, bounded string: no markup is interpreted here, nothing is executed."""
    text = value if isinstance(value, str) else ""
    if len(text) <= MAX_SCRIPT_CHARS:
        return text
    return text[:MAX_SCRIPT_CHARS] + f" [truncated: {len(text) - MAX_SCRIPT_CHARS} more characters in the raw record]"


class PowerShellEventLogAdapter:
    """Adapter for the Windows PowerShell event-log channels (4103, 4104, 800 only)."""

    def adapter_name(self) -> str:
        return "powershell"

    def can_adapt(self, raw_data: dict[str, Any] | str) -> bool:
        if isinstance(raw_data, str):
            try:
                raw_data = json.loads(raw_data)
            except Exception:
                return False
        if not isinstance(raw_data, dict):
            return False
        channel, event_id = _channel_and_id(raw_data)
        return event_id in CHANNELS.get(channel, set())

    def adapt(self, raw_data: dict[str, Any] | str, raw_ref: str | None = None) -> CanonicalAlert:
        data: dict[str, Any] = json.loads(raw_data) if isinstance(raw_data, str) else dict(raw_data)
        if raw_ref is None:
            raw_ref = compute_sha256(data)
        system = _system(data)
        event_data = _event_data(data)
        _, event_id = _channel_and_id(data)

        time_created = system.get("TimeCreated", {}).get("@SystemTime") if isinstance(system.get("TimeCreated"), dict) else None
        ts = require_event_time(time_created or data.get("@timestamp") or data.get("timestamp"))

        computer = str(system.get("Computer") or data.get("Hostname") or "").strip()  # empty = no host recorded; none is invented
        account = str(event_data.get("AccountName") or data.get("AccountName") or "").strip()
        domain = str(event_data.get("Domain") or data.get("Domain") or "").strip()
        script = bounded_script_text(event_data.get(_TEXT_FIELD.get(event_id, "")) or data.get(_TEXT_FIELD.get(event_id, "")))

        entities: list[AlertEntity] = []
        if computer:
            entities.append(AlertEntity(entity_type="host", entity_value=computer, role="victim", attributes={"hostname": computer}))
        if account:
            entities.append(AlertEntity(entity_type="user", entity_value=f"{domain}\\{account}" if domain else account, role="observed",
                                        attributes={"username": account, "domain": domain}))
        observables = [AlertObservable(type="powershell_script", value=script, relevance="context")] if script else []

        title = _TITLES.get(event_id, f"PowerShell {event_id}")
        host_label = computer or "an unrecorded host"  # display text only, never an entity
        category: AlertCategory = "execution"
        severity: AlertSeverity = "informational"  # the channel records activity; it carries no severity judgement
        record_id = system.get("EventRecordID") or data.get("RecordNumber")
        return CanonicalAlert(
            id=uuid4(),
            source_type="powershell",
            source_alert_id=str(record_id) if record_id not in (None, "") else f"powershell-{event_id}-{uuid4().hex[:8]}",
            title=title,
            description=f"{title} on {host_label}",
            severity=severity,
            vendor_severity=event_id,
            category=category,
            provider="Microsoft-Windows-PowerShell",
            timestamp=ts,
            mitre_attack=[],
            entities=entities,
            observables=observables,
            host=HostEntity(hostname=computer, domain=domain or None) if computer else None,
            user=UserEntity(username=account, domain=domain or None) if account else None,
            raw_ref=raw_ref,
            raw_payload_summary=title,
            custom_fields={"event_id": event_id, "original_event": data},
        )
