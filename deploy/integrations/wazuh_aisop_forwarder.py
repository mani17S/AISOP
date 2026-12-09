#!/usr/bin/env python3
"""
Wazuh -> AISOP alert forwarder (configuration example, standard library only).

Wazuh's integrator daemon runs a custom integration as ``<script> <alert_file> [<api_key>] [<hook_url>] ...``. This script:

1. reads the alert JSON file named by argv[1] (refused if larger than MAX_ALERT_BYTES; never truncated),
2. maps it to the record shape AISOP's ``generic_siem`` adapter accepts (the original Wazuh alert is kept unchanged under
   ``wazuh_alert``; a missing timestamp is NOT filled in, so AISOP rejects such an alert instead of storing an invented time),
3. POSTs it to ``/api/v1/alerts/ingest`` over HTTPS with a dedicated ``ingest``-role key.

The key is never taken from argv or ossec.conf: it comes from the environment variable AISOP_INGEST_KEY or from the file named
by AISOP_INGEST_KEY_FILE (default /var/ossec/etc/aisop_ingest.key). The URL comes from AISOP_INGEST_URL or from the first
``https://`` argument (the ossec.conf <hook_url>). No shell is used, nothing is retried here (Wazuh keeps its own alerts.json),
and the key is never printed. Exit code 0 means AISOP answered HTTP 200.

Not tested against a live Wazuh manager; the mapping is tested in backend/tests/unit/test_siem_integration_examples.py.
"""

from __future__ import annotations

import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any

MAX_ALERT_BYTES = 64 * 1024
TIMEOUT_SECONDS = 10
DEFAULT_KEY_FILE = "/var/ossec/etc/aisop_ingest.key"
DEFAULT_SOURCE_IDENTIFIER = "wazuh-manager"

#: Wazuh rule level (0-15) -> severity label. This example's choice; change it to your SOC's convention.
#: The original level always stays in the stored record (wazuh_alert.rule.level).
SEVERITY_BANDS = ((15, "critical"), (12, "high"), (7, "medium"), (0, "low"))


def _severity(level: Any) -> str | None:
    try:
        lvl = int(level)
    except (TypeError, ValueError):
        return None  # no usable level: severity stays unstated (AISOP records "unknown")
    for floor, label in SEVERITY_BANDS:
        if lvl >= floor:
            return label
    return None


def map_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """One Wazuh alert -> one generic_siem record. Only values present in the alert are used; nothing is invented."""
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    record = {
        "provider": "Wazuh",
        "rule_id": rule.get("id"),
        "rule_name": rule.get("description"),
        "severity": _severity(rule.get("level")),
        "timestamp": alert.get("timestamp"),
        "host": agent.get("name"),
        "user": data.get("dstuser") or data.get("srcuser"),
        "src_ip": data.get("srcip"),
        "dest_ip": data.get("dstip"),
        # Technique ids only: Wazuh's tactic list is not index-aligned with its technique list, so pairing them would invent links.
        "mitre_techniques": mitre.get("id"),
        "wazuh_alert": alert,
    }
    return {k: v for k, v in record.items() if v not in (None, "", [])}


def build_body(alert: dict[str, Any], source_identifier: str) -> dict[str, Any]:
    return {"source_type": "generic_siem", "source_identifier": source_identifier, "alerts": [map_alert(alert)]}


def read_alert(path: str) -> dict[str, Any]:
    if os.path.getsize(path) > MAX_ALERT_BYTES:
        raise ValueError("alert file larger than MAX_ALERT_BYTES; not forwarded")
    with open(path, "rb") as fh:
        raw = fh.read(MAX_ALERT_BYTES + 1)
    if len(raw) > MAX_ALERT_BYTES:
        raise ValueError("alert file larger than MAX_ALERT_BYTES; not forwarded")
    alert = json.loads(raw.decode("utf-8"))
    if not isinstance(alert, dict):
        raise ValueError("alert file is not a JSON object")
    return alert


def read_key() -> str:
    key = os.environ.get("AISOP_INGEST_KEY", "").strip()
    if not key:
        path = os.environ.get("AISOP_INGEST_KEY_FILE", DEFAULT_KEY_FILE)
        with open(path, encoding="utf-8") as fh:
            key = fh.read(512).strip()
    if not key:
        raise ValueError("no ingest key configured")
    return key


def resolve_url(argv: list[str]) -> str:
    url = os.environ.get("AISOP_INGEST_URL", "").strip() or next((a for a in argv[2:] if a.startswith("https://")), "")
    if not url.startswith("https://"):
        raise ValueError("an https:// AISOP ingest URL is required")
    return url


def post(url: str, body: dict[str, Any], key: str, timeout: float = TIMEOUT_SECONDS) -> int:
    """POST the body; returns the HTTP status (an HTTP error status is returned, not raised). Uses the system CA store."""
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=ssl.create_default_context()) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: wazuh_aisop_forwarder.py <alert_file> [api_key_ignored] [https://.../api/v1/alerts/ingest]", file=sys.stderr)
        return 2
    try:
        alert = read_alert(argv[1])
        url = resolve_url(argv)
        key = read_key()
        source_identifier = os.environ.get("AISOP_SOURCE_IDENTIFIER", DEFAULT_SOURCE_IDENTIFIER)
        status = post(url, build_body(alert, source_identifier), key)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f"aisop forwarder: not forwarded ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 1
    if status != 200:
        print(f"aisop forwarder: AISOP answered HTTP {status}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
