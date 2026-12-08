"""
Detection rule review and export (ADR-012 DE-5; owner decisions 2026-12-02: audit-row persistence, the case lead approves).

A decision is appended to the case audit log and binds one exact rule text (its SHA-256), the investigation run and the
evidence fingerprint. Export returns only the exact approved bytes, and only while the evidence is unchanged; anything
else is refused. Nothing here is ever deployed anywhere: export is a file the analyst downloads.
"""

from __future__ import annotations

import hashlib
from typing import Any, Optional

DETECTION_REVIEW_ACTION = "case_detection_rule_review"
DETECTION_EXPORT_ACTION = "case_detection_rule_export"
MAX_NOTE_CHARS = 1000
DECISIONS = frozenset({"approved", "rejected"})


def clean_note(note: Optional[str]) -> Optional[str]:
    if not note:
        return None
    return "".join(ch for ch in note if ch.isprintable() or ch in " \n")[:MAX_NOTE_CHARS].strip() or None


def review_state(reviews: list[dict[str, Any]], rule_sha256: str, investigation_id: str, evidence_fingerprint: str) -> dict[str, Any]:
    """
    Latest decision for this exact rule text. ``reviews`` are stored review details with ``created_at``/``actor``, newest
    first. A decision made against another run or other evidence is shown as stale: it no longer covers the current rule.
    """
    mine = next((r for r in reviews if r.get("rule_sha256") == rule_sha256), None)
    if mine is None:
        return {"state": "not_reviewed", "decision": None, "reviewed_by": None, "reviewed_at": None, "note": None}
    current = mine.get("investigation_audit_id") == investigation_id and mine.get("evidence_fingerprint") == evidence_fingerprint
    # ADR-026: who started the run the rule came from, and whether the approval was a recorded break-glass self-approval.
    return {"state": mine["decision"] if current else "stale", "decision": mine["decision"], "reviewed_by": mine.get("actor"),
            "reviewed_at": mine.get("created_at"), "note": mine.get("note"), "run_by": mine.get("runner"),
            "break_glass": bool(mine.get("break_glass")), "break_glass_reason": mine.get("break_glass_reason")}


def approved_bytes(review: dict[str, Any]) -> Optional[str]:
    """The approved rule text, only if it still hashes to the approved SHA-256 (integrity check before any export)."""
    text = review.get("sigma_yaml")
    if review.get("decision") != "approved" or not isinstance(text, str):
        return None
    return text if hashlib.sha256(text.encode("utf-8")).hexdigest() == review.get("rule_sha256") else None
