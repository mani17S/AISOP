"""
ADR-020: the contradiction check must tell two distinct records that land in the same millisecond apart, using their typed
source fields. Before this, records sharing a sanitised attribute set and a timestamp, but carrying different raw bytes, were
reported as one event with conflicting content.
"""

from __future__ import annotations

import hashlib

from app.modules.ai.guardrails.sufficiency_gate import evaluate_sufficiency
from app.schemas.sufficiency import ReasonCode
from tests.unit.test_evidence_sufficiency_gate import ev, make


def _with_identity(ctx, identities: dict[str, str | None]):
    events = [e.model_copy(update={"record_identity": identities[e.summary]}) for e in ctx.events]
    return ctx.model_copy(update={"events": events})


def _contradictory(assessment) -> bool:
    return any(f.code == ReasonCode.CONTRADICTORY_EVIDENCE for f in assessment.findings)


def _two_same_ms_events(summary_a: str, summary_b: str):
    # Same host, event id, timestamp, action and (empty) attributes; different raw records.
    return [
        ev("e0", summary=summary_a, digest=hashlib.sha256(b"raw-a").hexdigest()),
        ev("e1", summary=summary_b, digest=hashlib.sha256(b"raw-b").hexdigest()),
    ]


def test_distinct_same_millisecond_records_with_different_fields_do_not_contradict():
    ctx = make(_two_same_ms_events("Process Access A", "Process Access B"),
               [{"entity_type": "process", "entity_value": "p.exe", "event_keys": ["e0", "e1"]}])
    ctx = _with_identity(ctx, {"Process Access A": "id-target-1", "Process Access B": "id-target-2"})
    assert not _contradictory(evaluate_sufficiency(ctx))


def test_same_record_reported_twice_with_conflicting_content_still_contradicts():
    ctx = make(_two_same_ms_events("Copy one", "Copy two"),
               [{"entity_type": "process", "entity_value": "p.exe", "event_keys": ["e0", "e1"]}])
    # Identical typed fields (one record, two raw copies that disagree): the check must keep flagging it.
    ctx = _with_identity(ctx, {"Copy one": "same-record", "Copy two": "same-record"})
    assert _contradictory(evaluate_sufficiency(ctx))


def test_conflicting_outcome_on_the_same_event_still_contradicts():
    events = [ev("e0"), ev("e0_contra", outcome="failure", digest="b" * 64)]
    ctx = make(events, [{"entity_type": "process", "entity_value": "p.exe", "event_keys": ["e0", "e0_contra"]}])
    ctx = _with_identity(ctx, {e.summary: None for e in ctx.events})
    assert _contradictory(evaluate_sufficiency(ctx))
