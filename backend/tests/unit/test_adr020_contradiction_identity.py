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


_SYSMON10 = {"SourceName": "Microsoft-Windows-Sysmon", "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "ws1",
             "EventID": "10", "UtcTime": "2026-01-02 03:04:05.123", "SourceProcessGUID": "{00000000-0000-0000-0000-000000000001}",
             "SourceImage": "C:\\Windows\\System32\\svchost.exe", "GrantedAccess": "0x1000"}


def test_record_identity_on_the_real_path_is_typed_field_based_deterministic_and_none_without_fields():
    from app.modules.correlation.normalize import normalize_records
    from app.modules.correlation.workflow import _record_identity

    a, b, a2 = normalize_records([dict(_SYSMON10, TargetImage="C:\\a.exe"), dict(_SYSMON10, TargetImage="C:\\b.exe"),
                                  dict(_SYSMON10, TargetImage="C:\\a.exe")]).events
    ia, ib, ia2 = _record_identity(a), _record_identity(b), _record_identity(a2)
    assert ia and len(ia) == 64 and ia != ib and ia == ia2  # distinct fields differ; identical fields agree; repeatable
    generic = normalize_records([{"source_type": "generic_siem", "timestamp": "2026-01-02T03:04:05Z", "rule_id": "R-1",
                                  "rule_name": "x", "title": "alert"}]).events[0]
    assert _record_identity(generic) is None  # no typed fields: the check behaves exactly as before ADR-020


def test_distinct_same_millisecond_sysmon_records_end_to_end_do_not_contradict_in_process():
    from app.modules.correlation.workflow import analyze

    res = analyze([dict(_SYSMON10, TargetImage="C:\\a.exe"), dict(_SYSMON10, TargetImage="C:\\b.exe")])
    assert res.incidents
    for inc in res.incidents:
        assert all(e.record_identity for e in inc.context.events)
        assert not _contradictory(inc.assessment)


def test_record_identity_is_not_serialised_so_a_reloaded_context_loses_it():
    # DOCUMENTED LIMIT (ADR-020, review 2026-12-05): record_identity is excluded from serialisation and from the context hash.
    # A context rebuilt from JSON has no identity and falls back to the suff-v5 behaviour (more contradictions, never fewer).
    from app.modules.correlation.workflow import analyze
    from app.schemas.investigation import InvestigationContext

    ctx = analyze([dict(_SYSMON10, TargetImage="C:\\a.exe"), dict(_SYSMON10, TargetImage="C:\\b.exe")]).incidents[0].context
    reloaded = InvestigationContext.model_validate_json(ctx.model_dump_json())
    assert all(e.record_identity is None for e in reloaded.events)


def test_conflicting_outcome_on_the_same_event_still_contradicts():
    events = [ev("e0"), ev("e0_contra", outcome="failure", digest="b" * 64)]
    ctx = make(events, [{"entity_type": "process", "entity_value": "p.exe", "event_keys": ["e0", "e0_contra"]}])
    ctx = _with_identity(ctx, {e.summary: None for e in ctx.events})
    assert _contradictory(evaluate_sufficiency(ctx))
