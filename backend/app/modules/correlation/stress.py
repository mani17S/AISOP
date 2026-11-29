"""
Conclusion stress test: remove one evidence source at a time and re-run the deterministic investigation.

It answers "what does this conclusion depend on?". It adds no rule and no second sufficiency check: every run is the same
``analyze`` call as a normal investigation, so the same rules and the same single gate decide each result. No model is used,
nothing is stored, and the input records are not changed.
"""

from __future__ import annotations

import uuid
from typing import Any, Optional

from app.modules.correlation.workflow import WorkflowResult, analyze

LIMITATION = (
    "Each run removes one source and applies the same rules again. It does not remove several sources together, "
    "and a finding that survives is not thereby proven correct."
)
_ORDER = ("insufficient", "limited", "sufficient")


def _state(result: WorkflowResult) -> dict[str, Any]:
    """The worst verdict across incidents (as the case list shows it) and the techniques the rules matched."""
    verdicts = [a.assessment.verdict.value for a in result.incidents]
    if not verdicts and result.batch_assessment is not None:
        verdicts = [result.batch_assessment.verdict.value]
    return {
        "incidents": len(result.incidents),
        "verdict": min(verdicts, key=_ORDER.index) if verdicts else None,
        "techniques": {m.technique_id: m.technique_name for a in result.incidents for m in a.mitre},
    }


def stress_test(records: list[Any], digests: list[Optional[str]], event_keys: list[uuid.UUID]) -> dict[str, Any]:
    full = analyze(records, digests=digests, event_keys=event_keys)
    baseline = _state(full)
    by_source: dict[str, set[Any]] = {}
    for event in full.normalization.events:
        by_source.setdefault(event.source_type, set()).add(event.event_key)

    without: list[dict[str, Any]] = []
    for source, removed in sorted(by_source.items()):
        kept = [i for i, key in enumerate(event_keys) if key not in removed]
        state = _state(analyze(
            [records[i] for i in kept], digests=[digests[i] for i in kept], event_keys=[event_keys[i] for i in kept]
        ))
        without.append({
            "source": source,
            "records_removed": len(records) - len(kept),
            "incidents": state["incidents"],
            "verdict": state["verdict"],
            "lost": sorted(set(baseline["techniques"]) - set(state["techniques"])),
            "gained": sorted(set(state["techniques"]) - set(baseline["techniques"])),
        })

    return {
        "baseline": {**baseline, "techniques": sorted(baseline["techniques"])},
        "findings": [
            {"technique_id": tid, "technique_name": name, "depends_on": [w["source"] for w in without if tid in w["lost"]]}
            for tid, name in sorted(baseline["techniques"].items())
        ],
        "without": without,
        "limitation": LIMITATION,
    }
