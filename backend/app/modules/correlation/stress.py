"""
Conclusion stress test: remove evidence sources (one, then two) and re-run the deterministic investigation.

It answers "what does this conclusion depend on?". It adds no rule and no second sufficiency check: every run is the same
``analyze`` call as a normal investigation, so the same rules and the same single gate decide each result. No model is used,
nothing is stored, and the input records are not changed.

Systems whose records declare a shared underlying collection (``upstream_id``, ADR-013/D5) are removed together as one
source: a forwarded copy is not a second witness.
"""

from __future__ import annotations

import uuid
from itertools import combinations
from typing import Any, Optional

from app.modules.correlation.workflow import WorkflowResult, analyze

LIMITATION = (
    "Each run removes one or two sources and applies the same rules again. It does not remove three or more together. "
    "A finding that survives does not rest on any one source; that does not prove it is correct. Copies are recognised "
    "only when records declare a shared upstream collection."
)
MAX_SOURCES_FOR_PAIRS = 6  # 15 pairs; beyond this the number of runs grows too fast to wait for
_ORDER = ("insufficient", "limited", "sufficient")


def _state(result: WorkflowResult) -> dict[str, Any]:
    """The worst verdict across incidents (as the case list shows it), its reasons, and the techniques the rules matched."""
    assessments = [a.assessment for a in result.incidents]
    if not assessments and result.batch_assessment is not None:
        assessments = [result.batch_assessment]
    verdict = min((a.verdict.value for a in assessments), key=_ORDER.index) if assessments else None
    return {
        "incidents": len(result.incidents),
        "verdict": verdict,
        "reasons": sorted({code for a in assessments for code in a.reason_codes}),
        "techniques": {m.technique_id: m.technique_name for a in result.incidents for m in a.mitre},
    }


def _origins(result: WorkflowResult) -> dict[str, set[Any]]:
    """Source name to event keys. Systems linked by a shared upstream collection id form one source."""
    parent: dict[str, str] = {}

    def root(name: str) -> str:
        while parent.setdefault(name, name) != name:
            name = parent[name]
        return name

    seen: dict[str, str] = {}
    for event in result.normalization.events:
        root(event.source_type)
        if event.upstream_id:
            first = seen.setdefault(event.upstream_id, event.source_type)
            parent[root(event.source_type)] = root(first)
    members: dict[str, set[str]] = {}
    for name in parent:
        members.setdefault(root(name), set()).add(name)
    label = {name: " + ".join(sorted(group)) for group in members.values() for name in group}
    origins: dict[str, set[Any]] = {}
    for event in result.normalization.events:
        origins.setdefault(label[event.source_type], set()).add(event.event_key)
    return origins


def _change(before: Optional[str], after: Optional[str]) -> str:
    rank = {None: -1, **{v: i for i, v in enumerate(_ORDER)}}
    return "same" if rank[after] == rank[before] else "higher" if rank[after] > rank[before] else "lower"


def stress_test(
    records: list[Any], digests: list[Optional[str]], event_keys: list[uuid.UUID], submitters: Optional[list[Optional[str]]] = None
) -> dict[str, Any]:
    full = analyze(records, digests=digests, event_keys=event_keys, submitters=submitters)
    baseline = _state(full)
    by_source = _origins(full)

    def run_without(removed: set[Any]) -> tuple[dict[str, Any], int]:
        kept = [i for i, key in enumerate(event_keys) if key not in removed]
        state = _state(analyze(
            [records[i] for i in kept], digests=[digests[i] for i in kept], event_keys=[event_keys[i] for i in kept],
            submitters=None if submitters is None else [submitters[i] for i in kept],
        ))
        return state, len(records) - len(kept)

    without: list[dict[str, Any]] = []
    for source, removed in sorted(by_source.items()):
        state, count = run_without(removed)
        without.append({
            "source": source,
            "records_removed": count,
            "incidents": state["incidents"],
            "verdict": state["verdict"],
            # A "higher" verdict means something that limited the conclusion was taken away, not that support grew.
            "change": _change(baseline["verdict"], state["verdict"]),
            "reasons_removed": sorted(set(baseline["reasons"]) - set(state["reasons"])),
            "lost": sorted(set(baseline["techniques"]) - set(state["techniques"])),
            "gained": sorted(set(state["techniques"]) - set(baseline["techniques"])),
        })

    depends = {tid: [w["source"] for w in without if tid in w["lost"]] for tid in baseline["techniques"]}

    # Two sources together, reported only where neither one alone already removes the finding.
    lost_with_pairs: dict[str, list[list[str]]] = {tid: [] for tid in baseline["techniques"]}
    reason = None
    if len(by_source) < 3:
        reason = "With fewer than three sources, removing two leaves nothing to compare."
    elif len(by_source) > MAX_SOURCES_FOR_PAIRS:
        reason = f"Pairs are tested for at most {MAX_SOURCES_FOR_PAIRS} sources."
    else:
        for first, second in combinations(sorted(by_source), 2):
            state, _ = run_without(by_source[first] | by_source[second])
            for tid in set(baseline["techniques"]) - set(state["techniques"]):
                if first not in depends[tid] and second not in depends[tid]:
                    lost_with_pairs[tid].append([first, second])

    # What stands behind each finding in the full run: distinct collections, counted once however often they were copied.
    events = {event.event_key: event for event in full.normalization.events}
    source_of = {key: name for name, keys in by_source.items() for key in keys}
    behind: dict[str, set[Any]] = {}
    for analysis in full.incidents:
        for match in analysis.mitre:
            behind.setdefault(match.technique_id, set()).update(key for key in match.evidence_keys if key in events)

    return {
        "baseline": {**baseline, "techniques": sorted(baseline["techniques"])},
        "findings": [
            {
                "technique_id": tid, "technique_name": name, "depends_on": depends[tid], "lost_with_pairs": lost_with_pairs[tid],
                "support": {
                    "records": len({events[key].upstream_id or events[key].raw_sha256 for key in behind.get(tid, ())}),
                    "sources": sorted({source_of[key] for key in behind.get(tid, ())}),
                },
            }
            for tid, name in sorted(baseline["techniques"].items())
        ],
        "without": without,
        "pairs": {"tested": reason is None, "reason": reason},
        # Analyst statements, undated and rejected records have no source to remove: they stay in every run.
        "records_not_tested": len(records) - sum(len(keys) for keys in by_source.values()),
        "limitation": LIMITATION,
    }
