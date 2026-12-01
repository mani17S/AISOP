"""
Verdict history: how a case's evidence verdict moved between stored multi-source investigation runs, and why.

Pure reading of what each run already stored (the single sufficiency gate's assessments, the source counts, the rule
findings). Nothing is recomputed and nothing is guessed: a run that cannot be read is shown with an unknown verdict and
is not compared. The explanation of a change is a plain diff between two stored runs, never an inference.
"""

from __future__ import annotations

from typing import Any, Optional

_ORDER = ("insufficient", "limited", "sufficient")


def _incidents(details: dict[str, Any]) -> list[dict[str, Any]]:
    inc = details.get("incidents")
    return [i for i in inc if isinstance(i, dict)] if isinstance(inc, list) else []


def run_digest(details: Any) -> Optional[dict[str, Any]]:
    """The parts of one stored run that explain its verdict, or None when the run cannot be read."""
    if not isinstance(details, dict) or not isinstance(details.get("incidents", []), list):
        return None
    incidents = _incidents(details)
    views = [i.get("sufficiency") for i in incidents] if incidents else [details.get("batch_sufficiency")]
    verdicts = [v.get("verdict") for v in views if isinstance(v, dict)]
    if not verdicts or len(verdicts) != len(views) or any(v not in _ORDER for v in verdicts):
        return None
    counts = details.get("counts") if isinstance(details.get("counts"), dict) else {}
    sources = {
        str(s.get("source_type")): int(s.get("events", 0))
        for s in details.get("sources", []) if isinstance(s, dict) and s.get("source_type")
    }
    return {
        "verdict": min(verdicts, key=_ORDER.index),
        "records": int(counts.get("records_normalized", 0) or 0),
        "duplicates_collapsed": int(counts.get("duplicates_collapsed", 0) or 0),
        "contradictions": int(counts.get("contradictions", 0) or 0),
        "sources": sources,
        "reasons": sorted({c for v in views if isinstance(v, dict) for c in v.get("reason_codes", []) if isinstance(c, str)}),
        "techniques": sorted({m.get("technique_id") for i in incidents for m in i.get("mitre", [])
                              if isinstance(m, dict) and m.get("technique_id")}),
        "used_ai": bool(details.get("use_llm")),
    }


def _diff(prev: dict[str, Any], cur: dict[str, Any]) -> dict[str, Any]:
    a, b = _ORDER.index(prev["verdict"]), _ORDER.index(cur["verdict"])
    return {
        "verdict": "same" if a == b else ("higher" if b > a else "lower"),
        "records_added": max(0, cur["records"] - prev["records"]),
        "records_removed": max(0, prev["records"] - cur["records"]),
        "sources_added": sorted(set(cur["sources"]) - set(prev["sources"])),
        "sources_removed": sorted(set(prev["sources"]) - set(cur["sources"])),
        "reasons_added": sorted(set(cur["reasons"]) - set(prev["reasons"])),
        "reasons_resolved": sorted(set(prev["reasons"]) - set(cur["reasons"])),
        "techniques_added": sorted(set(cur["techniques"]) - set(prev["techniques"])),
        "techniques_removed": sorted(set(prev["techniques"]) - set(cur["techniques"])),
    }


def describe_history(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``runs`` in any order (each with investigation_id, created_at, actor, details). Returns newest first, each compared
    with the readable run before it."""
    ordered = sorted(runs, key=lambda r: r["created_at"])
    out: list[dict[str, Any]] = []
    previous: Optional[dict[str, Any]] = None
    for run in ordered:
        digest = run_digest(run.get("details"))
        out.append({
            "investigation_id": str(run["investigation_id"]),
            "created_at": run["created_at"].isoformat() if hasattr(run["created_at"], "isoformat") else run["created_at"],
            "actor": run.get("actor"),
            "verdict": digest["verdict"] if digest else None,
            "digest": digest,
            "change": _diff(previous, digest) if digest and previous else None,
        })
        if digest:
            previous = digest
    return list(reversed(out))
