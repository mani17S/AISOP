"""
AISOP deterministic incident priority (ADR-022, panel claim C2).

A triage ORDER signal computed alongside, never replacing, the severity the sources reported. Pure function: no LLM, no
randomness, no I/O. Every point of the score is an ordered, named factor with its source, so an analyst can see why.

What priority is NOT: not a verdict, not proof of an attack, and it changes nothing else. The sufficiency verdict, the ATT&CK
mapping, the contradiction findings and every gate are inputs here and are never written back. Analyst statements and AI output
are not inputs at all. Threat intelligence is labelled context: it can add a few points but can never lift the band to P1.
Weights are expert-set, not calibrated on labelled data.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from app.schemas.sufficiency import SufficiencyVerdict

PRIORITY_VERSION = "prio-v1"

#: Upstream severity as reported by the sources (the highest one in the incident). AISOP's own escalation is NOT counted here.
SEVERITY_POINTS = {"critical": 40, "high": 30, "medium": 18, "low": 8, "informational": 0}
#: Verdict of the single sufficiency gate (read, never changed).
VERDICT_POINTS = {SufficiencyVerdict.SUFFICIENT.value: 20, SufficiencyVerdict.LIMITED.value: 10, SufficiencyVerdict.INSUFFICIENT.value: 0}
#: Highest-weighted tactic among the evidence-backed ATT&CK mappings (rule-derived only; source-asserted-only ids are excluded).
TACTIC_POINTS = {
    "impact": 25, "exfiltration": 25, "credential-access": 20, "lateral-movement": 18, "command-and-control": 16,
    "privilege-escalation": 15, "persistence": 12, "defense-evasion": 12, "execution": 10, "collection": 10,
    "initial-access": 8, "discovery": 5, "reconnaissance": 3, "resource-development": 3,
}
#: Distinct source types among the de-duplicated core evidence units (duplicates and near-duplicates are one unit; weak context excluded).
SOURCE_POINTS = {1: 0, 2: 6}
SOURCE_POINTS_3_PLUS = 10
#: Threat-intelligence context on an entity seen in observed evidence. Context only, labelled as TI.
TI_POINTS = 5

#: Bands on the 0-100 score, highest first.
BANDS = (("P1", 75), ("P2", 50), ("P3", 25), ("P4", 0))

#: Fixed factor order, used to break ties so the "why" list is the same on every run.
FACTOR_ORDER = ("upstream_severity", "sufficiency_verdict", "attack_tactic", "independent_sources", "threat_intel",
                "asset_criticality", "contradictions")

NOT_STATEMENT = (
    "Priority orders the triage queue. It is not a verdict and not proof of an attack. It does not change the evidence "
    "sufficiency verdict, the ATT&CK mapping, the contradiction findings or any gate. Weights are expert-set, not calibrated."
)
NOT_USED = ("analyst_statements", "ai_output")


@dataclass(frozen=True)
class PriorityInputs:
    """Everything priority may read. Analyst statements and AI output have no field here on purpose."""

    upstream_severities: tuple[str, ...]
    verdict: str
    tactics: tuple[str, ...]
    independent_source_types: tuple[str, ...]
    ti_entities: int = 0
    contradictions_total: int = 0
    contradiction_flagged_by_gate: bool = False


def _tactic(t: str) -> str:
    return t.strip().lower().replace("_", "-").replace(" ", "-")


def _band(score: int) -> str:
    return next(b for b, floor in BANDS if score >= floor)


def compute_priority(inp: PriorityInputs) -> dict[str, Any]:
    """Score 0-100, band P1..P4, and the ordered factors (largest contribution first, then the fixed factor order)."""
    factors: list[dict[str, Any]] = []

    known = [s.lower() for s in inp.upstream_severities if s and s.lower() in SEVERITY_POINTS]
    top = max(known, key=lambda s: SEVERITY_POINTS[s]) if known else None
    factors.append({"factor": "upstream_severity", "contribution": SEVERITY_POINTS[top] if top else 0, "source": "upstream",
                    "detail": f"Highest severity reported by the sources: {top}" if top else "No recognised severity was reported by the sources"})

    verdict = str(inp.verdict)
    factors.append({"factor": "sufficiency_verdict", "contribution": VERDICT_POINTS.get(verdict, 0), "source": "sufficiency_gate",
                    "detail": f"Evidence sufficiency verdict: {verdict} (read only, not changed)"})

    tactics = sorted({_tactic(t) for t in inp.tactics if _tactic(t) in TACTIC_POINTS}, key=lambda t: (-TACTIC_POINTS[t], t))
    factors.append({"factor": "attack_tactic", "contribution": TACTIC_POINTS[tactics[0]] if tactics else 0, "source": "attack_rules",
                    "detail": f"Highest-weighted tactic from evidence-backed rules: {tactics[0]}" if tactics else "No evidence-backed ATT&CK tactic"})

    n = len(set(inp.independent_source_types))
    factors.append({"factor": "independent_sources", "contribution": SOURCE_POINTS.get(n, SOURCE_POINTS_3_PLUS if n >= 3 else 0),
                    "source": "correlation",
                    "detail": f"{n} distinct source type(s) among de-duplicated core evidence units"})

    factors.append({"factor": "threat_intel", "contribution": TI_POINTS if inp.ti_entities > 0 else 0, "source": "threat_intel_context",
                    "detail": (f"Threat-intelligence context on {inp.ti_entities} observed entity(ies). Context only: never lifts the band to P1"
                               if inp.ti_entities > 0 else "No threat-intelligence match")})

    factors.append({"factor": "asset_criticality", "contribution": 0, "source": "not_available",
                    "detail": "AISOP has no asset criticality inventory, so asset value is not scored"})

    factors.append({"factor": "contradictions", "contribution": 0, "source": "sufficiency_gate",
                    "detail": (f"{inp.contradictions_total} contradiction(s) in this incident"
                               f"{', flagged by the sufficiency gate' if inp.contradiction_flagged_by_gate else ''}. Disclosed, not scored: "
                               "review them before acting on the priority" if inp.contradictions_total or inp.contradiction_flagged_by_gate
                               else "No contradiction found")})

    score = max(0, min(100, sum(f["contribution"] for f in factors)))
    ti = next(f["contribution"] for f in factors if f["factor"] == "threat_intel")
    band = _band(score)
    ti_capped = band == "P1" and _band(score - ti) != "P1"
    if ti_capped:
        band = "P2"
    factors.sort(key=lambda f: (-f["contribution"], FACTOR_ORDER.index(f["factor"])))
    return {
        "priority_version": PRIORITY_VERSION,
        "score": score,
        "band": band,
        "ti_band_cap_applied": ti_capped,
        "factors": factors,
        "contradictions_disclosed": inp.contradictions_total,
        "not_used": list(NOT_USED),
        "statement": NOT_STATEMENT,
    }


def priority_inputs(analysis: Any, correlation: Any, events_by_key: Optional[dict[Any, Any]] = None) -> PriorityInputs:
    """Read the inputs from an ``IncidentAnalysis`` and its ``CorrelationResult``. Never reads analyst notes or LLM output."""
    by_key = events_by_key if events_by_key is not None else {e.event_key: e for e in correlation.events}
    inc = analysis.incident
    severities = tuple(by_key[k].severity for k in inc.event_keys if k in by_key)
    core_types = tuple(sorted({by_key[correlation.clusters[i].representative].source_type for i in inc.core_clusters
                               if correlation.clusters[i].representative in by_key}))
    tactics = tuple(t for m in analysis.mitre for t in m.tactics)
    # Contradictions as the correlator recorded them (pairs inside this incident) and as the gate assessed them; the larger count is shown.
    keys = set(inc.event_keys)
    pairs = sum(1 for c in correlation.contradictions if set(c.event_keys) <= keys)
    flagged = any(code.split(":")[0] == "CONTRADICTORY_EVIDENCE" for code in analysis.assessment.reason_codes)
    return PriorityInputs(
        upstream_severities=severities, verdict=analysis.assessment.verdict.value, tactics=tactics,
        independent_source_types=core_types, ti_entities=len(analysis.enrichments),
        contradictions_total=max(pairs, len(analysis.assessment.contradictions)), contradiction_flagged_by_gate=flagged,
    )


def incident_priority(analysis: Any, correlation: Any, events_by_key: Optional[dict[Any, Any]] = None) -> dict[str, Any]:
    return compute_priority(priority_inputs(analysis, correlation, events_by_key))


__all__ = ["PRIORITY_VERSION", "PriorityInputs", "compute_priority", "incident_priority", "priority_inputs"]
