"""
AISOP triage priority for single queue alerts (ADR-024, extends ADR-022, panel claim C2).

The alert queue shows alerts before any investigation has run, so the incident priority of ADR-022 (``priority.py``) is not available
for them. This module gives each queue alert a TRIAGE priority from what one alert record alone can show, on the same scale, with the
same weights and the same bands as ADR-022. Pure function: no LLM, no randomness, no I/O except an optional OFFLINE indicator lookup.

Computed at read time, never stored, never evidence. It does not change the alert's severity, status or ATT&CK labels and never hides,
closes or re-orders an alert. Factors that need an investigation (sufficiency verdict, independent sources, contradictions) are listed
as unknown with 0 points, so the maximum before investigation is 70 and P1 is reserved for investigated incidents.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Optional

from app.modules.correlation.mitre import map_techniques
from app.modules.correlation.mitre_endpoint import map_endpoint_techniques
from app.modules.correlation.normalize import normalize_records
from app.modules.correlation.priority import BANDS, SEVERITY_POINTS, TACTIC_POINTS, TI_POINTS, _band, _tactic
from app.modules.evidence_domains.domain_attack import map_domain_techniques
from app.modules.evidence_domains.ti import IndicatorProvider, _eligible

TRIAGE_VERSION = "triage-v1"
LABEL = "Triage priority (before investigation)"
MAX_TRIAGE_SCORE = max(SEVERITY_POINTS.values()) + max(TACTIC_POINTS.values()) + TI_POINTS

#: Fixed factor order, used to break ties so the "why" list is the same on every run (names shared with ADR-022).
FACTOR_ORDER = ("upstream_severity", "attack_tactic", "threat_intel", "sufficiency_verdict", "independent_sources",
                "contradictions", "asset_criticality")

STATEMENT = (
    "Triage priority orders the alert queue before any investigation. It is computed from this one alert record only, is not a "
    "verdict and not proof of an attack, and is not the incident priority. It does not change the alert's severity, status or "
    "ATT&CK labels and never hides or closes an alert. Weights are expert-set, not calibrated."
)
NOT_USED = ("analyst_statements", "ai_output", "source_asserted_attack_labels")
_UNKNOWN = "unknown_before_investigation"


@dataclass(frozen=True)
class TriageInputs:
    """Everything triage priority may read from one alert. No field for analyst statements, AI output or source-asserted labels."""

    upstream_severity: str
    tactics: tuple[str, ...] = ()
    rule_ids: tuple[str, ...] = ()
    ti_entities: int = 0
    asserted_labels_ignored: int = 0


def compute_triage_priority(inp: TriageInputs) -> dict[str, Any]:
    """Score 0-70 on the ADR-022 scale, band P2..P4 (P1 needs an investigation), ordered factors with contributions and sources."""
    factors: list[dict[str, Any]] = []

    sev = (inp.upstream_severity or "").strip().lower()
    known = sev in SEVERITY_POINTS
    factors.append({"factor": "upstream_severity", "contribution": SEVERITY_POINTS[sev] if known else 0, "source": "upstream",
                    "detail": f"Severity reported by the source: {sev}" if known else "No recognised severity was reported by the source"})

    tactics = sorted({_tactic(t) for t in inp.tactics if _tactic(t) in TACTIC_POINTS}, key=lambda t: (-TACTIC_POINTS[t], t))
    ignored = (f" {inp.asserted_labels_ignored} ATT&CK label(s) asserted by the source are not scored."
               if inp.asserted_labels_ignored else "")
    factors.append({"factor": "attack_tactic", "contribution": TACTIC_POINTS[tactics[0]] if tactics else 0, "source": "attack_rules",
                    "detail": (f"Highest-weighted tactic from evidence-backed rules on this alert alone: {tactics[0]} "
                               f"(rules: {', '.join(sorted(set(inp.rule_ids)))}).{ignored}" if tactics
                               else f"No evidence-backed ATT&CK rule fired on this alert alone.{ignored}")})

    factors.append({"factor": "threat_intel", "contribution": TI_POINTS if inp.ti_entities > 0 else 0, "source": "threat_intel_context",
                    "detail": (f"Offline threat-intelligence context on {inp.ti_entities} entity(ies) of this alert. Context only: "
                               "never changes the band on its own" if inp.ti_entities > 0 else "No offline threat-intelligence match")})

    factors.append({"factor": "sufficiency_verdict", "contribution": 0, "source": _UNKNOWN,
                    "detail": "Unknown before investigation: the evidence sufficiency verdict needs an investigation"})
    factors.append({"factor": "independent_sources", "contribution": 0, "source": _UNKNOWN,
                    "detail": "Unknown before investigation: a single alert is one source; corroboration needs an investigation"})
    factors.append({"factor": "contradictions", "contribution": 0, "source": _UNKNOWN,
                    "detail": "Unknown before investigation: contradictions are assessed by the investigation"})
    factors.append({"factor": "asset_criticality", "contribution": 0, "source": "not_available",
                    "detail": "AISOP has no asset criticality inventory, so asset value is not scored"})

    score = max(0, min(MAX_TRIAGE_SCORE, sum(f["contribution"] for f in factors)))
    ti = next(f["contribution"] for f in factors if f["factor"] == "threat_intel")
    band = _band(score)
    # Stricter than ADR-022 because one alert has no corroboration: TI points order alerts within a band but never move the band.
    ti_capped = ti > 0 and band != _band(score - ti)
    if ti_capped:
        band = _band(score - ti)
    factors.sort(key=lambda f: (-f["contribution"], FACTOR_ORDER.index(f["factor"])))
    return {
        "priority_version": TRIAGE_VERSION,
        "label": LABEL,
        "scope": "single_alert_before_investigation",
        "score": score,
        "max_score": MAX_TRIAGE_SCORE,
        "band": band,
        "ti_band_cap_applied": ti_capped,
        "factors": factors,
        "not_used": list(NOT_USED),
        "statement": STATEMENT,
    }


def triage_inputs(
    raw_payload: Any,
    raw_sha256: Optional[str],
    event_key: uuid.UUID,
    upstream_severity: str,
    indicators: Optional[IndicatorProvider] = None,
) -> TriageInputs:
    """Evaluate the evidence-backed rule tables of the multi-source path (attack-map, endpoint, domain) on this ONE preserved raw record.

    Rules needing several records (for example a failed-logon burst) cannot fire on one alert; that is the point of a single-record view.
    Only an offline (``is_local_only``) indicator provider is consulted; anything else is ignored.
    """
    norm = normalize_records([raw_payload if isinstance(raw_payload, dict) else None], digests=[raw_sha256], event_keys=[event_key])
    mappings = map_techniques(norm.events) + map_endpoint_techniques(norm.events) + map_domain_techniques(norm.observations)
    tactics = tuple(t for m in mappings for t in m.tactics)
    asserted = {t for e in norm.events for t in e.vendor_techniques}
    ti = 0
    if indicators is not None and getattr(indicators, "is_local_only", False) is True:
        entities = {ent for e in norm.events for ent in e.entities}
        entities |= {ent for o in norm.observations if o.counts_for_corroboration for ent in o.entities}
        for ent in sorted(entities):
            if not _eligible(*ent):
                continue
            try:
                if indicators.lookup(*ent):
                    ti += 1
            except Exception:  # noqa: BLE001 - TI is optional context; a lookup failure scores nothing
                continue
    return TriageInputs(upstream_severity=upstream_severity, tactics=tactics, rule_ids=tuple(m.rule_id for m in mappings),
                        ti_entities=ti, asserted_labels_ignored=len(asserted))


def triage_priority(raw_payload: Any, raw_sha256: Optional[str], event_key: uuid.UUID, upstream_severity: str,
                    indicators: Optional[IndicatorProvider] = None) -> dict[str, Any]:
    return compute_triage_priority(triage_inputs(raw_payload, raw_sha256, event_key, upstream_severity, indicators))


__all__ = ["BANDS", "LABEL", "MAX_TRIAGE_SCORE", "TRIAGE_VERSION", "TriageInputs", "compute_triage_priority", "triage_inputs",
           "triage_priority"]
