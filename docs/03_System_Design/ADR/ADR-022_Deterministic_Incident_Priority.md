# ADR-022: Deterministic incident priority

| Field | Value |
|---|---|
| **ID** | ADR-022 |
| **Status** | **APPROVED by the owner 2026-12-06 (C2)** |
| **Date** | 2026-12-06 |
| **Relates to** | ADR-008 (sufficiency gate), ADR-009 (correlation and deterministic ATT&CK mapping), ADR-010 (case-scoped multi-source payload), ADR-011 (TI as context), ADR-013 (contradictions), ADR-017 (independence) |
| **Changes** | One additive field, `priority`, on each incident of the multi-source payload. No schema migration, no change to any gate, verdict, mapping or fingerprint. |

## Context
Panel abstract claim C2 says AISOP "ingests prioritized alerts". Until now AISOP only carried the severity the sources reported (`Incident.severity`, the highest event severity, raised to `high` by the correlator's kill-chain escalation). It had no priority of its own that combines what the deterministic workflow already knows: the evidence verdict, the evidence-backed tactics and the number of independent sources.

## Decision
Compute a deterministic, explainable priority for each multi-source incident, alongside (never replacing) the upstream severity.

- Pure function `compute_priority` in `backend/app/modules/correlation/priority.py`; version `prio-v1`. No LLM, no randomness, no I/O.
- Inputs only from the deterministic workflow (`priority_inputs`): upstream event severities, the sufficiency verdict, tactics of the rule-derived ATT&CK mappings, distinct source types among the de-duplicated core evidence units, count of TI enrichments, contradictions. Analyst statements and AI output are not inputs: the input type has no field for them.
- Output: `score` 0 to 100 (sum of contributions, clamped), `band` P1 to P4, ordered `factors` (contribution, source, detail; largest first, ties in the fixed factor order), `ti_band_cap_applied`, `contradictions_disclosed`, `not_used`, and a fixed statement of what priority is not.
- Computed when the payload is built (`MultiSourceInvestigationService._incident_view`) and stored in the existing free-form audit JSON. Also returned in the `status` and `correlation` section views. Incidents are not re-sorted by priority: the payload keeps the correlator's order.

### Factor table (prio-v1)

| Factor | Source label | Rule | Points |
|---|---|---|---|
| Upstream severity | `upstream` | Highest severity reported by any event of the incident (correlator escalation not counted) | critical 40, high 30, medium 18, low 8, informational or unknown 0 |
| Sufficiency verdict | `sufficiency_gate` | Verdict of the single gate, read only | sufficient 20, limited 10, insufficient 0 |
| ATT&CK tactic | `attack_rules` | Highest-weighted tactic among the rule-derived mappings (source-asserted-only ids excluded) | impact 25, exfiltration 25, credential-access 20, lateral-movement 18, command-and-control 16, privilege-escalation 15, persistence 12, defense-evasion 12, execution 10, collection 10, initial-access 8, discovery 5, reconnaissance 3, resource-development 3, none 0 |
| Independent sources | `correlation` | Distinct source types among the representatives of the core evidence clusters (duplicates and near-duplicates are one cluster; weak context excluded) | 1 or 0 types: 0, 2: 6, 3 or more: 10 |
| Threat intelligence | `threat_intel_context` | At least one TI enrichment on an observed entity | 5 |
| Asset criticality | `not_available` | AISOP has no asset criticality inventory | 0 (disclosed) |
| Contradictions | `sufficiency_gate` | Contradiction pairs in the incident and the gate's CONTRADICTORY_EVIDENCE code | 0 (disclosed, not scored) |

Maximum 100. Bands: P1 at 75 or more, P2 at 50 to 74, P3 at 25 to 49, P4 below 25.

**TI cap:** if the score reaches P1 only because of the TI points, the band stays P2 and `ti_band_cap_applied` is true. TI alone scores 5 (P4).

### What priority is not
Not a verdict and not proof of an attack. It does not change the sufficiency verdict, the ATT&CK mapping, the contradiction findings or any gate; it only reads them. An LLM conclusion, an analyst statement or TI never counts as observed evidence here.

## Alternatives rejected
- **LLM-assigned priority:** rejected. Non-deterministic, not reproducible, depends on model availability, and would let model output act as evidence.
- **Replacing upstream severity:** rejected. The source's severity is preserved evidence; priority is shown next to it.
- **Scoring contradictions (up or down):** rejected. A contradiction is already handled by the gate (verdict capped at LIMITED); scoring it again would double count, and lowering priority could hide a conflict. It is disclosed instead.
- **Counting events or records:** rejected. Duplicates would inflate the score.
- **Re-ordering incidents by priority:** not done. Any ordering must be an explicit, tested choice; none was asked for.

## Consequences and limits
- Weights are expert-set, not calibrated on labelled data. The score is an ordering aid, not a probability.
- Source-type count is a coarse independence measure (two Sysmon hosts count as one type); it can only under-count.
- Asset criticality is not available, so two otherwise identical incidents on a domain controller and a kiosk score the same.
- Investigations stored before this ADR have no `priority`; the UI says so and a new run computes it. The evidence fingerprint is unchanged, so stored results are not marked stale by this change.
- The alert queue (single alerts outside an investigation) is not prioritised: an alert has no sufficiency verdict or rule-derived mapping until an investigation runs.

## Tests
`backend/tests/unit/test_incident_priority.py` (contributions, bounds, determinism, TI cap, analyst and AI ignored, duplicates not double counted, contradictions disclosed, verdict and mapping unchanged, section views, no entity values); `frontend/tests/multisource_panel.test.tsx` (band, score, ordered why list, escaping, absent priority).
