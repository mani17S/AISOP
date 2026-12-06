# ADR-024: Triage priority for queue alerts (extends ADR-022)

| Field | Value |
|---|---|
| **ID** | ADR-024 |
| **Status** | **APPROVED by the owner 2026-12-06 (C2), extension of ADR-022** |
| **Date** | 2026-12-06 |
| **Relates to** | ADR-022 (incident priority, unchanged), ADR-007 (alert ingestion and queue), ADR-009 and ADR-019 (deterministic ATT&CK rule tables), ADR-011 (TI as context) |
| **Changes** | One additive, read-time field, `triage_priority`, on each alert of `GET /api/v1/alerts` and `GET /api/v1/alerts/{id}`. No migration, no schema change, nothing stored. No change to any gate, verdict, mapping, severity or fingerprint. ADR-022 is not modified. |

## Context
ADR-022 gives each investigated multi-source incident a priority. The alert queue shows single alerts before any investigation has run, so those alerts had only the severity their source reported. ADR-022 records this gap ("The alert queue ... is not prioritised"). Claim C2 needs the queue itself to carry an AISOP priority.

## Decision
Compute a deterministic triage priority for each queue alert, from that one alert record alone, at read time.

- Pure function `compute_triage_priority` in `backend/app/modules/correlation/triage_priority.py`; version `triage-v1`. No LLM, no randomness. Weights, factor names and bands are imported from `priority.py` (ADR-022), so the two scores are on the same scale.
- Inputs (`triage_inputs`): the alert's stored canonical severity, and the tactics of the evidence-backed rules (`attack-map`, `endpoint-attack`, `domain-attack` tables, the same set the investigation uses) evaluated on the alert's preserved raw record only. ATT&CK labels the source asserted are counted and named as not scored. Optional offline TI: an `is_local_only` indicator provider (the app's local feeds) is asked about the alert's eligible entities; any other provider is ignored.
- Output: `score`, `max_score` (70), `band`, ordered `factors` (contribution, source, detail), `ti_band_cap_applied`, `label` "Triage priority (before investigation)", `scope`, `not_used`, and a fixed statement.
- Computed in `AlertQueryService` for each listed alert and for the detail view. Never written anywhere. The default queue order (event time, newest first) is unchanged; no sort by triage priority is offered.

### Factor table (triage-v1)

| Factor | Source label | Rule | Points |
|---|---|---|---|
| Upstream severity | `upstream` | Canonical severity of this alert as reported by the source | critical 40, high 30, medium 18, low 8, informational or unknown 0 (ADR-022 points) |
| ATT&CK tactic | `attack_rules` | Highest-weighted tactic among the evidence-backed rules that fire on this record alone; source-asserted labels excluded | ADR-022 tactic points (impact 25 ... reconnaissance 3), none 0 |
| Threat intelligence | `threat_intel_context` | At least one offline local-feed match on an eligible entity of this alert (public IP, domain, file hash, URL) | 5 |
| Sufficiency verdict | `unknown_before_investigation` | Needs an investigation | 0 (listed) |
| Independent sources | `unknown_before_investigation` | A single alert is one source; corroboration needs an investigation | 0 (listed) |
| Contradictions | `unknown_before_investigation` | Assessed by the investigation | 0 (listed) |
| Asset criticality | `not_available` | AISOP has no asset criticality inventory | 0 (listed) |

Maximum 70. Bands are ADR-022's: P1 at 75 or more, P2 at 50 to 74, P3 at 25 to 49, P4 below 25. **P1 is therefore not reachable before investigation**: it needs the corroboration only an investigation can establish.

**TI cap (stricter than ADR-022):** TI points count in the score, so they order alerts within a band, but they never move the band. If the band with TI differs from the band without it, the band without TI is kept and `ti_band_cap_applied` is true. TI alone scores 5 (P4).

### What triage priority is not
Not the incident priority, not a verdict, not proof of an attack, and not evidence. It does not change the alert's severity, status or ATT&CK labels, does not hide, close or re-order alerts, and is never stored. Analyst statements, AI output and source-asserted ATT&CK labels are not inputs.

## Alternatives rejected
- **LLM triage:** rejected. Non-deterministic, not reproducible, depends on model availability, would make the queue depend on an LLM and let model output act as evidence.
- **Using the source-asserted ATT&CK labels for the tactic points:** rejected. They are vendor claims, not evidence-backed mappings (ADR-009).
- **Rescaling so a single alert can reach P1:** rejected. It would put an uncorroborated alert in the same band as an investigated, sufficient incident.
- **Storing the score at ingestion:** rejected. It would need a schema change, would go stale when a rule table changes, and could be mistaken for evidence. Read-time computation always reflects the current tables.
- **Sorting the queue by triage priority by default:** not done. Default ordering is unchanged; a sort across pages would need the score for every row, which is not computed in the database.

## Consequences and limits
- Weights are expert-set, not calibrated on labelled data; the score is an ordering aid, not a probability.
- Single-record view: rules that need several records (for example a failed-logon burst) cannot fire on one alert, so many alerts score from severity alone. This is intended; the investigation sees the rest.
- Many queue alerts from SIEM or EDR sources carry no process command line or typed fields, so no rule fires on them.
- Asset criticality is not available.
- Cost: each listed alert is normalized once and the rule tables run on one record (at most 200 per page).

## Tests
`backend/tests/unit/test_triage_priority.py` (bounds and no P1, ADR-022 weights, unknown factors listed, ordering, determinism on a sample, source-asserted labels ignored, TI cap, offline-only TI and no indicator values in the output, service output with severity and stored rows unchanged, API list and detail field); `frontend/tests/alerts.test.tsx` (compact band and score with a text name, expandable factor list, escaping, TI-cap note, optional field).
