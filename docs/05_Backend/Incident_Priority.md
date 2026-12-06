# Incident priority (prio-v1)

Decision: [ADR-022](../03_System_Design/ADR/ADR-022_Deterministic_Incident_Priority.md). Code: `backend/app/modules/correlation/priority.py`.

## What it is
A deterministic triage score (0 to 100) and band (P1 to P4) for each multi-source incident, computed next to the severity the sources reported. Each point comes from a named factor with its source, so the analyst can see why. No LLM, no randomness.

## What it is not
Not a verdict, not proof of an attack. It does not change the sufficiency verdict, the ATT&CK mapping, the contradiction findings or any gate. Analyst statements and AI output are not used. Weights are expert-set, not calibrated on labelled data.

## Where it appears
- API: `incidents[].priority` in the multi-source investigation payload, and in the `status` and `correlation` section views. Absent (`null` in section views) for investigations stored before prio-v1.
- UI: Multi-source panel, under "Severity reported by the sources": band, score and a "Why this priority?" list.
- Incidents are not re-sorted by priority.

## Factors
See the table in ADR-022. In short: upstream severity (max 40), sufficiency verdict (max 20), highest evidence-backed ATT&CK tactic (max 25), distinct source types among de-duplicated core evidence (max 10), threat-intelligence context (5, can never lift the band to P1 on its own), asset criticality (not available, 0), contradictions (disclosed, 0). Bands: P1 at 75 or more, P2 at 50, P3 at 25, P4 below 25.

## Worked example: synthetic scenario `01_intrusion_chain`
Source: `backend/app/modules/correlation/demo_data.py` (failed logons, a SIEM alert, a successful logon, encoded PowerShell, DNS and a firewall C2 alert; four source types).

| Factor | Points | Detail |
|---|---|---|
| upstream_severity | 40 | Highest severity reported by the sources: critical |
| sufficiency_verdict | 20 | Evidence sufficiency verdict: sufficient (read only) |
| attack_tactic | 20 | Highest-weighted tactic from evidence-backed rules: credential-access |
| independent_sources | 10 | 4 distinct source types among de-duplicated core evidence units |
| threat_intel | 0 | No threat-intelligence match |
| asset_criticality | 0 | Not available |
| contradictions | 0 | No contradiction found |

Score 90, band P1.

Variations on the same synthetic data:
- `02_duplicates_near_duplicates` (four extra duplicate records): identical result, 90 P1. Duplicates are one piece of evidence.
- `03_contradictory_evidence`: verdict LIMITED, so 80 P1; the contradiction is listed as a factor with 0 points and must be reviewed.
- `06_uncorroborated_single_alert` (one medium SIEM alert): 18 + 10 = 28, P3.
- TI added to an incident that would score 70 (P2): score 75, band stays P2 and `ti_band_cap_applied` is true.

## Triage priority (before investigation)
Decision: [ADR-024](../03_System_Design/ADR/ADR-024_Triage_Priority_for_Queue_Alerts.md). Code: `backend/app/modules/correlation/triage_priority.py` (`triage-v1`).

A separate, clearly labelled score for single alerts in the alert queue, before any investigation. It is not the incident priority above.

- Inputs from the one alert record only: the source's severity (same points), the highest tactic of the evidence-backed rules that fire on this record alone (same points; source-asserted ATT&CK labels are not scored), and an offline local-feed TI match on the alert's entities (5 points, never moves the band).
- Sufficiency verdict, independent sources and contradictions are listed as "unknown before investigation" with 0 points. Maximum 70, so P1 is reserved for investigated incidents.
- Computed at read time and returned as `triage_priority` on `GET /api/v1/alerts` and `GET /api/v1/alerts/{id}`. Never stored, never evidence; severity, status and ATT&CK labels are unchanged; no alert is hidden, closed or re-ordered.
- UI: a "Triage priority" column in the alert queue (band and score) and a "Triage priority (before investigation)" section in the alert detail with a "Why this triage priority?" list.

Example: the synthetic Sysmon sample `datasets/samples/alerts/windows_sysmon_alert.json` (encoded, hidden-window PowerShell), reported as high: severity 30 + defense-evasion 12 (rules MAP-T1027, MAP-T1059.001, MAP-T1564.003) = 42, P3. The source's own T1059.001 label is not scored.
