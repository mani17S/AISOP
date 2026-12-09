# AISOP Architectural Decision Records (ADR)

## Purpose

This directory contains formal architectural decision records for the AISOP
project. Each ADR documents a significant technical decision, the alternatives
considered, the trade-offs evaluated, and the final decision made by the
Project Owner.

## Governance

- The **Project Owner** is the final decision maker for all architectural
  decisions.
- No agent, tool, or automated process may silently reinterpret, override, or
  contradict an approved ADR.
- If a future requirement conflicts with an existing ADR, a new ADR must be
  created documenting the proposed change, and the Project Owner must
  explicitly approve the supersession.
- Each ADR is immutable once approved. Amendments are recorded as new ADRs
  that reference the original.

## Format

Each ADR follows a standard structure:

1. **Title & ID** — unique identifier and descriptive title.
2. **Status** — `PROPOSED`, `APPROVED`, `SUPERSEDED`, or `DEPRECATED`.
3. **Date** — date the decision was approved.
4. **Context** — the architectural problem being addressed.
5. **Options Considered** — all alternatives evaluated.
6. **Evaluation** — trade-off analysis against AISOP requirements.
7. **Recommendation** — the agent's recommendation with reasoning.
8. **Decision** — the Project Owner's final decision.
9. **Consequences** — architectural implications of the decision.
10. **Risks** — identified risks and mitigations.

## Index

| ADR | Title | Status | Date |
|-----|-------|--------|------|
| [ADR-001](ADR-001_LLM_Layer_Abstraction.md) | AI/LLM Layer Abstraction Strategy | APPROVED | 2026-09-09 |
| [ADR-002](ADR-002_Vector_Database.md) | Vector Database Selection | APPROVED | 2026-09-09 |
| [ADR-003](ADR-003_Python_Version.md) | Python Version Selection | APPROVED | 2026-09-09 |
| [ADR-004](ADR-004_Initial_Ingestion_Scope.md) | Initial Telemetry Ingestion Scope | APPROVED | 2026-09-09 |
| [ADR-005](ADR-005_Frontend_Stack.md) | Frontend Technology Stack | APPROVED | 2026-09-09 |
| [ADR-006](ADR-006_SDLC_and_DevSecOps_Strategy.md) | Software Development Life Cycle (SDLC) & DevSecOps Strategy | APPROVED | 2026-10-16 |
| [ADR-007](ADR-007_Vendor_Neutral_Alert_Ingestion.md) | Vendor-Neutral Security Alert Ingestion Architecture & Adapter Registry | APPROVED | 2026-10-31 |
| [ADR-008](ADR-008_Evidence_Sufficiency_Gate.md) | Deterministic Evidence-Sufficiency Gate before LLM Invocation | APPROVED 2026-12-06 (owner; as implemented, suff-v3) | 2026-11-11 |
| [ADR-009](ADR-009_Multi_Source_Correlation_and_Deterministic_ATTACK_Mapping.md) | Multi-Source Evidence Correlation, Timeline and Deterministic ATT&CK Mapping | PROPOSED (implemented 2026-11-12; approval pending) | 2026-11-12 |
| [ADR-010](ADR-010_Case_Scoped_Multi_Source_Investigation_Integration.md) | Case-Scoped Multi-Source Investigation Integration (API, audit-row persistence, analyst UI) | PROPOSED (implemented 2026-11-12; offline-tested only; approval pending) | 2026-11-12 |
| [ADR-011](ADR-011_Source_Agnostic_Evidence_Domain_Architecture.md) | Source-Agnostic Evidence-Domain Architecture (canonical observations, investigation graph, domain adapters) | PROPOSED (implemented 2026-11-12; offline-tested only; approval pending) | 2026-11-12 |
| [ADR-012](ADR-012_Detection_Engineering_Capability.md) | Detection Engineering Capability (investigation findings to reviewed Sigma rules) | APPROVED 2026-12-02 (implemented: candidates, validation, approval and export; see the ADR) | 2026-11-12 |
| [ADR-013](ADR-013_Contradiction_Aware_Sufficiency.md) | Contradiction-Aware Evidence Sufficiency (revision proposal for the ADR-008 rule table) | APPROVED for implementation 2026-11-12 (Revision 2); implemented: ordering, outcome, identity, temporal (STATE not declared); case_service integrated | 2026-11-12 |
| [ADR-014](ADR-014_Evidence_Visibility_and_Case_Linking_Scope.md) | Evidence Visibility and Case Linking Scope (single-tenant pool, audited linking, closing the id-existence oracle) | APPROVED 2026-11-22 (Option A; audit already implemented, existence test accepted as residual risk) | 2026-11-22 |
| [ADR-015](ADR-015_Human_Authentication_MFA_and_Signed_Approvals.md) | Human Authentication, MFA and Signed Approvals (step-up MFA, HMAC-signed ingestion, signed approvals; threat model for MFA fatigue, evil-proxy session theft and endpoint malware) | PROPOSED (2026-11-22; design only, not implemented) | 2026-11-22 |
| [ADR-016](ADR-016_Opt_In_Hosted_AI_Provider.md) | Opt-In Hosted AI Provider for the Public Demo (Cloudflare Workers AI for generation and embeddings; synthetic data only; daily budget) | PROPOSED (2026-11-23; implemented and offline-tested; owner confirmation wanted) | 2026-11-23 |
| [ADR-017](ADR-017_Vantage_Level_Independence.md) | Vantage-Level Independence for Corroboration (same-sensor corroboration capped at LIMITED; measured on real data) | APPROVED 2026-11-24 (implemented; rule table renamed suff-v5) | 2026-11-23 |
| [ADR-018](ADR-018_Analysis_Worker_Process.md) | Analysis Worker Process for Large Multi-Source Investigations (optional bounded process pool, default off; measured in a spike) | APPROVED 2026-11-26 (implemented; default off; acceptance criteria only partly met, responsiveness issue stays open) | 2026-11-26 |
| [ADR-019](ADR-019_Office_Application_Starting_an_Interpreter.md) | Office Application Starting a Script Interpreter (new endpoint ATT&CK rule and template; endpoint table version missing from the investigation fingerprint) | APPROVED 2026-12-02 (rule, template and fingerprint change implemented; table endpoint-attack-v2; demo approvals must be given again) | 2026-12-02 |
| [ADR-020](ADR-020_Contradiction_Rule_on_High_Volume_Real_Telemetry.md) | The contradiction rule on high-volume real telemetry (option 2: typed fields tell distinct same-millisecond records apart; rule table suff-v6; findings on 80 captures 875 to 748, captures affected unchanged) | APPROVED 2026-12-05 (implemented; independent review done; owner kept the hash gap and the cautious case path, both documented) | 2026-12-04 |
| [ADR-021](ADR-021_PowerShell_Event_Log_Adapter.md) | A reader for the Windows PowerShell event-log channels (option 2: 4103, 4104, 800 only; shares Sysmon's vantage; accepted 92.1% to 99.3% on 80 captures) | APPROVED 2026-12-05 (implemented; independent review done, case-path vantage defect fixed) | 2026-12-04 |
| [ADR-022](ADR-022_Deterministic_Incident_Priority.md) | Deterministic incident priority (score 0 to 100, bands P1 to P4, ordered factors with sources; alongside upstream severity; TI cannot lift to P1; analyst and AI output not used; weights expert-set, not calibrated) | APPROVED by the owner 2026-12-06 (C2); implemented as prio-v1 | 2026-12-06 |
| [ADR-023](ADR-023_Personal_Data_in_the_Integrity_Protected_Audit_Log.md) | Personal data in the integrity-protected audit log (append-only `case_audit_events` holds actor names and full reports; options: retention only, HMAC pseudonyms, crypto-shredding, redact-and-re-anchor) | APPROVED, Option A (owner 2026-12-07): audit log unchanged, retention and manual erasure procedure documented; schema options B/C not approved | 2026-12-07 |
| [ADR-024](ADR-024_Triage_Priority_for_Queue_Alerts.md) | Triage priority for queue alerts (extends ADR-022; one alert record alone, at read time; same weights and bands, max 70 so P1 needs an investigation; TI never moves the band; source-asserted ATT&CK labels not scored; never stored) | APPROVED by the owner 2026-12-06 (C2), extension of ADR-022; implemented as triage-v1 | 2026-12-06 |
| [ADR-025](ADR-025_Database_Role_Separation_and_Tamper_Evident_Audit_Log.md) | Database role separation and a tamper-evident audit log (runtime role without UPDATE/DELETE on evidence and audit; server-set `created_at`; per-case hash chain with external anchoring; security audit AS-01, AS-02) | APPROVED (owner 2026-12-08); steps 1 (grants, server time, migration 0007) and 2 (global hash chain + external anchoring, migration 0008, 2026-12-09) implemented; option (d) HMAC not adopted | 2026-12-08 |
| [ADR-026](ADR-026_Separation_of_Duties_for_Approval.md) | Separation of duties for report and detection-rule approval (approver differs from the run's starter, read from existing audit rows; audited break-glass for security admin; AS-03) | APPROVED (owner 2026-12-08; implementation in progress) | 2026-12-08 |
| [ADR-027](ADR-027_Case_Imported_Evidence_Isolation.md) | Case-imported evidence isolation (amends ADR-014: global pool stays for sensor telemetry; case-imported evidence is case-scoped; AS-06) | APPROVED (owner 2026-12-08; implementation in progress; ADR-014 unchanged) | 2026-12-08 |
| [ADR-028](ADR-028_Submitter_Bound_Source_Provenance.md) | Submitter-bound source provenance (store the submitting credential with raw evidence; independence by submitter and source, not claimed names; AS-07, AS-09) | APPROVED (owner 2026-12-08; implementation in progress) | 2026-12-08 |
| [ADR-029](ADR-029_Correlation_Size_Bounds.md) | Correlation size bounds (quadratic pairwise links; keep the 1,000-item cap and add a refusing link budget; entity-posting blocking later; no silent truncation; AS-20) | APPROVED (owner 2026-12-08; implementation in progress) | 2026-12-08 |
