# Panel proof map

How to **demonstrate**, not just state, each answer in the panel question bank (`D:\MINOR_SEM7\AISOP_Panel_Question_Bank.md`, parts A to D) on the local deployment. Prepared 2026-12-09.

## How to run the live proofs

```powershell
pwsh -File D:\AISOP\scripts\panel_proof.ps1            # all 16 proofs, about 15 s
pwsh -File D:\AISOP\scripts\panel_proof.ps1 -List      # list proof ids
pwsh -File D:\AISOP\scripts\panel_proof.ps1 -Only P11  # one proof
```

- Target: `https://127.0.0.1:8443/api/v1` (falls back to `http://127.0.0.1:8010/api/v1`). Loopback only. TLS verification is relaxed only for loopback, because the demo certificate is self-signed.
- Keys come from the owner's local access file (`D:\AISOP-Backups\AISOP_Access\`). They are held in memory only and never printed. Output names roles only ("analyst key", "lead key").
- Every run creates new synthetic cases titled `Panel proof <run id>: ...`. Records use `*.example` / `*.test` names and a per-run marker. One analyst run creates 4 cases, and the server allows 20 case creations per hour per account (`CASE_CREATE_MAX_PER_HOUR`). Do not rerun the full script more than about 4 times an hour.
- Each line reads `[PASS|FAIL|SKIP] <ID> <claim> — <observed evidence>`. To show a case in the UI after a run, open **Cases**, find the case whose title contains the run id, and open its workspace.

| Proof | What it shows live |
|---|---|
| P01 | No key → 401, wrong key → 401 (2 attempts; lockout not approached) |
| P02 | Sensor key: case list empty (see finding F1), create case 403, alert queue 403. Analyst → Security API 403; security_admin → 200 |
| P03 | A case created by the analyst gives 404 to the tier-2 lead and to the security_admin (no implicit admin access), with a body identical to a non-existent id |
| P04 | 1.5 MiB body → 413 `PAYLOAD_TOO_LARGE` before authentication and parsing (application middleware) |
| P05 | Sensor alert ingest twice: accepted, then `skipped_duplicates 1`, pointing at the same raw record. The server's SHA-256 equals the SHA-256 the script computes over the JSON it sent, and an identical resend returns `duplicate=true` with the same evidence id |
| P06 | 1 event + 3 relayed copies (same `upstream_id`): 4 raw records kept, 1 evidence unit, 0 corroborating, LIMITED with `DUPLICATE_EVIDENCE_COLLAPSED` |
| P07 | Analyst-imported identity records + a sensor-pushed cloud-audit alert sharing a public IP and principal (2 submitters, 2 vantages) → SUFFICIENT, no reason codes |
| P08 | The same evidence plus a second identity system saying "failure" → LIMITED with `CONTRADICTORY_EVIDENCE:outcome` as the only code |
| P09 | a: `use_llm=false` completes in about 0.1 s with a deterministic report. b: LLM-unreachable fallback. SKIP while Ollama is running (the script never stops it). To show it, stop Ollama and run `-Only P09` |
| P10 | Export before approval → 409 |
| P11 | The analyst who ran the investigation approves → 409 `SELF_APPROVAL_REFUSED`. Lead transferred to the tier-2 lead, who approves (200); export then succeeds (200) |
| P12 | Same evidence shape with a local-feed TI indicator (1 enrichment) and without (0): identical verdict and codes |
| P13 | Case activity, in order: created → imported → evidence linked → investigation → lead transferred → review → export |
| P14 | `GET /security/audit-chain` as security_admin → `intact` (2026-12-09 after the restart: 65 chained rows, 574 pre-chain rows, first_break none); analyst key → 403 |
| P15 | Static scan of `backend/app`: no shell or process calls, no block/isolate/disable/quarantine/deploy functions or routes; outbound HTTP only in allow-listed modules; playbooks are Markdown only |
| P16 | Read-only, no case created: the seeded Demo 1A (whole invoice chain via the analyst key) is LIMITED with `SAME_SUBMITTER_ONLY`; Demo 1B (same chain, e-mail and network alerts via the sensor key) is SUFFICIENT. Needs `scripts\seed_panel_demo.ps1` run once first (creates 2 cases) |

## In the web app: the Assurance page (2026-12-09)

Open `https://127.0.0.1:8443/` with the analyst, lead or security-admin key and choose **Assurance** in the top navigation. Everything on it is computed by the running server at request time or read from a committed result file (file name and SHA-256 shown). The sensor key is refused (403). No case is created and nothing is written.

| Panel challenge (question ids) | Show on the Assurance page |
|---|---|
| "No novelty", "expert system plus an LLM", "copy of a SIEM" (A5, A12, B1, B2, C4, C11) | **How a verdict is decided** → press **Run the gate now**. The real gate (`suff-v7`) judges 7 fixed synthetic scenarios in about 25 ms: independent sources SUFFICIENT; the same evidence from one submitter LIMITED `SAME_SUBMITTER_ONLY`; 1 record plus 3 relayed copies LIMITED `DUPLICATE_EVIDENCE_COLLAPSED`; conflicting outcome LIMITED `CONTRADICTORY_EVIDENCE:outcome`; threat intel adds an enrichment but leaves the assessment identical; an analyst note does not corroborate; nothing relevant INSUFFICIENT |
| "No research", "no baseline" (B4, B5, B8, B11) | **What was measured**: gate vs naive baselines vs plain LLM on 67 development cases (false SUFFICIENT 10/65 vs 27/65, 22/65, 65/65, 14/65), and the AI-annotation comparison tagged **Exploratory** (not human inter-rater reliability) |
| "One failure breaks it", "LLM down" (A6, A8, C2) | **AI model status**: provider, model, reachable, and that verdicts do not need the model. Stop Ollama and reload: reachable turns false, the gate still runs |
| "SOAR", "it will shut down our business" (A18, D1) | **What AISOP will not do**: live scan of the backend: 0 shell calls, 0 containment or deploy functions, 0 such routes, 0 executable playbooks, outbound HTTP only in allow-listed modules |
| "Who guards the guard", "is it secure" (A11, A13, C5, C9) | **Controls in force** (from live settings: key required, lockout, body limits, cases per hour, self-approval refused (executed check), export needs approval, link budget, hosted model refused) and the role-by-permission table computed from the RBAC code. Audit hash chain status (security admin): `intact` |
| "What are your limits" (A17, B6, B12, C1, C6, C18) | **Known limits**: 9 items, each with its document |

Combine with the case workspace (Demo 1A / 1B, approval and export) for the end-to-end workflow.

Legend for the **Type** column: **LIVE** = proof id or UI path on the running deployment; **TEST** = a test command (run from `D:\AISOP`, prefix `.venv\Scripts\python.exe -m pytest -q`); **FILE** = open a file and point; **DOC/RESULT** = can only be answered from saved documents or evaluation results (the exact file is named). Paths are repository-relative unless they start with a drive letter.

## Seeded panel demo cases (Demo 1A / Demo 1B)

```powershell
pwsh -File D:\AISOP\scripts\seed_panel_demo.ps1 -Label panel   # creates exactly 2 cases; waits if the hourly case limit is reached
```

Both cases use the same invoice-phishing chain from `backend/app/modules/evidence_domains/scenarios.py` (`scenario_c_email_forensic`). Event times are the scenario's own. The shared artefacts are the invoice.exe SHA-256, `invoice-portal.test` and the attacker IP. Live result on 2026-12-09 (label `panel`):

| Case | How the evidence arrived | Verdict and reason codes | Priority (factors) |
|---|---|---|---|
| CASE-20261209-FEC7 "Demo 1A: invoice chain, one submitter (panel)" | All 6 records (e-mail, DNS, file, Run key, memory finding, analyst note) imported with the analyst key | LIMITED: `IRRELEVANT_EVIDENCE_EXCLUDED`, `SAME_SUBMITTER_ONLY` | P3, 35 = tactic 15 (privilege-escalation) + verdict 10 (limited) + source types 10 (4) + upstream severity 0 + TI 0 |
| CASE-20261209-2AA1 "Demo 1B: invoice chain, independent sources (panel)" | E-mail alert (`email_phishing`) and network alert (`firewall_ids`) pushed by the sensor key; file, Run key, memory finding and the note imported by the analyst | SUFFICIENT: `IRRELEVANT_EVIDENCE_EXCLUDED` | P1, 75 = upstream severity 30 (the synthetic mail-gateway alert says "high") + verdict 20 + tactic 15 + source types 10 + TI 0 |

Deterministic investigation: 0.11 s and 0.09 s (`use_llm=false`). The analyst note is context in both cases and never corroboration. Say plainly that the 30 points in 1B come from the severity the synthetic gateway alert states, not from AISOP's own judgement. UI: **Cases** → open the case → **Multi-source** tab (verdict, rationale, "Why this priority?"). Both cases are still awaiting lead review. For approval and export, use the P11 flow, or transfer the lead to the tier-2 lead in the UI.

## Part A. Certain questions

| Q | Question | Type | How to demonstrate | Evidence file |
|---|---|---|---|---|
| A1 | What is AISOP in one line? | DOC/RESULT + LIVE | Say the line, then run P07 then P10/P11: "rules decide sufficiency, a human approves export" | `README.md`; `docs/10_Research/Contribution_Statement.md` |
| A2 | What problem does it solve? | DOC/RESULT | Problem framed from literature, not a field study | `docs/01_Project_Foundation/Problem_Statement.md`; `docs/10_Research/Literature_Review.md` |
| A3 | Is it a real industry problem? | DOC/RESULT | Cite the sources | `docs/10_Research/Literature_Review.md`; `docs/01_Project_Foundation/Research_Gap.md` |
| A4 | Explain the architecture | FILE + LIVE | Point at the diagram, then run the full script: P05 (ingest + SHA-256) → P06 (clusters) → P07 (gate) → P11 (approval) → P13 (audit) walks the same pipeline | `docs/03_System_Design/Architecture.md` |
| A5 | What is the sufficiency gate? | LIVE + FILE + TEST | P06, P07, P08 show three verdict paths. Fail-closed: `backend/tests/unit/test_evidence_sufficiency_gate.py -k fails_closed` | `backend/app/modules/ai/guardrails/sufficiency_gate.py` (fail-closed boundary near line 691); `docs/03_System_Design/ADR/ADR-008_Evidence_Sufficiency_Gate.md` |
| A6 | Why not let the LLM decide? | LIVE + DOC/RESULT | P09a: the verdict exists with `use_llm=false`. "Four models, identical verdicts" is a saved result | `docs/06_AI/Local_Model_Comparison.md`; test `backend/tests/unit/test_compare_local_models.py` |
| A7 | How do you stop hallucination? | TEST + DOC/RESULT | `backend/tests/unit/test_claim_verifier_mutation.py`. Single door to the model: `backend/tests/unit/test_sufficiency_gated_generation.py -k only_through_the_gated_generator`. The 2,478 / 1,737 figures are saved results | `docs/10_Research/Evaluation.md`; `backend/app/modules/ai/guardrails/claim_verifier.py` |
| A8 | Why a local, small LLM? | LIVE + DOC/RESULT | P09a timing (deterministic path about 0.1 s here). `GET /api/v1/health/ready` shows `provider=ollama`, `model=qwen2.5:1.5b`. Warm-answer timing is a saved result | `docs/06_AI/AI_Latency.md`; `docs/06_AI/Local_Model_Comparison.md` |
| A9 | Why RAG? | TEST + DOC/RESULT | `backend/tests/unit/test_knowledge_poisoning_guard.py`, `backend/tests/unit/test_rag_retrieval_metrics.py`. Hit@1 0.917 / 0.833 and the faithfulness proxy are saved results | `docs/10_Research/RAG_Retrieval_Evaluation.md` |
| A10 | Why not LangChain / LangGraph? | FILE | Open the ADR | `docs/03_System_Design/ADR/ADR-001_LLM_Layer_Abstraction.md` |
| A11 | How is evidence integrity protected? | LIVE + FILE | P05 (server SHA-256 = locally computed SHA-256; duplicates reused). P13 (append-only audit trail). P14 once deployed. Runtime grants: migration `backend/app/db/migrations/versions/20261208_0007_adr025_runtime_grants_adr028_submitter.py` | `docs/03_System_Design/ADR/ADR-025_Database_Role_Separation_and_Tamper_Evident_Audit_Log.md`; `docs/07_Security/Audit_Hash_Chain.md` |
| A12 | Why aren't duplicates corroboration? | LIVE + TEST | P06 (copies → 1 evidence unit). P16 / Demo 1A vs 1B (one submitter → `SAME_SUBMITTER_ONLY`). Tests: `backend/tests/unit/test_metamorphic_sufficiency.py`, `backend/tests/unit/test_vantage_independence.py`, `backend/tests/unit/test_adr025_adr028_provenance.py -k same_submitter` | `backend/app/modules/evidence/independence.py`; `docs/10_Research/Evaluation.md` (metamorphic 0 vs 37) |
| A13 | How is the API secured? | LIVE | P01 (keys), P02 (roles), P03 (404 for non-members), P04 (body cap before parsing). Headers: `curl.exe -skI https://127.0.0.1:8443/` | `backend/app/middleware/body_limit.py`; `backend/app/middleware/security_headers.py`; `docs/07_Security/RBAC.md` |
| A14 | What did the security audit find? | DOC/RESULT | 67 findings, 0 Critical, 0 High. Kept outside the public repository | `D:\AISOP-Backups\AISOP_Dev_Logs\security_audit_20261207\Report3_Findings.md` and `Report1_Executive_Security_Assessment.md` |
| A15 | How did you test it? | TEST + DOC/RESULT | Run `.venv\Scripts\python.exe -m pytest backend/tests/unit -q` (several minutes) or a subset, for example the 21 files used for this map: 392 passed on 2026-12-09. CI definition: `.github/workflows/ci.yml`. The totals (about 5,200 / 85 / 372) are a saved count | `D:\MINOR_SEM7\AISOP_Complete_Guide.md` (results table); `docs/09_Testing/Test_Plan.md` |
| A16 | Show a demo | LIVE | Replaces "Demo 1, P3 45". UI: **Cases** → "Demo 1B: invoice chain, independent sources (panel)" → **Multi-source** tab: SUFFICIENT, P1 75 with breakdown → then open "Demo 1A ... one submitter": same chain, LIMITED `SAME_SUBMITTER_ONLY`, P3 35 → export refused 409 → approval by another lead → export (API equivalent: P10 → P11 → P13 on the P07 case) | `D:\MINOR_SEM7\AISOP_Complete_Guide.md` (3-minute script) |
| A17 | What are your limitations? | DOC/RESULT | Say them first | `docs/06_AI/Limitations.md`; `docs/10_Research/Evaluation.md` |
| A18 | Different from SIEM and SOAR? | LIVE + DOC/RESULT | P15 (no SOAR-style actions) plus P07/P08 (it qualifies evidence, it does not alert) | `docs/01_Project_Foundation/Problem_Statement.md`; `docs/12_User_Guides/Defence_Walkthrough.md` |
| A19 | Future scope? | DOC/RESULT | Point at the plans | `docs/11_Deployment/Pilot_Plan.md`; `docs/10_Research/Analyst_Study_Protocol.md`; `docs/03_System_Design/ADR/ADR-015_Human_Authentication_MFA_and_Signed_Approvals.md` |
| A20 | Your own contribution? | FILE | ADR list (ADR-001 to ADR-029) and contribution statement | `docs/03_System_Design/ADR/`; `docs/10_Research/Contribution_Statement.md` |

## Part B. Novelty and research

| Q | Question | Type | How to demonstrate | Evidence file |
|---|---|---|---|---|
| B1 | What is novel? | DOC/RESULT | "Not found in a limited review of 13 sources" | `docs/01_Project_Foundation/Research_Gap.md`; `docs/10_Research/Literature_Review.md` |
| B2 | Just an expert system plus an LLM | LIVE | P06 (duplicates), P16 (submitter: Demo 1A vs 1B), P08 (contradiction): the rules decide independence, not when to alert | `backend/app/modules/ai/guardrails/sufficiency_gate.py` |
| B3 | Joren et al. did "sufficient context" | DOC/RESULT | Mechanism difference: a deterministic count, no second model | `docs/10_Research/Literature_Review.md` (Joren et al. entry, line 132) |
| B4 | Research question and hypothesis | DOC/RESULT | False-SUFFICIENT 15.4% vs 41.5% and 33.8% on 67 cases | `docs/10_Research/Evaluation.md` |
| B5 | 49% agreement is near chance | DOC/RESULT | Concede; second labeller pending | `docs/10_Research/Evaluation.md`; `docs/10_Research/Evaluation/Sufficiency_Labelling_Workflow.md` |
| B6 | Synthetic benchmark is circular | DOC/RESULT | Concede; used only for implementation correctness | `docs/10_Research/Evaluation.md` |
| B7 | 13 sources isn't a review | DOC/RESULT | Gaps listed in the review itself | `docs/10_Research/Literature_Review.md`; `docs/01_Project_Foundation/Research_Gap.md` |
| B8 | Only 2 SUFFICIENT dev cases | DOC/RESULT | False-SUFFICIENT rate with Wilson intervals | `docs/10_Research/Evaluation.md` |
| B9 | Guard improved after seeing the 16 | DOC/RESULT + TEST | First blind run 0 of 16 for the scanner. Test: `backend/tests/unit/test_prompt_injection_heldout.py` | `docs/06_AI/Prompt_Injection_Heldout.md`; `docs/06_AI/Prompt_Injection_Evaluation.md` |
| B10 | ATT&CK v4 tuned on the same captures | DOC/RESULT | Only the held-out v1 figure (11 of 34) is unbiased | `docs/10_Research/Detection_Engineering_Evaluation.md`; `docs/10_Research/ATTACK_Mapping_Improvement_2026-12-07.md` |
| B11 | No comparison with an existing tool | DOC/RESULT | Concede. Naive baselines only. A plain-LLM baseline tool is in progress in the working tree (`backend/evaluation_tools/plain_llm_baseline.py`, uncommitted, no result yet) | `docs/10_Research/Evaluation.md` |
| B12 | No user study | DOC/RESULT | Protocol exists, not run; no time-saving claim | `docs/10_Research/Analyst_Study_Protocol.md` |

## Part C. Uncertain or curveball questions

| Q | Question | Type | How to demonstrate | Evidence file |
|---|---|---|---|---|
| C1 | Database goes down? | FILE | Backup and restore scripts (do not run them live without the owner) | `scripts/backup_postgres.ps1`; `scripts/restore_drill.ps1` |
| C2 | Ollama crashes mid-investigation? | LIVE + TEST | P09b after stopping Ollama (`-Only P09`). Offline: `backend/tests/unit/test_multisource_workflow.py -k provider_failure_falls_back` (asserts `fallback:LLMConnectionError`) | `backend/app/modules/correlation/workflow.py` (`llm_status`) |
| C3 | The gate itself has a bug? | TEST + FILE | `backend/tests/unit/test_evidence_sufficiency_gate.py -k fails_closed` (3 tests) | `backend/app/modules/ai/guardrails/sufficiency_gate.py` (deliberate fail-closed boundary) |
| C4 | Can an attacker forge corroboration? | LIVE + TEST | P06 (copies capped); P16 (same submitter capped: Demo 1A). Test: `backend/tests/unit/test_adr025_adr028_provenance.py` | `docs/03_System_Design/ADR/ADR-028_Submitter_Bound_Source_Provenance.md`; `docs/06_AI/Limitations.md` |
| C5 | Can one analyst release a report alone? | LIVE + TEST | P10, P11. Test: `backend/tests/unit/test_adr026_separation_of_duties.py` | `docs/03_System_Design/ADR/ADR-026_Separation_of_Duties_for_Approval.md` |
| C6 | GDPR / DPDP? | LIVE + DOC/RESULT | Pseudonymised export: `GET /api/v1/cases/{id}/investigations/multisource/export?privacy_safe=true` on the approved P11 case (lead key). Test: `backend/tests/unit/test_pseudonymize.py` | `docs/07_Security/Data_Privacy.md`; `docs/03_System_Design/ADR/ADR-023_Personal_Data_in_the_Integrity_Protected_Audit_Log.md`; `docs/07_Security/Encryption_at_Rest.md` |
| C7 | 20,000 alerts a day? | DOC/RESULT + TEST | 1,500 records 14.8 s after the fix. Oversized runs refused (413): `backend/tests/unit/test_adr029_link_budget.py` | `docs/05_Backend/Stage5_Performance_Report.md`; `docs/03_System_Design/ADR/ADR-029_Correlation_Size_Bounds.md` |
| C8 | Why PostgreSQL for vectors? | FILE | Open the ADR; `GET /api/v1/health/ready` shows pgvector | `docs/03_System_Design/ADR/ADR-002_Vector_Database.md` |
| C9 | Why API keys, not SSO? | LIVE + FILE | P01 (refusal), P02 (roles). Test: `backend/tests/unit/test_api_auth.py` | `docs/03_System_Design/ADR/ADR-015_Human_Authentication_MFA_and_Signed_Approvals.md` |
| C10 | Zero-days? | DOC/RESULT | No claim; point at the limitation | `docs/06_AI/Limitations.md` |
| C11 | Why are real incidents LIMITED? | DOC/RESULT + LIVE | P07 vs P06 show what a second vantage changes | `docs/10_Research/Evaluation.md`; `docs/10_Research/Detection_Coverage_and_Telemetry.md` |
| C12 | Priority weights arbitrary? | FILE + TEST | `backend/tests/unit/test_incident_priority.py` | `docs/03_System_Design/ADR/ADR-022_Deterministic_Incident_Priority.md`; `backend/app/modules/correlation/priority.py` |
| C13 | Own Sigma validator, not pySigma? | FILE + LIVE | UI: case workspace → **Detection rules** tab (candidates, approval, never deployed) | `docs/03_System_Design/ADR/ADR-012_Detection_Engineering_Capability.md`; `backend/app/modules/detection_engineering/sigma/` |
| C14 | Dependency safety? | FILE | pip-audit step in CI; supply-chain check script | `.github/workflows/ci.yml` (pip-audit step); `scripts/supply_chain_check.py`; `requirements.txt` |
| C15 | What would you do differently? | DOC/RESULT | Reflection only; nothing to demonstrate. The prepared answer is the evidence | `D:\MINOR_SEM7\AISOP_Panel_Question_Bank.md` (C15) |
| C16 | Could the model leak data? | TEST + FILE | `backend/tests/unit/test_output_guardrails_secret_leakage.py`; hosted model needs explicit acknowledgement | `docs/03_System_Design/ADR/ADR-016_Opt_In_Hosted_AI_Provider.md` |
| C17 | Show the gate code | FILE | Open the file; reason codes and fail-closed branch | `backend/app/modules/ai/guardrails/sufficiency_gate.py` |
| C18 | How long to production-ready? | DOC/RESULT | Pilot first | `docs/11_Deployment/Pilot_Plan.md`; `docs/06_AI/Limitations.md` |

## Part D. "This cheap product will shut down our business"

| Q | Question | Type | How to demonstrate | Evidence file |
|---|---|---|---|---|
| D1 | "It will shut down our business" | LIVE + FILE | P15 (no containment code, no shell, playbooks are text); P10/P11 (human approval before anything leaves) | `knowledge_base/playbooks/containment_decision_guide.md` (line 4: "AISOP never performs containment") |
| D2 | "It's cheap" | DOC/RESULT + TEST | Run any test subset live (A15); audit and ADR counts are documents | `D:\AISOP-Backups\AISOP_Dev_Logs\security_audit_20261207\Report1_Executive_Security_Assessment.md`; `docs/03_System_Design/ADR/` |
| D3 | "It has no URL" | FILE | Internal-hostname template with placeholders | `deploy/nginx/nginx.conf`; `docs/11_Deployment/TLS_Reverse_Proxy_Guide.md` |
| D4 | "No CA certificate" | LIVE + FILE | Open `https://127.0.0.1:8443/` (self-signed, loopback only); show where the company certificate path goes | `deploy/nginx/nginx.local.conf`; `deploy/nginx/nginx.conf`; `docs/11_Deployment/TLS_Reverse_Proxy_Guide.md` |
| D5 | Low-risk pilot offer | DOC/RESULT | Read the plan's stop conditions | `docs/11_Deployment/Pilot_Plan.md` |

## Findings from the live run (2026-12-09)

**F1. The sensor key's case list answers 200 with an empty list, not 403.** `GET /api/v1/cases` uses `get_current_analyst` with no global-role check (`backend/app/api/v1/endpoints/cases.py`, `list_cases`; `GET /cases/awaiting-review` is the same). The list is scoped to the caller's assignments, and an ingest identity cannot be assigned, so no case is exposed. It is inconsistent with deny-by-default, though, and with the runbook's statement that the sensor is "blocked from case management" (`docs/11_Deployment/Viva_Demo_Identity_Runbook.md`). Create (`POST /cases`) and the alert queue correctly return 403. **Reported, not changed.** If the owner wants it, the fix is a role check like `can_create_case` on the two list routes.

**F2. Demo cases computed before suff-v7 are stale, and are expected to drop to LIMITED if re-run.** Demo 1, Demo 5 and Demo 7 show SUFFICIENT, but their stored runs use rule `suff-v6` and report `stale_evidence: true`. In suff-v7 (ADR-028), evidence that all arrived through one authenticated key is capped at `SAME_SUBMITTER_ONLY`. On this date, the first P07 attempt (Scenario A shape, every record imported with the analyst key) returned LIMITED `SAME_SUBMITTER_ONLY`. The demo cases were built the same way. The old demo cases were not re-run, to avoid writing to them. **Resolved for the panel by design (ADR-028):** `scripts/seed_panel_demo.py` creates Demo 1A (the same invoice chain, one submitter: LIMITED `SAME_SUBMITTER_ONLY`, verified live) and Demo 1B (independent sources: SUFFICIENT, verified live). Present those, not the old Demo 1 ("P3 45" no longer applies). The 3-minute script in `D:\MINOR_SEM7\AISOP_Complete_Guide.md`, `AISOP_Viva_Prep.md` and `AISOP_Panel_Question_Bank.md` (A16) still says "Demo 1, P3 45" and must be updated by the owner.
