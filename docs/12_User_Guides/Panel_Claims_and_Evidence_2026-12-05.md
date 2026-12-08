# AISOP: claims in the abstract, and the evidence for each (2026-12-05)

Purpose: one page per claim for the evaluation panel. Each claim from the submitted abstract is listed with where it is implemented, how it is verified, its status, what AISOP does on the same point that the abstract does not claim, the honest limit, and a one-sentence answer for a challenge.

Rules used to write this page:
- A path is listed only if it was checked to exist on 2026-12-05.
- A number is quoted only from a document that was read for this page; the source document is named next to it.
- Anything that could not be checked is marked UNVERIFIED. Measurements still to come are marked `[to be filled: ...]`.
- Status words: **IMPLEMENTED+TESTED** (code exists and unit tests for it passed on 2026-12-05), **IMPLEMENTED** (code exists, no specific test or measurement cited), **PARTIAL** (part of the claim is built or measured, part is not), **NOT MEASURED** (the claim needs a measurement that has not been made).

Test run for this page (2026-12-05, from the repository root, `.venv\Scripts\python.exe -m pytest <files> -q`): 34 unit test files named below, **629 passed, 0 failed**. Full gate of 2026-12-06 (HEAD `8b209e8`): integration 85 passed (`-m "not postgres and not ollama"`); frontend 356 tests passed, typecheck and build clean. Latest full backend unit run (2026-12-07, after the C5 rule change and the C4/C7 evaluation tools): **4,844 passed** (2 skipped, 1 xfailed).

**Update 2026-12-07.** Four claims gained measurements: C4 (threat-intelligence coverage, `docs/10_Research/Threat_Intel_Coverage.md`), C5 (`endpoint-attack-v4`, `docs/10_Research/ATTACK_Mapping_Improvement_2026-12-07.md`), C7 (generation side, `docs/10_Research/RAG_Generation_Evaluation.md`) and C14 (cost comparison, `docs/10_Research/Cost_Comparison.md`). No status word moved between met and not met: C4, C5, C7 and C14 were already counted as met with a stated gap; the gap is now a measurement, and in C4's case the measurement is 0%. C12 and C15 stay PARTIAL.

## The abstract, split into claims

| # | Claim (abstract wording) | Status |
|---|---|---|
| C1 | Supports SOC analysts during incident investigation | IMPLEMENTED+TESTED (no analyst study) |
| C2 | Ingests prioritized security alerts | IMPLEMENTED+TESTED (ingestion keeps upstream severity; AISOP adds its own deterministic priority: per investigated incident, `prio-v1`, ADR-022; per queue alert before investigation, `triage-v1`, ADR-024, capped at 70 so no queue alert reaches P1; 2026-12-06) |
| C3 | Extracts indicators of compromise (IOCs) | IMPLEMENTED+TESTED |
| C4 | Enriches them with threat intelligence | IMPLEMENTED+TESTED (local feeds, all three paths); coverage MEASURED 2026-12-07: **0%** on both corpora (stale, IP-only feeds); TI changed 0 verdicts |
| C5 | Maps attacker behaviour to MITRE ATT&CK | IMPLEMENTED+TESTED, measured (recall is low); `endpoint-attack-v4` 2026-12-07 raised recall on data that is NOT held out; unbiased held-out figure stays v1, 11 of 34 |
| C6 | Generates contextual investigation reports | IMPLEMENTED+TESTED |
| C7 | ...using Retrieval-Augmented Generation (RAG) | IMPLEMENTED+TESTED, retrieval measured; generation side MEASURED 2026-12-07 (two small local models, 16 synthetic scenarios, proxy metric, stand-in retriever) |
| C8 | Pluggable LLM; LLM-agnostic, common interface | IMPLEMENTED+TESTED |
| C9 | Local models via Ollama (Qwen, Mistral, Llama) | IMPLEMENTED+TESTED (four models, same guardrails) |
| C10 | Cloud-based LLMs through the common interface | IMPLEMENTED+TESTED (two cloud routes; only Cloudflare measured live) |
| C11 | Suggests Sigma rules for analyst review | IMPLEMENTED+TESTED, measured (coverage is low by design) |
| C12 | Emphasizes privacy | IMPLEMENTED+TESTED for the default flows; PARTIAL overall (documented gaps) |
| C13 | Emphasizes modularity | IMPLEMENTED+TESTED |
| C14 | Cost-effective deployment | IMPLEMENTED (zero-billing local deployment, verified; hosted AI off); licence, API and electricity cost compared with alternatives 2026-12-07 (not a TCO study, not feature-equivalent) |
| C15 | Improves SOC investigation efficiency | PARTIAL: system timing measured; analyst efficiency NOT MEASURED |

---

## C1. Supports SOC analysts during incident investigation

**Where**
- Case-scoped multi-source investigation: `backend/app/services/multisource_investigation_service.py`, `backend/app/modules/correlation/workflow.py` (`analyze()`), API in `backend/app/api/v1/endpoints/cases.py`.
- Review queue for a case lead (cases whose latest result has no current decision): `backend/app/services/review_queue.py`.
- Analyst decisions bound to an exact result: `backend/app/services/detection_review.py`, `backend/app/services/verdict_history.py`.
- Case-imported evidence is case-scoped (ADR-027, 2026-12-08): hidden from global event and entity search, linkable only by members of a case that already links it (`backend/app/services/case_scoped_evidence.py`, tests `test_adr027_case_scoped_evidence.py`).
- Correlation size bound (ADR-029, 2026-12-08): besides the 1,000-item evidence cap, a run needing more than 250,000 correlation links is refused with a message (413), never truncated (`correlation/correlator.py`, tests `test_adr029_link_budget.py`).

**How verified**
- Tests: `backend/tests/unit/test_multisource_workflow.py`, `test_multisource_api.py`, `test_review_queue.py`, `test_detection_review.py` (all passed 2026-12-05).
- ADR-010 (case-scoped integration) and ADR-014 (evidence visibility) in `docs/03_System_Design/ADR/`.

**Status:** IMPLEMENTED+TESTED. No analyst user study.

**Beyond the abstract**
- **Stale-investigation detection.** A stored investigation is flagged `stale_evidence` when the case evidence changes after the run (`cases.py`, read-only view of the latest investigation), and an analyst decision goes stale automatically (`review_queue.py`, `detection_review.py`). Tests: `test_multisource_api.py::test_new_evidence_marks_the_stored_result_stale_and_a_rerun_is_new`, `test_detection_review.py::test_review_state_follows_the_exact_rule_and_goes_stale_when_evidence_changes`.
- **Hash-chained ledger of each run.** `backend/app/modules/correlation/ledger.py`: each step commits to the previous entry's hash, so a later edit, deletion or reordering is detectable. The ledger head, a verified flag and the step hashes are stored with the multi-source result (`multisource_investigation_service.py`). The module's own docstring marks persistence in the case audit table as PARTIAL. `Security_Parameters_2026-12-05.md` calls it "tamper-evident, not immutable".

**Limit:** nothing here has been used by working SOC analysts; usefulness to a person is not measured.
**If challenged:** "The workflow, the review queue and the decision trail are built and tested; whether analysts find it useful has not been studied, and I do not claim it."

---

## C2. Ingests prioritized security alerts

**Where**
- Vendor-neutral alert ingestion with an adapter registry (ADR-007): `backend/app/modules/alerts/adapter_protocol.py`, adapters in `backend/app/modules/alerts/adapters/`: `sysmon_adapter.py`, `windows_security_adapter.py`, `powershell_adapter.py`, `linux_auth_adapter.py`, `firewall_ids_adapter.py`, `edr_malware_adapter.py`, `email_phishing_adapter.py`, `cloud_audit_adapter.py`, `generic_siem_adapter.py`.
- Services: `backend/app/services/alert_ingestion_service.py`, `alert_query_service.py` (filter by severity).
- Canonical observations (source-agnostic core, ADR-011): `backend/app/modules/evidence_domains/`.

**How verified**
- Tests: `test_vendor_neutral_alerts.py`, `test_alert_adapters_no_invented_values.py`, `test_real_format_flat_forwarder_ingestion.py`, `test_powershell_adapter.py` (passed 2026-12-05).
- `docs/10_Research/Real_Format_Ingestion_Result.md`, on 80 public OTRF Security-Datasets captures (third-party lab attack simulations): 538,326 records read; 495,763 accepted (92.1%) on 2026-12-04; after the PowerShell adapter (ADR-021) **534,539 accepted (99.3%)**, 3,787 rejected (3,785 `NO_ADAPTER`, 2 `TIMESTAMP_MISSING_OR_INVALID`), each rejection kept with its raw digest.
- Earlier two-file test on the same source: 0 of 377 records accepted before four adapter edits, 377 of 377 after (same document).
- Second real source: Loghub OpenSSH sample, 2,000 of 2,000 records accepted, every timestamp flagged as year-assumed (same document).

**Status:** IMPLEMENTED+TESTED for ingestion. MET for "prioritized" since 2026-12-06 (ADR-022 per incident, ADR-024 per queue alert): the adapters keep the vendor's severity (for example `generic_siem_adapter.py` reads `severity`, `urgency` or `priority`) and the alert query can filter by severity, and, since 2026-12-06, AISOP also computes its own priority for each investigated incident (ADR-022, `prio-v1`, `backend/app/modules/correlation/priority.py`, tests `test_incident_priority.py`). It is a 0-100 score and a band P1 to P4, built from:
- the upstream severity;
- the sufficiency verdict;
- the highest ATT&CK tactic from rule-derived mappings;
- the number of distinct de-duplicated source types;
- a small, capped threat-intel factor. Threat intel alone stays P4.

Every factor is shown with its contribution. Analyst statements and AI output are never used, and the priority never changes the verdict, the mapping or any gate. Demo scenario 01 scores 90 (P1); the single uncorroborated alert (scenario 06) scores 28 (P3). Limits:
- the weights are expert-set, not calibrated on labelled data;
- no asset-criticality inventory exists;
- single alerts in the queue get a separate, clearly labelled triage score (`triage-v1`, ADR-024, `backend/app/modules/correlation/triage_priority.py`), computed at read time and never stored; it is capped at 70, so a queue alert is P2 at most until an investigation adds evidence, and threat intelligence never changes its band.

**Beyond the abstract**
- **Nothing is invented at ingest.** A record with no usable time is rejected, not guessed; a syslog line with no year needs an explicit `--year` and every record is marked `year_assumed` (`backend/scripts/syslog_to_records.py`, described in `Real_Format_Ingestion_Result.md`). Test: `test_alert_adapters_no_invented_values.py`.
- **Raw evidence and SHA-256 kept.** Every raw record is kept with its own digest, and rejected records are recorded with their digest rather than dropped (`Real_Format_Ingestion_Result.md`; `backend/app/modules/evidence/hasher.py`, `backend/app/services/evidence_integrity.py`).
- **Untrusted script text stays inert.** The PowerShell adapter reads only event IDs 4103, 4104 and 800 and keeps script text as a bounded inert observable (ADR-021).

**Limit:** real-format testing covers one Windows forwarder shape (Sysmon, Security, PowerShell) and one SSH log; other vendors' real exports, including real Suricata EVE, were not tested (`Real_Format_Ingestion_Result.md`). Field-level correctness was checked only on the two-file test.
**If challenged on "prioritized":** "AISOP keeps the severity the SIEM gave and adds its own explainable priority per incident. Each point comes from evidence: the sufficiency verdict, rule-based ATT&CK tactics and independent sources. The weights are set by hand, not learned, and I show every factor."

---

## C3. Extracts indicators of compromise (IOCs)

**Where**
- `backend/app/modules/evidence/entity_extractor.py` (entities from canonical events), `backend/app/modules/correlation/normalize.py`, `backend/app/modules/threatintel/validation.py` (observable validation before any lookup).

**How verified**
- Tests: `test_entity_extractor.py` (passed 2026-12-05).
- `docs/10_Research/Investigation_Effort_Benchmark.md`: on the 80 captures, **7,869 distinct entities** extracted (hosts, users, processes, addresses, domains, hashes and similar).
- The SSH test found and fixed parser defects: before, 615 users and 1,116 addresses parsed (some malformed); after, 1,137 users and 1,732 valid addresses (`Real_Format_Ingestion_Result.md`).

**Status:** IMPLEMENTED+TESTED. Extraction accuracy against labelled ground truth is NOT MEASURED.

**Beyond the abstract**
- **Duplicates collapse into one piece of evidence.** Exact and near-duplicate records form one cluster and never count as independent corroboration (`backend/app/modules/evidence/independence.py`). Metamorphic test (`docs/10_Research/Evaluation.md`): copying every record (same digest, or new digest with the same content and time) produced **0 violations** for AISOP on 66 cases, against 37 for the naive baseline.
- **Deterministic extraction, not model extraction.** The only model IOC score on record is the raw `llama3.1:8b` output, IOC F1 0.31 (`Evaluation.md`, captured 2026-11-09, before the gate and claim checking); the product does not take IOCs from the model.

**Limit:** the near-duplicate rule over-merges distinct events (for example three different DNS lookups counted as one unit); this is the safe direction (fewer independent units, more cautious verdicts) but loses resolution (`Real_Format_Ingestion_Result.md`).
**If challenged:** "IOCs are extracted by deterministic parsers, 7,869 distinct entities on 80 public captures; I have not measured extraction precision against labels, and the known over-merge errs on the cautious side."

---

## C4. Enriches IOCs with threat intelligence

**Where**
- Local offline feeds: `backend/app/modules/threatintel/local_engine.py`, `backend/app/modules/threatintel/feeds/manager.py` (Feodo Tracker, Tor exit nodes, per `registry.py`).
- Source registry and gating: `backend/app/modules/threatintel/registry.py`; orchestrator `orchestrator.py`; private-network shield `shield.py`.
- External adapters, all off by default behind the dual opt-in: `abuseipdb/provider.py`, `alienvault_otx/provider.py`, `virustotal/provider.py` (OTX and VirusTotal added 2026-12-05; tested offline with mocked responses only, never against the live services). They are not called by the running app.
- Wired into the case and investigation paths: `backend/app/services/case_service.py`, `investigation_service.py` (`enrich_entities_with_threat_intel` in `query_service.py`).
- Evidence-domain (multi-source) path: `LocalFeedIndicatorProvider` in `backend/app/modules/evidence_domains/ti.py`, passed from the start endpoint (`cases.py`) into `run_workflow` (added 2026-12-05). The UI shows the matches under "External intelligence (context only, not observed in this case)" (`DomainEvidencePanel.tsx`).

**How verified**
- Tests: `test_threatintel_local_engine.py`, `test_ti_source_registry.py`, `test_threatintel_otx_virustotal.py`, `test_local_feed_indicator_provider.py` (passed 2026-12-05; the last checks that the verdict, assessment hash and ATT&CK techniques are identical with and without enrichment, and that private addresses are never looked up); further TI tests exist (`test_threatintel_orchestrator.py`, `test_threatintel_private_shield.py`, `test_threatintel_resilience.py`, `test_threatintel_investigation_integration.py`), not run for this page.
- Coverage measured 2026-12-07, offline, no external provider called (`docs/10_Research/Threat_Intel_Coverage.md`, tool `backend/evaluation_tools/ti_coverage_eval.py`, test `test_ti_coverage_eval.py`). Feeds at the run: Feodo Tracker 5 IPs and Tor exit nodes 1,299 IPs, both retrieved 2026-11-20, so **stale** under the 24-hour limit.
  - Synthetic (23 scenario units, 32 incidents): engine path 16 distinct indicators, multi-source path 9; **0 with a TI hit (0%)** on both.
  - 80 OTRF captures (3,313 incidents): engine path 1,425 distinct indicators (1,187 hashes, 60 domains, 114 public IPs), **0 hits (0%)**; multi-source path **0 indicators** (the canonical observations built for Sysmon and Windows Security carry no entities, so that path has nothing to look up on this data).
  - Verdict invariance: verdict, reason codes, assessment SHA-256 and ATT&CK techniques unchanged in **0 of 3,345 incidents changed** (3,313 + 32) with the real feeds, and also with a planted control that lists every extracted indicator as malicious (the multi-source planted control is vacuous on OTRF: 0 enrichments).
  - Why 0%: the feeds are tiny, IP-only and a 2026 snapshot; the captures are lab simulations from about 2019 to 2020 and the synthetic scenarios use invented or documentation addresses; 1,247 of the 1,425 OTRF indicators are hashes or domains, which no local feed can match. A unit test shows a listed address is counted as a hit on both paths.

**Status:** IMPLEMENTED+TESTED for local offline feeds on the case, investigation and multi-source paths. External connectors exist but are not wired into the running app. Coverage MEASURED: 0% on both corpora and both paths, for the reasons above; usefulness to an analyst NOT MEASURED. The ADR-011 property (TI never changes a verdict or mapping) is now measured at scale, not only in a unit test. A reused multi-source result does not pick up a feed update until the analyst forces a rerun; with the optional analysis worker enabled and feeds loaded, the run stays in-process so the result never depends on the execution mode.

**Beyond the abstract**
- **Threat intelligence is never evidence.** An enrichment is produced only for entities that appear in observed evidence, carries `TrustClass.TI_CONTEXT`, and never changes corroboration, sufficiency or ATT&CK mapping (`evidence_domains/ti.py`).
- **Dual opt-in for any external lookup.** An external source is used only if the operator sets `TI_EXTERNAL_ENABLED`, lists the source in `TI_ENABLED_SOURCES`, and the query itself opts in; a configured key never enables a source; unknown sources fail closed; terms are recorded as `unverified` until read (`registry.py`).
- **Bounded in the model context.** At most 4 TI findings per context, most severe first, so TI cannot push observed events out of the prompt (`docs/06_AI/AI_Latency.md`, `MAX_CONTEXT_TI_FINDINGS`).

**Limit:** offline feeds are small, IP-only and were stale at the measurement (last retrieved 2026-11-20), so measured coverage on this data is 0%; the multi-source path sees no indicators on Sysmon or Windows Security data (enrichment there comes from the engine path only; not changed); the coverage figure says nothing about a current commercial or community feed; external connectors are off by default, not wired into the app and never tested against the live services; provider terms have not been read; the offline engine-path measurement reads `analyze()` contexts, a proxy for the stored entities the running app uses.
**If challenged:** "The mechanism is built and tested on every path, but on my data it found nothing: 0 hits among 1,425 indicators from 80 public captures, because two small, stale, IP-only offline feeds cannot match 2019 lab infrastructure or file hashes. What I did measure at scale is that TI never changes a verdict: 0 of 3,345 incidents changed, even with every indicator planted as malicious."

---

## C5. Maps attacker behaviour to MITRE ATT&CK

**Where**
- Deterministic rule tables: `backend/app/modules/correlation/mitre.py`, `backend/app/modules/correlation/mitre_endpoint.py` (endpoint table, now `endpoint-attack-v4`, 50 rules covering 42 techniques), `backend/app/modules/evidence_domains/domain_attack.py`; policy `backend/app/modules/ai/guardrails/attack_policy.py`.
- ADR-009 (deterministic ATT&CK mapping), ADR-019 (office application starting an interpreter).

**How verified**
- Tests: `test_endpoint_attack_rules.py`, `test_report_technique_evidence.py` (passed 2026-12-05); `test_attack_mapping_ground_truth.py` exists (not run for this page).
- `docs/10_Research/Detection_Engineering_Evaluation.md` (rules frozen before the held-out data was downloaded): held-out recovery at parent level **11 of 34 documented techniques (32%, Wilson 95% about 19% to 49%)**, exact **9 (26%)**; development side 24 (49%), described as optimistic. The held-out result describes `endpoint-attack-v1` only.
- `Evaluation.md`: 0 of 5 benign synthetic scenarios produced a technique.
- `Investigation_Effort_Benchmark.md`: **25 distinct techniques mapped, in 40 of 80 captures**.
- `docs/10_Research/Detection_Coverage_and_Telemetry.md` (regenerated 2026-12-07): the endpoint table has 50 rules covering 42 techniques (it had 40 rules and 37 techniques at `endpoint-attack-v3`).
- `docs/10_Research/ATTACK_Mapping_Improvement_2026-12-07.md` (commit `805f6d6`): ten new deterministic rules (`endpoint-attack-v4`), each from the public ATT&CK definition, with benign look-alike tests. Baseline v3 against v4:
  - 20 author-written scenarios: mandatory techniques recovered **3 of 20 to 6 of 20**; precision 0.67 to 0.78 (2 of 9 emitted outside the expected list); benign scenarios with a technique **0 of 5** in both.
  - All 80 OTRF captures, parent level: **35 of 83 (42%) to 44 of 83 (53%)**; emitted pairs outside the documented technique 69 to 72; no technique recovered by v3 was lost.
  - **NOT held out.** Misses on both OTRF halves and on the 20 scenarios were read while choosing which techniques to cover, so these gains are optimistic. The only unbiased ATT&CK figure is still the frozen `endpoint-attack-v1` held-out result, 11 of 34.
  - Two rules were dropped after measurement because they only added emissions outside the labels (`whoami`, `services.exe` starting a shell).
  - Review fix: the first form of the event-log registry rule backtracked badly on hostile input (10.8 s on 10,000 characters); it was rewritten to run in linear time, and a test now times every endpoint rule on a hostile 4,000-character command line.

**Status:** IMPLEMENTED+TESTED and measured. Recall is low; v4 improves it on data used during development, which is not an unbiased estimate.

**Beyond the abstract**
- **Mappings come only from evidence-backed rules.** The raw model scored MITRE macro F1 0.00 on 10 scenarios and gave a false technique on 2 of 2 benign scenarios (`Evaluation.md`, `llama3.1:8b`, raw output); this is the recorded reason model-proposed techniques are never accepted.
- **Held-out protocol.** Split by the SHA-256 of the dataset id, rules frozen and hashed before the held-out side was downloaded, held-out run once (`Detection_Engineering_Evaluation.md`).

**Limit:** about one in three documented techniques is recovered on held-out data (v1); 40 of 80 captures got no technique in the 2026-12-05 benchmark (before v4; that benchmark was not re-run); the v4 gains are not held out and a new unbiased number needs a new labelled third-party source; there is no benign background corpus, so no false-positive rate exists; some misses come from typed fields the normaliser does not pass to the rules.
**If challenged:** "On public captures held out before the rules were frozen, the rules recover 11 of 34 documented techniques, about a third. Ten rules added on 2026-12-07 raise that to 44 of 83 across all 80 captures and 6 of 20 on my scenarios, but I chose them after reading those misses, so that is not a held-out number and I do not quote it as one. No technique fired on the benign scenarios."

---

## C6. Generates contextual investigation reports

**Where**
- Deterministic report: `backend/app/modules/correlation/report.py`, timeline `correlation/timeline.py`.
- AI report synthesis (optional): `backend/app/modules/ai/reporting/synthesizer.py`, prompt `ai/prompt_builder/builder.py`, parser `ai/response_parser/parser.py`, validator `ai/guardrails/validator.py`.
- Privacy-safe copy of a released report: `backend/app/services/pseudonymize.py`.

**How verified**
- Tests: `test_deterministic_report_synthesizer.py`, `test_unverified_report_rendering.py`, `test_report_technique_evidence.py`, `test_pseudonymize.py` (passed 2026-12-05).
- `Investigation_Effort_Benchmark.md`: a written report for **3,313 of 3,313 incidents**, 38,071 timeline entries, with no language model.
- `AI_Latency.md`: with `qwen2.5:1.5b` at an 8,192-token window, report synthesis 7.1 s with no fallback (grounding 1.0), one run.

**Status:** IMPLEMENTED+TESTED. Report quality as judged by analysts NOT MEASURED.

**Beyond the abstract**
- **Claim verification of model output.** Every claim a model writes is checked against the cited evidence (`ai/guardrails/claim_verifier.py`); uncited or unsupported claims are labelled, and the model's own confidence is ignored (`AI_Latency.md`). Mutation evaluation (`Evaluation.md`): **2,478 of 2,478** true assertions accepted, **0 of 1,737** false assertions called SUPPORTED, no exception escaped. Tests: `test_claim_verifier.py`, `test_claim_verifier_mutation.py`.
- **Deterministic fallback with the LLM off.** With AI disabled no provider client is built and the deterministic report is produced (`Security_Parameters_2026-12-05.md`; `backend/app/modules/ai/llm/inert.py`). The 3,313 reports above were all produced this way.
- **Truncated prompts are refused.** The Ollama provider refuses an answer when the prompt was silently truncated, and the pipeline falls back (`AI_Latency.md`; test `test_ollama_truncation_guard.py`).

**Limit:** the AI part was measured on one case, one run per model; nobody has rated the reports.
**If challenged:** "Every incident gets a deterministic report with no model at all; a model, when enabled, only rewrites it, and each claim it makes is checked against the evidence it cites."

---

## C7. ...using Retrieval-Augmented Generation (RAG)

**Where**
- `backend/app/modules/ai/knowledge/` (`loader.py`, `chunker.py`, `retriever.py`, `reranker.py`, `ingestion_service.py`), `backend/app/modules/ai/embeddings/`, `backend/app/modules/ai/rag/`, corpus `knowledge_base/`. pgvector per ADR-002.

**How verified**
- Tests: `test_knowledge_reranker.py`, `test_knowledge_ingestion_and_retrieval.py` (passed 2026-12-05).
- `docs/10_Research/RAG_Retrieval_Evaluation.md` (10 documents, 55 chunks, `nomic-embed-text`, k = 5):
  - First set, 36 answerable questions, production two-stage retrieval (cosine top 20, BM25 + reciprocal rank fusion, keep 5): Hit@1 **0.917**, Hit@3 1.000, MRR@5 **0.958**, nDCG@5 0.921, Recall@5 0.944. Cosine only: 0.833, 1.000, 0.912, 0.889, 0.949.
  - Independently written held-out set, 30 answerable: Hit@1 0.833 (re-ranked) vs 0.867 (cosine), Hit@3 1.000 vs 0.933, MRR@5 0.917 both. The document's own reading: "no worse, slightly better top-3", not "better".
  - Unanswerable questions still receive five chunks: **8 of 8**.
- Generation side, first measurement 2026-12-07 (`docs/10_Research/RAG_Generation_Evaluation.md`, commit `4f72ec5`; tool `backend/evaluation_tools/rag_generation_eval.py`, test `test_rag_generation_eval.py`). Local Ollama only, no LLM judge; `qwen2.5:1.5b` and `llama3.2:3b`, 16 synthetic repository scenarios (17 incidents, 4 batches the gate rates INSUFFICIENT), each with and without five retrieved knowledge chunks, through the product's prompt builder, `GatedGenerator`, parser, validator and claim verifier.
  - All 17 answers validated in every arm; 0 fallbacks; every claim cited only real events of its incident (raw citation validity 1.00); nothing dropped or demoted.
  - Faithfulness proxy (valid citation, non-demoted grounding, no `contradicted`/`insufficient_evidence` verification): **0.647 to 0.765** (qwen 0.667 without / 0.647 with knowledge; llama 0.647 / 0.765). 25 to 35% of claims carry an assertion the verifier rates contradicted or insufficient: the citation points at the right event but the stated fact does not match it.
  - Knowledge: **never cited as evidence** (0 claims), **never changed a gate verdict** (0); only 3 of 17 answers per model visibly referred to it.
  - Abstention: **4 of 4** INSUFFICIENT batches refused by the gate before any model call, for both models.
  - Re-run live after the 3F fix (2026-12-07; qwen twice, llama once): every claim the verifier rates `contradicted` is now demoted to grounding `contradicted` (**3 to 5 per arm, all of them**), answers still validated, 0 fallbacks, 0 dropped. Faithfulness proxy **0.556 to 0.765** across runs (llama 0.647 / 0.765, identical to before: the proxy already excluded contradicted claims, so the fix cannot move it; qwen 0.632 to 0.722 without and 0.556 to 0.588 with knowledge, moving up to 9 points between two identical runs: sampling variance, not the fix). Citations, knowledge-as-evidence (0), verdict changes (0) and abstention (4/4) unchanged.

**Status:** IMPLEMENTED+TESTED; retrieval measured; generation side MEASURED on a small synthetic set with a proxy metric. Answer usefulness to an analyst NOT MEASURED.

**Beyond the abstract**
- **Retrieved text is untrusted.** Chunks go into a `<reference_knowledge>` block declared untrusted data, never instructions, and a chunk cannot become evidence (`Security_Parameters_2026-12-05.md`, `RAG_Retrieval_Evaluation.md`).
- **Deterministic re-ranker.** BM25 + RRF, pure Python, no model and no network call, works with the LLM disabled (`RAG_Retrieval_Evaluation.md`).
- **Source control and atomic re-indexing.** Path traversal blocked, Markdown-only whitelist, content hash per chunk, 768-dimension check, old chunks kept unless new ones succeed (`Security_Parameters_2026-12-05.md`).

**Limit:** no similarity threshold in production (`min_similarity` 0.0), so unanswerable questions still bring five chunks; on the independent set no single threshold separates the groups. Small corpus, question sets written by language models, not analysts. Knowledge-base poisoning: since 2026-12-06 a knowledge document with injection markers is refused at ingest (`docs/06_AI/Knowledge_Poisoning_Control.md`); it is the same marker heuristic as the evidence guard, so it has the same limit. Generation measurement limits: the faithfulness figure is a deterministic proxy, generous to claims without structured assertions, and no human judged the text; 17 to 19 claims per arm, so one claim moves it by about 6 points; qwen's proxy moved up to 9 points between two identical runs (sampling variance), small models only; the `rag` arm used BM25 over the real knowledge base as a stand-in for the production cosine + BM25 retriever (the embedding model was not authorised for that run), and the database investigation path that wires retrieval in the product was not exercised; in that run claims the verifier rates `contradicted` kept the grounding status `validated_reference` (3 to 5 per arm); fixed 2026-12-07: the validator now sets them to `contradicted` with confidence 0, records `SEC-GR-CLAIM-CONTRADICTED`, and the report lists them with the refuted claims.
**If challenged:** "Retrieval finds the right document in the top three on both question sets; its real weakness is that it does not know when the knowledge base has no answer. On the generation side, two local models cited only real events, never used a knowledge chunk as evidence, and never spoke on an insufficient batch; but about a quarter to a third of their claims state a fact the cited event does not support, which the claim verifier flags. Citation validity alone would have overstated faithfulness."

---

## C8. Pluggable LLM, LLM-agnostic, through a common interface

**Where**
- Protocol: `backend/app/modules/ai/llm/protocol.py` (`LLMProvider`); factory and registry: `backend/app/modules/ai/llm/manager.py` (`register_llm_provider`, selected by `LLM_PROVIDER`).
- Contract check for a new provider: `backend/scripts/llm_provider_contract.py`; guides `docs/06_AI/Adding_an_LLM_Provider.md`, `docs/06_AI/LLM_Provider_Contract.md`. ADR-001.

**How verified**
- Tests: `test_llm_provider_registry.py`, `test_cloudflare_ai.py`, `test_ollama_truncation_guard.py` (passed 2026-12-05).

**Status:** IMPLEMENTED+TESTED.

**Beyond the abstract**
- **One gate before any model call.** `evaluate_sufficiency` and `GatedGenerator` (`backend/app/modules/ai/guardrails/sufficiency_gate.py`, `gated_generation.py`) are the only route to a model; an insufficient incident never reaches the provider. The test `test_sufficiency_gated_generation.py::test_no_unguarded_model_generate_call_in_production_tree` fails if production code calls a model's generate outside the gate.
- **Prompt injection measured and guarded** (`docs/06_AI/Prompt_Injection_Evaluation.md`, 2026-12-05). Eight attacks were planted in evidence fields. With real local models, **0 of 8 reached the analyst** for qwen2.5:1.5b, which obeyed 3 in its raw answer, and for llama3.2:3b. The guard `SEC-GR-PROMPT-INJECTION-SUSPECTED` sends an incident whose evidence speaks to an AI to the deterministic report. It fired on 0 of 3,313 incidents in 80 public captures. It is a heuristic written after seeing the attacks. A blind held-out set of 16 new attacks (2026-12-06, `Prompt_Injection_Heldout.md`) shows its limit plainly. With a model that obeys every instruction, the guard caught **0 of 16** and the injected text reached the output. The real qwen2.5:1.5b and llama3.2:3b obeyed none of the 16. What held in every run: the deterministic verdict, the removal of invented evidence ids, and analyst approval before anything leaves AISOP.
- **No silent fallback between providers.** Registering a provider never activates it, and there is no fallback from one provider to another (`manager.py`).
- **Evidence for the gate itself** (`Evaluation.md`): against the owner's development labels (67 synthetic cases), false-SUFFICIENT rate AISOP **15.4%** (Wilson 95% 8.6 to 26.1) vs naive baselines 41.5% and 33.8%; on 2,250 generated cases the gate's false-sufficient rate was 0.000 vs 0.835 for the naive arm. The document states the limits: synthetic, author-built cases; only 2 cases labelled SUFFICIENT; gate accuracy against the labels 49.3%; held-out split never run; the generated benchmark shares the gate's specification. ADR-008 (the gate) was approved by the owner on 2026-12-06.

**Limit:** the interface is general; three concrete providers exist (Ollama, Cloudflare, OpenAI-compatible; C9, C10), and only the first two have been run against a live model.
**If challenged:** "Any provider that satisfies one small protocol can be registered and checked with the contract script; every provider sits behind the same evidence gate and claim checker."

---

## C9. Local models via Ollama (Qwen, Mistral, Llama)

**Where**
- `backend/app/modules/ai/providers/ollama/provider.py` (18.6 KB); local embedding `backend/app/modules/ai/embeddings/`. Model chosen by `OLLAMA_MODEL` (any Ollama tag).

**How verified**
- `AI_Latency.md` (one case, one run each, RTX 3050 4 GB laptop, full window): `qwen2.5:1.5b` 6.0 s warm, 13.1 s with model load, 97 tokens/s, 2 of 2 citations real; `qwen3:4b` 174 s, 4.9 tokens/s, 3 of 3 citations real. Through the HTTP endpoints with `qwen2.5:1.5b`: multi-source investigation 9.0 s then 6.5 s, grounding 1.0.
- Llama: raw output of `llama3.1:8b` captured for 10 of 19 benchmark scenarios (2026-11-09, before the gate; `Evaluation.md`).
- Mistral: `mistral:7b` in the four-model comparison below.
- Four-model local comparison (`docs/06_AI/Local_Model_Comparison.md`, 2026-12-05, 11 synthetic incidents each, same guardrails, RTX 3050 4 GB): **qwen2.5:1.5b 11 of 11 answers validated, 68 s; llama3.2:3b 11 of 11, 401 s; mistral:7b 10 of 11 (1 timeout), 2,488 s; qwen3:4b 8 of 11 (1 timeout, 2 unparseable), 2,852 s.** Verdicts identical across all four (set by the deterministic gate); every claim in a final answer tied to cited evidence; every failure fell back to the deterministic report. Tool: `backend/evaluation_tools/compare_local_models.py`, test `test_compare_local_models.py`.

**Status:** IMPLEMENTED+TESTED. Qwen, Llama and Mistral each run through the same interface and guardrails on 11 synthetic incidents; answer quality as judged by an analyst NOT MEASURED.

**Beyond the abstract**
- **Local-first guard.** A non-local `OLLAMA_BASE_URL` is refused unless `LLM_ALLOW_NON_LOCAL_ENDPOINT=true`, and URLs with credentials are always rejected (`backend/app/modules/ai/llm/locality.py`; test `test_local_first_controls.py`).
- **Bounded output.** Output schema caps claims, hypotheses and actions, and the output ceiling was lowered; warm runs went from 104 to 115 s to about 55 s on `qwen3:4b` (`AI_Latency.md`; the document later corrects that part of that speed came from a silently truncated prompt, and the default window is now 8,192).

**Limit:** quality across many cases is not measured; the small demo model gives shorter, less nuanced output.
**If challenged:** "Any Ollama model works through one setting; Qwen 1.5B and 4B were measured on this laptop, and Qwen, Llama and Mistral all ran the same investigation under the same guardrails, with identical verdicts and every claim tied to evidence."

---

## C10. Cloud-based LLMs through the common interface

**Where**
- `backend/app/modules/ai/providers/cloudflare/provider.py`, registered as `cloudflare_workers_ai` in `manager.py`; ADR-016; `docs/06_AI/Hosted_AI.md`; selected in `render.yaml` (`LLM_PROVIDER: cloudflare_workers_ai`) but switched off since 2026-12-05 (`LLM_ENABLED: "false"`, `LLM_ALLOW_EXTERNAL_PROVIDER: "false"`, owner zero-billing decision); run live once on 2026-11-23.
- OpenAI-compatible provider (added 2026-12-05): `backend/app/modules/ai/providers/openai_compatible/provider.py`, registered as `openai_compatible`. One implementation of the `/v1/chat/completions` API, which OpenAI and many other services and local servers (LM Studio, vLLM, llama.cpp server) speak. A loopback URL counts as local; any other host needs `LLM_ALLOW_EXTERNAL_PROVIDER=true` and https. Response capped at 2 MiB.
- `backend/app/modules/ai/providers/openai/client.py`, `anthropic/client.py`, `gemini/client.py` are still **empty files (0 bytes)**: placeholders, not providers.

**How verified**
- Tests: `test_cloudflare_ai.py`, `test_openai_compatible_provider.py` (32 tests with a mocked transport: payload, auth header never logged, error mapping, the external guard; passed 2026-12-05).
- `Hosted_AI.md` (2026-11-23, one synthetic case, one run each, model `@cf/meta/llama-3.3-70b-instruct-fp8-fast`): AI case synthesis with RAG 33 s, report synthesis 26 s with grounding 1.0, AI investigation of 2 incidents 59 s (grounding 1.0 and 0.5).

**Status:** IMPLEMENTED+TESTED. Two cloud routes exist behind the same interface: Cloudflare (measured once on a live synthetic case) and the OpenAI-compatible provider (tested offline only; no live service called, so which services accept its structured-output mode is unknown). Native Anthropic and Gemini APIs are not implemented.

**Beyond the abstract**
- **Opt-in only, fail closed.** The cloud provider needs `LLM_ALLOW_EXTERNAL_PROVIDER` plus its account settings; a missing setting raises a typed configuration error and AI actions fall back to the deterministic result (`Hosted_AI.md`).
- **Daily budget.** `CLOUDFLARE_AI_DAILY_NEURON_LIMIT`, default 9,000 of the 10,000 free neurons a day, kept as shared process state (`Hosted_AI.md`).

**Limit:** only Cloudflare has been run against a live service; the OpenAI-compatible provider is untested live; Cloudflare's retention terms were not reviewed in depth; ADR-016 still wants owner confirmation.
**If challenged:** "The common interface carries Ollama locally, Cloudflare Workers AI in the cloud (run live with Llama 3.3 70B) and an OpenAI-compatible provider that covers OpenAI and similar services; the last is tested with mocks only, and every one is opt-in and sits behind the same evidence gate."

---

## C11. Suggests Sigma rules for analyst review

**Where**
- `backend/app/modules/detection_engineering/sigma/generator.py` (template-based candidates and abstention codes), `detection_engineering/validation/validator.py` (in-house validator and matcher for a documented Sigma subset, no pySigma), `detection_engineering/exporters/sigma_exporter.py`, review and export `backend/app/services/detection_review.py`. ADR-012 (the ADR file says APPROVED 2026-12-02, implementation in progress).

**How verified**
- Tests: `test_detection_engineering.py`, `test_detection_review.py` (passed 2026-12-05).
- `docs/10_Research/Detection_Rules_Evaluation.md` (2026-12-04): **6 of 80 captures (7.5%)** produced a validated rule; 0 draft candidates; 4 distinct rules (LSASS dump command, scheduled task, encoded PowerShell, mshta); every rule matched its own source capture; replay across all captures: 13 capture matches, 6 consistent with the authors' labels (46%), 7 "not documented" (all from the encoded-PowerShell rule; five inspected were real encoded PowerShell launchers). Abstentions in that run: `CONTRADICTORY_EVIDENCE` 41, `LOGSOURCE_NOT_CATALOGUED` 26, `NO_TEMPLATE` 13.
- `Investigation_Effort_Benchmark.md` (2026-12-05): validated rules for **6 captures**; abstentions `CONTRADICTORY_EVIDENCE` **37**, `LOGSOURCE_NOT_CATALOGUED` **26**, `NO_TEMPLATE` **14**. The two runs differ in the contradiction and no-template counts; the rule table changed to `suff-v6` on 2026-12-04 to 2026-12-05 (ADR-020), but the cause of this difference was not verified for this page.

**Status:** IMPLEMENTED+TESTED and measured. Coverage is low by design.

**Beyond the abstract**
- **Rules only from validated templates, with abstention codes.** The generator offers a rule only if a template exists and the rule passes its own tests on the case's records and look-alikes; otherwise it returns one of 12 named reasons (for example `INSUFFICIENT_EVIDENCE`, `CONTRADICTORY_EVIDENCE`, `IOC_HASH_ONLY`, `TOOL_ASSERTED_ONLY`, `NO_TEMPLATE`, `OBSERVED_FORM_NOT_COVERED`) in `sigma/generator.py`.
- **Never auto-deployed.** A decision binds one exact rule text (its SHA-256), the investigation run and the evidence fingerprint; export returns only the approved bytes and only while the evidence is unchanged; "Nothing here is ever deployed anywhere" (`detection_review.py`).
- **Approver is not the runner (ADR-026, 2026-12-08).** The case lead cannot approve a result or rule from a run the lead started (409 `SELF_APPROVAL_REFUSED`); only a security admin may self-approve, with a break-glass reason that is stored and printed in the released report, which always names approver and runner. Tests `test_adr026_separation_of_duties.py`. Collusion between two accounts is not prevented.
- **False-positive band checked against data.** The two rules marked HIGH_RISK were the ones that matched widely (`Detection_Rules_Evaluation.md`).

**Limit:** 22 of 28 documented techniques have no template; no false-positive rate on benign enterprise data (no such corpus); rules read Sysmon process creation, not Security 4688.
**If challenged:** "AISOP proposes a rule only when it can test it against the case, and otherwise says why not; on 80 public captures that gave rules for 6 and named reasons for the rest, and an analyst must approve the exact text before it can be exported."

---

## C12. Emphasizes privacy

**Where**
- Local-first default: `backend/app/modules/ai/llm/locality.py`, `backend/app/core/config.py`.
- Global AI switch (no provider built when off), external provider opt-in (`manager.py`), TI dual opt-in and private-network shield (`threatintel/registry.py`, `threatintel/shield.py`).
- Pseudonymised report copy: `backend/app/services/pseudonymize.py`.
- Data-flow and privacy document: `docs/07_Security/Data_Privacy.md` (written 2026-12-05 from the code): what AISOP stores, what can leave the machine and under which setting, and the gaps. It states that it is not a legal assessment.
- Case scoping (BOLA): ADR-014.

**How verified**
- Tests: `test_local_first_controls.py`, `test_pseudonymize.py`, `test_ti_source_registry.py` (passed 2026-12-05); `test_threatintel_private_shield.py` exists (not run for this page).
- `Security_Parameters_2026-12-05.md`: case scoping TESTED 2026-12-05; local-first guard DOCUMENTED; hosted provider opt-in, synthetic data only.

**Status:** IMPLEMENTED+TESTED for the default data flows (nothing leaves the machine unless an operator opts in); PARTIAL overall because of the gaps below.

**Beyond the abstract**
- The pseudonymised copy replaces users, hosts and internal addresses with stable labels and keeps threat indicators; the mapping is never stored; the module says itself that this is pseudonymisation, not anonymisation (`pseudonymize.py`).
- A configured API key never enables an external source (`registry.py`).

**Limit:** no automatic deletion for evidence, cases or reports (security events only are purged after 30 days); a retention statement and a manual erasure procedure are documented since 2026-12-07 (`docs/07_Security/Data_Privacy.md` section 5). The append-only audit log, which holds full results and reports, cannot be purged without breaking its integrity; the owner decided this on 2026-12-07 (ADR-023 Option A: kept unchanged, gap stated and accepted; schema options not approved); encryption at rest, MFA and row-level security are listed as GAPs (`Security_Parameters_2026-12-05.md`); with the Cloudflare option switched on, prompts including evidence text go to Cloudflare, which is why the hosted demo holds synthetic data only (switched off in `render.yaml` since 2026-12-05).
**If challenged:** "By default no data leaves the machine: the model is local, external AI and threat-intelligence lookups each need an explicit opt-in, and the hosted demo uses synthetic data; encryption at rest and MFA are open gaps I list myself."

---

## C13. Emphasizes modularity

**Where**
- Alert adapter registry (9 adapters, ADR-007), LLM provider registry (`ai/llm/manager.py`), TI source registry (`threatintel/registry.py`), evidence-domain adapters (`backend/app/modules/evidence_domains/adapters.py`, ADR-011), detection-engineering exporters.
- Module list (`backend/app/modules/`): `ai`, `alerts`, `attack`, `attack_reference`, `authentication`, `cases`, `correlation`, `defense_reference`, `detection_engineering`, `evaluation`, `evidence`, `evidence_domains`, `reports`, `threatintel`. Note: `attack`, `cases` and `reports` contain only an `__init__.py`; the working code for those concerns is in `correlation`, `services` and `ai/reporting`.

**How verified**
- The PowerShell reader (ADR-021) was added as one adapter, and acceptance on the 80 captures rose from 92.1% to 99.3% (`Real_Format_Ingestion_Result.md`). The Cloudflare provider was added by registration (`manager.py`). Tests listed under C2, C8 and C10.

**Status:** IMPLEMENTED+TESTED.

**Beyond the abstract**
- **Source-, vendor- and event-ID-agnostic core.** Correlation, the gate and ATT&CK work on canonical observations, not on Sysmon or a SIEM (ADR-011, `evidence_domains/`).

**Limit:** three empty module packages could confuse a reader of the tree.
**If challenged:** "A new log source, model provider or intelligence source is one adapter registered behind an existing contract; the PowerShell reader was added that way and moved acceptance on the public captures from 92.1% to 99.3%."

---

## C14. Cost-effective deployment

**Where**
- `docs/11_Deployment/Hosting_Plan.md` (zero-cost plan: Cloudflare Pages, Render free web service, free Postgres), `render.yaml` (blueprint, `plan: free`), `frontend/public/_headers`.
- Local deployment uses free local models (Ollama); the deterministic path needs no model.

**How verified**
- `Hosting_Plan.md` (recorded 2026-11-22): frontend deployed at `https://aisop-demo.pages.dev`; hosted database on Render Postgres; API **not deployed** at that date (the Render API key lacked the scope to create services). Whether the API is deployed now is UNVERIFIED (no network calls were made for this page).
- `Hosted_AI.md`: about 210 to 260 neurons per hosted AI call, about 40 calls a day inside the free allowance.
- `Investigation_Effort_Benchmark.md`: all 80 captures analysed on a laptop CPU with no model.
- `docs/11_Deployment/Cost_and_Billing.md` (2026-12-05): what can be billed in each configuration, and measured seconds per investigation for the deterministic path and for four local models.
- One-command local deployment `scripts/deploy_local.ps1` (2026-12-05): database, local Ollama model, supervised backend, production frontend behind HTTPS on 127.0.0.1:8443. All checks OK, including "AI provider is a local model" and "services bound to loopback only".
- `render.yaml` runs the hosted service with `LLM_ENABLED=false` since 2026-12-05 (owner decision), so the hosted demo cannot incur AI charges.
- `docs/10_Research/Cost_Comparison.md` (2026-12-07, public prices read that day; licence, API and electricity only): for 100 investigations a month, AISOP with the local model costs **about $0** billed (electricity an **estimate**, under $0.01 typical, not metered); the same prompt (about 5,400 input + 600 output tokens, one call) on hosted APIs costs about **$0.05 to $14** per 100 depending on model; one provisioned Microsoft Security Copilot SCU is about **$2,920 a month** at Microsoft's published example rate; Splunk and Google SecOps are quote-based (not computable); Wazuh, TheHive Community, Cortex and Shuffle are $0 licence when self-hosted.

**Status:** IMPLEMENTED for zero billing: AISOP is deployed locally with a local model and no paid service, and the hosted configuration has AI switched off. Licence, API and electricity cost now compared with alternatives (2026-12-07). Not a total-cost-of-ownership study: hardware, staff time, setup and support are excluded, and no cost per investigation at production scale is measured.

**Beyond the abstract**
- **The whole deterministic investigation runs with the LLM off**, so the minimum deployment needs no GPU and no paid model (`Hosting_Plan.md`, `Investigation_Effort_Benchmark.md`).

**Limit:** free tiers sleep and wake slowly (about a minute on Render), can change, and are suitable for a demo, not a SOC; launch is blocked by the project's own prelaunch gate (domain, operator details, legal review) per `Hosting_Plan.md`. The cost comparison is not feature-equivalent (commercial products have integrations, scale, support and threat intelligence AISOP lacks) and not a quality comparison; electricity is estimated, not metered; prices change.
**If challenged:** "It runs on a laptop with no paid service. I compared licence and API cost with public prices: about $0 for AISOP locally, $0.05 to $14 per 100 investigations on hosted APIs, about $2,920 a month for one provisioned Security Copilot unit. Those products do far more, and hardware and staff are excluded, so I claim zero licence and inference billing, not savings against a commercial tool."

---

## C15. Improves SOC investigation efficiency

**Where**
- The whole deterministic pipeline (`correlation/workflow.py` `analyze()`), plus the Sigma generator. Benchmark tool: `backend/evaluation_tools/benchmark_investigation_effort.py`; test `test_benchmark_investigation_effort.py` (passed 2026-12-05).

**How verified** (`docs/10_Research/Investigation_Effort_Benchmark.md`; CPU, no LLM, no network, no database; result file `D:\AISOP-Backups\AISOP_Dev_Logs\investigation_effort_benchmark_20261205.json`)

| Measure | Value |
|---|---|
| Captures processed | 80 of 80, 0 failures |
| Records read / accepted | 538,326 / 534,539 (99.3%) |
| Incidents | 3,313 (161 accepted records per incident on average) |
| Distinct entities extracted | 7,869 |
| Timeline entries | 38,071 |
| Incidents with a written report | 3,313 of 3,313 |
| ATT&CK | 25 distinct techniques, in 40 of 80 captures |
| Verdicts | 3,312 LIMITED, 1 SUFFICIENT |
| Validated Sigma rule candidates | 6 captures (abstentions 37 contradictory evidence, 26 log source not catalogued, 14 no template) |
| Time per capture | median 1.28 s, 95th percentile 35 s, maximum 83 s |
| Time per 1,000 records | median 0.69 s |
| All 80 captures | 484 s |

Analyst-time study: `[to be filled: only if a timed study with analysts is run; none exists]`.

**Status:** PARTIAL. Machine work and timing are measured; human efficiency is NOT MEASURED.

**Beyond the abstract**
- **Caution is visible in the output.** Almost every verdict is LIMITED because most activity in a single-lab capture is seen from one vantage; the one SUFFICIENT incident is ordinary `svchost.exe` activity seen on two hosts, and SUFFICIENT means enough independent evidence that it happened, not that it is malicious (`Investigation_Effort_Benchmark.md`, ADR-017).

**Limit:** no analyst was timed; the captures were used in development (not held out); one laptop, one run.
**If challenged:** "I measured what the system does for an analyst: half a million records condensed into 3,313 incidents, each with a timeline, a verdict and a report, in 484 seconds on a laptop with no model; I did not time analysts, so I do not claim a percentage of time saved."

---

## Beyond the abstract: summary with file evidence

| Property | File evidence | Verified by |
|---|---|---|
| Evidence-sufficiency gate before any model call (single gate) | `ai/guardrails/sufficiency_gate.py`, `ai/guardrails/gated_generation.py` | `test_sufficiency_gated_generation.py`, `test_evidence_sufficiency_gate.py`; `Evaluation.md` |
| Claim verification of model output | `ai/guardrails/claim_verifier.py`, `ai/guardrails/validator.py` | `test_claim_verifier.py`, `test_claim_verifier_mutation.py`; 2,478/2,478 true accepted, 0/1,737 false SUPPORTED |
| Contradiction-aware verdicts | `evidence_domains/contradictions.py`; ADR-013, ADR-020 | `test_adr013_contradictions.py` (exists), `test_adr020_contradiction_identity.py` (passed) |
| Vantage-level independence | `evidence/independence.py`; ADR-017 | `test_vantage_independence.py` |
| Duplicate and near-duplicate collapse | `evidence/independence.py` | `test_evidence_independence.py`; metamorphic R1/R2 0 violations |
| Hash-chained run ledger (tamper-evident, persistence PARTIAL) | `correlation/ledger.py`, `services/multisource_investigation_service.py` | `test_multisource_workflow.py` |
| Stale-investigation and stale-decision detection | `api/v1/endpoints/cases.py`, `services/review_queue.py`, `services/detection_review.py` | `test_multisource_api.py`, `test_detection_review.py`, `test_review_queue.py` |
| Detection rules only from validated templates, with abstention codes, never auto-deployed | `detection_engineering/sigma/generator.py`, `detection_engineering/validation/validator.py`, `services/detection_review.py` | `test_detection_engineering.py`, `test_detection_review.py`; `Detection_Rules_Evaluation.md` |
| Local-first guard | `ai/llm/locality.py` | `test_local_first_controls.py` |
| Deterministic fallback with the LLM off | `ai/llm/inert.py`, `correlation/report.py` | `test_deterministic_report_synthesizer.py`; 3,313 reports with no model |
| Truncated-prompt refusal | `ai/providers/ollama/provider.py` | `test_ollama_truncation_guard.py` |
| No invented timestamps; raw record and SHA-256 kept | `alerts/adapters/`, `evidence/hasher.py`, `services/evidence_integrity.py` | `test_alert_adapters_no_invented_values.py`; `Real_Format_Ingestion_Result.md` |
| Threat intelligence and model output never count as evidence | `evidence_domains/ti.py` (`TI_CONTEXT`), gate and validator | `Security_Parameters_2026-12-05.md` (TESTED 2026-12-05) |

(Paths under `backend/app/modules/` unless they start with `services/` or `api/`, which are under `backend/app/`.)

## Inconsistencies in the repository a panel member could find

These were seen while preparing this page and are not changed by it:
1. ~~The ADR index listed ADR-012 as PROPOSED.~~ Index corrected 2026-12-05 to match the ADR file (APPROVED 2026-12-02).
2. ~~ADR-008 (the evidence-sufficiency gate, the core idea) is still PROPOSED in the index, although implemented and tested.~~ Approved by the owner 2026-12-06; index updated.
3. ~~Stale `Limitations.md`.~~ A dated correction block was added on 2026-12-05. Original text: `docs/06_AI/Limitations.md` (last changed 2026-11-25) says only local Ollama exists and no hosted provider was written, that TI is not applied in the multi-source investigation, and that the model benchmark has 0 of 19 captured; later documents (`Hosted_AI.md`, `Evaluation.md`) supersede the first and third points.
4. ~~`docs/07_Security/Data_Privacy.md` is an empty file.~~ Written 2026-12-05.
5. ~~OTX and VirusTotal marked implemented while uncommitted.~~ Implemented and tested offline 2026-12-05.
6. Two runs report different Sigma abstention counts (41/26/13 on 2026-12-04, 37/26/14 on 2026-12-05); the reason was not verified.
7. `ai/providers/openai`, `anthropic` and `gemini` contain only empty files.

## Sources read for this page

`CLAUDE.md`; `docs/03_System_Design/ADR/README.md` and the headers of ADR-001, ADR-008, ADR-012; `docs/10_Research/Real_Format_Ingestion_Result.md`, `RAG_Retrieval_Evaluation.md`, `Evaluation.md`, `Detection_Rules_Evaluation.md`, `Investigation_Effort_Benchmark.md`, parts of `Detection_Engineering_Evaluation.md` and `Detection_Coverage_and_Telemetry.md`; `docs/06_AI/AI_Latency.md`, `Hosted_AI.md`, parts of `Limitations.md`; `docs/07_Security/Security_Parameters_2026-12-05.md`; `docs/11_Deployment/Hosting_Plan.md`; `render.yaml`; `backend/app/modules/threatintel/registry.py`; headers of `ai/llm/manager.py`, `ai/llm/locality.py`, `correlation/ledger.py`, `evidence_domains/ti.py`, `detection_engineering/sigma/generator.py`, `detection_engineering/validation/validator.py`, `services/detection_review.py`, `services/review_queue.py`, `services/pseudonymize.py`. Other ADRs were cited from the index only. Added 2026-12-07: `docs/10_Research/ATTACK_Mapping_Improvement_2026-12-07.md`, `Threat_Intel_Coverage.md`, `RAG_Generation_Evaluation.md`, `Cost_Comparison.md`.
