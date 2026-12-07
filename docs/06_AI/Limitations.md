# Limitations

Written 2026-11-21. Everything here is a limit of the current prototype, stated plainly.

**Update 2026-12-05.** Several items below are out of date and are corrected here rather than deleted, so the history stays visible:
- *Synthetic data only:* no longer true. 80 public third-party attack captures (538,326 records, 99.3% accepted) run through the real adapters (`docs/10_Research/Real_Format_Ingestion_Result.md`, `Investigation_Effort_Benchmark.md`).
- *One provider:* a hosted opt-in provider (Cloudflare Workers AI, ADR-016) exists beside local Ollama; see `Hosted_AI.md`. Local models compared under the same guardrails: `docs/06_AI/Local_Model_Comparison.md` (qwen2.5:1.5b, llama3.2:3b, mistral:7b, qwen3:4b), plus an OpenAI-compatible opt-in provider.
- *0 of 19 scenarios captured:* see `Evaluation.md` for the current state.
- *RAG:* retrieval is measured (`docs/10_Research/RAG_Retrieval_Evaluation.md`, `RAG_Abstention_Study.md`); unanswerable questions still receive chunks.
- *Prompt injection:* a real-model harness now exists (`backend/evaluation_tools/prompt_injection_eval.py`); with a guard against instruction-like evidence; results for qwen2.5:1.5b and llama3.2:3b in `docs/06_AI/Prompt_Injection_Evaluation.md` (0 of 8 injections reached the final output for either). With a stand-in model that obeys every instruction, 2 of 8 reached the final output and the guard rejected 6. mistral:7b on the original 8 (2026-12-06): obeyed 0, reached the final output 0; 3 timed out, 4 rejected by the guard, 1 validated.

**Update 2026-12-06.**
- *Prompt injection, held-out:* on 16 blind attacks the guard caught 0 of 16 with a stand-in model that obeys every instruction (`docs/06_AI/Prompt_Injection_Heldout.md`); the real qwen2.5:1.5b and llama3.2:3b obeyed none. mistral:7b on the held-out 16 and qwen3:4b on both sets were not run: the run was stopped when the laptop ran low on memory, so no result exists. Knowledge documents containing injection markers are refused at ingest (`Knowledge_Poisoning_Control.md`), with the same heuristic limit.
- *Hosted demo:* `render.yaml` runs with `LLM_ENABLED=false` since 2026-12-05 (zero billing); the local deployment is `scripts/deploy_local.ps1`.

**Update 2026-12-07.**
- *Threat-intelligence coverage is 0% on the data we have* (`docs/10_Research/Threat_Intel_Coverage.md`). The offline feeds held 5 Feodo Tracker and 1,299 Tor exit-node IPs, both last retrieved 2026-11-20 and therefore stale; no domains, hashes or URLs. 0 hits among 16 synthetic and 1,425 OTRF indicators. TI changed 0 of 3,345 verdicts, also with every indicator planted as malicious. The multi-source path saw **no indicators on Sysmon or Windows Security data**; **fixed later the same day**: validated typed-field indicators (IPs, DNS names, MD5/SHA-1/SHA-256) are now looked up as context only (3,762 OTRF indicators, still 0 hits; 0 of 3,345 verdicts changed, also with all 6,949 + 21 planted matches). They are not entities and create no correlation link; they do feed the existing capped TI factor of the triage priority. Nothing is known about a current or commercial feed.
- *ATT&CK, `endpoint-attack-v4`* (`docs/10_Research/ATTACK_Mapping_Improvement_2026-12-07.md`): scenario recall 3 to 6 of 20 and OTRF 35 to 44 of 83, but **not held out** (the techniques were chosen after reading those misses). A later normaliser fix (flat records that name their provider keep their typed fields) raised scenario recall to 7 of 20 with no verdict change; OTRF unchanged. The unbiased figure is still `endpoint-attack-v1` held-out, 11 of 34. No benign background corpus, so no false-positive rate.
- *RAG generation* (`docs/10_Research/RAG_Generation_Evaluation.md`): the faithfulness figure (0.647 to 0.765) is a deterministic **proxy**, not a human or model judgement, on 16 synthetic scenarios, two small local models, one run each. The `rag` arm used a **BM25 stand-in** for the production cosine + BM25 retriever. Claims the verifier rates `contradicted` kept the grounding status `validated_reference` (3 to 5 claims per arm); **fixed 2026-12-07**: the validator now sets such a claim to `contradicted` with confidence 0, records violation `SEC-GR-CLAIM-CONTRADICTED`, and the report lists it with the refuted claims. `insufficient_evidence` still does not lower the grounding status. The figures above were measured before the fix.
- *Cost* (`docs/10_Research/Cost_Comparison.md`): licence, API and electricity only, electricity estimated; not a total-cost or feature-equivalent comparison.

Items marked (logged) are supported by a saved log; the others come from reading the source.

## Evidence and data
- **Mostly synthetic data.** The demo scenarios are author-built. Since 2026-12-05, 80 public third-party captures (OTRF Security-Datasets, Windows event logs) have run through the real adapters; exports from the other vendors the adapters name are still unverified.
- **Weak measured accuracy.** The owner labelled the 67 development cases (2026-11-25): the sufficiency gate agrees with 49.3 % of them, and an AI second reviewer agreed with the owner on only 6 of 17 (kappa 0.07), so the labels are not shown to be reliable. Only 2 cases are labelled SUFFICIENT. The held-out split is unlabelled and never run, and there is no human second reviewer (`docs/10_Research/Evaluation/Stage5_Evaluation_Report.md` section 8). Detection-rule recall on third-party captures is in `Detection_Engineering_Evaluation.md`; no false-positive rate exists.
- **Small rule coverage.** ATT&CK mappings come from evidence-backed rules only: 13 multi-source domain rules here when first written, and since then an endpoint rule table of 50 rules covering 42 techniques (`endpoint-attack-v4`, `docs/10_Research/Detection_Coverage_and_Telemetry.md`; the ten v4 rules are not held-out evaluated, `docs/10_Research/ATTACK_Mapping_Improvement_2026-12-07.md`). A mapping states that a rule fired on independent evidence, not that an attack occurred.
- **Class markers describe, they do not judge.** The marker states what kind of statement a record is (for example an analyst statement or AI inference). It says nothing about whether the record is correct.
- **Suricata EVE is synthetic-tested only.** The translator covers `alert`, `dns` and `flow` records; `http`, `tls`, `fileinfo`, `anomaly` and other event types are skipped, not interpreted. It was tested on hand-written records, not on output from a real Suricata sensor, and there is no live feed: a file is converted and imported on request.
- **Missing time is rejected, not guessed.** An alert with no usable event time is refused at ingest (logged: 13 tests). That keeps the timeline honest but means such alerts need fixing at the source.

## The AI layer
- **Three providers, two run live.** The AI layer is pluggable (see `Adding_an_LLM_Provider.md`): local Ollama (four models compared in `Local_Model_Comparison.md`), Cloudflare Workers AI (opt-in) and an OpenAI-compatible provider (opt-in; tested with mocked responses only). Cloudflare (Llama 3.3 70B) was run once against a live synthetic case on 2026-11-23 (`Hosted_AI.md`); the OpenAI-compatible provider has not been run live.
- **Optional and small.** The default is a small local Ollama model. With `qwen2.5:1.5b` on the demo laptop the AI explanation took about 8 s warm and 12 to 13 s cold for one case (a later measurement gives 6.0 s warm and 13.1 s with model load, `AI_Latency.md`), and one of its two incidents fell back to the deterministic output because the model did not return valid structured output (logged: `AI_LATENCY_RECORD.md`). Real-model prompt-injection results for two small models are in `Prompt_Injection_Evaluation.md`.
- **No claim of AI quality.** The model benchmark has 0 of 19 scenarios captured.
- **Retrieval (RAG)** is verified on PostgreSQL with a 7-document corpus, but it runs inside case synthesis only when the analyst supplies a query filter, and not in the deterministic investigation, and the corpus files are not yet committed.
- **Threat intelligence** from the offline local feeds is attached to the multi-source investigation as context only; it never changes the verdict or the ATT&CK mapping. A feed update does not refresh a stored result unless the investigation is rerun with `force`.

## Human control
- **Review record only, no export gate.** The case lead can approve or reject a stored multi-source investigation; the record is append-only, bound to the evidence it covered and goes stale if the evidence changes (tested offline and in 14 live checks on PostgreSQL, at API level). The multi-source report export is gated on an approved, unchanged result and each release is audited; the case-synthesis report path (client-side downloads in the report viewer) has no review step and is not gated. Nothing is sent outward automatically.

## Security and operations
- **Lab only.** Single process (in-memory rate limit and per-case locks), no queue, no metrics, no SSO, no retention policy, no restore drill, nothing deployed beyond the local demo.
- **Open advisories:** two development-server findings in the frontend toolchain (Vite high, esbuild moderate; the built site is not affected). `pip-audit` found none in the pinned Python list (logged).
- **Not penetration-tested.** The OWASP-mapped probes (33 offline, 18 live, logged) are a test suite, not an independent assessment.
- **Credential hygiene** for the hosted database is an owner action still open.
- **Stability of the demo host:** processes started from a tool session stopped silently at least twice on 2026-11-20 under memory pressure; the cause was not proven.

## What the prototype should not be used for
Real telemetry, real incidents, any production or enterprise claim, and any claim of novelty before the literature review in `docs/01_Project_Foundation/Research_Gap.md`.
