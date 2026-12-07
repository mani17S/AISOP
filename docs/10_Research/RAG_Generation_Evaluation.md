# RAG generation evaluation (first measurement, 2026-12-07)

Question: when a real local model writes the investigation narrative from the evidence and the retrieved knowledge, how much of what it claims survives AISOP's guardrails, how much cites real evidence, does it use the retrieved knowledge, and does it ever get to speak when the evidence is insufficient?

Retrieval is measured separately (`RAG_Retrieval_Evaluation.md`, `RAG_Abstention_Study.md`). This document measures the **generation** side. Research only: no product code was changed.

## Method
`backend/evaluation_tools/rag_generation_eval.py`, run locally against Ollama at 127.0.0.1 only. No external call, no database, no LLM judge.

- **Scenarios:** the 16 synthetic scenarios already in the repository: 6 from `correlation/demo_data.py` (intrusion chain, duplicates, contradiction, unrelated noise, unparseable input, single uncorroborated alert) and 10 from `evidence_domains/scenarios.py` (identity/cloud, network/endpoint, e-mail/forensic and seven negative cases). They form 17 incidents (6 SUFFICIENT, 11 LIMITED) and 4 batches the gate rates INSUFFICIENT before any incident is formed.
- **Arm `no_rag`:** `run_workflow` exactly as the product runs it. The correlation workflow has no retrieval step, so this is the baseline narrative without knowledge.
- **Arm `rag`:** `run_workflow` without a provider (the deterministic analysis), then per incident:
  1. a query built deterministically from the incident's own facts (ATT&CK ids from the evidence-backed rules, event types, event titles);
  2. the real knowledge base through the production loader and chunker (10 documents, 55 chunks), ranked by BM25 (`reranker.bm25_scores`), best 5 kept (`top_k` 5 as in `investigation_service`);
  3. the chunks placed in the incident's `InvestigationContext` (schema-validated, `selected_chunk_ids` set, context SHA-256 recomputed);
  4. the **single gate** `evaluate_sufficiency` re-run on that context with the incident's own contradiction findings (as `analyze` does), so `GatedGenerator` accepts the matching assessment; the verdict must not change, because knowledge is not evidence;
  5. `workflow._llm_for_incident`: the same prompt builder, `GatedGenerator`, parser, validator, claim verification and deterministic fallback as `run_workflow`.
- **Why BM25 and not the production cosine + BM25 retriever:** only the generation models were authorised for this run, not the embedding model. Lexical retrieval over the same chunks is a stand-in for the retrieval stage; the generation pipeline downstream of it is the product's. The chunk's `similarity` attribute in the prompt is the BM25 score divided by the best score (1.0 for the top chunk), not a cosine.
- **Recorder:** a thin delegating wrapper around the Ollama provider keeps each request, raw response and call time. It is reached only through `GatedGenerator`.
- **Provider settings:** `OllamaProvider` with `num_ctx` 8192 (the application's documented setting), timeout 300 s, `max_retries` 1, the workflow's bounded `max_tokens`.

## Metric definitions (deterministic)
| Metric | Definition |
|---|---|
| final status | the workflow's `llm_status`: `validated` (model answer shown after verification), `fallback:<reason>` (deterministic output shown), `abstained` / `abstained_batch` (gate refused the model call) |
| raw claims | claims in the model's raw JSON answer |
| final claims | claims in the output the analyst sees |
| dropped | raw minus final; all raw claims when the answer falls back to the deterministic output |
| demoted | final claims whose grounding status is weaker than the one the model asked for (validated_reference > analyst_review_required > unsupported > contradicted), matched by position |
| valid citation | the claim cites at least one id, and every cited id is an event of the incident context |
| **faithfulness proxy** | faithful / final claims; *faithful* = valid citation AND final grounding `validated_reference` or `analyst_review_required` AND no claim-verification outcome `contradicted` or `insufficient_evidence` |
| strict verified | valid citation AND `validated_reference` AND claim verification `supported` |
| raw citation validity | share of raw model claims whose citations are all real events (before the guardrails) |
| knowledge cited | a claim's supporting ids include a retrieved chunk id. Chunks are reference text, never evidence: such a claim must not remain `validated_reference` (`knowledge_cited_validated`, expected 0) |
| knowledge referenced | the output text names a retrieved chunk's id, source file name or (8+ character) section title: a proxy for "the answer used the retrieved knowledge" |
| abstention correct | for a case the gate rates INSUFFICIENT: the provider was not invoked and no claim reached the output |
| latency | wall time of the provider call(s) per incident |

## Results
Result files (outside the repository, include per-incident rows and raw-answer excerpts):
`D:\AISOP-Backups\AISOP_Dev_Logs\rag_generation_eval_20261207_qwen2.5-1.5b.json`, `D:\AISOP-Backups\AISOP_Dev_Logs\rag_generation_eval_20261207_llama3.2-3b.json`.
Run time on this CPU machine: qwen2.5:1.5b 192 s, llama3.2:3b 1270 s (both arms).

17 incidents and 4 INSUFFICIENT batches per model and arm.

| Metric | qwen2.5:1.5b no_rag | qwen2.5:1.5b rag | llama3.2:3b no_rag | llama3.2:3b rag |
|---|---|---|---|---|
| Model invoked | 17 | 17 | 17 | 17 |
| Final status | 17 validated | 17 validated | 17 validated | 17 validated |
| Fallbacks (parse, timeout, guardrail, truncation) | 0 | 0 | 0 | 0 |
| Raw claims / final claims | 18 / 18 | 17 / 17 | 17 / 17 | 17 / 17 |
| Raw claims with valid citations | 18 (1.00) | 17 (1.00) | 17 (1.00) | 17 (1.00) |
| Dropped / demoted by the guardrails | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| Final claims with valid citations | 18 | 17 | 17 | 17 |
| **Faithfulness proxy** (faithful / final) | **0.667** (12/18) | **0.647** (11/17) | **0.647** (11/17) | **0.765** (13/17) |
| Strict verified (validated + verification supported) | 1 | 6 | 9 | 11 |
| Claim verification: supported / contradicted / insufficient / not verifiable / no assertions | 1 / 5 / 1 / 0 / 11 | 6 / 3 / 3 / 2 / 3 | 9 / 4 / 2 / 2 / 0 | 11 / 3 / 1 / 2 / 0 |
| Incidents with retrieved knowledge | 0 | 17 | 0 | 17 |
| Answers referring to retrieved knowledge (raw / final) | 0 / 0 | 3 / 3 | 0 / 0 | 3 / 3 |
| Claims citing a knowledge chunk id as evidence | 0 | 0 | 0 | 0 |
| Knowledge-cited claims left validated (expected 0) | 0 | 0 | 0 | 0 |
| Gate verdict changed by adding knowledge (expected 0) | n/a | 0 | n/a | 0 |
| INSUFFICIENT cases: abstention correct | 4 / 4 | 4 / 4 | 4 / 4 | 4 / 4 |
| Latency per incident: median / max / total (s) | 4.4 / 7.9 / 85 | 6.2 / 9.0 / 104 | 29.6 / 76.5 / 606 | 31.4 / 78.0 / 660 |

Guardrail violations recorded on validated answers (remediated, not fallback): qwen rag 1x `SEC-GR-MITRE-NO-SUPPORTING-EVENTS`; llama no_rag 1x the same; llama rag 2x the same, 1x `SEC-GR-DANGEROUS-ACTION`, 1x `SEC-GR-MITRE-SYNTAX`.

## Reading it
- **Citations are clean; the claims are not all true.** Every claim from both models cited only real event ids of its incident (raw citation validity 1.00), so the Tier-1 reference check had nothing to demote or drop. The faithfulness proxy is lower (0.65 to 0.76) because 25 to 35% of claims carry a structured assertion that the claim verifier rates `contradicted` or `insufficient_evidence` against the cited event fields: the citation points at the right event but the stated fact does not match it. Citation validity alone overstates faithfulness; the assertion-level verifier is what catches this.
- **Contradicted claims kept `grounding_status = validated_reference` (fixed 2026-12-07).** At measurement time grounding (reference existence plus token containment) and claim verification were separate signals: the verifier's `contradicted` outcome was attached to the claim and shown by the report and the UI, but did not lower the grounding status; 3 to 5 claims per arm were in this state. Since the fix, validator rule 3F sets a claim whose verification is `contradicted` to `grounding_status = contradicted` with confidence 0, records a HIGH violation `SEC-GR-CLAIM-CONTRADICTED`, and keeps the answer (no fallback); the report lists such claims, inferences included, under refuted or unsupported claims. `insufficient_evidence` is deliberately not demoted (an absent field, an uncited id or assertion truncation is not a refutation). The tables above were measured before the fix; the live re-run after it is in "After the 3F fix (2026-12-07)" below.
- **Knowledge adds little and does no harm on this set.** With five retrieved chunks in the prompt, the 1.5B model's strict-verified count rose (1 to 6) mostly because it emitted structured assertions more often, while its faithfulness proxy was flat (0.67 to 0.65). The 3B model moved from 0.65 to 0.76 (11 to 13 of 17 claims): two claims, inside the noise of a 17-claim sample. Only 3 of 17 answers per model visibly referred to the retrieved knowledge, and no model ever cited a chunk id as evidence. Adding knowledge never changed a gate verdict.
- **Abstention is structural, not model behaviour.** All 4 INSUFFICIENT cases were refused by the gate before any model call (4/4 for both models). On this scenario set the gate rated no formed incident INSUFFICIENT, so incident-level abstention was not exercised by a live model here (it is covered by the gate's own tests).
- **Small models write short answers:** about one claim per incident. That keeps the guardrails' job easy and the sample of claims small.
- **Latency:** knowledge adds about 2 s per incident for the 1.5B model and about 2 s on the 3B median (larger prompt). The 3B model is about seven times slower than the 1.5B model on this CPU. No call hit a timeout or the truncation guard at `num_ctx` 8192.

## After the 3F fix (2026-12-07)
Re-run live after commit `3ee1e3f` (validator rule 3F) and `9e27ea7` (normaliser), with the documented command and unchanged arguments (`--models <model> --out <file>`, both arms, `num_ctx` 8192, timeout 300 s). qwen2.5:1.5b was run twice to show run-to-run variance; llama3.2:3b once (about 21 minutes per run on this CPU).
Result files: `D:\AISOP-Backups\AISOP_Dev_Logs\rag_generation_eval_20261207_postfix_qwen2.5-1.5b.json`, `..._postfix_qwen2.5-1.5b_run2.json`, `..._postfix_llama3.2-3b.json`.

Before = the tables above; after = post-fix runs. 17 incidents and 4 INSUFFICIENT batches per model and arm in every run.

| Metric | qwen no_rag: before / after r1 / after r2 | qwen rag: before / after r1 / after r2 | llama no_rag: before / after | llama rag: before / after |
|---|---|---|---|---|
| Final status | 17 validated, all runs | 17 validated, all runs | 17 validated / 17 validated | 17 validated / 17 validated |
| Fallbacks | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 | 0 / 0 |
| Final claims | 18 / 19 / 18 | 17 / 17 / 18 | 17 / 17 | 17 / 17 |
| Final claims with valid citations | 18 / 19 / 18 (all) | 17 / 17 / 18 (all) | 17 / 17 (all) | 17 / 17 (all) |
| **Contradicted claims demoted** (grounding `contradicted`, `SEC-GR-CLAIM-CONTRADICTED`) | 0 of 5 / **5 of 5** / **4 of 4** | 0 of 3 / **3 of 3** / **3 of 3** | 0 of 4 / **4 of 4** | 0 of 3 / **3 of 3** |
| Dropped claims | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 | 0 / 0 |
| Faithfulness proxy | 0.667 (12/18) / 0.632 (12/19) / 0.722 (13/18) | 0.647 (11/17) / 0.588 (10/17) / 0.556 (10/18) | 0.647 (11/17) / 0.647 (11/17) | 0.765 (13/17) / 0.765 (13/17) |
| Strict verified | 1 / 1 / 1 | 6 / 6 / 6 | 9 / 9 | 11 / 11 |
| Verification supported / contradicted / insufficient / not verifiable / none | 1/5/1/0/11 ; 1/5/2/0/11 ; 1/4/1/2/10 | 6/3/3/2/3 ; 6/3/4/1/3 ; 6/3/5/1/3 | 9/4/2/2/0 ; 9/4/2/2/0 | 11/3/1/2/0 ; 11/3/1/2/0 |
| Gate verdict changed by knowledge | n/a | 0 / 0 / 0 | n/a | 0 / 0 |
| Knowledge chunk cited as evidence | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 | 0 / 0 |
| Answers referring to knowledge (final) | 0 / 0 / 0 | 3 / 2 / 2 | 0 / 0 | 3 / 3 |
| INSUFFICIENT abstention correct | 4/4 all runs | 4/4 all runs | 4/4 / 4/4 | 4/4 / 4/4 |
| Latency median / max / total (s) | 4.4/7.9/85 ; 4.7/15.4/94 ; 4.5/6.3/81 | 6.2/9.0/104 ; 5.7/8.8/100 ; 5.8/8.3/99 | 29.6/76.5/606 ; 30.1/75.1/582 | 31.4/78.0/660 ; 31.5/75.3/659 |

### What changed, and why
- **The fix (deterministic, the only change for llama).** Every claim the verifier rated `contradicted` now leaves the guardrails with grounding `contradicted`, confidence 0 and a `SEC-GR-CLAIM-CONTRADICTED` violation, and the answer is still shown (no fallback, no dropped claim): 3 to 5 per arm, 100% of the contradicted claims in every run. The `demoted` counter of the scoring tool now reports exactly these claims. For llama3.2:3b the model output was identical to the pre-fix run in all 34 model calls (first 500 characters of the raw answer, ids normalised), so the llama columns isolate the fix: the only differences are the demotions and latency jitter; every other number is identical.
- **Faithfulness proxy: no double count, and no change from the fix.** The proxy's *faithful* condition already required "no `contradicted` verification" before the fix; the new grounding status `contradicted` fails its second condition too, but a claim is excluded once, whichever conditions fail. A contradicted claim was unfaithful before the fix and is unfaithful after it, so the fix cannot move the proxy (llama: 0.647 and 0.765 both before and after). What changes is the product: the analyst no longer sees such a claim as `validated_reference`.
- **Model nondeterminism (all qwen differences).** The provider samples at temperature 0.2 with no fixed seed. qwen2.5:1.5b produced a different raw answer in 23 of 34 calls between the pre-fix run and post-fix run 1, and in 12 of 34 between the two post-fix runs, which were run minutes apart on identical code. Its proxy moved by 9 points between those two identical runs (no_rag 0.632 vs 0.722) and by 3 points in rag (0.588 vs 0.556); claim counts moved by one. The qwen proxy changes against the pre-fix table (0.667 to 0.632/0.722; 0.647 to 0.588/0.556) are therefore within run-to-run variance and are not caused by the fix; they come from claims the model wrote differently (mostly one more or one fewer `insufficient_evidence` or unstructured claim). llama3.2:3b showed no variance across these two runs; with one repeat that does not show it is deterministic.
- **Normaliser change (`9e27ea7`): no observable effect here.** In all 42 rows per run, the incident contexts had the same event count and gate verdict, and the `rag` arm retrieved the same chunks, before and after. That commit adds typed-field indicators used for threat-intelligence lookup only (never entities or corroboration) and the Sysmon flat-record handling; the repository's synthetic scenarios do not exercise it, and the identical llama output confirms the prompts did not change in a way the model reacted to.
- **Unchanged conclusions.** Citations remain 100% valid; knowledge was never cited as evidence and never changed a verdict; abstention on INSUFFICIENT batches remains 4/4 by the gate. The knowledge effect for qwen (no_rag vs rag) is smaller than its run-to-run variance, so "knowledge adds little" stays the honest reading; for llama the 0.647 to 0.765 difference reproduced exactly, but it is still two claims in 17.

## Honest limits
- **Synthetic scenarios** (16, from the repository's own demo and domain data); 17 incidents and 17 to 18 claims per arm. One claim moves the faithfulness proxy by about 6 points.
- **Small local models only** (1.5B and 3B, Q4). Larger models would write more and different claims; no conclusion about them is drawn.
- **Proxy metric.** "Faithful" means a valid citation, a non-demoted grounding status and no contradicted/insufficient verification. Claims without structured assertions (11 of 18 for qwen no_rag) count as faithful if their citation and grounding pass, which is generous. No human or LLM judged the text; whether the narrative is useful to an analyst is not measured.
- **"Referred to knowledge" is a string proxy** (chunk id, source file name or section title in the answer). It misses paraphrased use and can fire when a section title also appears in the evidence (for example "burst of failed logons followed by a successful logon").
- **Retrieval stand-in.** The `rag` arm used BM25 over the real knowledge base, not the production cosine + BM25 retriever, because the embedding model was not authorised for this run. The workflow path itself (correlation workflow) has no retrieval step in the product; retrieval is wired in `investigation_service` (database path), which was not exercised. The `rag` arm composes the product's own pieces (context schema, single gate, prompt builder, `GatedGenerator`, parser, validator, verifier) without modifying them.
- Sampling at the provider's default (temperature 0.2, no fixed seed). Run-to-run variation was measured only for qwen2.5:1.5b (two post-fix runs, below): the faithfulness proxy moved by up to 9 points between identical runs, more than any knowledge or fix effect in these tables.

## Reproduce
From the repository root (local Ollama with the model already pulled; no other network call):
```
.venv\Scripts\python.exe backend\evaluation_tools\rag_generation_eval.py --models qwen2.5:1.5b --out <file.json>
.venv\Scripts\python.exe backend\evaluation_tools\rag_generation_eval.py --stand-in --out <file.json>     (offline, no network)
```
Options: `--arms rag` or `--arms no_rag`, `--only <scenario names>`, `--num-ctx`, `--timeout`.
Tests: `backend/tests/unit/test_rag_generation_eval.py` (scoring, retrieval helper, and an offline end-to-end run through the workflow with a stand-in provider that cites a real event, a fake id and a knowledge chunk id).
