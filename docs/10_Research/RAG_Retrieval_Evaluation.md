# RAG retrieval evaluation (first measurement, 2026-12-05)

Question: when an investigation asks the knowledge base a question, does retrieval return the document that answers it, and what does it return when the knowledge base has no answer?

This measures **retrieval** only. It does not measure the language model's answer, and it does not measure the investigation's evidence grounding (that is the claim-verification evaluation).

## Method
`backend/evaluation_tools/score_rag_retrieval.py`, run locally, no external call.
- **Production pieces:** the real loader and chunker (`knowledge_base/`, 10 documents, 55 chunks), the local embedding model `nomic-embed-text` through Ollama, the retriever's own cosine function, and `top_k = 5` as used by `investigation_service`. pgvector computes the same cosine similarity, so the ranking is the one the database would return. The database layer itself was not exercised (no PostgreSQL connection).
- **Labels:** `datasets/rag_eval/queries_v1.json`: 36 answerable analyst questions, each with its relevant documents (1 to 3) and, for 32 of them, a primary section; plus 8 questions the knowledge base cannot answer. Written by the development assistant from the documents before any retrieval run, paraphrasing the need instead of copying sentences. One label was corrected before the first result was produced: the loader names a document's introduction after the file (`mitre_notes`), not after its heading.
- **Metrics (k = 5):** Hit@1, Hit@3, Hit@5, MRR@5, Recall@5, nDCG@5 (binary, each document counted once), section Hit@5; for unanswerable questions, how often content is still returned, and how well a similarity threshold would separate the two groups.

Result file: `D:\AISOP-Backups\AISOP_Dev_Logs\rag_retrieval_eval_20261205.json` (outside the repository).
Reproduce: `.venv\Scripts\python.exe backend\evaluation_tools\score_rag_retrieval.py --out <file>` from the repository root (about 10 seconds).

## Result
| Metric | Value |
|---|---|
| Hit@1 | 0.833 (30 of 36) |
| Hit@3 | 1.000 |
| Hit@5 | 1.000 |
| MRR@5 | 0.912 |
| Recall@5 (all relevant documents found) | 0.949 |
| nDCG@5 | 0.889 |
| Section Hit@5 | 0.969 (31 of 32) |
| Unanswerable questions that still receive 5 chunks (production `min_similarity` 0.0) | **8 of 8** |
| Top-1 similarity: answerable mean / unanswerable mean / unanswerable max | 0.689 / 0.522 / 0.574 |
| Threshold that best separates the two groups (informational) | 0.58: keeps 33 of 36 answerable, rejects 8 of 8 unanswerable |
| Time | 8.1 s to embed the corpus, 1.9 s for 44 questions (CPU) |

## Reading it
- **Ranking is good on this set.** The right document is always in the top 3, and first in 30 of 36 questions. The six rank-1 misses lose to a neighbouring playbook that shares vocabulary (for example "what does a SUFFICIENT verdict mean" ranks the containment guide, which also discusses verdicts, above the workflow playbook). One labelled section was missed (q18, threat-intelligence-only blocking): the phishing and C2 playbook ranked first.
- **The real gap is the absence of a threshold.** The investigation calls the retriever with `min_similarity` 0.0, so a question the knowledge base cannot answer still places five chunks into the context. The prompt places chunks in a `<reference_knowledge>` block that the system prompt declares untrusted data, never instructions (`prompt_builder/builder.py`), and the gate and claim verification still apply, so a chunk does not become evidence; but irrelevant text still reaches the model. A threshold around 0.58 separated the groups here. **Not changed in the product:** a threshold chosen on 44 self-authored questions would be fitted to them. It is a candidate for a decision, with a larger and independently written set.
- **Recall@5 below 1** comes from questions with two or three relevant documents where one of them falls outside the top five (for example the beaconing question finds the playbook but not the ATT&CK note).

## Two-stage retrieval: retrieve wide, re-rank sharp, keep the best (adopted 2026-12-05)
At the owner's request the retriever became two-stage (`app/modules/ai/knowledge/reranker.py`, used by `KnowledgeRetriever.retrieve`):
1. **Wide:** the best `max(top_k, 20)` chunks by cosine similarity (pgvector or the in-process fallback, with `min_similarity` applied first).
2. **Sharp:** BM25 lexical scoring over those candidates, fused with the cosine order by Reciprocal Rank Fusion, `1/(60 + cosine rank) + 1/(60 + BM25 rank)`. Exact terms such as `lsass.exe`, `4688` or `T1059.001` stay whole tokens.
3. **Keep:** the best `top_k`. `similarity_score` is still the cosine similarity, so thresholds keep their meaning.

Why this re-ranker: a cross-encoder would need a model download (not authorised) and an LLM re-ranker would place untrusted knowledge text into another prompt and make retrieval depend on model availability. BM25 + RRF is deterministic, pure Python, has no new dependency, and works with the LLM disabled. Parameters are textbook defaults (BM25 k1 1.2, b 0.75; RRF k 60; wide 20), fixed before the run and not tuned. The rule was "adopt only if not worse".

| Metric (36 answerable, k = 5) | Cosine top 5 | Wide 20 → BM25 + RRF → best 5 |
|---|---|---|
| Hit@1 | 0.833 (30) | **0.917 (33)** |
| Hit@3 / Hit@5 | 1.000 / 1.000 | 1.000 / 1.000 |
| MRR@5 | 0.912 | **0.958** |
| nDCG@5 | 0.889 | **0.921** |
| Recall@5 | 0.949 | 0.944 |
| Section Hit@5 | 0.969 | 0.969 |
| Unanswerable questions still receiving chunks | 8 of 8 | 8 of 8 |

Per question: q02, q03 and q18 move the relevant document to rank 1, q10 from rank 3 to 2, q14 finds its third relevant document; q18 loses its second relevant document from the top 5 (the small recall drop). Re-ranking does not address the missing threshold: unanswerable questions still get five chunks.
Limits of this comparison: the same 44 self-authored questions, so a difference of three rank-1 hits is a small sample and vocabulary overlap favours a lexical scorer; the re-ranker was tried after the baseline misses were seen. Result file: `D:\AISOP-Backups\AISOP_Dev_Logs\rag_retrieval_eval_20261205_rerank.json`. Tests: `backend/tests/unit/test_knowledge_reranker.py`.

## Held-out check on an independently written set (2026-12-05)
To address "the questions were written by the same assistant", a separate agent wrote `datasets/rag_eval/queries_v2_independent.json` from the knowledge base alone, without seeing the first set, its results or the evaluation code: 30 answerable questions in analyst style (keywords, event IDs, technique IDs, vague questions) and 10 unanswerable ones (each checked: none of their topics appears in the knowledge base). Both configurations were fixed before this run.

| Metric (30 answerable, k = 5) | Cosine top 5 | Wide 20 → BM25 + RRF → best 5 |
|---|---|---|
| Hit@1 | 0.867 (26) | 0.833 (25) |
| Hit@3 | 0.933 | **1.000** |
| Hit@5 | 1.000 | 1.000 |
| MRR@5 | 0.917 | 0.917 |
| nDCG@5 | 0.901 | 0.905 |
| Recall@5 | 0.967 | 0.967 |

Per question: i13 and i28 move from rank 4 to rank 2; i16 drops from rank 1 to rank 2. **Reading:** on held-out questions the re-ranker is roughly neutral (better in the top 3, one fewer at rank 1, same MRR). The gain on the first set was partly that set's vocabulary overlap. It is kept because it does not make retrieval worse overall and lifts lexical matches into the top 3, but the honest claim is "no worse, slightly better top-3", not "better".

**The threshold does not transfer.** On the independent set the unanswerable questions' top similarity ranges from 0.50 to 0.72 (mean 0.59). The 0.58 threshold that looked clean on the first set would keep 80% of answerable questions and reject only 5 of 10 unanswerable ones (balanced accuracy 0.65). The best threshold on this set (0.57) rejects 50%. A similarity threshold alone does not separate answerable from unanswerable here, which supports not adopting one. Unanswerable questions remain the open RAG weakness. Result file: `D:\AISOP-Backups\AISOP_Dev_Logs\rag_retrieval_eval_20261205_v2_independent.json`. Reproduce with `--dataset datasets/rag_eval/queries_v2_independent.json`.

Still a limit: the second labeller is also a language model, not an analyst.

## Independent code review of the re-ranker (2026-12-05)
A read-only review agent recomputed every reported number from the result files (all match) and found the BM25, RRF and metric arithmetic correct. It found one important defect, now fixed: when the investigation context was over its character budget, `prune_to_evidence_budget` removed knowledge chunks by lowest cosine score and re-sorted the rest by cosine, which undid the re-ranking exactly when the context was tight. Chunks are now pruned from the bottom of the retrieval rank and keep their order (`context_builder.py`, test in `test_knowledge_reranker.py`). Minor items recorded, not changed: dotted terms stay whole, so `lsass` does not match `lsass.exe`; for the re-rank configuration the threshold table uses the cosine scores of the five chunks kept after re-ranking, while production applies the threshold before re-ranking (identical figures in these runs). The prompt shows each chunk's cosine `similarity`, which is no longer monotonic in the presented order.

## What this does not show
- The questions are synthetic and written by the same assistant that read the documents, so vocabulary overlap is likely and the figures are probably optimistic. No second labeller has checked them.
- The corpus is small (10 documents, 55 chunks). Ranking is easier among few candidates.
- Only one embedding model was measured.
- Generation-side metrics (faithfulness of a model answer to the retrieved chunks, answer relevance) were not measured.
- The pgvector query path was not run; only its cosine ranking was reproduced.
