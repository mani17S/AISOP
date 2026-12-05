# RAG abstention study (2026-12-05)

Question: retrieval returns five chunks even when the knowledge base cannot answer the question, and a cosine-similarity threshold chosen on the first question set did not transfer to the independently written set (see `RAG_Retrieval_Evaluation.md`). Is there a better **deterministic** signal for "the knowledge base has nothing on this"?

Research only. No product code was changed.

## Method
`backend/evaluation_tools/rag_abstention_study.py`, run locally. It uses the same pipeline as `score_rag_retrieval.py`: the real loader and chunker (10 documents, 55 chunks), local `nomic-embed-text` through Ollama, the retriever's cosine function, and the re-ranker's `tokenize` and `bm25_scores`. No other network call.

Six signals per question, fixed before the first run (higher means "more likely answerable"):

| Signal | Definition |
|---|---|
| `top1_cosine` | highest cosine similarity over all chunks (the baseline) |
| `gap_top1_top5` | top-1 cosine minus top-5 cosine |
| `z_top1` | (top-1 cosine minus the query's mean cosine to all chunks) / standard deviation of those cosines |
| `max_bm25_wide` | highest BM25 score over the wide-20 cosine candidates |
| `term_coverage` | share of the query's content terms (re-ranker tokenizer, stop words removed) that appear anywhere in the corpus vocabulary (839 terms) |
| `combo_z_cov` | mean of `z_top1` and `term_coverage`, each standardised with the mean and standard deviation of v1 |

Protocol: each threshold is chosen on **v1 only** (`queries_v1.json`, 36 answerable / 8 unanswerable): maximum balanced accuracy, and among equally good thresholds the median one. That fixed threshold is then applied to **v2** (`queries_v2_independent.json`, 30 / 10), which was not used for any choice. The v2-best threshold is shown for reference only. A question counts as kept when its signal is at or above the threshold (the signal alone; whether the relevant document is in the top 5 is retrieval quality, measured elsewhere). ROC AUC per set is added as a threshold-free view.

Result file: `D:\AISOP-Backups\AISOP_Dev_Logs\rag_abstention_study_20261205.json` (outside the repository, includes per-question signals).
Reproduce: `.venv\Scripts\python.exe backend\evaluation_tools\rag_abstention_study.py --out <file>` from the repository root. Tests: `backend/tests/unit/test_rag_abstention_study.py`.

## Result
| Signal | v1 balanced acc. (tuning) | v2 with v1 threshold: answerable kept / unanswerable rejected / balanced acc. | v2 best (reference only) | AUC v1 / v2 |
|---|---|---|---|---|
| `top1_cosine` (t = 0.577) | 1.000 | 0.867 / 0.50 / **0.683** | 0.683 | 1.000 / 0.720 |
| `gap_top1_top5` (t = 0.064) | 0.931 | 0.733 / 0.50 / 0.617 | 0.650 | 0.958 / 0.670 |
| `z_top1` (t = 2.51) | 0.840 | 0.767 / 0.50 / 0.633 | 0.667 | 0.861 / 0.653 |
| `max_bm25_wide` (t = 3.16) | 0.986 | 0.667 / 0.60 / 0.633 | 0.767 | 0.993 / 0.753 |
| `term_coverage` (t = 0.536) | 0.986 | 0.567 / 0.90 / **0.733** | 0.733 | 0.998 / 0.725 |
| `combo_z_cov` (t = -0.83) | 1.000 | 0.800 / 0.50 / 0.650 | 0.733 | 1.000 / 0.710 |

## Reading it
- **Every signal separates v1 almost perfectly and none transfers well to v2.** v1 AUCs are 0.86 to 1.00, v2 AUCs 0.65 to 0.75. v1 is the set written by the same assistant that read the documents, so its answerable questions reuse the documents' vocabulary and its unanswerable questions do not; v2 is closer to how an analyst types.
- **Highest held-out balanced accuracy: `term_coverage`, 0.733**, against 0.683 for the cosine baseline. But it gets there by a different trade, not a better one: it rejects 9 of 10 unanswerable questions while dropping 13 of 30 answerable ones (43%). Informal analyst wording ("box", "phish", "blob", "kb", "winword") is missing from the corpus vocabulary, so short colloquial answerable questions look unanswerable. Dropping 43% of answerable questions is worse for an analyst than five irrelevant chunks, which are already fenced off as untrusted reference material and cannot become evidence.
- `max_bm25_wide` has the best v2 AUC (0.753), but its v1 threshold does not transfer (0.633), so in practice it would need a threshold fitted on data that the study does not have.
- Normalising cosine (`z_top1`, `gap_top1_top5`) is worse than raw cosine on both sets. The a-priori combination does not beat its better part.
- Typical failures: `u01` "how long is evidence retained before it gets purged" has the words of the evidence-handling playbook (cosine 0.72, the highest of all unanswerable) but asks about something it does not cover; `u05` "rotate the frontend API key" uses corpus terms (coverage 0.75). Questions that are near a covered topic but ask an uncovered detail cannot be detected by surface or embedding similarity.

## Limits
- Small sets: 8 and 10 unanswerable questions. One question moves rejection by 10 to 12.5 points; the differences between signals on v2 (0.63 to 0.73) are within that noise.
- Both question sets were written by language models, not analysts. v1 is the same author as the documents' reader; v2 is independent but still LLM-written.
- One embedding model, one small corpus (55 chunks). Corpus-dependent signals (coverage, BM25) will shift as the knowledge base grows.
- Thresholds chosen by maximum balanced accuracy on 44 questions are fitted; the v1 figures are optimistic by construction.

## Recommendation (PROPOSAL only, nothing adopted)
No signal tested here is good enough to propose as a hard abstention filter. The best held-out result (balanced accuracy 0.73) either loses many answerable questions or keeps half of the unanswerable ones. Keep `min_similarity` at 0.0 and keep relying on the existing safeguards (knowledge chunks are untrusted reference text, the evidence-sufficiency gate and claim verification).

Possible next steps, for an owner decision:
1. A **soft** signal instead of a filter: show the analyst a "weak knowledge match" hint (for example low term coverage and low cosine together) without removing chunks. No answerable question is lost; it only informs.
2. A larger, analyst-written question set (at least 30 unanswerable questions, including "near-topic" questions like `u01`) before any threshold is decided.
3. Re-run this study after any knowledge-base growth; the coverage and BM25 signals depend on the corpus.
