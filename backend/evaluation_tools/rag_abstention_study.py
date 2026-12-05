"""
RAG abstention study (offline, local embedder only; research, no product change).

Question: is there a deterministic per-question signal that separates questions the knowledge base can answer from questions it
cannot, better than the top-1 cosine similarity alone?

Pipeline reused exactly as in score_rag_retrieval.py: the real KnowledgeSourceLoader and DocumentChunker, the local Ollama
embedder (EMBEDDING_MODEL, normally nomic-embed-text), the retriever's own cosine function, the reranker's tokenizer and BM25.

Six signals per question, fixed before any run (higher = "more likely answerable"):
  top1_cosine     highest cosine similarity over all chunks
  gap_top1_top5   top-1 cosine minus top-5 cosine (a peaked ranking suggests a specific match)
  z_top1          (top-1 cosine - mean cosine of the query to all chunks) / std of those cosines
  max_bm25_wide   highest BM25 score (reranker.bm25_scores) over the wide-20 cosine candidates
  term_coverage   share of the query's content terms (reranker.tokenize) present anywhere in the corpus vocabulary
  combo_z_cov     mean of z_top1 and term_coverage, each standardised with the mean/std of the TUNING set (v1)

Methodology: each signal's threshold is chosen on the tuning set (v1) only (maximum balanced accuracy; among equally good
thresholds the median one), then applied unchanged to the held-out set (v2). The v2-best threshold is reported for reference
only. A question is "kept" (retrieval would return content) when its signal is >= the threshold. Here an answerable question
counts as kept on the signal alone, whether or not a relevant chunk was in the top 5 (that is retrieval quality, measured in
score_rag_retrieval.py). Also reported: ROC AUC per set (threshold-free; probability that a random answerable question scores
above a random unanswerable one, ties counted half).

Run from the repository root:
    .venv\\Scripts\\python.exe backend\\evaluation_tools\\rag_abstention_study.py --out <result.json>
Needs a local Ollama with the embedding model. Makes no other network call.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

from app.modules.ai.knowledge.reranker import WIDE_K, bm25_scores, tokenize  # noqa: E402

TUNE = ROOT / "datasets" / "rag_eval" / "queries_v1.json"
HELD_OUT = ROOT / "datasets" / "rag_eval" / "queries_v2_independent.json"
TOP_K = 5
BASE_SIGNALS = ("top1_cosine", "gap_top1_top5", "z_top1", "max_bm25_wide", "term_coverage")
SIGNALS = BASE_SIGNALS + ("combo_z_cov",)


# ---------------------------------------------------------------- pure signal functions (unit-tested)
def cosine_signals(sims: Sequence[float], k: int = TOP_K) -> dict[str, float]:
    """From one query's cosine similarity to every chunk: top-1, top-1 minus top-k, and top-1 as a z-score over all chunks."""
    if len(sims) < k:
        raise ValueError("need at least k similarities")
    ordered = sorted(sims, reverse=True)
    mean = sum(sims) / len(sims)
    std = math.sqrt(sum((s - mean) ** 2 for s in sims) / len(sims))
    return {"top1_cosine": ordered[0], "gap_top1_top5": ordered[0] - ordered[k - 1],
            "z_top1": (ordered[0] - mean) / std if std > 0 else 0.0}


def max_bm25(query: str, candidates: Sequence[str]) -> float:
    """Highest BM25 score of the query over the candidate chunks (statistics from the candidates, as in the re-ranker)."""
    return max(bm25_scores(query, candidates), default=0.0)


def term_coverage(query: str, vocabulary: set[str]) -> float:
    """Share of the query's distinct content terms that occur anywhere in the corpus; 0.0 for a query with no content term."""
    terms = set(tokenize(query))
    return len(terms & vocabulary) / len(terms) if terms else 0.0


def standardiser(values: Sequence[float]) -> tuple[float, float]:
    """(mean, std) of the given values; std falls back to 1.0 when the values are constant."""
    mean = sum(values) / len(values)
    std = math.sqrt(sum((v - mean) ** 2 for v in values) / len(values))
    return mean, (std if std > 0 else 1.0)


def evaluate(answerable: Sequence[float], unanswerable: Sequence[float], t: float) -> dict[str, float]:
    """Kept = signal >= t. Answerable kept share, unanswerable rejected share, and their mean (balanced accuracy)."""
    kept = sum(1 for v in answerable if v >= t) / len(answerable)
    rejected = sum(1 for v in unanswerable if v < t) / len(unanswerable)
    return {"threshold": t, "answerable_kept": kept, "unanswerable_rejected": rejected, "balanced_accuracy": (kept + rejected) / 2}


def choose_threshold(answerable: Sequence[float], unanswerable: Sequence[float]) -> dict[str, float]:
    """
    Candidate thresholds: midpoints between consecutive distinct observed values, plus one below the minimum and one above the
    maximum. Returns the evaluation at the best balanced accuracy; among equally good candidates, the median one (lower median).
    """
    vals = sorted(set(answerable) | set(unanswerable))
    cands = [vals[0] - 1e-9] + [(a + b) / 2 for a, b in zip(vals, vals[1:])] + [vals[-1] + 1e-9]
    rows = [evaluate(answerable, unanswerable, t) for t in cands]
    best = max(r["balanced_accuracy"] for r in rows)
    ties = [r for r in rows if abs(r["balanced_accuracy"] - best) < 1e-12]
    return ties[(len(ties) - 1) // 2]


def auc(answerable: Sequence[float], unanswerable: Sequence[float]) -> float:
    """P(random answerable scores above random unanswerable), ties counted half."""
    pairs = [(1.0 if a > u else 0.5 if a == u else 0.0) for a in answerable for u in unanswerable]
    return sum(pairs) / len(pairs)


def _r(row: dict[str, float]) -> dict[str, float]:
    return {k: round(v, 4) for k, v in row.items()}


# ---------------------------------------------------------------- run
async def _run(out: Path) -> dict:
    from app.core.config import get_settings
    from app.modules.ai.embeddings.embedder import OllamaEmbedder
    from app.modules.ai.knowledge.chunker import DocumentChunker
    from app.modules.ai.knowledge.loader import KnowledgeSourceLoader
    from app.modules.ai.knowledge.retriever import _cosine_similarity

    settings = get_settings()
    loader = KnowledgeSourceLoader(settings)
    chunker = DocumentChunker(settings)
    by_doc: "OrderedDict[str, list]" = OrderedDict()
    for sec in loader.load_directory():
        by_doc.setdefault(sec.source_document, []).append(sec)
    chunks = [c for secs in by_doc.values() for c in chunker.chunk_document(secs)]
    vocabulary: set[str] = set()
    for c in chunks:
        vocabulary.update(tokenize(c.content))

    sets = {"v1": json.loads(TUNE.read_text(encoding="utf-8")), "v2": json.loads(HELD_OUT.read_text(encoding="utf-8"))}
    embedder = OllamaEmbedder(settings)
    try:
        chunk_vecs = [await embedder.embed(c.content) for c in chunks]
        per_q: dict[str, dict[str, list[dict]]] = {}
        for name, data in sets.items():
            per_q[name] = {"answerable": [], "unanswerable": []}
            for group in ("answerable", "unanswerable"):
                for q in data[group]:
                    qv = await embedder.embed(q["query"])
                    sims = [_cosine_similarity(qv, v) for v in chunk_vecs]
                    wide = sorted(range(len(sims)), key=lambda i: (-sims[i], i))[:WIDE_K]
                    sig = cosine_signals(sims)
                    sig["max_bm25_wide"] = max_bm25(q["query"], [chunks[i].content for i in wide])
                    sig["term_coverage"] = term_coverage(q["query"], vocabulary)
                    per_q[name][group].append({"id": q["id"], "query": q["query"], **sig})
    finally:
        await embedder.aclose()

    # Combination: standardisation fitted on v1 (all v1 questions) only, then applied to both sets.
    v1_all = per_q["v1"]["answerable"] + per_q["v1"]["unanswerable"]
    zs = standardiser([r["z_top1"] for r in v1_all])
    cs = standardiser([r["term_coverage"] for r in v1_all])
    for name in per_q:
        for group in per_q[name].values():
            for r in group:
                r["combo_z_cov"] = ((r["z_top1"] - zs[0]) / zs[1] + (r["term_coverage"] - cs[0]) / cs[1]) / 2

    def vals(name: str, group: str, s: str) -> list[float]:
        return [r[s] for r in per_q[name][group]]

    results = {}
    for s in SIGNALS:
        a1, u1, a2, u2 = vals("v1", "answerable", s), vals("v1", "unanswerable", s), vals("v2", "answerable", s), vals("v2", "unanswerable", s)
        chosen = choose_threshold(a1, u1)
        results[s] = {
            "v1_chosen": _r(chosen),
            "v2_with_v1_threshold": _r(evaluate(a2, u2, chosen["threshold"])),
            "v2_best_reference_only": _r(choose_threshold(a2, u2)),
            "auc_v1": round(auc(a1, u1), 4), "auc_v2": round(auc(a2, u2), 4),
        }

    summary = {
        "tuning_set": "datasets/rag_eval/queries_v1.json", "held_out_set": "datasets/rag_eval/queries_v2_independent.json",
        "embedding_model": settings.EMBEDDING_MODEL, "documents": len(by_doc), "chunks": len(chunks), "wide_k": WIDE_K,
        "corpus_vocabulary_terms": len(vocabulary),
        "combo_standardiser_from_v1": {"z_top1": [round(x, 4) for x in zs], "term_coverage": [round(x, 4) for x in cs]},
        "signals": results,
    }
    rounded = {n: {g: [{k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()} for r in rows]
                   for g, rows in groups.items()} for n, groups in per_q.items()}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"summary": summary, "per_question": rounded}, indent=1), encoding="utf-8")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    print(json.dumps(asyncio.run(_run(args.out)), indent=1))


if __name__ == "__main__":
    main()
