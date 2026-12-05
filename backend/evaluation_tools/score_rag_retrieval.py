"""
RAG retrieval evaluation (offline, local embedder only).

Measures whether AISOP's knowledge retrieval returns the right knowledge-base document for an analyst's question, using the
production pieces end to end except the database: the real KnowledgeSourceLoader and DocumentChunker, the local Ollama
embedder (EMBEDDING_MODEL, normally nomic-embed-text), the retriever's own cosine function, and the production top_k (5).
pgvector computes the same cosine similarity, so the ranking is the one the database would return; the database layer itself
is not exercised here (no PostgreSQL connection is made).

Labels: datasets/rag_eval/queries_v1.json (synthetic, self-authored; see its author_note).

Metrics (k = 5 unless stated): Hit@1, Hit@3, Hit@5, MRR@5, Recall@5 (share of labelled relevant documents present in the top 5),
nDCG@5 (binary relevance, each document counted once), section Hit@5 (the labelled primary section appears in the top 5), and
for questions the knowledge base cannot answer, how often retrieval still returns content and how well a similarity threshold
would separate answerable from unanswerable questions (informational: the product's threshold is not changed by this tool).

Run from the repository root (the knowledge base path is resolved from the working directory):
    .venv\\Scripts\\python.exe backend\\evaluation_tools\\score_rag_retrieval.py --out <result.json>
Needs a local Ollama with the embedding model. Makes no external call.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

DATASET = ROOT / "datasets" / "rag_eval" / "queries_v1.json"
TOP_K = 5  # investigation_service calls the retriever with top_k=5
#: cosine_top5 = the original single-stage retrieval; wide20_bm25_rrf = retrieve wide (20), re-rank (BM25 fused with the cosine
#: order by Reciprocal Rank Fusion), keep the best 5 (app/modules/ai/knowledge/reranker.py).
CONFIGS = ("cosine_top5", "wide20_bm25_rrf")


# ---------------------------------------------------------------- metrics (pure, unit-tested)
def hit_at(ranked_docs: list[str], relevant: set[str], k: int) -> bool:
    return any(d in relevant for d in ranked_docs[:k])


def reciprocal_rank(ranked_docs: list[str], relevant: set[str], k: int) -> float:
    for i, d in enumerate(ranked_docs[:k], start=1):
        if d in relevant:
            return 1.0 / i
    return 0.0


def recall_at(ranked_docs: list[str], relevant: set[str], k: int) -> float:
    if not relevant:
        raise ValueError("recall needs at least one relevant document")
    return len(set(ranked_docs[:k]) & relevant) / len(relevant)


def ndcg_at(ranked_docs: list[str], relevant: set[str], k: int) -> float:
    """Binary nDCG over chunks; a document earns gain only at its first appearance, so repeated chunks of one document do not inflate it."""
    seen: set[str] = set()
    dcg = 0.0
    for i, d in enumerate(ranked_docs[:k], start=1):
        if d in relevant and d not in seen:
            dcg += 1.0 / math.log2(i + 1)
        seen.add(d)
    ideal = sum(1.0 / math.log2(i + 1) for i in range(1, min(k, len(relevant)) + 1))
    return dcg / ideal if ideal else 0.0


def threshold_table(answerable: list[tuple[float, bool]], unanswerable_top1: list[float], thresholds: list[float]) -> list[dict]:
    """
    answerable: per question, (similarity of the best RELEVANT chunk in the top k, or 0.0 if none; whether one was found).
    For each threshold t: share of answerable questions that keep a relevant chunk at or above t, and share of unanswerable
    questions whose best chunk falls below t (so nothing would be returned). Balanced accuracy is their mean.
    """
    rows = []
    for t in thresholds:
        kept = sum(1 for sim, found in answerable if found and sim >= t) / len(answerable) if answerable else 0.0
        rejected = sum(1 for s in unanswerable_top1 if s < t) / len(unanswerable_top1) if unanswerable_top1 else 0.0
        rows.append({"threshold": round(t, 2), "answerable_kept": round(kept, 4), "unanswerable_rejected": round(rejected, 4),
                     "balanced_accuracy": round((kept + rejected) / 2, 4)})
    return rows


def _mean(xs: list[float]) -> float | None:
    return round(sum(xs) / len(xs), 4) if xs else None


# ---------------------------------------------------------------- run
async def _run(out: Path, dataset: Path = DATASET) -> dict:
    from app.core.config import get_settings
    from app.modules.ai.embeddings.embedder import OllamaEmbedder
    from app.modules.ai.knowledge.chunker import DocumentChunker
    from app.modules.ai.knowledge.loader import KnowledgeSourceLoader
    from app.modules.ai.knowledge.reranker import WIDE_K, rerank_order
    from app.modules.ai.knowledge.retriever import _cosine_similarity

    settings = get_settings()
    data = json.loads(dataset.read_text(encoding="utf-8"))
    loader = KnowledgeSourceLoader(settings)
    chunker = DocumentChunker(settings)

    by_doc: "OrderedDict[str, list]" = OrderedDict()
    for sec in loader.load_directory():
        by_doc.setdefault(sec.source_document, []).append(sec)
    chunks = [c for secs in by_doc.values() for c in chunker.chunk_document(secs)]
    sections_by_doc = {d: {s.section_title for s in secs} for d, secs in by_doc.items()}

    # Labels must name real documents and sections, or the run stops.
    for q in data["answerable"]:
        missing = [d for d in q["relevant"] if d not in by_doc]
        if missing:
            raise SystemExit(f"{q['id']}: unknown document(s) {missing}")
        if q.get("section") and not any(q["section"] in sections_by_doc[d] for d in q["relevant"]):
            raise SystemExit(f"{q['id']}: section {q['section']!r} not found in {q['relevant']}")

    embedder = OllamaEmbedder(settings)
    t0 = time.perf_counter()
    try:
        chunk_vecs = [await embedder.embed(c.content) for c in chunks]
        t_index = time.perf_counter() - t0

        async def cosine_ranking(query: str) -> list[tuple[float, int]]:
            qv = await embedder.embed(query)
            return sorted(((_cosine_similarity(qv, v), i) for i, v in enumerate(chunk_vecs)), key=lambda x: (-x[0], x[1]))

        t1 = time.perf_counter()
        rankings = {q["id"]: (q["query"], await cosine_ranking(q["query"])) for q in data["answerable"] + data["unanswerable"]}
        t_query = time.perf_counter() - t1
    finally:
        await embedder.aclose()

    def select(config: str, query: str, scored: list[tuple[float, int]]) -> list[tuple[Any, float]]:
        if config == "cosine_top5":
            return [(chunks[i], s) for s, i in scored[:TOP_K]]
        wide = scored[:WIDE_K]  # "wide20_bm25_rrf": retrieve wide, re-rank sharp, keep the best
        order = rerank_order(query, [chunks[i].content for _, i in wide], [s for s, _ in wide])
        return [(chunks[wide[j][1]], wide[j][0]) for j in order[:TOP_K]]

    configs: dict[str, dict] = {}
    for config in CONFIGS:
        per_query, unans = [], []
        for q in data["answerable"]:
            top = select(config, *rankings[q["id"]])
            docs = [c.source_document for c, _ in top]
            rel = set(q["relevant"])
            best_rel = max((s for c, s in top if c.source_document in rel), default=0.0)
            per_query.append({
                "id": q["id"], "relevant": q["relevant"], "section": q.get("section"),
                "top": [{"doc": c.source_document, "section": c.section_title, "similarity": round(s, 4)} for c, s in top],
                "hit1": hit_at(docs, rel, 1), "hit3": hit_at(docs, rel, 3), "hit5": hit_at(docs, rel, 5),
                "rr": round(reciprocal_rank(docs, rel, 5), 4), "recall5": round(recall_at(docs, rel, 5), 4),
                "ndcg5": round(ndcg_at(docs, rel, 5), 4),
                "section_hit5": (any(c.source_document in rel and c.section_title == q["section"] for c, _ in top) if q.get("section") else None),
                "best_relevant_similarity": round(best_rel, 4), "top1_similarity": round(top[0][1], 4),
            })
        for q in data["unanswerable"]:
            top = select(config, *rankings[q["id"]])
            # Production applies min_similarity before re-ranking, so a question is rejected only when NO chunk reaches the
            # threshold: the deciding figure is the highest cosine overall, the same for both configurations.
            unans.append({"id": q["id"], "returned": len(top), "top1_similarity": round(rankings[q["id"]][1][0][0], 4),
                          "top1_doc": top[0][0].source_document})
        sec_hits = [p["section_hit5"] for p in per_query if p["section_hit5"] is not None]
        table = threshold_table([(p["best_relevant_similarity"], p["hit5"]) for p in per_query], [u["top1_similarity"] for u in unans],
                                [x / 100 for x in range(30, 91)])
        best = max(table, key=lambda r: (r["balanced_accuracy"], -r["threshold"]))
        configs[config] = {
            "metrics": {
                "hit@1": _mean([float(p["hit1"]) for p in per_query]), "hit@3": _mean([float(p["hit3"]) for p in per_query]),
                "hit@5": _mean([float(p["hit5"]) for p in per_query]), "mrr@5": _mean([p["rr"] for p in per_query]),
                "recall@5": _mean([p["recall5"] for p in per_query]), "ndcg@5": _mean([p["ndcg5"] for p in per_query]),
                "section_hit@5": _mean([float(x) for x in sec_hits]),
                "unanswerable_returning_content_at_production_threshold": _mean([1.0 if u["returned"] > 0 else 0.0 for u in unans]),
                "answerable_top1_similarity_mean": _mean([p["top1_similarity"] for p in per_query]),
                "unanswerable_top1_similarity_mean": _mean([u["top1_similarity"] for u in unans]),
                "unanswerable_top1_similarity_max": max(u["top1_similarity"] for u in unans),
                "best_separating_threshold_informational": best,
            },
            "answerable": per_query, "unanswerable": unans, "threshold_table": table,
        }

    summary = {
        "dataset": (str(dataset.relative_to(ROOT)) if dataset.is_relative_to(ROOT) else dataset.name).replace("\\", "/"), "embedding_model": settings.EMBEDDING_MODEL,
        "documents": len(by_doc), "chunks": len(chunks), "top_k": TOP_K, "wide_k": WIDE_K,
        "answerable_questions": len(data["answerable"]), "unanswerable_questions": len(data["unanswerable"]),
        "section_labelled_questions": sum(1 for q in data["answerable"] if q.get("section")), "production_min_similarity": 0.0,
        "configs": {c: v["metrics"] for c, v in configs.items()},
        "seconds_to_embed_corpus": round(t_index, 2), "seconds_for_all_queries": round(t_query, 2),
    }
    out.write_text(json.dumps({"summary": summary, "configs": configs}, indent=1), encoding="utf-8")
    return summary


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--dataset", type=Path, default=DATASET, help="question set (default: datasets/rag_eval/queries_v1.json)")
    args = ap.parse_args()
    print(json.dumps(asyncio.run(_run(args.out, args.dataset)), indent=1))


if __name__ == "__main__":
    main()
