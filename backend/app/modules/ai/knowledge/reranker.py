"""
Deterministic re-ranking for knowledge retrieval: "retrieve wide, re-rank sharp, keep the best".

Stage 1 (the retriever): the top ``wide_k`` chunks by embedding cosine similarity.
Stage 2 (here): BM25 lexical scoring over those candidates, fused with the cosine order by Reciprocal Rank Fusion
(score = 1/(k + cosine_rank) + 1/(k + bm25_rank)). Exact terms an analyst types (an event ID such as 4688, a tool name) count,
which an embedding can blur, while the semantic order still carries half the weight. Dotted and joined terms are kept whole,
so "lsass.exe" matches "lsass.exe" but not "lsass", and "t1059" does not match "t1059.001" (a known limit, not tuned away).
Stage 3: keep the best ``top_k``.

No model, no network, no new dependency: the same input always gives the same order. The chunk text is untrusted reference
material; it is only tokenised and counted here, never interpreted or executed. Parameters are the textbook defaults
(BM25 k1 = 1.2, b = 0.75; RRF k = 60), fixed before the evaluation and not tuned on it.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Sequence

BM25_K1 = 1.2
BM25_B = 0.75
RRF_K = 60
#: Stage-1 candidates taken by cosine similarity before re-ranking.
WIDE_K = 20
#: Upper bound on characters tokenised per chunk or query, so untrusted text cannot make re-ranking expensive.
MAX_TOKENISE_CHARS = 20_000

_TOKEN = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")
_STOP = frozenset(
    "a an and are as at be by can did do does for from has have how i in is it its of on or should that the then this to was "
    "what when where which who why will with without my me we you your".split()
)


def tokenize(text: str) -> list[str]:
    """Lowercase word tokens; keeps dotted and hyphenated terms such as ``lsass.exe`` or ``t1059.001`` whole."""
    return [t for t in _TOKEN.findall(text[:MAX_TOKENISE_CHARS].lower()) if t not in _STOP]


def bm25_scores(query: str, documents: Sequence[str]) -> list[float]:
    """BM25 of ``query`` against each document, with term statistics taken from ``documents`` (the candidate set)."""
    docs = [tokenize(d) for d in documents]
    n = len(docs)
    if n == 0:
        return []
    avg_len = (sum(len(d) for d in docs) / n) or 1.0
    df: Counter[str] = Counter()
    for d in docs:
        df.update(set(d))
    terms = set(tokenize(query))
    scores = []
    for d in docs:
        tf = Counter(d)
        s = 0.0
        for t in terms:
            if tf[t] == 0:
                continue
            idf = math.log(1.0 + (n - df[t] + 0.5) / (df[t] + 0.5))
            s += idf * tf[t] * (BM25_K1 + 1) / (tf[t] + BM25_K1 * (1 - BM25_B + BM25_B * len(d) / avg_len))
        scores.append(s)
    return scores


def rerank_order(query: str, documents: Sequence[str], cosine: Sequence[float]) -> list[int]:
    """
    Indices of ``documents`` in fused order. ``cosine`` holds each document's stage-1 similarity. Ties fall back to the cosine
    order and then to the original position, so the result is fully deterministic.
    """
    if len(documents) != len(cosine):
        raise ValueError("documents and cosine scores must have the same length")
    idx = range(len(documents))
    by_cos = sorted(idx, key=lambda i: (-cosine[i], i))
    bm = bm25_scores(query, documents)
    cos_rank = {i: r for r, i in enumerate(by_cos, start=1)}
    by_bm = sorted(idx, key=lambda i: (-bm[i], cos_rank[i]))
    bm_rank = {i: r for r, i in enumerate(by_bm, start=1)}
    fused = {i: 1.0 / (RRF_K + cos_rank[i]) + 1.0 / (RRF_K + bm_rank[i]) for i in idx}
    return sorted(idx, key=lambda i: (-fused[i], cos_rank[i]))
