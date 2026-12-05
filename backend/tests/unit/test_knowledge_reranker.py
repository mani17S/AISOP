"""Retrieve wide, re-rank sharp, keep the best: the deterministic BM25 + reciprocal-rank-fusion re-ranker."""

from __future__ import annotations

import uuid
from unittest.mock import AsyncMock

import pytest
from app.models.knowledge import KnowledgeEmbedding
from app.modules.ai.embeddings.embedder import OllamaEmbedder
from app.modules.ai.knowledge.reranker import MAX_TOKENISE_CHARS, bm25_scores, rerank_order, tokenize
from app.modules.ai.knowledge.retriever import KnowledgeRetriever
from app.schemas.knowledge import RetrievalRequest

# Cosine 1.0 > 0.9 > 0.8 > 0.1; only the second and third mention the query terms (the second more often).
DOCS = ["generic notes about windows processes", "credential dumping from lsass.exe memory; lsass.exe access by a tool",
        "lsass.exe is a system process", "unrelated text"]
COSINE = [1.0, 0.9, 0.8, 0.1]
QUERY = "lsass.exe credential dumping"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def test_tokens_keep_security_terms_whole_and_drop_stop_words():
    assert tokenize("What is LSASS.exe and T1059.001 in Event 4688?") == ["lsass.exe", "t1059.001", "event", "4688"]


def test_an_exact_term_lifts_a_candidate_the_embedding_ranked_lower():
    assert rerank_order(QUERY, DOCS, COSINE) == [1, 0, 2, 3]


def test_one_lexical_rank_alone_does_not_beat_the_cosine_leader():
    # Reciprocal rank fusion with k = 60 is gentle: cosine 2nd + BM25 1st exactly ties cosine 1st + BM25 2nd, and ties keep the
    # cosine order. Re-ranking reorders only when the lexical evidence is clearer than that.
    assert rerank_order("lsass.exe", ["generic", "lsass.exe"], [0.9, 0.8]) == [0, 1]


def test_without_lexical_overlap_the_cosine_order_is_kept():
    assert rerank_order("zzz", ["alpha", "beta", "gamma"], [0.2, 0.9, 0.5]) == [1, 2, 0]


def test_the_order_is_deterministic_and_ties_fall_back_to_cosine_then_position():
    docs = ["same text"] * 3
    assert rerank_order("same", docs, [0.5, 0.5, 0.5]) == [0, 1, 2]


def test_inputs_are_checked_and_untrusted_text_is_bounded():
    with pytest.raises(ValueError):
        rerank_order("q", ["a", "b"], [0.1])
    assert rerank_order("q", [], []) == [] and bm25_scores("q", []) == []
    huge = "<script>x</script> " * 50_000
    assert len(" ".join(tokenize(huge))) <= MAX_TOKENISE_CHARS  # only counted, never interpreted, and bounded


@pytest.mark.anyio
async def test_the_retriever_takes_wide_candidates_reranks_and_keeps_top_k_with_cosine_scores(db_session):
    def vec(c: float) -> list[float]:
        return [c, (1.0 - c * c) ** 0.5] + [0.0] * 766

    for i, (text, c) in enumerate(zip(DOCS, COSINE)):
        db_session.add(KnowledgeEmbedding(id=uuid.uuid4(), source_document=f"kb/d{i}.md", section_title=f"s{i}", chunk_index=0,
                                          content=text, content_hash=f"h{i}", embedding=vec(c), chunk_metadata={}))
    await db_session.flush()
    embedder = AsyncMock(spec=OllamaEmbedder)
    embedder.embed.return_value = vec(1.0)

    results = await KnowledgeRetriever(embedder=embedder).retrieve(RetrievalRequest(query=QUERY, top_k=2, min_similarity=0.0), db_session)
    assert [r.source_document for r in results] == ["kb/d1.md", "kb/d0.md"]  # the wide set was re-ranked before the cut
    assert [round(r.similarity_score, 3) for r in results] == [0.9, 1.0]  # the score stays the cosine similarity

    kept = await KnowledgeRetriever(embedder=embedder).retrieve(RetrievalRequest(query=QUERY, top_k=5, min_similarity=0.85), db_session)
    assert {r.source_document for r in kept} == {"kb/d0.md", "kb/d1.md"}  # the threshold still filters before re-ranking
