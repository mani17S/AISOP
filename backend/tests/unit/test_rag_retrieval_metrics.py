"""
RAG retrieval evaluation (backend/evaluation_tools/score_rag_retrieval.py): the metric arithmetic, and the labelled query set's
references to real knowledge-base documents and sections. Offline: no embedder or model is called.
"""

from __future__ import annotations

import importlib.util
import json
import math
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SPEC = importlib.util.spec_from_file_location("score_rag_retrieval", _ROOT / "backend" / "evaluation_tools" / "score_rag_retrieval.py")
M = importlib.util.module_from_spec(_SPEC)
sys.modules["score_rag_retrieval"] = M
_SPEC.loader.exec_module(M)  # type: ignore[union-attr]

REL = {"a.md", "b.md"}


def test_hit_and_reciprocal_rank():
    ranked = ["x.md", "a.md", "x.md", "b.md", "y.md"]
    assert not M.hit_at(ranked, REL, 1) and M.hit_at(ranked, REL, 2) and M.hit_at(ranked, REL, 5)
    assert M.reciprocal_rank(ranked, REL, 5) == 0.5
    assert M.reciprocal_rank(["x.md"] * 5, REL, 5) == 0.0


def test_recall_counts_each_relevant_document_once():
    assert M.recall_at(["a.md", "a.md", "x.md", "y.md", "z.md"], REL, 5) == 0.5
    assert M.recall_at(["a.md", "b.md"], REL, 5) == 1.0
    with pytest.raises(ValueError):
        M.recall_at(["a.md"], set(), 5)


def test_ndcg_does_not_reward_repeated_chunks_of_one_document():
    perfect = M.ndcg_at(["a.md", "b.md", "x.md"], REL, 5)
    repeated = M.ndcg_at(["a.md", "a.md", "a.md", "x.md", "y.md"], REL, 5)
    assert perfect == pytest.approx(1.0)
    assert repeated == pytest.approx(1.0 / (1.0 + 1.0 / math.log2(3)))


def test_threshold_table_reports_both_sides():
    rows = M.threshold_table([(0.7, True), (0.5, True), (0.0, False)], [0.4, 0.6], [0.55])
    assert rows == [{"threshold": 0.55, "answerable_kept": round(1 / 3, 4), "unanswerable_rejected": 0.5,
                     "balanced_accuracy": round((1 / 3 + 0.5) / 2, 4)}]


def test_every_label_names_a_real_document_and_section(monkeypatch):
    monkeypatch.chdir(_ROOT)  # the loader resolves knowledge_base/ from the working directory
    from app.modules.ai.knowledge.loader import KnowledgeSourceLoader

    sections: dict[str, set[str]] = {}
    for s in KnowledgeSourceLoader().load_directory():
        sections.setdefault(s.source_document, set()).add(s.section_title)
    data = json.loads(M.DATASET.read_text(encoding="utf-8"))
    assert data["answerable"] and data["unanswerable"]
    ids = [q["id"] for q in data["answerable"] + data["unanswerable"]]
    assert len(ids) == len(set(ids))
    for q in data["answerable"]:
        assert q["relevant"] and all(d in sections for d in q["relevant"]), q["id"]
        if q.get("section"):
            assert any(q["section"] in sections[d] for d in q["relevant"]), q["id"]
