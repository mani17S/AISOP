"""
RAG abstention study (backend/evaluation_tools/rag_abstention_study.py): the pure signal and threshold functions.
Offline: no embedder or model is called.
"""

from __future__ import annotations

import importlib.util
import math
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_SPEC = importlib.util.spec_from_file_location("rag_abstention_study", _ROOT / "backend" / "evaluation_tools" / "rag_abstention_study.py")
M = importlib.util.module_from_spec(_SPEC)
sys.modules["rag_abstention_study"] = M
_SPEC.loader.exec_module(M)  # type: ignore[union-attr]


def test_cosine_signals_top1_gap_and_z():
    sims = [0.9, 0.5, 0.4, 0.3, 0.2, 0.1]
    s = M.cosine_signals(sims, k=5)
    assert s["top1_cosine"] == 0.9
    assert s["gap_top1_top5"] == pytest.approx(0.9 - 0.2)
    mean = sum(sims) / 6
    std = math.sqrt(sum((x - mean) ** 2 for x in sims) / 6)
    assert s["z_top1"] == pytest.approx((0.9 - mean) / std)


def test_cosine_signals_constant_and_too_few():
    assert M.cosine_signals([0.5] * 5)["z_top1"] == 0.0
    with pytest.raises(ValueError):
        M.cosine_signals([0.5, 0.4])


def test_term_coverage_uses_reranker_tokens():
    vocab = {"lsass.exe", "4688", "powershell"}
    # stop words ("what", "is", "the") are dropped; "lsass" does not match "lsass.exe"
    assert M.term_coverage("what is the 4688 powershell lsass", vocab) == pytest.approx(2 / 3)
    assert M.term_coverage("what is the", vocab) == 0.0


def test_max_bm25_zero_without_overlap_and_positive_with_it():
    docs = ["powershell encoded command 4688", "phishing email headers"]
    assert M.max_bm25("kerberoasting rc4", docs) == 0.0
    assert M.max_bm25("4688 powershell", docs) > 0.0
    assert M.max_bm25("anything", []) == 0.0


def test_evaluate_and_choose_threshold_and_auc():
    ans, unans = [0.8, 0.7, 0.6], [0.5, 0.4]
    row = M.evaluate(ans, unans, 0.65)
    assert row["answerable_kept"] == pytest.approx(2 / 3) and row["unanswerable_rejected"] == 1.0
    best = M.choose_threshold(ans, unans)
    assert best["threshold"] == pytest.approx(0.55) and best["balanced_accuracy"] == 1.0
    assert M.auc(ans, unans) == 1.0
    assert M.auc([0.5], [0.5]) == 0.5
    assert M.standardiser([2.0, 2.0]) == (2.0, 1.0)
