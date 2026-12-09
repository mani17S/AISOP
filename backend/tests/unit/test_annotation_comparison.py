"""Exploratory AI-annotation comparison: kappa arithmetic, AI provenance, and figures reproducible from the case-level CSV."""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "backend" / "evaluation_tools"))

from annotation_comparison import cohen_kappa  # noqa: E402

DEV = ROOT / "datasets" / "sufficiency_eval" / "dev"
RESULTS = ROOT / "datasets" / "sufficiency_eval" / "results" / "annotation_comparison_2026-12-09"
GPT6 = DEV / "annotations" / "ai_gpt6_67_2026-12-09.json"


def test_kappa_hand_worked_example():
    # 10 cases, 6 agree (2 per class). Rows S,L,I = 3,4,3; cols S,L,I = 4,3,3 -> pe = (12+12+9)/100 = 0.33;
    # kappa = (0.6-0.33)/(1-0.33) = 0.403.
    a = ["SUFFICIENT"] * 3 + ["LIMITED"] * 4 + ["INSUFFICIENT"] * 3
    b = ["SUFFICIENT", "SUFFICIENT", "LIMITED", "LIMITED", "LIMITED", "SUFFICIENT", "INSUFFICIENT", "INSUFFICIENT",
         "INSUFFICIENT", "SUFFICIENT"]
    r = cohen_kappa(a, b)
    assert r["agree"] == 6
    assert r["chance_agreement_pe"] == 0.33
    assert r["cohen_kappa"] == pytest.approx(0.27 / 0.67, abs=1e-4)


def test_kappa_perfect_and_invalid():
    assert cohen_kappa(["LIMITED", "SUFFICIENT"], ["LIMITED", "SUFFICIENT"])["cohen_kappa"] == 1.0
    with pytest.raises(ValueError):
        cohen_kappa([], [])


def test_gpt6_file_is_marked_ai_and_matches_its_source():
    doc = json.loads(GPT6.read_text(encoding="utf-8"))
    assert doc["independent_human_reviewer"] is False and doc["annotation_type"] == "AI-generated"
    assert "Not human inter-rater reliability" in doc["use"]
    src = ROOT / doc["source_file"]["path"]
    assert hashlib.sha256(src.read_bytes()).hexdigest() == doc["source_file"]["sha256"]
    assert len(doc["labels"]) == 67


def test_claude_17_file_still_names_an_ai_labeller():
    assert json.loads((DEV / "labels.reviewer2.json").read_text(encoding="utf-8"))["labeller"] == "Claude AI reviewer"


def test_summary_is_reproducible_from_case_level_csv():
    """Independent recomputation of every pair from the CSV alone (different code path from the tool)."""
    summary = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    assert summary["status"].startswith("EXPLORATORY") and "NOT human inter-rater reliability" in summary["status"]
    rows = list(csv.DictReader((RESULTS / "case_level.csv").open(encoding="utf-8")))
    col = {"owner": "owner_label", "gate": "aisop_gate", "ai_gpt6_67": "ai_gpt6_67", "ai_claude_17": "ai_claude_17"}
    for name, r in summary["pairs"].items():
        first, second = name.split(" vs ")
        pairs = [(row[col[first]], row[col[second]]) for row in rows if row[col[first]] and row[col[second]]]
        n = len(pairs)
        po = sum(x == y for x, y in pairs) / n
        ca, cb = Counter(x for x, _ in pairs), Counter(y for _, y in pairs)
        pe = sum(ca[k] * cb[k] for k in ca) / (n * n)
        assert (n, sum(x == y for x, y in pairs)) == (r["n"], r["agree"]), name
        assert round((po - pe) / (1 - pe), 4) == r["cohen_kappa"], name


def test_inputs_match_recorded_hashes():
    summary = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    for item in summary["inputs_sha256"].values():
        assert hashlib.sha256((ROOT / item["path"]).read_bytes()).hexdigest() == item["sha256"], item["path"]
