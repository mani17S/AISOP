"""
Exploratory comparison of AI-generated annotations with the owner's frozen labels and the AISOP gate (development split only).

NOT human inter-rater reliability. Both second annotation files are AI-generated:
  * dev/labels.reviewer2.json        17 cases, Claude subagent, 2026-11-25 (labeller "Claude AI reviewer")
  * dev/annotations/ai_gpt6_67_2026-12-09.json   67 cases, GPT-6, received 2026-12-09
The owner's labels (dev/labels.json) are read, never written. Existing evaluation results are not touched; output goes to a new folder.

For independent checking, the tool writes the gate's prediction for every case next to every annotation (case_level.csv), and for each
pair the confusion matrix with the observed and chance agreement behind Cohen's kappa (summary.json). Before writing, it recomputes the
gate on all 67 cases and requires that the prediction counts and the confusion matrix against the owner's labels equal the committed
plain-LLM baseline summary; any difference stops the run.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\annotation_comparison.py \\
        --out datasets\\sufficiency_eval\\results\\annotation_comparison_2026-12-09
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Optional

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "backend" / "evaluation_tools"))

from app.modules.evaluation.sufficiency_evaluator import (  # noqa: E402
    DEFAULT_BASE_DIR,
    LABELS,
    load_cases,
    verify_manifest,
    weighted_kappa,
)
from app.schemas.sufficiency import SUFFICIENCY_RULE_VERSION  # noqa: E402
from plain_llm_baseline import deterministic_arms  # noqa: E402

DEV = Path(DEFAULT_BASE_DIR) / "dev"
SOURCES = {
    "owner": DEV / "labels.json",
    "ai_claude_17": DEV / "labels.reviewer2.json",
    "ai_gpt6_67": DEV / "annotations" / "ai_gpt6_67_2026-12-09.json",
    # Added 2026-12-11 at the owner's request (no human second labeller available): a blind Claude labelling of all 67 cases,
    # made from metadata-stripped copies with no access to the gate, the owner's labels or the other annotations.
    "ai_claude_67": DEV / "annotations" / "ai_claude_67_2026-12-11.json",
}
BASELINE_SUMMARY = Path(DEFAULT_BASE_DIR) / "results" / "plain_llm_baseline_2026-12-09" / "summary.json"
PAIRS = (
    ("owner", "ai_gpt6_67"),
    ("gate", "ai_gpt6_67"),
    ("owner", "gate"),
    ("ai_claude_17", "ai_gpt6_67"),
    ("owner", "ai_claude_17"),
    ("gate", "ai_claude_17"),
    ("owner", "ai_claude_67"),
    ("gate", "ai_claude_67"),
    ("ai_gpt6_67", "ai_claude_67"),
)


def cohen_kappa(a: list[str], b: list[str]) -> dict[str, Any]:
    """Unweighted Cohen's kappa with its parts, so the figure can be checked by hand."""
    n = len(a)
    if n == 0 or n != len(b):
        raise ValueError("two equal, non-empty label lists are required")
    matrix = {x: {y: 0 for y in LABELS} for x in LABELS}
    for x, y in zip(a, b):
        matrix[x][y] += 1
    agree = sum(matrix[x][x] for x in LABELS)
    row = {x: sum(matrix[x].values()) for x in LABELS}
    col = {y: sum(matrix[x][y] for x in LABELS) for y in LABELS}
    po = agree / n
    pe = sum(row[x] * col[x] for x in LABELS) / (n * n)
    kappa = None if pe == 1 else (po - pe) / (1 - pe)
    return {
        "n": n,
        "agree": agree,
        "observed_agreement_po": round(po, 4),
        "chance_agreement_pe": round(pe, 4),
        "cohen_kappa": None if kappa is None else round(kappa, 4),
        "linear_weighted_kappa": weighted_kappa(a, b),
        "confusion_rows_first_cols_second": matrix,
    }


def _labels(path: Path) -> dict[str, str]:
    return {cid: v["label"] for cid, v in json.loads(path.read_text(encoding="utf-8"))["labels"].items()}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_gate_against_baseline(gate: dict[str, str], owner: dict[str, str], summary_path: Path) -> dict[str, Any]:
    """The recomputed gate must reproduce the committed baseline summary's gate arm exactly."""
    arm = json.loads(summary_path.read_text(encoding="utf-8"))["arms"]["AISOP gate"]
    dist = dict(Counter(gate.values()))
    confusion = {lab: {pred: 0 for pred in LABELS} for lab in LABELS}
    for cid, lab in owner.items():
        confusion[lab][gate[cid]] += 1
    committed_conf = {lab: {p: arm["confusion_matrix_label_by_prediction"][lab][p] for p in LABELS} for lab in LABELS}
    if dist != arm["prediction_distribution"] or confusion != committed_conf:
        raise SystemExit(f"gate predictions differ from {summary_path}: {dist} vs {arm['prediction_distribution']}")
    return {"baseline_summary": str(summary_path.relative_to(ROOT)).replace("\\", "/"), "prediction_distribution": dist,
            "confusion_vs_owner_matches": True}


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"{args.out} is not empty; existing results are never overwritten")

    verify_manifest(DEFAULT_BASE_DIR)
    cases = load_cases("dev")  # development split only; the held-out split is never opened here
    gate = deterministic_arms(cases)["AISOP gate"]
    raters = {name: _labels(p) for name, p in SOURCES.items()}
    raters["gate"] = gate
    if any(set(raters[name]) != set(gate) for name in ("owner", "ai_gpt6_67", "ai_claude_67")):
        raise SystemExit("owner labels, the 67-case AI annotations and cases must cover the same 67 case ids")
    gate_check = check_gate_against_baseline(gate, raters["owner"], BASELINE_SUMMARY)

    pairs = {}
    for first, second in PAIRS:
        common = sorted(set(raters[first]) & set(raters[second]))
        pairs[f"{first} vs {second}"] = cohen_kappa([raters[first][c] for c in common], [raters[second][c] for c in common])

    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "case_level.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["case_id", "owner_label", "aisop_gate", "ai_gpt6_67", "ai_claude_17", "ai_claude_67"])
        for cid in sorted(gate):
            w.writerow([cid, raters["owner"][cid], gate[cid], raters["ai_gpt6_67"][cid], raters["ai_claude_17"].get(cid, ""), raters["ai_claude_67"][cid]])
    summary = {
        "status": "EXPLORATORY: AI-generated annotations compared with the owner's labels and the gate; NOT human inter-rater reliability",
        "split": "dev",
        "cases": len(gate),
        "gate_rule_version": SUFFICIENCY_RULE_VERSION,
        "gate_check": gate_check,
        "inputs_sha256": {name: {"path": str(p.relative_to(ROOT)).replace("\\", "/"), "sha256": _sha256(p)} for name, p in SOURCES.items()},
        "pairs": pairs,
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    for name, r in pairs.items():
        print(f"{name:28s} n={r['n']:2d} agree={r['agree']:2d} po={r['observed_agreement_po']} pe={r['chance_agreement_pe']} "
              f"kappa={r['cohen_kappa']} weighted={r['linear_weighted_kappa']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
