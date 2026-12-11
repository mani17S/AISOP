"""
One-time held-out run of the sufficiency gate, compared with an AI annotator (owner decision, 2026-12-11).

EXPLORATORY: the only reference labels for the held-out split are AI-generated (Claude, blind, metadata-stripped cases;
heldout/annotations/ai_claude_48_2026-12-11.json). The owner has not labelled the held-out split. The result is therefore
"agreement of the gate with an AI annotator", never accuracy and never human inter-rater reliability. The held-out split is
consumed by this run: the gate rules must not be tuned on what it shows.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\heldout_ai_comparison.py \\
        --out datasets\\sufficiency_eval\\results\\heldout_vs_ai_2026-12-11
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "backend" / "evaluation_tools"))

from annotation_comparison import cohen_kappa  # noqa: E402
from app.modules.evaluation.sufficiency_evaluator import DEFAULT_BASE_DIR, LABELS, load_cases, verify_manifest  # noqa: E402
from app.schemas.sufficiency import SUFFICIENCY_RULE_VERSION  # noqa: E402
from plain_llm_baseline import deterministic_arms  # noqa: E402

AI_FILE = Path(DEFAULT_BASE_DIR) / "heldout" / "annotations" / "ai_claude_48_2026-12-11.json"


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"{args.out} is not empty; the held-out run is recorded once and never overwritten")

    verify_manifest(DEFAULT_BASE_DIR)
    cases = load_cases("heldout")
    gate = deterministic_arms(cases)["AISOP gate"]
    ai_doc = json.loads(AI_FILE.read_text(encoding="utf-8"))
    if ai_doc.get("annotation_type") != "AI-generated" or ai_doc.get("independent_human_reviewer") is not False:
        raise SystemExit("the held-out reference file must be marked AI-generated and not an independent human reviewer")
    ai = {cid: v["label"] for cid, v in ai_doc["labels"].items()}
    if set(ai) != set(gate):
        raise SystemExit("AI labels and held-out cases must cover the same case ids")
    ids = sorted(gate)
    pair = cohen_kappa([ai[c] for c in ids], [gate[c] for c in ids])
    false_sufficient = sum(1 for c in ids if gate[c] == "SUFFICIENT" and ai[c] != "SUFFICIENT")

    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "case_level.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["case_id", "ai_claude_48", "ai_confidence", "aisop_gate", "agree"])
        for c in ids:
            w.writerow([c, ai[c], ai_doc["labels"][c].get("confidence", ""), gate[c], ai[c] == gate[c]])
    summary = {
        "status": "EXPLORATORY one-time held-out run: gate vs an AI annotator (no owner labels); NOT accuracy, NOT human inter-rater reliability",
        "split": "heldout",
        "cases": len(ids),
        "run_at_utc": datetime.now(timezone.utc).isoformat(),
        "gate_rule_version": SUFFICIENCY_RULE_VERSION,
        "reference": {"path": str(AI_FILE.relative_to(ROOT)).replace("\\", "/"), "sha256": hashlib.sha256(AI_FILE.read_bytes()).hexdigest(),
                      "annotator": ai_doc.get("annotator_model")},
        "distribution": {"ai_claude_48": dict(Counter(ai.values())), "aisop_gate": dict(Counter(gate.values()))},
        "ai_vs_gate": pair,
        "gate_sufficient_where_ai_not": false_sufficient,
        "labels": list(LABELS),
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"held-out: n={pair['n']} agree={pair['agree']} kappa={pair['cohen_kappa']} gate-SUFFICIENT-where-AI-not={false_sufficient}")
    print("distribution", summary["distribution"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
