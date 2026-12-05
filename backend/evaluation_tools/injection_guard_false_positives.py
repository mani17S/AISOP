"""
How often does the prompt-injection guard (SEC-GR-PROMPT-INJECTION-SUSPECTED) fire on real third-party attack captures?

Every incident it fires on loses its model narrative (deterministic report instead), so a high rate would quietly switch the AI
off. Runs the deterministic pipeline over the 80 OTRF captures and counts incidents whose evidence contains a marker, with the
marker names and a short bounded excerpt for review. No model, no network.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\injection_guard_false_positives.py --out <file.json>
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.modules.ai.guardrails.validator import evidence_instruction_markers  # noqa: E402
from app.modules.correlation.workflow import analyze  # noqa: E402
from evaluation_tools.score_attack_datasets import DATA, SPLIT, load_records  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    incidents = flagged = 0
    by_marker: Counter = Counter()
    examples = []
    for d in json.loads(SPLIT.read_text(encoding="utf-8")):
        folder = DATA / f"otrf_{d['side']}_20261124" / d["id"]
        if not folder.is_dir():
            continue
        records, _ = load_records(folder)
        if not records:
            continue
        for inc in analyze(records).incidents:
            incidents += 1
            hits = evidence_instruction_markers(inc.context)
            if hits:
                flagged += 1
                by_marker.update({name for name, _ in hits})
                if len(examples) < 40:
                    where = hits[0][1]
                    texts = {f"event:{e.event_uuid}:{k}": v for e in inc.context.events for k, v in (e.attributes or {}).items() if isinstance(v, str)}
                    texts.update({f"event:{e.event_uuid}:summary": e.summary for e in inc.context.events})
                    examples.append({"capture": d["id"], "markers": sorted({n for n, _ in hits}), "where": where.split(":")[-1],
                                     "excerpt": (texts.get(where) or "")[:160]})
    out = {"incidents": incidents, "flagged": flagged, "flagged_share": round(flagged / incidents, 4) if incidents else None,
           "by_marker": dict(by_marker), "examples": examples}
    args.out.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "examples"}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
