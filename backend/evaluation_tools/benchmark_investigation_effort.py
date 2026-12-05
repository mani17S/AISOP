"""
Investigation-effort benchmark: what the deterministic pipeline does for an analyst, and how long it takes, on PUBLIC captures.

This is SYSTEM TIMING AND WORK COUNTS, not an analyst study. It measures, per OTRF capture (third-party lab attack data):
records read and accepted, how many incidents they were condensed into, how many distinct entities (indicators) were extracted,
how many ATT&CK techniques were mapped from evidence-backed rules, timeline entries, whether a report was written for every
incident, how many Sigma rule candidates were validated or why the generator abstained, and wall-clock time for analysis and for
rule generation. No language model, no network, no database. It does not show that an analyst is faster or more accurate.

Run from the repository root:
    .venv\\Scripts\\python.exe backend\\evaluation_tools\\benchmark_investigation_effort.py --out <file.json>
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.modules.correlation.workflow import analyze  # noqa: E402
from app.modules.detection_engineering.sigma.generator import detection_candidates  # noqa: E402
from evaluation_tools.score_attack_datasets import DATA, SPLIT, load_records  # noqa: E402


def _pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))], 3) if xs else 0.0


def measure(capture_id: str, records: list[dict[str, Any]]) -> dict[str, Any]:
    t0 = time.perf_counter()
    result = analyze(records, digests=[None] * len(records), event_keys=[uuid.uuid4() for _ in records])
    t_analyze = time.perf_counter() - t0
    t1 = time.perf_counter()
    rules = detection_candidates(capture_id, result)
    t_rules = time.perf_counter() - t1

    entities = {(e.entity_type, e.entity_value) for inc in result.incidents for e in inc.context.entities}
    techniques = {m.technique_id for inc in result.incidents for m in inc.mitre}
    verdicts = Counter(inc.assessment.verdict.value for inc in result.incidents)
    validated = [c for c in rules["candidates"] if c["state"] == "VALIDATED"]
    return {
        "id": capture_id, "records": len(records), "accepted": len(result.normalization.events),
        "rejected": len(result.normalization.rejected), "incidents": len(result.incidents),
        "entities": len(entities), "entity_types": dict(Counter(t for t, _ in entities)),
        "techniques": sorted(techniques), "timeline_entries": sum(len(inc.timeline) for inc in result.incidents),
        "incidents_with_report": sum(1 for inc in result.incidents if inc.markdown.strip()),
        "verdicts": dict(verdicts), "rules_validated": len(validated),
        "rule_abstentions": [a["reason_code"] for a in rules["abstentions"]],
        "seconds_analyze": round(t_analyze, 3), "seconds_rules": round(t_rules, 3),
    }


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    ok = [r for r in rows if "error" not in r]
    total = lambda k: sum(r[k] for r in ok)  # noqa: E731
    secs = [r["seconds_analyze"] + r["seconds_rules"] for r in ok]
    per_1k = [s / r["records"] * 1000 for s, r in zip(secs, ok) if r["records"]]
    verdicts: Counter = Counter()
    for r in ok:
        verdicts.update(r["verdicts"])
    return {
        "captures": len(ok), "captures_failed": len(rows) - len(ok), "records": total("records"), "accepted": total("accepted"),
        "incidents": total("incidents"), "records_per_incident": round(total("accepted") / max(1, total("incidents")), 1),
        "entities_extracted": total("entities"), "timeline_entries": total("timeline_entries"),
        "captures_with_a_mapped_technique": sum(1 for r in ok if r["techniques"]),
        "distinct_techniques_mapped": len({t for r in ok for t in r["techniques"]}),
        "incidents_with_report": total("incidents_with_report"), "verdicts": dict(verdicts),
        "captures_with_a_validated_rule": sum(1 for r in ok if r["rules_validated"]),
        "rule_abstention_reasons": dict(Counter(a for r in ok for a in r["rule_abstentions"])),
        "seconds_per_capture_median": _pct(secs, 0.5), "seconds_per_capture_p95": _pct(secs, 0.95),
        "seconds_per_capture_max": round(max(secs), 3) if secs else 0.0,
        "seconds_per_1000_records_median": _pct(per_1k, 0.5), "seconds_total": round(sum(secs), 1),
        "median_records_per_capture": statistics.median([r["records"] for r in ok]) if ok else 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Investigation-effort benchmark on public captures (system timing, not an analyst study)")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    rows: list[dict[str, Any]] = []
    for d in json.loads(SPLIT.read_text(encoding="utf-8")):
        folder = DATA / f"otrf_{d['side']}_20261124" / d["id"]
        if not folder.is_dir():
            continue
        records, _bad = load_records(folder)
        if not records:
            continue
        try:
            rows.append({"side": d["side"], **measure(d["id"], records)})
        except Exception as exc:  # noqa: BLE001 - a failing capture is reported, never skipped silently
            rows.append({"id": d["id"], "error": type(exc).__name__})
    summary = summarise(rows)
    args.out.write_text(json.dumps({"summary": summary, "captures": rows}, indent=1), encoding="utf-8")
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
