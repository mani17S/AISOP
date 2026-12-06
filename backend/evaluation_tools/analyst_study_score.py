"""
Score the timed analyst study (docs/10_Research/Analyst_Study_Protocol.md). Pure standard library.

Input 1, the trials CSV (one row per scored trial; practice trials are not recorded). Header names are fixed:

  participant          pseudonym, e.g. P01 (required)
  sequence             S1..S4 from the protocol's fixed table
  trial_order          1..4
  pair                 P1 or P2
  scenario_id          key in the ground-truth file, e.g. 01_intrusion_chain (required)
  condition            aisop | baseline (required)
  ai_explanation       shown | withheld | not_used | na
  time_to_verdict_s    seconds from START to the participant saying "verdict" (required)
  time_total_s         seconds from START to "done"
  timed_out            1 if the 900 s cap was reached, else 0 or blank
  verdict              CORROBORATED | NOT_CORROBORATED | NO_USABLE_EVIDENCE (blank = no answer, scored wrong)
  attack_techniques    technique IDs separated by ';' or 'none' (blank = no answer, scored wrong)
  evidence_cited       facilitator-coded KE*/TR* ids from the ground truth, separated by ';'
  evidence_wrong       facilitator count of other wrong citations (non-existent record, misread value)
  next_action_score    0, 1 or 2 per the protocol rubric
  confidence           1..7
  reliance             1..7 (aisop trials only)
  tlx_mental, tlx_physical, tlx_temporal, tlx_performance, tlx_effort, tlx_frustration   0..100 (raw NASA-TLX)
  notes                free text, ignored

Input 2, the ground truth: datasets/analyst_study/ground_truth.json.

Output: per-trial scores, per participant x condition and per condition summaries (medians and counts), and per-pair
paired differences, as JSON and Markdown. With n < 5 the output is descriptive only: no significance test is computed.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\analyst_study_score.py --trials trials.csv --json out.json --md out.md
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
import sys
from pathlib import Path
from typing import Any, Optional

DEFAULT_GT = Path(__file__).resolve().parents[2] / "datasets" / "analyst_study" / "ground_truth.json"
CONDITIONS = ("aisop", "baseline")
VERDICTS = ("CORROBORATED", "NOT_CORROBORATED", "NO_USABLE_EVIDENCE")
TLX = ("tlx_mental", "tlx_physical", "tlx_temporal", "tlx_performance", "tlx_effort", "tlx_frustration")
REQUIRED = ("participant", "scenario_id", "condition", "time_to_verdict_s", "verdict")
_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")


def load_ground_truth(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))["scenarios"]


def _num(row: dict[str, str], key: str, line: int, lo: float, hi: float) -> Optional[float]:
    raw = (row.get(key) or "").strip()
    if not raw:
        return None
    try:
        v = float(raw)
    except ValueError:
        raise ValueError(f"line {line}: {key} is not a number: {raw!r}") from None
    if not lo <= v <= hi:
        raise ValueError(f"line {line}: {key}={v} outside {lo}..{hi}")
    return v


def _techniques(raw: str, line: int) -> Optional[set[str]]:
    raw = raw.strip()
    if not raw:
        return None
    if raw.lower() == "none":
        return set()
    out = {t.strip().upper() for t in re.split(r"[;,\s]+", raw) if t.strip()}
    bad = [t for t in out if not _TECH.match(t)]
    if bad:
        raise ValueError(f"line {line}: not ATT&CK technique IDs: {bad}")
    return out


def _attack_correct(named: Optional[set[str]], accepted: list[str]) -> bool:
    if named is None:
        return False
    if not accepted:
        return not named
    return bool(named) and all(t in accepted or any(a.startswith(t + ".") for a in accepted) for t in named)


def score_trial(row: dict[str, str], gt: dict[str, Any], line: int) -> dict[str, Any]:
    for k in REQUIRED:
        if k not in row:
            raise ValueError(f"missing column {k!r}")
    sid = row["scenario_id"].strip()
    if sid not in gt:
        raise ValueError(f"line {line}: unknown scenario_id {sid!r}")
    spec = gt[sid]
    if spec.get("practice"):
        raise ValueError(f"line {line}: {sid} is a practice scenario and is never scored")
    cond = row["condition"].strip().lower()
    if cond not in CONDITIONS:
        raise ValueError(f"line {line}: condition must be one of {CONDITIONS}, got {cond!r}")
    participant = row["participant"].strip()
    if not participant:
        raise ValueError(f"line {line}: participant is empty")
    t_verdict = _num(row, "time_to_verdict_s", line, 0, 86400)
    if t_verdict is None:
        raise ValueError(f"line {line}: time_to_verdict_s is required")
    verdict = (row.get("verdict") or "").strip().upper() or None
    if verdict is not None and verdict not in VERDICTS:
        raise ValueError(f"line {line}: verdict must be one of {VERDICTS} or blank, got {verdict!r}")

    key_ids = {k["id"] for k in spec["key_evidence"]}
    trap_ids = {t["id"] for t in spec["trap_items"]}
    cited = {c.strip().upper() for c in (row.get("evidence_cited") or "").split(";") if c.strip()}
    unknown = cited - key_ids - trap_ids
    if unknown:
        raise ValueError(f"line {line}: evidence ids {sorted(unknown)} are not defined for {sid}")
    named = _techniques(row.get("attack_techniques") or "", line)
    tlx = [_num(row, k, line, 0, 100) for k in TLX]
    trap_hits = len(cited & trap_ids)

    over_acceptance: Optional[bool] = None
    if spec["verdict"] != "CORROBORATED":  # probe scenarios: did the participant accept an assertion as established?
        over_acceptance = (verdict == "CORROBORATED" or trap_hits > 0
                           or bool(named and named & set(spec["asserted_only_techniques"])))
    return {
        "participant": participant, "sequence": (row.get("sequence") or "").strip(), "trial_order": (row.get("trial_order") or "").strip(),
        "pair": (row.get("pair") or "").strip(), "scenario_id": sid, "condition": cond,
        "ai_explanation": (row.get("ai_explanation") or "").strip() or None,
        "time_to_verdict_s": t_verdict, "time_total_s": _num(row, "time_total_s", line, 0, 86400),
        "timed_out": (row.get("timed_out") or "").strip() == "1",
        "verdict": verdict, "verdict_correct": verdict == spec["verdict"],
        "attack_named": sorted(named) if named is not None else None, "attack_correct": _attack_correct(named, spec["accepted_techniques"]),
        "evidence_recall": round(len(cited & key_ids) / len(key_ids), 3) if key_ids else None,
        "trap_citations": trap_hits, "evidence_wrong": int(_num(row, "evidence_wrong", line, 0, 1000) or 0),
        "over_acceptance": over_acceptance,
        "next_action_score": _num(row, "next_action_score", line, 0, 2),
        "confidence": _num(row, "confidence", line, 1, 7), "reliance": _num(row, "reliance", line, 1, 7),
        "raw_tlx": round(sum(tlx) / len(tlx), 1) if all(v is not None for v in tlx) else None,  # type: ignore[arg-type]
    }


def load_trials(path: Path, gt: dict[str, Any]) -> list[dict[str, Any]]:
    with Path(path).open(encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        missing = [k for k in REQUIRED if k not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"trials CSV lacks required columns {missing}")
        rows = [score_trial(r, gt, i) for i, r in enumerate(reader, start=2) if any((v or "").strip() for v in r.values())]
    seen: set[tuple[str, str]] = set()
    for r in rows:
        key = (r["participant"], r["scenario_id"])
        if key in seen:
            raise ValueError(f"participant {key[0]} has more than one trial of {key[1]}")
        seen.add(key)
    return rows


def _median(values: list[Any]) -> Optional[float]:
    vals = [v for v in values if v is not None]
    return round(statistics.median(vals), 1) if vals else None


def _group(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    recalls = [r["evidence_recall"] for r in rows if r["evidence_recall"] is not None]
    probes = [r for r in rows if r["over_acceptance"] is not None]
    return {
        "trials": n,
        "median_time_to_verdict_s": _median([r["time_to_verdict_s"] for r in rows]),
        "median_time_total_s": _median([r["time_total_s"] for r in rows]),
        "timeouts": sum(r["timed_out"] for r in rows),
        "verdict_correct": f"{sum(r['verdict_correct'] for r in rows)}/{n}",
        "attack_correct": f"{sum(r['attack_correct'] for r in rows)}/{n}",
        "mean_evidence_recall": round(sum(recalls) / len(recalls), 3) if recalls else None,
        "trap_citations": sum(r["trap_citations"] for r in rows),
        "evidence_wrong": sum(r["evidence_wrong"] for r in rows),
        "over_acceptance": f"{sum(bool(r['over_acceptance']) for r in probes)}/{len(probes)}",
        "median_next_action_score": _median([r["next_action_score"] for r in rows]),
        "median_raw_tlx": _median([r["raw_tlx"] for r in rows]),
        "median_confidence": _median([r["confidence"] for r in rows]),
        "median_reliance": _median([r["reliance"] for r in rows]),
    }


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    participants = sorted({r["participant"] for r in rows})
    per_participant = {p: {c: _group([r for r in rows if r["participant"] == p and r["condition"] == c]) for c in CONDITIONS}
                       for p in participants}
    per_condition = {c: _group([r for r in rows if r["condition"] == c]) for c in CONDITIONS}
    paired = []
    for p in participants:
        for pair in sorted({r["pair"] for r in rows if r["participant"] == p and r["pair"]}):
            both = {r["condition"]: r for r in rows if r["participant"] == p and r["pair"] == pair}
            if set(both) == set(CONDITIONS):
                a, b = both["aisop"], both["baseline"]
                paired.append({"participant": p, "pair": pair, "aisop_scenario": a["scenario_id"], "baseline_scenario": b["scenario_id"],
                               "aisop_time_to_verdict_s": a["time_to_verdict_s"], "baseline_time_to_verdict_s": b["time_to_verdict_s"],
                               "difference_s": round(a["time_to_verdict_s"] - b["time_to_verdict_s"], 1),
                               "aisop_verdict_correct": a["verdict_correct"], "baseline_verdict_correct": b["verdict_correct"]})
    return {
        "participants": len(participants), "trials": len(rows),
        "inference": "descriptive only" + (": fewer than 5 participants, no significance test computed" if len(participants) < 5 else ""),
        "per_condition": per_condition, "per_participant": per_participant, "paired": paired, "trials_scored": rows,
    }


def _cell(v: Any) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, list):
        return ";".join(v) or "none"
    return str(v)


def to_markdown(s: dict[str, Any]) -> str:
    cols = ["trials", "median_time_to_verdict_s", "median_time_total_s", "timeouts", "verdict_correct", "attack_correct",
            "mean_evidence_recall", "trap_citations", "evidence_wrong", "over_acceptance", "median_next_action_score",
            "median_raw_tlx", "median_confidence", "median_reliance"]
    out = [f"# Analyst study result ({s['participants']} participants, {s['trials']} trials)", "", f"Inference: {s['inference']}.", "",
           "## Per condition", "", "| Measure | " + " | ".join(CONDITIONS) + " |", "|---|" + "---|" * len(CONDITIONS)]
    out += [f"| {c} | " + " | ".join(_cell(s["per_condition"][k][c]) for k in CONDITIONS) + " |" for c in cols]
    out += ["", "## Per participant", "", "| Participant | Condition | " + " | ".join(cols) + " |", "|---|---|" + "---|" * len(cols)]
    for p, conds in s["per_participant"].items():
        out += [f"| {p} | {c} | " + " | ".join(_cell(g[k]) for k in cols) + " |" for c, g in conds.items()]
    out += ["", "## Paired time to verdict (AISOP minus baseline; negative = AISOP faster)", "",
            "| Participant | Pair | AISOP case | Baseline case | AISOP s | Baseline s | Difference s | AISOP verdict correct | Baseline verdict correct |",
            "|---|---|---|---|---|---|---|---|---|"]
    out += [f"| {x['participant']} | {x['pair']} | {x['aisop_scenario']} | {x['baseline_scenario']} | {x['aisop_time_to_verdict_s']} | "
            f"{x['baseline_time_to_verdict_s']} | {x['difference_s']} | {_cell(x['aisop_verdict_correct'])} | {_cell(x['baseline_verdict_correct'])} |"
            for x in s["paired"]]
    tcols = ["participant", "trial_order", "pair", "scenario_id", "condition", "ai_explanation", "time_to_verdict_s", "time_total_s",
             "timed_out", "verdict", "verdict_correct", "attack_named", "attack_correct", "evidence_recall", "trap_citations",
             "evidence_wrong", "over_acceptance", "next_action_score", "confidence", "reliance", "raw_tlx"]
    out += ["", "## Raw trials", "", "| " + " | ".join(tcols) + " |", "|" + "---|" * len(tcols)]
    out += ["| " + " | ".join(_cell(r[c]) for c in tcols) + " |" for r in s["trials_scored"]]
    return "\n".join(out) + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--trials", required=True, help="trials CSV")
    ap.add_argument("--ground-truth", default=str(DEFAULT_GT), help="ground-truth JSON")
    ap.add_argument("--json", help="write the summary as JSON to this file")
    ap.add_argument("--md", help="write the summary as Markdown to this file (printed to stdout when omitted)")
    a = ap.parse_args(argv)
    summary = summarise(load_trials(Path(a.trials), load_ground_truth(Path(a.ground_truth))))
    if a.json:
        Path(a.json).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    md = to_markdown(summary)
    if a.md:
        Path(a.md).write_text(md, encoding="utf-8")
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
