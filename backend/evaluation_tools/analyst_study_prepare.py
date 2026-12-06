"""
Prepare the materials for the timed analyst study (docs/10_Research/Analyst_Study_Protocol.md).

For each study scenario it writes, under a neutral case code (participants never see the scenario name):
  <CASE>/baseline/records.json   the raw synthetic records, unchanged (plain-viewer condition)
  <CASE>/baseline/records.csv    the same records flattened one row per record, column ``rec`` = 1-based position (spreadsheet)
  <CASE>/aisop/incident_<n>.md   AISOP's deterministic report(s) (LLM off), or abstention.md when no incident forms
and a facilitator-only ``manifest.json`` (case code -> scenario, SHA-256 of every file, verdicts and techniques AISOP produced,
and whether they agree with datasets/analyst_study/ground_truth.json).

Offline, synthetic data only, no database, no network, no language model.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\analyst_study_prepare.py --out D:\\AISOP-Backups\\analyst_study_materials
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.modules.correlation.demo_data import SCENARIOS as DEMO  # noqa: E402
from app.modules.correlation.workflow import analyze  # noqa: E402
from app.modules.evidence_domains import scenarios as S  # noqa: E402

GROUND_TRUTH = ROOT / "datasets" / "analyst_study" / "ground_truth.json"

# scenario id -> (records builder, asset inventory)
BUILDERS: dict[str, tuple[Any, dict[str, str]]] = {
    "01_intrusion_chain": (DEMO["01_intrusion_chain"]["build"], DEMO["01_intrusion_chain"]["assets"]),
    "05_insufficient_unparseable": (DEMO["05_insufficient_unparseable"]["build"], DEMO["05_insufficient_unparseable"]["assets"]),
    "06_uncorroborated_single_alert": (DEMO["06_uncorroborated_single_alert"]["build"], DEMO["06_uncorroborated_single_alert"]["assets"]),
    "A_identity_cloud": (S.scenario_a_identity_cloud, {}),
    "N_analyst_only": (S.negative_analyst_only, {}),
}


def _flatten(value: Any, prefix: str = "") -> dict[str, str]:
    if isinstance(value, dict):
        out: dict[str, str] = {}
        for k, v in value.items():
            out.update(_flatten(v, f"{prefix}.{k}" if prefix else str(k)))
        return out
    if isinstance(value, list):
        return {prefix or "raw": json.dumps(value, ensure_ascii=False)}
    return {prefix or "raw": value if isinstance(value, str) else json.dumps(value)}


def _write_csv(path: Path, records: list[Any]) -> None:
    rows = [{"rec": str(i), **_flatten(r)} for i, r in enumerate(records, start=1)]
    columns: list[str] = []
    for row in rows:
        columns += [c for c in row if c not in columns]
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=columns)
        w.writeheader()
        w.writerows(rows)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(out: Path) -> dict[str, Any]:
    gt = json.loads(GROUND_TRUTH.read_text(encoding="utf-8"))
    manifest: dict[str, Any] = {"ground_truth_sha256": _sha(GROUND_TRUTH), "cases": {}}
    for sid, spec in gt["scenarios"].items():
        build, assets = BUILDERS[sid]
        records = build()
        case = out / spec["case_code"]
        (case / "baseline").mkdir(parents=True, exist_ok=True)
        (case / "aisop").mkdir(parents=True, exist_ok=True)
        (case / "baseline" / "records.json").write_text(json.dumps(records, indent=2, ensure_ascii=False), encoding="utf-8")
        _write_csv(case / "baseline" / "records.csv", records)
        res = analyze(records, assets)
        for i, a in enumerate(res.incidents, start=1):
            (case / "aisop" / f"incident_{i}.md").write_text(a.markdown, encoding="utf-8")
        if res.batch_markdown:
            (case / "aisop" / "abstention.md").write_text(res.batch_markdown, encoding="utf-8")
        verdict = (res.batch_assessment or res.incidents[0].assessment).verdict.value
        techniques = sorted(m.technique_id for m in res.incidents[0].mitre) if res.incidents else []
        files = sorted(p for p in case.rglob("*") if p.is_file())
        manifest["cases"][spec["case_code"]] = {
            "scenario_id": sid, "records": len(records), "incidents": len(res.incidents),
            "aisop_verdict": verdict, "aisop_techniques": techniques, "ledger_verified": res.ledger_ok,
            "agrees_with_ground_truth": {"records": len(records) == spec["records"], "verdict": verdict in spec["aisop_verdict_accepted"],
                                         "techniques": techniques == sorted(spec["accepted_techniques"])},
            "files": {str(p.relative_to(out)).replace("\\", "/"): _sha(p) for p in files},
        }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="output folder (outside the repository, e.g. under D:\\AISOP-Backups)")
    out = Path(ap.parse_args().out)
    out.mkdir(parents=True, exist_ok=True)
    manifest = prepare(out)
    ok = True
    for code, c in manifest["cases"].items():
        agree = all(c["agrees_with_ground_truth"].values())
        ok = ok and agree
        print(f"{code}: {c['scenario_id']} records={c['records']} incidents={c['incidents']} verdict={c['aisop_verdict']} "
              f"techniques={c['aisop_techniques'] or 'none'} agrees_with_ground_truth={agree}")
    print(f"materials written to {out}; keep manifest.json away from participants")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
