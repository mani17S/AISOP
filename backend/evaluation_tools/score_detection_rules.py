#!/usr/bin/env python3
"""
DE-8: measure the Sigma rules AISOP generates against PUBLIC attack captures whose technique labels were written by someone else.

For every public capture (OTRF Security-Datasets, MIT) treated as a case, the generator makes rule candidates or abstains. Each distinct
VALIDATED rule is then replayed over EVERY capture (the capture that produced it and all the others) and its matches are compared with the
technique the dataset authors documented for each capture.

What is reported, and what it is not:
* coverage: how many captures yield a validated rule, and the abstention reasons (a "no" with a reason is part of the result).
* replay: for each distinct rule, in how many captures it matches at least one event, and how many of those captures document the rule's own
  technique (at parent level). A match in a capture that documents a different technique is NOT automatically a false positive: a capture
  also holds activity its authors did not label. It is the nearest thing to a precision figure available without benign labelled data, and is
  reported as "label-consistent" and "not documented", never as precision.
* NOT measured: detection of real attacks, a false-positive rate on benign enterprise traffic (no such corpus), effect on an analyst.
* Rules whose logsource is not Windows Sysmon in these captures (AWS CloudTrail) cannot be replayed here and are listed as not replayable.

Replayed: Sysmon events 1 (process creation), 11 (file created), 12 (registry key created), 13 (registry value set) and 22 (DNS query), Windows
Security event 4688 (process creation, NewProcessName and ParentProcessName mapped to Image and ParentImage), and Windows Security events 4662,
4698 and 4702 (logsource service security), all mapped to the field names the rules use. Events 11, 12 and the Security events were added on
2026-12-07 with the endpoint-attack-v4 templates.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\score_detection_rules.py --out D:\\AISOP-Backups\\AISOP_Dev_Logs\\detection_rules_eval.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.modules.correlation.workflow import analyze  # noqa: E402
from app.modules.detection_engineering.sigma.generator import GENERATOR_VERSION, detection_candidates  # noqa: E402
from app.modules.detection_engineering.validation.validator import rule_matches  # noqa: E402
from evaluation_tools.score_attack_datasets import DATA, SPLIT, _TECH, load_records, parent  # noqa: E402

CATEGORY_OF_EVENT = {"1": "process_creation", "11": "file_event", "12": "registry_add", "13": "registry_set", "22": "dns"}
SECURITY_EVENTS = frozenset({"4662", "4698", "4702"})  # replayed as logsource service "security" (added 2026-12-07)
REPLAYABLE = frozenset(CATEGORY_OF_EVENT.values()) | {"security"}


def event_fields(record: dict[str, Any]) -> tuple[str, dict[str, str]] | None:
    """The flat field map a Sigma rule sees for one Sysmon record, or None when the record is not one of the replayed types."""
    marker = str(record.get("Channel", "") + record.get("SourceName", "")).lower()
    event_id = str(record.get("EventID", ""))
    if "security" in marker and event_id == "4688":
        fields = {"Image": record.get("NewProcessName"), "ParentImage": record.get("ParentProcessName"), "CommandLine": record.get("CommandLine")}
        return "process_creation", {k: str(v) for k, v in fields.items() if v not in (None, "")}
    if "security" in marker and "sysmon" not in marker and event_id in SECURITY_EVENTS:
        fields = {"EventID": event_id, **{k: record.get(k) for k in ("SubjectUserName", "Properties", "TaskName")}}
        return "security", {k: str(v) for k, v in fields.items() if v not in (None, "")}
    if "sysmon" not in marker:
        return None
    category = CATEGORY_OF_EVENT.get(event_id)
    if category is None:
        return None
    if category == "process_creation":
        keys = ("Image", "ParentImage", "CommandLine")
        return category, {k: str(record[k]) for k in keys if record.get(k) is not None}
    if category in ("registry_set", "registry_add"):
        return category, {k: str(record[k]) for k in ("Image", "TargetObject", "Details", "EventType") if record.get(k) is not None}
    if category == "file_event":
        return category, {k: str(record[k]) for k in ("Image", "TargetFilename") if record.get(k) is not None}
    return (category, {"query": str(record["QueryName"])}) if record.get("QueryName") else None


def replay_key(logsource: dict[str, Any]) -> str:
    """The replay bucket of a rule: its category, or its service for the Windows Security log (which has no category)."""
    return str(logsource.get("category") or logsource.get("service") or "")


def rule_key(candidate: dict[str, Any]) -> str:
    """One key per distinct rule logic: rules from different captures differ only in their random id and tags."""
    rule = candidate["rule"]
    blob = json.dumps({"title": rule["title"], "logsource": rule["logsource"], "detection": rule["detection"]}, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    datasets: list[dict[str, Any]] = []
    for d in json.loads(SPLIT.read_text(encoding="utf-8")):
        folder = DATA / f"otrf_{d['side']}_20261124" / d["id"]
        if folder.is_dir():
            datasets.append({**d, "folder": folder})

    # Pass 1: generate candidates per capture and keep the replayable events of every capture.
    events_by_dataset: dict[str, list[tuple[str, dict[str, str]]]] = {}
    documented: dict[str, list[str]] = {}
    side: dict[str, str] = {}
    unreadable = 0
    per_dataset: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}
    abstentions: Counter = Counter()
    started = time.perf_counter()
    for d in datasets:
        records, _bad = load_records(d["folder"])
        if not records:
            unreadable += 1
            continue
        documented[d["id"]] = [t for t in d["techniques"] if _TECH.match(t)]
        side[d["id"]] = d["side"]
        events_by_dataset[d["id"]] = [ef for ef in (event_fields(r) for r in records) if ef is not None]
        try:
            result = analyze(records, digests=[None] * len(records), event_keys=[uuid.uuid4() for _ in records])
            out = detection_candidates(d["id"], result)
        except Exception as exc:  # noqa: BLE001 - a failing capture is reported, never silently skipped
            per_dataset.append({"id": d["id"], "status": f"error:{type(exc).__name__}"})
            continue
        validated = [c for c in out["candidates"] if c["state"] == "VALIDATED"]
        for a in out["abstentions"]:
            abstentions[a["reason_code"]] += 1
        for c in validated:
            r = rules.setdefault(rule_key(c), {"title": c["rule"]["title"], "technique": c["technique_id"], "behaviour": c["behaviour"],
                                               "indicator": bool(c.get("indicator_rule")), "band": c["false_positive_assessment"]["band"],
                                               "logsource": c["rule"]["logsource"], "rule": c["rule"], "source_datasets": []})
            r["source_datasets"].append(d["id"])
        per_dataset.append({"id": d["id"], "side": d["side"], "status": "ok", "records": len(records), "candidates": len(out["candidates"]),
                            "validated": len(validated), "draft": len(out["candidates"]) - len(validated),
                            "abstentions": [a["reason_code"] for a in out["abstentions"]]})
        print(f"{d['id']} {','.join(documented[d['id']]):18s} records={len(records):6d} validated={len(validated)} "
              f"abstained={len(out['abstentions'])}", flush=True)

    # Pass 2: replay each distinct rule over every capture.
    replay: list[dict[str, Any]] = []
    for key, r in sorted(rules.items(), key=lambda kv: (kv[1]["technique"], kv[0])):
        category = replay_key(r["logsource"])
        matched: dict[str, int] = {}
        scanned = 0
        for ds_id, evs in events_by_dataset.items():
            hits = 0
            for cat, fields in evs:
                if cat != category:
                    continue
                scanned += 1
                if rule_matches(r["rule"], fields):
                    hits += 1
            if hits:
                matched[ds_id] = hits
        own = r["technique"]
        consistent = [i for i in matched if any(parent(t) == parent(own) for t in documented[i])]
        other = [i for i in matched if i not in consistent]
        replay.append({
            "rule": key, "title": r["title"], "technique": own, "behaviour": r["behaviour"], "indicator": r["indicator"], "fp_band": r["band"],
            "generated_from": len(r["source_datasets"]), "replayable": category in REPLAYABLE,
            "events_scanned": scanned, "datasets_matched": len(matched), "event_hits": sum(matched.values()),
            "label_consistent_datasets": len(consistent), "not_documented_datasets": len(other),
            "not_documented_examples": [{"id": i, "documented": documented[i], "hits": matched[i]} for i in other[:5]],
            "matched_in_own_source": all(s in matched for s in r["source_datasets"]),
        })

    scored = [r for r in replay if r["replayable"]]
    total_matched = sum(r["datasets_matched"] for r in scored)
    total_consistent = sum(r["label_consistent_datasets"] for r in scored)
    ok = [p for p in per_dataset if p["status"] == "ok"]
    summary = {
        "generator": GENERATOR_VERSION, "captures_total": len(datasets), "captures_unreadable_or_empty": unreadable,
        "captures_generated_for": len(ok), "captures_with_a_validated_rule": sum(1 for p in ok if p["validated"]),
        "captures_with_no_candidate": sum(1 for p in ok if p["candidates"] == 0),
        "draft_candidates": sum(p["draft"] for p in ok),
        "distinct_validated_rules": len(rules), "abstention_reasons": dict(abstentions.most_common()),
        "replay_capture_matches": total_matched, "replay_label_consistent": total_consistent,
        "replay_not_documented": total_matched - total_consistent,
        "seconds": round(time.perf_counter() - started, 1),
    }
    print(json.dumps(summary, indent=1))
    args.out.write_text(json.dumps({"summary": summary, "rules": replay, "captures": per_dataset}, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
