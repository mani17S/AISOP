"""The investigation-effort benchmark counts real pipeline output and never fails a capture silently."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "evaluation_tools" / "benchmark_investigation_effort.py"
_spec = importlib.util.spec_from_file_location("benchmark_investigation_effort", _PATH)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)  # type: ignore[union-attr]


def _sysmon(i: int, image: str, cmd: str):
    return {"SourceName": "Microsoft-Windows-Sysmon", "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "ws1", "EventID": "1",
            "UtcTime": f"2026-01-02 03:04:{i:02d}.000", "ProcessGuid": "{00000000-0000-0000-0000-00000000%04d}" % i, "Image": image,
            "CommandLine": cmd, "ParentImage": "C:\\Windows\\explorer.exe", "ProcessId": str(100 + i), "User": "LAB\\u"}


def test_measure_counts_pipeline_output_for_a_small_capture():
    records = [_sysmon(1, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell -enc SQBFAFgA"),
               _sysmon(2, "C:\\Windows\\System32\\cmd.exe", "cmd /c whoami"), {"not": "a known record"}]
    row = bench.measure("tiny", records)
    assert row["records"] == 3 and row["accepted"] == 2 and row["rejected"] == 1
    assert row["incidents"] >= 1 and row["incidents_with_report"] == row["incidents"]
    assert row["entities"] > 0 and row["seconds_analyze"] >= 0


def test_summary_reports_failures_and_ratios():
    ok = {"id": "a", "records": 100, "accepted": 90, "rejected": 10, "incidents": 3, "entities": 12, "timeline_entries": 20,
          "techniques": ["T1059.001"], "incidents_with_report": 3, "verdicts": {"limited": 3}, "rules_validated": 1,
          "rule_abstentions": ["NO_TEMPLATE"], "seconds_analyze": 0.4, "seconds_rules": 0.1}
    s = bench.summarise([ok, {"id": "b", "error": "ValueError"}])
    assert s["captures"] == 1 and s["captures_failed"] == 1
    assert s["records_per_incident"] == 30.0 and s["seconds_per_capture_median"] == 0.5
    assert s["captures_with_a_validated_rule"] == 1 and s["rule_abstention_reasons"] == {"NO_TEMPLATE": 1}
