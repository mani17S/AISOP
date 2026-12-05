"""The local-model comparison tool: scenarios are the built-in synthetic ones, the endpoint is local, and the summary counts correctly."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_PATH = Path(__file__).resolve().parents[2] / "evaluation_tools" / "compare_local_models.py"
_spec = importlib.util.spec_from_file_location("compare_local_models", _PATH)
cmp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cmp)  # type: ignore[union-attr]


def test_the_endpoint_is_local_and_the_scenarios_are_the_built_in_synthetic_set():
    assert cmp.OLLAMA_URL.startswith("http://127.0.0.1:")
    names = list(cmp.scenarios())
    assert sum(n.startswith("demo:") for n in names) == 6 and sum(n.startswith("envelope:") for n in names) == 3


def test_summary_separates_gate_abstentions_from_model_failures():
    rows = [
        {"model": "m", "scenario": "s1", "verdict": "sufficient", "status": "validated", "claims": 2, "grounding": {"validated_reference": 2}, "scenario_seconds": 4.0},
        {"model": "m", "scenario": "s2", "verdict": "limited", "status": "fallback:ResponseParsingError", "claims": 1, "grounding": {}, "scenario_seconds": 6.0},
        {"model": "m", "scenario": "s3", "verdict": "insufficient", "status": "abstained", "claims": 0, "grounding": {}, "scenario_seconds": 0.5},
    ]
    s = cmp.summarise(rows)["m"]
    assert s["incidents"] == 3 and s["model_invoked"] == 2 and s["validated"] == 1 and s["abstained_by_gate"] == 1
    assert s["validated_share_of_invoked"] == 0.5 and s["seconds_all_scenarios"] == 10.5
