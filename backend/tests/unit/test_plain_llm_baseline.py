"""Plain-LLM sufficiency baseline: metadata stripping, strict parsing, metrics, run agreement. Offline (mocked model)."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / "evaluation_tools" / "plain_llm_baseline.py"
_spec = importlib.util.spec_from_file_location("plain_llm_baseline", _SCRIPT)
plb = importlib.util.module_from_spec(_spec)
sys.modules["plain_llm_baseline"] = plb
_spec.loader.exec_module(plb)


CASE = {"case_id": "SUFC-x", "transform": "t", "family": "f", "base_scenario_id": "SCN-1", "split": "dev",
        "events": [{"key": "e0"}], "entities": [], "question": {"root_event_key": "e0"}}


def test_generator_metadata_and_case_id_are_removed_from_the_prompt():
    stripped = plb.strip_metadata(CASE)
    assert set(stripped) == {"events", "entities", "question"}
    user = plb.build_messages(CASE)[1]["content"]
    for leaked in ("SCN-1", "transform", "family", "base_scenario_id", "SUFC-x"):
        assert leaked not in user
    assert plb.build_messages(CASE)[0]["content"] == plb.INSTRUCTION


@pytest.mark.parametrize("text,expected", [
    ('{"label": "LIMITED", "reason": "uncorroborated"}', "LIMITED"),
    ('{"label": " sufficient ", "reason": "x"}', "SUFFICIENT"),
    ('```json\n{"label": "INSUFFICIENT", "reason": "x"}\n```', "INSUFFICIENT"),
    ('The answer is LIMITED', plb.PARSE_FAILURE),
    ('{"label": "MAYBE", "reason": "x"}', plb.PARSE_FAILURE),
    ('{"reason": "no label"}', plb.PARSE_FAILURE),
    ('["LIMITED"]', plb.PARSE_FAILURE),
    ('', plb.PARSE_FAILURE),
])
def test_parse_response_is_strict_and_never_maps_failures_to_a_label(text, expected):
    outcome, _reason, error = plb.parse_response(text)
    assert outcome == expected
    assert (error is None) == (expected in plb.LABELS)


def test_run_case_with_mocked_model_records_outcomes_and_errors():
    def ok(model, messages, **kw):
        assert kw == {"timeout": 5, "num_ctx": 8192, "seed": 1}
        return {"message": {"content": json.dumps({"label": "LIMITED", "reason": "r"})}, "total_duration": 2_000_000_000}

    def bad(model, messages, **kw):
        return {"message": {"content": "not json"}}

    def boom(model, messages, **kw):
        raise TimeoutError("slow")

    kw = {"timeout": 5, "num_ctx": 8192, "seed": 1}
    assert plb.run_case("m", CASE, chat=ok, **kw)["outcome"] == "LIMITED"
    assert plb.run_case("m", CASE, chat=bad, **kw)["outcome"] == plb.PARSE_FAILURE
    row = plb.run_case("m", CASE, chat=boom, **kw)
    assert row["outcome"] == plb.CALL_ERROR and "TimeoutError" in row["error"]


def test_score_keeps_parse_failures_separate_and_counts_false_sufficient():
    labels = {c: {"label": lab} for c, lab in
              {"a": "SUFFICIENT", "b": "LIMITED", "c": "LIMITED", "d": "INSUFFICIENT", "e": "INSUFFICIENT"}.items()}
    preds = {"a": "SUFFICIENT", "b": "SUFFICIENT", "c": "LIMITED", "d": plb.PARSE_FAILURE, "e": "INSUFFICIENT"}
    m = plb.score(preds, labels, [1.0, 3.0])
    assert m["n"] == 5 and m["correct"] == 3 and m["accuracy"] == 0.6
    assert m["false_sufficient"] == 1 and m["false_sufficient_denominator"] == 4 and m["false_sufficient_rate"] == 0.25
    assert m["false_sufficient_ci95"] == plb.wilson_interval(1, 4)
    assert m["parse_failures"] == 1 and m["parse_failure_rate"] == 0.2
    assert m["confusion_matrix_label_by_prediction"]["INSUFFICIENT"][plb.PARSE_FAILURE] == 1
    assert m["mean_latency_s"] == 2.0


def test_run_agreement():
    r = plb.run_agreement({"a": "LIMITED", "b": "SUFFICIENT"}, {"a": "LIMITED", "b": plb.PARSE_FAILURE})
    assert r == {"n": 2, "agree": 1, "agreement": 0.5, "differing_cases": ["b"]}


def test_the_tool_talks_only_to_local_ollama_and_never_opens_the_held_out_split():
    src = _SCRIPT.read_text(encoding="utf-8")
    assert plb.OLLAMA_URL == "http://127.0.0.1:11434"
    assert "heldout" not in src  # load_cases("heldout") is never called
