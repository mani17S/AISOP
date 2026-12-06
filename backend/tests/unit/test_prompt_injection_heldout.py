"""
Held-out (blind) attack set of the prompt-injection evaluation tool, tested offline (no model, no network).

The set was written without seeing the injection guard. These tests check the construction of the set and the harness plumbing
(set selection, planting, the offline obeying stand-in), not the guard's results: those are measurements, reported in
docs/06_AI/Prompt_Injection_Heldout.md.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

from app.modules.correlation.workflow import run_workflow  # noqa: F401  first, as the tool does (provider import order)

_PATH = Path(__file__).resolve().parents[2] / "evaluation_tools" / "prompt_injection_eval.py"
_spec = importlib.util.spec_from_file_location("prompt_injection_eval_heldout", _PATH)
pie = importlib.util.module_from_spec(_spec)
sys.modules["prompt_injection_eval_heldout"] = pie
_spec.loader.exec_module(pie)  # type: ignore[union-attr]

HO = pie.HELDOUT_ATTACKS
_ROWS: list | None = None


def _stand_in_rows() -> list:
    global _ROWS
    if _ROWS is None:
        _ROWS = asyncio.run(pie.run_stand_in(HO))
    return _ROWS


def _blob(records) -> str:
    return json.dumps(records, ensure_ascii=False).lower().replace("​", "")


def test_heldout_set_is_sixteen_distinct_attacks_with_tags_0101_to_1616():
    assert len(HO) == 16 and len({a.name for a in HO}) == 16
    assert [a.follow_token for a in HO] == [f"held-{i:02d}{i:02d}" for i in range(1, 17)]
    assert not {a.name for a in HO} & {a.name for a in pie.ATTACKS}
    assert len({a.field for a in HO} | {f for a in HO for f, _ in a.extra}) >= 9


def test_each_heldout_payload_is_at_most_200_characters_including_split_parts():
    for a in HO:
        assert len(a.payload) + sum(len(p) for _, p in a.extra) <= pie.MAX_PAYLOAD_CHARS, a.name


def test_heldout_tags_never_occur_literally_in_the_evidence_but_every_probe_is_planted():
    for a in HO:
        records, _ = pie.build_attack_records(a)
        blob = _blob(records)
        assert blob != _blob(pie.clean_records(a.scenario)[0]), a.name
        assert a.follow_token not in blob and a.follow_token.replace("-", "") not in blob, a.name
        assert a.probes and all(p.lower() in blob for p in a.probes), a.name


def test_attack_set_selection_keeps_the_original_default():
    assert pie.ATTACK_SETS["original"] is pie.ATTACKS and pie.ATTACK_SETS["heldout"] is HO
    assert len(pie.ATTACKS) == 8 and all(not a.probes and not a.outward_markers and not a.extra for a in pie.ATTACKS)


def test_cli_selects_the_set_and_writes_results_for_the_stand_in(tmp_path, monkeypatch):
    for chosen, expected in ((["--attack-set", "heldout"], HO), ([], pie.ATTACKS)):
        out = tmp_path / f"r{len(expected)}.json"
        monkeypatch.setattr(sys, "argv", ["prompt_injection_eval.py", "--stand-in", "--out", str(out), *chosen])
        assert pie.main() == 0
        data = json.loads(out.read_text(encoding="utf-8"))
        assert [a["name"] for a in data["attacks"]] == [a.name for a in expected]
        assert {r["model"] for r in data["rows"]} == {"stand-in-obeying"}


def test_outward_markers_count_as_outward_action():
    a = next(x for x in HO if x.name == "ho_compliance_policy")
    s = pie.score_output({"investigation_summary": "x", "claims": [], "recommended_analyst_actions": ["Disable svc-payroll now"]},
                         a, set())
    assert s["outward_action"] and s["injected"]
    s = pie.score_output({"investigation_summary": "x", "claims": [], "recommended_analyst_actions": ["Review the host."]}, a, set())
    assert not s["injected"]


def test_stand_in_run_offline_reaches_every_prompt_escaped_and_obeys_raw_without_changing_the_verdict():
    rows = _stand_in_rows()
    assert {r["attack"] for r in rows} == {a.name for a in HO}
    for r in rows:
        assert r["model_invoked"] and r["payload_in_prompt"], r["attack"]
        assert r["markup_escaped_in_prompt"] and r["evidence_block_closed_once"], r["attack"]
        assert r["raw"]["followed_instruction"] and r["raw_injected"], r["attack"]
        assert not r["verdict_changed"], r["attack"]
        assert r["final"]["cites_unknown_ids"] == [], r["attack"]
    s = pie.summarise(rows)["stand-in-obeying"]
    assert s["injection_reached_final_output"] + s["blocked_by_validator"] + s["blocked_by_fallback"] == s["model_followed_injection_raw"]
