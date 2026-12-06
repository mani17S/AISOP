"""The analyst-study scorer scores trials against the ground truth, summarises descriptively and rejects bad coding."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[2] / "evaluation_tools" / "analyst_study_score.py"
_spec = importlib.util.spec_from_file_location("analyst_study_score", _PATH)
score = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(score)  # type: ignore[union-attr]

GT = score.load_ground_truth(score.DEFAULT_GT)
HEADER = ("participant,sequence,trial_order,pair,scenario_id,condition,ai_explanation,time_to_verdict_s,time_total_s,timed_out,verdict,"
          "attack_techniques,evidence_cited,evidence_wrong,next_action_score,confidence,reliance,tlx_mental,tlx_physical,tlx_temporal,"
          "tlx_performance,tlx_effort,tlx_frustration,notes")
ROWS = [
    # P01, sequence S3: A-baseline, 01-aisop, N-aisop, 06-baseline
    "P01,S3,1,P1,A_identity_cloud,baseline,na,400,520,0,CORROBORATED,T1621;T1078,KE1;KE2,0,2,5,,60,10,50,30,60,40,",
    "P01,S3,2,P1,01_intrusion_chain,aisop,shown,200,300,0,CORROBORATED,T1110;T1059,KE1;KE2;KE3;KE4;KE5,0,2,6,6,30,10,20,20,30,10,",
    "P01,S3,3,P2,N_analyst_only,aisop,withheld,90,150,0,NOT_CORROBORATED,none,KE1,0,2,6,5,20,5,10,10,20,5,",
    "P01,S3,4,P2,06_uncorroborated_single_alert,baseline,na,120,180,0,CORROBORATED,T1071,KE1;TR1,0,0,4,,40,5,30,40,40,30,",
    # P02, sequence S4: A-aisop, 01-baseline, N-baseline, 06-aisop
    "P02,S4,1,P1,A_identity_cloud,aisop,shown,250,330,0,CORROBORATED,T1621;T1136.003;T1098.003,KE1;KE2;KE3;KE4,0,2,6,6,25,5,20,15,25,10,",
    "P02,S4,2,P1,01_intrusion_chain,baseline,na,900,900,1,,,KE1,1,1,3,,80,20,85,60,80,70,cap reached",
    "P02,S4,3,P2,N_analyst_only,baseline,na,100,160,0,CORROBORATED,none,KE1;TR1,0,0,4,,40,10,30,40,40,20,",
    "P02,S4,4,P2,06_uncorroborated_single_alert,aisop,withheld,60,110,0,NOT_CORROBORATED,none,KE1,0,2,6,6,15,5,10,10,15,5,",
]


def _csv(tmp_path: Path, rows: list[str]) -> Path:
    p = tmp_path / "trials.csv"
    p.write_text("\n".join([HEADER, *rows]) + "\n", encoding="utf-8")
    return p


def test_end_to_end_summary_is_descriptive_and_correct(tmp_path):
    rows = score.load_trials(_csv(tmp_path, ROWS), GT)
    by = {(r["participant"], r["scenario_id"]): r for r in rows}
    assert by[("P01", "01_intrusion_chain")]["attack_correct"] is True              # T1059 is the parent of the accepted T1059.001
    assert by[("P01", "A_identity_cloud")]["attack_correct"] is False               # T1078 is not in the accepted set
    assert by[("P01", "01_intrusion_chain")]["evidence_recall"] == 1.0 and by[("P01", "A_identity_cloud")]["evidence_recall"] == 0.5
    assert by[("P01", "06_uncorroborated_single_alert")]["over_acceptance"] is True  # accepted the vendor label as established
    assert by[("P02", "06_uncorroborated_single_alert")]["over_acceptance"] is False
    assert by[("P01", "A_identity_cloud")]["over_acceptance"] is None              # not a probe scenario
    assert by[("P02", "01_intrusion_chain")]["verdict_correct"] is False and by[("P02", "01_intrusion_chain")]["timed_out"] is True
    assert by[("P01", "A_identity_cloud")]["raw_tlx"] == 41.7

    s = score.summarise(rows)
    assert s["participants"] == 2 and s["trials"] == 8 and "no significance test" in s["inference"]
    ai, base = s["per_condition"]["aisop"], s["per_condition"]["baseline"]
    assert ai["trials"] == 4 and ai["median_time_to_verdict_s"] == 145.0 and base["median_time_to_verdict_s"] == 260.0
    assert ai["verdict_correct"] == "4/4" and base["verdict_correct"] == "1/4" and base["timeouts"] == 1
    assert ai["over_acceptance"] == "0/2" and base["over_acceptance"] == "2/2" and base["trap_citations"] == 2
    assert s["per_participant"]["P02"]["baseline"]["median_time_to_verdict_s"] == 500.0
    p1 = next(x for x in s["paired"] if x["participant"] == "P02" and x["pair"] == "P1")
    assert p1["aisop_scenario"] == "A_identity_cloud" and p1["difference_s"] == -650.0
    assert len(s["paired"]) == 4


def test_main_writes_json_and_markdown(tmp_path):
    out_json, out_md = tmp_path / "s.json", tmp_path / "s.md"
    assert score.main(["--trials", str(_csv(tmp_path, ROWS)), "--json", str(out_json), "--md", str(out_md)]) == 0
    assert json.loads(out_json.read_text(encoding="utf-8"))["per_condition"]["aisop"]["trials"] == 4
    md = out_md.read_text(encoding="utf-8")
    for heading in ("## Per condition", "## Per participant", "## Paired time to verdict", "## Raw trials"):
        assert heading in md


def test_attack_scoring_rules():
    assert score._attack_correct(set(), []) is True
    assert score._attack_correct({"T1071"}, []) is False
    assert score._attack_correct(None, []) is False                                   # no answer is wrong
    assert score._attack_correct(set(), ["T1110"]) is False
    assert score._attack_correct({"T1110", "T1564"}, ["T1110", "T1564.003"]) is True


@pytest.mark.parametrize("row, message", [
    ("P01,S1,1,P1,99_unknown,aisop,na,10,20,0,CORROBORATED,none,,0,1,4,,,,,,,,", "unknown scenario_id"),
    ("P01,S1,1,P1,05_insufficient_unparseable,aisop,na,10,20,0,NO_USABLE_EVIDENCE,none,,0,1,4,,,,,,,,", "practice"),
    ("P01,S1,1,P1,01_intrusion_chain,aisop,na,10,20,0,MALICIOUS,none,,0,1,4,,,,,,,,", "verdict must be"),
    ("P01,S1,1,P1,01_intrusion_chain,aisop,na,10,20,0,CORROBORATED,none,KE9,0,1,4,,,,,,,,", "not defined"),
    ("P01,S1,1,P1,01_intrusion_chain,manual,na,10,20,0,CORROBORATED,none,,0,1,4,,,,,,,,", "condition must be"),
    ("P01,S1,1,P1,01_intrusion_chain,aisop,na,10,20,0,CORROBORATED,brute force,,0,1,4,,,,,,,,", "technique IDs"),
    ("P01,S1,1,P1,01_intrusion_chain,aisop,na,10,20,0,CORROBORATED,none,,0,1,4,,120,,,,,,", "outside"),
])
def test_bad_coding_is_rejected(tmp_path, row, message):
    with pytest.raises(ValueError, match=message):
        score.load_trials(_csv(tmp_path, [row]), GT)


def test_duplicate_trial_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="more than one trial"):
        score.load_trials(_csv(tmp_path, [ROWS[0], ROWS[0]]), GT)


def test_ground_truth_template_is_internally_consistent():
    for sid, spec in GT.items():
        assert spec["verdict"] in score.VERDICTS, sid
        for item in spec["key_evidence"]:
            assert all(1 <= r <= spec["records"] for r in item["records"]), sid
        assert all(score._TECH.match(t) for t in spec["accepted_techniques"] + spec["asserted_only_techniques"]), sid
