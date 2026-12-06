"""
ADR-022 deterministic incident priority: factor contributions, bounds, determinism, TI cap, ignored inputs, duplicates, and that
priority never changes the sufficiency verdict. Offline: synthetic demo scenarios only, no database, no network, no model.
"""

from __future__ import annotations

import copy
import itertools

import pytest

from app.modules.correlation import analyze
from app.modules.correlation.demo_data import SCENARIOS
from app.modules.correlation.priority import (
    PRIORITY_VERSION,
    SEVERITY_POINTS,
    TACTIC_POINTS,
    TI_POINTS,
    VERDICT_POINTS,
    PriorityInputs,
    compute_priority,
    incident_priority,
)
from app.modules.evidence_domains.ti import Enrichment, IndicatorMatch
from app.services.multisource_investigation_service import MultiSourceInvestigationService


def _run(name: str):
    sc = SCENARIOS[name]
    return analyze(sc["build"](), assets=sc["assets"])


def _contrib(p: dict, factor: str) -> int:
    return next(f["contribution"] for f in p["factors"] if f["factor"] == factor)


def _inp(**kw) -> PriorityInputs:
    base = dict(upstream_severities=("medium",), verdict="limited", tactics=(), independent_source_types=("sysmon",))
    base.update(kw)
    return PriorityInputs(**base)


def test_each_factor_contributes_its_documented_weight():
    p = compute_priority(_inp(upstream_severities=("low", "high"), verdict="sufficient", tactics=("execution", "Credential Access"),
                              independent_source_types=("sysmon", "firewall_ids")))
    assert _contrib(p, "upstream_severity") == SEVERITY_POINTS["high"] == 30
    assert _contrib(p, "sufficiency_verdict") == VERDICT_POINTS["sufficient"] == 20
    assert _contrib(p, "attack_tactic") == TACTIC_POINTS["credential-access"] == 20
    assert _contrib(p, "independent_sources") == 6
    assert _contrib(p, "threat_intel") == 0 and _contrib(p, "asset_criticality") == 0 and _contrib(p, "contradictions") == 0
    assert p["score"] == 76 and p["band"] == "P1" and p["priority_version"] == PRIORITY_VERSION
    # ordered: largest contribution first, ties broken by the fixed factor order
    assert [f["factor"] for f in p["factors"]][:4] == ["upstream_severity", "sufficiency_verdict", "attack_tactic", "independent_sources"]
    assert all(f["source"] for f in p["factors"])


@pytest.mark.parametrize("sev,verdict,tactic,n,ti", list(itertools.product(
    ["critical", "informational", "bogus"], ["sufficient", "insufficient"], ["impact", "discovery", None], [0, 1, 5], [0, 3])))
def test_score_is_bounded_and_band_matches(sev, verdict, tactic, n, ti):
    p = compute_priority(PriorityInputs(upstream_severities=(sev,), verdict=verdict, tactics=(tactic,) if tactic else (),
                                        independent_source_types=tuple(f"s{i}" for i in range(n)), ti_entities=ti))
    assert 0 <= p["score"] <= 100
    assert p["band"] in ("P1", "P2", "P3", "P4")
    assert sum(f["contribution"] for f in p["factors"]) == p["score"]


def test_maximum_is_100():
    p = compute_priority(PriorityInputs(upstream_severities=("critical",), verdict="sufficient", tactics=("impact",),
                                        independent_source_types=("a", "b", "c"), ti_entities=1))
    assert p["score"] == 100 and p["band"] == "P1"


def test_deterministic_across_runs():
    a = incident_priority(_run("01_intrusion_chain").incidents[0], _run("01_intrusion_chain").correlation)
    r = _run("01_intrusion_chain")
    assert incident_priority(r.incidents[0], r.correlation) == a
    assert a["score"] == 90 and a["band"] == "P1"


def test_ti_alone_cannot_reach_top_band():
    alone = compute_priority(PriorityInputs(upstream_severities=(), verdict="insufficient", tactics=(), independent_source_types=(), ti_entities=50))
    assert alone["score"] == TI_POINTS and alone["band"] == "P4"
    # TI pushing a P2 score over the P1 floor does not lift the band: disclosed as a cap
    near = _inp(upstream_severities=("high",), verdict="sufficient", tactics=("credential-access",), independent_source_types=("a",))
    assert compute_priority(near)["score"] == 70 and compute_priority(near)["band"] == "P2"
    with_ti = compute_priority(PriorityInputs(**{**near.__dict__, "ti_entities": 1}))
    assert with_ti["score"] == 75 and with_ti["band"] == "P2" and with_ti["ti_band_cap_applied"] is True
    ti = next(f for f in with_ti["factors"] if f["factor"] == "threat_intel")
    assert ti["source"] == "threat_intel_context" and "Context only" in ti["detail"]


def test_ti_enrichment_is_read_from_the_incident_and_labelled():
    r = _run("01_intrusion_chain")
    a = r.incidents[0]
    before = incident_priority(a, r.correlation)
    a.enrichments = [Enrichment(entity=("ip", "185.220.101.4"), matches=(IndicatorMatch(source="synthetic", description="listed"),), observed_in=("x",))]
    after = incident_priority(a, r.correlation)
    assert after["score"] == min(100, before["score"] + TI_POINTS)


def test_analyst_statements_and_ai_output_are_ignored():
    r = _run("01_intrusion_chain")
    a = r.incidents[0]
    before = incident_priority(a, r.correlation)
    a.analyst_notes = [copy.copy(o) for o in a.observations[:3]] or [object()]  # any analyst content: never read
    a.llm_status = "validated"
    a.llm_result = object()  # AI output: never read
    assert incident_priority(a, r.correlation) == before
    assert before["not_used"] == ["analyst_statements", "ai_output"]


def test_duplicates_are_not_double_counted():
    plain = _run("01_intrusion_chain")
    dup = _run("02_duplicates_near_duplicates")
    p1 = incident_priority(plain.incidents[0], plain.correlation)
    p2 = incident_priority(dup.incidents[0], dup.correlation)
    assert p1 == p2  # four extra duplicate records change nothing
    src = next(f for f in p2["factors"] if f["factor"] == "independent_sources")
    assert src["detail"].startswith("4 distinct source type")


def test_contradictions_are_disclosed_not_scored():
    r = _run("03_contradictory_evidence")
    p = incident_priority(r.incidents[0], r.correlation)
    c = next(f for f in p["factors"] if f["factor"] == "contradictions")
    assert c["contribution"] == 0 and p["contradictions_disclosed"] >= 1 and "flagged by the sufficiency gate" in c["detail"]


def test_asset_criticality_is_disclosed_as_not_available():
    p = compute_priority(_inp())
    f = next(f for f in p["factors"] if f["factor"] == "asset_criticality")
    assert f["contribution"] == 0 and f["source"] == "not_available"


def test_priority_does_not_change_verdict_mapping_or_order():
    r = _run("04_unrelated_and_weak_context")
    before = [(a.incident.incident_id, a.assessment.model_dump(), [m.model_dump() for m in a.mitre]) for a in r.incidents]
    for a in r.incidents:
        incident_priority(a, r.correlation)
    payload = MultiSourceInvestigationService().build_payload(r, "f" * 64, False)
    assert [(a.incident.incident_id, a.assessment.model_dump(), [m.model_dump() for m in a.mitre]) for a in r.incidents] == before
    # the payload keeps the correlator's incident order; priority is an additive field next to the upstream severity
    assert [i["incident_id"] for i in payload["incidents"]] == [str(a.incident.incident_id) for a in r.incidents]
    for i in payload["incidents"]:
        assert i["severity"] and i["priority"]["priority_version"] == PRIORITY_VERSION
        assert i["sufficiency"]["verdict"] in ("sufficient", "limited", "insufficient")


def test_section_views_carry_priority_and_tolerate_old_payloads():
    r = _run("01_intrusion_chain")
    payload = MultiSourceInvestigationService().build_payload(r, "f" * 64, False)
    from app.schemas.multisource import MultiSourceSection

    for section in (MultiSourceSection.CORRELATION, MultiSourceSection.STATUS):
        view = MultiSourceInvestigationService.section_view(payload, section, False)
        assert view["incidents"][0]["priority"]["band"] == "P1"
    old = {**payload, "incidents": [{k: v for k, v in i.items() if k != "priority"} for i in payload["incidents"]]}
    assert MultiSourceInvestigationService.section_view(old, MultiSourceSection.CORRELATION, False)["incidents"][0]["priority"] is None


def test_priority_carries_no_entity_values():
    r = _run("01_intrusion_chain")
    text = str(incident_priority(r.incidents[0], r.correlation)).lower()
    for value in ("ws-fin-07", "jdoe", "185.220.101.4"):
        assert value not in text
