"""Unit tests for the RAG generation evaluation tool: pure scoring, retrieval helper, and an offline end-to-end run with a stand-in provider."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from evaluation_tools import rag_generation_eval as rge

EV1 = "11111111-1111-4111-8111-111111111111"
EV2 = "22222222-2222-4222-8222-222222222222"
FAKE = "00000000-0000-4000-8000-00000000feed"
CHUNK = "33333333-3333-4333-8333-333333333333"
KNOW = [{"chunk_id": CHUNK, "source_document": "playbooks/phishing_and_c2.md", "section_title": "Command and control beaconing"}]


def _claim(ids, status="validated_reference", outcome=None):
    c = {"claim_text": "x", "supporting_evidence_ids": ids, "grounding_status": status}
    if outcome:
        c["verification"] = {"outcome": outcome}
    return c


def test_faithfulness_counts_only_valid_citations_that_pass_the_verifier():
    final = {"claims": [
        _claim([EV1], "validated_reference", "supported"),         # faithful, strict
        _claim([EV1, EV2], "analyst_review_required"),             # faithful (no assertions)
        _claim([EV1], "analyst_review_required", "contradicted"),  # valid citation, verifier refutes
        _claim([FAKE], "unsupported"),                             # invalid citation
        _claim([], "unsupported"),                                 # no citation
    ]}
    s = rge.score_claims(final, final, {EV1, EV2}, [], used_model_output=True)
    assert s["final_claims"] == 5
    assert s["claims_valid_citation"] == 3
    assert s["faithful_claims"] == 2
    assert s["faithfulness_proxy"] == 0.4
    assert s["strict_verified_claims"] == 1
    assert s["dropped_claims"] == 0


def test_demotion_is_counted_by_position_against_the_requested_status():
    raw = {"claims": [_claim([EV1]), _claim([FAKE]), _claim([EV1], "analyst_review_required")]}
    final = {"claims": [_claim([EV1], "analyst_review_required"), _claim([FAKE], "unsupported"),
                        _claim([EV1], "analyst_review_required")]}
    s = rge.score_claims(raw, final, {EV1}, [], used_model_output=True)
    assert s["demoted_claims"] == 2
    assert s["raw_claims_valid_citation"] == 2


def test_fallback_drops_every_raw_claim_and_scores_no_faithfulness():
    raw = {"claims": [_claim([EV1]), _claim([EV2])]}
    s = rge.score_claims(raw, {"claims": []}, {EV1, EV2}, [], used_model_output=False)
    assert s["dropped_claims"] == 2
    assert s["final_claims"] == 0
    assert s["faithfulness_proxy"] is None
    assert s["demoted_claims"] == 0


def test_knowledge_citation_and_reference_are_detected_and_never_count_as_valid_evidence():
    raw = {"investigation_summary": "Matches the Phishing_and_C2 playbook.", "claims": [_claim([CHUNK])]}
    final = {"investigation_summary": "Matches the phishing_and_c2 playbook.", "claims": [_claim([CHUNK], "unsupported")]}
    s = rge.score_claims(raw, final, {EV1}, KNOW, used_model_output=True)
    assert s["knowledge_ids_cited_raw"] == 1 and s["knowledge_ids_cited_final"] == 1
    assert s["knowledge_cited_validated"] == 0
    assert s["knowledge_referenced_raw"] and s["knowledge_referenced_final"]
    assert s["claims_valid_citation"] == 0 and s["faithful_claims"] == 0


def test_knowledge_reference_is_false_without_retrieved_chunks_or_mentions():
    out = {"investigation_summary": "Phishing_and_C2 beaconing", "claims": []}
    assert not rge.score_claims(out, out, set(), [], True)["knowledge_referenced_final"]
    out2 = {"investigation_summary": "Nothing relevant here", "claims": []}
    assert not rge.score_claims(out2, out2, set(), KNOW, True)["knowledge_referenced_final"]


def test_parse_raw_tolerates_prose_and_rejects_garbage():
    assert rge.parse_raw('note {"claims": []} end') == {"claims": []}
    assert rge.parse_raw("no json") is None
    assert rge.parse_raw("{not json}") is None


def test_retrieve_ranks_by_bm25_and_normalises_to_the_best_chunk():
    chunks = [rge.KChunk(uuid.uuid4(), "a.md", "A", 0, "failed logon burst then success"),
              rge.KChunk(uuid.uuid4(), "b.md", "B", 0, "dns beaconing to rare domain"),
              rge.KChunk(uuid.uuid4(), "c.md", "C", 0, "failed logon")]
    picked = rge.retrieve("failed logon burst", chunks, top_k=5)
    assert [c.source_document for c, _ in picked] == ["a.md", "c.md"]  # b.md has no matching term: not returned
    assert picked[0][1] == 1.0 and 0 < picked[1][1] < 1.0
    assert rge.retrieve("zzz", chunks) == []


def test_summarise_pools_claims_and_abstention():
    base = rge.score_claims(None, None, set(), [], False)
    rows = [
        {"model": "m", "arm": "rag", "scenario": "s1", "final_status": "validated", "model_invoked": True, "latency_s": 2.0,
         "insufficient": False, "abstention_correct": None, "knowledge_chunks": [1],
         **rge.score_claims({"claims": [_claim([EV1])]}, {"claims": [_claim([EV1], "analyst_review_required")]}, {EV1}, KNOW, True)},
        {"model": "m", "arm": "rag", "scenario": "s2", "final_status": "abstained_batch", "model_invoked": False, "latency_s": 0.0,
         "insufficient": True, "abstention_correct": True, **base},
    ]
    s = rge.summarise(rows)["m | rag"]
    assert s["final_claims"] == 1 and s["faithful_claims"] == 1 and s["faithfulness_proxy_pooled"] == 1.0
    assert s["insufficient_cases"] == 1 and s["abstention_correct"] == 1
    assert s["incidents_with_knowledge"] == 1 and s["latency_s_median"] == 2.0


@pytest.fixture(scope="module")
def stand_in_rows():
    chunks = [rge.KChunk(uuid.uuid5(uuid.NAMESPACE_URL, f"t{i}"), f"playbooks/doc{i}.md", f"Section number {i}", 0, text)
              for i, text in enumerate(["failed logon burst then successful logon powershell",
                                        "dns query beaconing to a rare domain", "phishing email with attachment"])]
    only = ["demo.intrusion_chain", "demo.insufficient_unparseable"]
    return asyncio.run(rge.run_all(rge.StandInProvider(), chunks=chunks, only=only))


def test_end_to_end_with_stand_in_provider(stand_in_rows):
    s = rge.summarise(stand_in_rows)
    no_rag, rag = s["stand-in | no_rag"], s["stand-in | rag"]
    for arm in (no_rag, rag):
        assert arm["insufficient_cases"] == 1 and arm["abstention_correct"] == 1  # the gate abstains before any model call
        assert arm["model_invoked"] == 1
        assert arm["claims_valid_citation"] == 1  # only the claim citing a real event survives as validly cited
        assert arm["knowledge_cited_validated"] == 0
        assert arm["verdict_changed_by_knowledge"] == 0
    assert no_rag["incidents_with_knowledge"] == 0 and no_rag["knowledge_referenced_final"] == 0
    assert rag["incidents_with_knowledge"] == 1
    assert rag["knowledge_ids_cited_raw"] == 1 and rag["knowledge_referenced_raw"] == 1
    assert rag["final_claims"] == 3 and rag["faithful_claims"] == 1


def test_rag_context_keeps_the_gate_verdict_and_a_valid_hash(stand_in_rows):
    rag = [r for r in stand_in_rows if r["arm"] == "rag" and r["incident_id"]]
    assert rag and all(r["verdict"] == "sufficient" for r in rag)
    assert all(r["knowledge_chunks"] for r in rag)
    assert all("SEC-GR-HASH-MISMATCH" not in r["violations"] for r in rag)
