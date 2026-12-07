"""
A claim the deterministic verifier rates ``contradicted`` must not keep a ``validated_reference`` grounding (finding 2026-12-07,
docs/10_Research/RAG_Generation_Evaluation.md). Validator rule 3F demotes it to CONTRADICTED with confidence 0.0 and a visible violation; other
verification outcomes and claims without assertions keep their lexical grounding. Expected outcomes are stated from the contract.
"""

from __future__ import annotations

from app.modules.ai.guardrails.validator import GuardrailDecision
from app.modules.ai.reporting.synthesizer import DeterministicReportSynthesizer
from app.schemas.claim_verification import VerificationOutcome as O
from app.schemas.investigation import ClaimCategory, GroundingStatus
from tests.unit.test_claim_verifier import CTX, _validate, claim, field

TEXT = "process started by user powershell.exe e0 alice"  # passes the lexical Tier 2 check against e0


def _rule(res, rule_id):
    return [v for v in res.violations if v.rule_id == rule_id]


def test_contradicted_claim_is_demoted_with_a_violation_and_kept():
    res = _validate([claim([field("e0", "attributes.user", "equals", "bob")], text=TEXT)])
    got = res.output.claims[0]
    assert got.verification.outcome == O.CONTRADICTED
    assert got.grounding_status == GroundingStatus.CONTRADICTED and got.confidence == 0.0
    assert "[CONTRADICTED:" in got.analyst_notes
    [v] = _rule(res, "SEC-GR-CLAIM-CONTRADICTED")
    assert v.severity == "high" and v.target_field == "claims[0].assertions"
    assert res.is_valid and res.decision == GuardrailDecision.REMEDIATED     # the AI answer is kept, demoted and visible
    assert res.output.overall_grounding_score == 0.0


def test_supported_claim_keeps_validated_reference():
    res = _validate([claim([field("e0", "attributes.user", "equals", "alice")], text=TEXT)])
    got = res.output.claims[0]
    assert got.verification.outcome == O.SUPPORTED and got.grounding_status == GroundingStatus.VALIDATED_REFERENCE
    assert got.confidence == 0.9 and not _rule(res, "SEC-GR-CLAIM-CONTRADICTED")


def test_not_verifiable_and_insufficient_leave_the_grounding_untouched():
    not_verifiable = claim(["junk"], text=TEXT)
    insufficient = claim([field("e0", "attributes.missing_attr", "exists")], text=TEXT)
    res = _validate([not_verifiable, insufficient])
    a, b = res.output.claims
    assert a.verification.outcome == O.NOT_VERIFIABLE and b.verification.outcome == O.INSUFFICIENT_EVIDENCE
    for c in (a, b):
        assert c.grounding_status == GroundingStatus.VALIDATED_REFERENCE and c.confidence == 0.9
    assert not _rule(res, "SEC-GR-CLAIM-CONTRADICTED")


def test_claims_without_assertions_are_untouched():
    plain = claim(None, text=TEXT)
    res = _validate([plain])
    got = res.output.claims[0]
    assert got.verification is None and got.grounding_status == GroundingStatus.VALIDATED_REFERENCE and got.confidence == 0.9
    assert not _rule(res, "SEC-GR-CLAIM-CONTRADICTED")


def test_an_already_contradicted_claim_gets_no_duplicate_violation():
    # 3B already marks a "succeeded" claim on a failed logon as CONTRADICTED; the verifier agrees; one 3B violation, no 3F duplicate.
    c = claim([field("e2", "outcome", "equals", "success")], cites=("e2",), text="authentication logon e2 succeeded")
    res = _validate([c])
    assert res.output.claims[0].grounding_status == GroundingStatus.CONTRADICTED
    assert _rule(res, "SEC-GR-CONTRADICTED-OUTCOME") and not _rule(res, "SEC-GR-CLAIM-CONTRADICTED")


def test_report_lists_contradicted_claims_including_inferences_with_the_refuted_claims():
    fact = claim([field("e0", "attributes.user", "equals", "bob")], text=TEXT)
    inference = claim([field("e0", "attributes.user", "equals", "bob")], text=TEXT, category=ClaimCategory.INFERENCE)
    supported = claim([field("e0", "attributes.user", "equals", "alice")], text=TEXT)
    res = _validate([fact, inference, supported])
    t = DeterministicReportSynthesizer().synthesize_bundle(validation_result=res, context=CTX, is_server_verified=True).technical_report
    refuted = {c.claim_id for c in t.unsupported_or_contradicted_claims}
    assert refuted == {fact.claim_id, inference.claim_id}
    assert {c.claim_id for c in t.confirmed_findings} == {supported.claim_id}
    assert all(c.grounding_status == "contradicted" for c in t.unsupported_or_contradicted_claims)
