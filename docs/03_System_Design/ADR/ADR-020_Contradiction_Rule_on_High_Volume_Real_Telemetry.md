# ADR-020: The contradiction rule on high-volume real telemetry

| Field | Value |
|---|---|
| **ID** | ADR-020 |
| **Status** | **PROPOSED 2026-12-04.** Not implemented. The sufficiency gate is not changed by this document. |
| **Date** | 2026-12-04 |
| **Relates to** | ADR-008 (sufficiency gate), ADR-013 (contradiction-aware sufficiency), ADR-017 (vantage independence), ADR-012 (Detection Engineering, which declines to build rules from contradictory evidence), `docs/10_Research/Detection_Rules_Evaluation.md` |
| **Would change** | Which events the gate calls "the same record with conflicting content"; the rule table label (`suff-v5` to `suff-v6`); the investigation fingerprint. |
| **Does not change** | Duplicate clustering, the vantage cap, claim verification, the single gate entry point, or the hash-locked development cases (to be shown by test before any change is accepted). |

## Context: a measurement on third-party data
Replaying the rule generator over 80 public attack captures (`Detection_Rules_Evaluation.md`) produced 41 abstentions with `CONTRADICTORY_EVIDENCE`, and 30 of the 80 captures carry at least one such finding. Because the generator declines to build a rule from contradictory evidence (owner decision, 2026-12-02), this finding is the largest single reason coverage is low (6 of 80 captures yield a rule).

The 30 captures were classified by the events behind each contradiction finding (2026-12-04, `contradiction_kinds_20261204.json`, outside the repository):

| Kind of finding | Count (236 findings) |
|---|---|
| Same source, same event id, same millisecond and host, outcome unknown, different raw content | **229 (97%)** |
| Success against failure for the same logical event (the case the rule was designed for) | 1 |
| Other | 6 |

In 25 of the 30 captures every contradiction finding is of the first kind. The classification is a heuristic over the events the gate named; it was not traced to the exact branch of the gate. It is consistent with the "same content, different raw digest" branch (`sufficiency_gate.py`, the `by_content` grouping): two different Sysmon events (for example two process-access records, event 10) that land in the same millisecond on one host compare as "the same event" because the attributes the gate compares do not include the fields that tell them apart (source and target image, granted access, and so on), while their raw records, rightly, differ. The gate then reads two different events as one event reported with conflicting content.

## Why it matters
- It makes the gate cautious in the safe direction (it lowers, never raises, a verdict) but the cost is not small: on real high-volume telemetry the finding fires on roughly 37% of captures and almost never for the reason it was written for.
- It blocks Detection Engineering output on those captures.
- It weakens the claim that a contradiction finding is a meaningful signal. A panel that asks "what did the contradiction rule find on real data?" would currently get "mostly same-millisecond events, not conflicts".

## Options
1. **Leave the rule and disclose it.** No risk to the locked results. Keeps the finding noisy on real data.
2. **Compare the typed fields that distinguish events** (the whitelisted `source_fields`, already preserved on the correlation events) as part of "same content". Two events that differ in those fields are two events. The rule then fires on genuine conflicts and on repeats that differ only in forwarder envelope fields.
3. **Treat same-millisecond events as the same record only when a stable record identity matches** (for example a record number or process GUID). Stronger, but needs an identity on every source and fails closed where it is absent.

Recommended: option 2, then measure.

## Acceptance conditions before any change is accepted
1. The 67 hash-locked development cases and the metamorphic and ablation counts are unchanged (the existing guard tests).
2. On the 80 public captures, the count of contradiction findings and of captures affected before and after, with the success-against-failure and "other" kinds still reported.
3. A new test where two distinct same-millisecond events do not contradict, and a test where one event reported twice with a conflicting outcome still does.
4. The rule table label changes, and stored investigations recompute (the fingerprint already covers it).
5. A fresh Opus review.

## What this document does not claim
That the rule is wrong in design (it was built for a real class of conflict and still catches it), or that the 37% figure holds for any other data set. It is one third-party source.

## Decision
Pending the owner.
