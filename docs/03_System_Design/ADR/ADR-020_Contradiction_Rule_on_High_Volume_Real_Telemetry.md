# ADR-020: The contradiction rule on high-volume real telemetry

| Field | Value |
|---|---|
| **ID** | ADR-020 |
| **Status** | **APPROVED 2026-12-05 (owner: "do one after the other"); implemented as option 2, rule table `suff-v6`, uncommitted at time of writing.** Verdicts on the hash-locked cases are unchanged; the pinned fingerprints were re-pinned only because the rule label is part of the assessment hash (see Implementation). |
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
Option 2, approved by the owner on 2026-12-05 ("do one after the other").

## Implementation and measurement (2026-12-05)
- **What changed.** Each context event carries a `record_identity`: a SHA-256 of its whitelisted typed source fields (`source_fields`). It is excluded from serialisation, so no context hash moves. The gate's "same record, conflicting content" key now includes it, so two distinct records that share a timestamp and a sanitised attribute set are no longer grouped. The rule table is `suff-v6`.
- **Locked cases.** The verdict, findings and contradictions of every pinned case are unchanged. The pinned fingerprints were re-pinned because the rule label is inside `assessment_sha256`. For each case, the output with the label set back to `suff-v5` reproduces the old pin exactly. The demo 05 case has no assessment and did not move.
- **Tests.** `backend/tests/unit/test_adr020_contradiction_identity.py`: distinct same-millisecond records do not contradict; one record reported twice with conflicting content still does; a conflicting outcome on the same event still does. The first test was confirmed to fail when the identity is withheld.
- **80 public captures (contradiction findings, whole pipeline on HEAD versus the working tree).**

| | HEAD (before) | suff-v6 (after) |
|---|---|---|
| Captures with any contradiction finding | 80 of 80 | 80 of 80 |
| Contradiction findings | 875 | 748 |
| Of which same-millisecond, same source, distinct raw | 862 | 735 |
| Of which success against failure | 3 | 3 |
| Of which other | 10 | 10 |
| Abstentions `CONTRADICTORY_EVIDENCE` (events, rule replay) | 41 | 40 |

**Reading it.** The change removes about 15% of the findings and one abstention. It does not change which captures are affected. Most remaining same-millisecond findings are groups where the typed fields are identical but the raw bytes differ. Option 2 deliberately keeps these as contradictions, since they are repeats that differ only in the forwarder envelope. That is still a limitation: the measured "97% of findings are false positives" figure from the proposal is not fully resolved, only the part where the records' typed fields differ. A finding is also an incident-level item whose evidence list is the union of every flagged group, so the finding count is coarse.

**Independent review (2026-12-05, read-only Opus agent; acceptance condition 5).** No live wrong verdict was found on the traced paths. Duplicates still never corroborate (the identity is used only in the content-contradiction key), the assessment hash is deterministic and carries `suff-v6`, and no second gate was added. The demo investigations were rerun under `suff-v6`. Findings that remain open:
1. **The context hash does not cover `record_identity` (important, verified).** The field is excluded from serialisation, so `context_sha256` does not commit to everything the verdict depends on, and a context reloaded from JSON loses the identity and is assessed with the `suff-v5` behaviour (more contradiction findings, never fewer) under the `suff-v6` label. No production path re-runs the gate on a reloaded context today, and the identity can always be recomputed from the preserved raw records. Pinned by `test_record_identity_is_not_serialised_so_a_reloaded_context_loses_it`. **Owner decision (2026-12-05): keep it derived and accept the documented gap.** Including it in the hash would move every hash over typed-field sources and make stored investigations stale.
2. **The case path does not compute the identity (important, plausible).** Only the multi-source incident path sets it. Case-scoped verdicts on distinct same-millisecond records keep the `suff-v5` behaviour (they flag a contradiction and stay LIMITED). This is the conservative direction, but the two paths can disagree. **Owner decision (2026-12-05): leave the case path as is** (the cautious behaviour). Computing it there would change case verdicts and would need its own measurement.
3. **Some genuine content conflicts are no longer flagged (minor).** One record forwarded twice with a typed field altered now has two identities and is treated as two events. Outcome conflicts are still caught. A record-level discriminator such as `EventRecordID` is not in the typed-field whitelist, so a tampered copy cannot be told apart from a distinct event.
4. Tests now cover the real path: identity from typed fields, determinism, `None` without fields, and an end-to-end Sysmon case (`test_adr020_contradiction_identity.py`).
