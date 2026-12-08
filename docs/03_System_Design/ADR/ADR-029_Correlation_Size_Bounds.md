# ADR-029: Correlation size bounds

| Field | Value |
|---|---|
| **ID** | ADR-029 |
| **Status** | **APPROVED** (owner, 2026-12-08; implementation in progress) |
| **Date Proposed** | 2026-12-08 |
| **Raised by** | Security audit 2026-12-07: AS-20 (ingest review P1, `D:\AISOP-Backups\AISOP_Dev_Logs\security_review_20261207_ingest_ti.md`) |
| **Relates to** | ADR-008 / ADR-013 (single sufficiency gate), ADR-009 (correlation), ADR-010 (case runs), ADR-018 (analysis worker, responsiveness issue open) |

## Context
- **Pairwise links.** `correlate` (`backend/app/modules/correlation/correlator.py:146-189`) compares every pair of evidence clusters inside the larger time window and materialises one `Link` per pair sharing an entity. The early break (lines 170-175) helps only when events are spread in time. When events share a host, user or IP inside the window, every pair links.
- **Measured (ingest review, shared host/user/IP):** 250 events 31,125 links 0.37 s; 500 events 124,750 links 2.2 s; 1,000 events 499,500 links 9.4 s.
- **Existing bound (verified).** The only application caller is `run_workflow` (`workflow.py:355`), reached from the multi-source service, which refuses a case with more than `MAX_EVIDENCE_PER_RUN = 1000` linked items with an explicit `evidence_too_large` error (`multisource_investigation_service.py:88-92, 350-353, 509-510`; stress test 300, line 93). So the in-app worst case is about 1,000 events, roughly 9.4 s and 0.5 M link objects, not unbounded. The review's 5,000-event extrapolation (12.5 M links) uses `evidence_integrity.MAX_RECORDS`, which does not go through `correlate`. The comment at lines 88-91 records an earlier measurement (2.5 s, 155 MB at 1,000) on a less dense shape.
- **What the links feed.** Strong and specific links build incident components by union-find (lines 191-199). Weak links decide where a lone observation attaches, by *counting* weak links to each component (lines 201-229), and which incidents are "weakly related". Link counts by strength go into the hash-chained ledger (`workflow.py:363`) and the report; strong/specific links are listed (`report.py:73-80`, stored list capped by `MAX_LINKS = 100`). `evaluation_tools/pipeline_fingerprint.py` and `tests/unit/test_pipeline_scaling.py` pin the output, including typed links.
- The contradiction detector is also quadratic within groups and already bounds what it builds (`evidence_domains/contradictions.py:155-157`); it is out of scope here.

## Decision drivers
- Never silently drop evidence; a bound must refuse or disclose, and the disclosure must reach the single gate rather than a second gate.
- Deterministic output; equal inputs give equal results; deterministic path works with the LLM off.
- Bounded memory and time for one request on a laptop (and in the ADR-018 worker).
- Any output change bumps a version and makes stored investigations stale, by design.

## Options
1. **Keep the evidence cap; add a link budget that refuses.** Keep `MAX_EVIDENCE_PER_RUN`. Add `MAX_LINKS_PER_RUN` (for example 250,000) checked inside the loop; on overflow abort with the same `evidence_too_large` code and a message naming links, before memory grows. No output change for any run that completes.
   - Pro: tiny, no verdict change, no version bump. Con: dense cases below 1,000 events may now be refused; still quadratic up to the budget.
2. **Truncate links with disclosure.** Stop materialising pairs after the budget and mark the result `links_truncated`. The gate receives a reason code (for example `CORRELATION_TRUNCATED`) that caps the verdict at LIMITED.
   - Pro: always answers. Con: incidents can split, weak attachments change, and which pairs survive depends on order; a new reason code changes the gate's rule table (version bump). Risk of looking like silent loss if the disclosure is missed in the UI.
3. **Blocking by entity postings (no cliques).** For each entity, sort its holders by time and union consecutive holders whose gap is within the window for that entity's strength. For strong/specific entities this yields the same components as the pairwise graph (on a time-sorted line, the components of "within window" equal chaining consecutive members). Replace weak-link *counts* with an equivalent per-component measure computed from postings (for example number of shared weak entities within window), and keep pairwise `Link` objects only for listing, up to `MAX_LINKS`.
   - Pro: near-linear in events times entities; removes the need for a low evidence cap. Con: weak attachment and link counts change, so ledger, report and fingerprint change; needs a version bump, an equivalence test for components and a measurement on the 80 captures, like ADR-020.
4. **Time-window sharding.** Split runs at gaps larger than the window. Already effectively done by the early break; does not help the dense shape. Not recommended.

## Recommendation (agent; owner decides)
**Option 1 now** (link budget that refuses, no output change), and document the measured worst case at the 1,000-item cap. **Option 3 later**, only if cases larger than 1,000 items are needed, under its own measurement and version bump. **Reject Option 2**: partial correlation feeding a verdict is too close to silently dropping evidence, even when disclosed.

## Effect on verdicts and the sufficiency gate
- Option 1: none for completed runs; refused runs produce no verdict and say why (as today above 1,000 items).
- Option 3: strong/specific components identical (to be proven by test); attachments of lone observations may differ; verdicts may differ where an attached observation changed a gate input. Any difference is reported, not hidden.
- No option adds a second gate. Option 2 would add a reason code inside the existing gate.

## Migration impact
None for any option (no schema change). Option 3 changes stored-result format and the workflow version, so stored investigations read as "analysis version changed".

## Test plan
- Option 1: a dense synthetic set exceeding the link budget returns `evidence_too_large` within a time bound and without allocating all links; `pipeline_fingerprint.py --compare` shows no difference on all fixed inputs; `test_pipeline_scaling.py` unchanged.
- Option 3: property test that strong/specific components equal the pairwise result on random inputs; the 1,000-event dense case runs in well under 1 s; 80-capture measurement and the ground-truth ATT&CK tests re-run, with differences explained before acceptance.
- Regression: unit suite, integration without live services, ADR-013/017/020 suites.

## Risks
- Option 1 may refuse a real dense case the analyst needs; the message must suggest splitting the case by time or host.
- Option 3's new weak-attachment measure is a design change that must be explained, not presented as a pure speed-up.

## Decision
**Approved** by the Project Owner on 2026-12-08: implement the recommendation in this ADR.
