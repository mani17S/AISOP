# ADR-027: Case-imported evidence isolation (amends ADR-014)

| Field | Value |
|---|---|
| **ID** | ADR-027 |
| **Status** | **APPROVED** (owner, 2026-12-08; implementation in progress). Amends, does not replace, ADR-014. |
| **Date Proposed** | 2026-12-08 |
| **Raised by** | Security audit 2026-12-07: AS-06 (source findings A-01, B-02); audit correction 2 |
| **Relates to** | ADR-014 (APPROVED, Option A: single-tenant global pool), ADR-010, ADR-011 (domain evidence import), ADR-023 (personal data) |

## Context
ADR-014 Option A accepts one global pool of **sensor telemetry** that every tier-1, tier-2 and security-admin analyst can triage and link. It did not consider evidence that an analyst imports **into a specific case** through `POST /cases/{id}/evidence/domain`, which can hold case-confidential content (for example an analyst observation about a named executive).

- The import service claims isolation: "a record already stored for another case is linked here only by this request, never exposed from the other case" (`backend/app/services/domain_evidence_service.py:21-22`).
- The claim does not hold (A-01, probe P5, confirmed): `query_events` has no case-scope condition (`backend/app/services/query_service.py:75`, filter at 135-137), so `GET /evidence/events?source_type=aisop_evidence` lists the row with its id; any tier-1 can create a case and become its lead (`rbac.py:320-333`, `case_service.py:432-438`); `link_evidence_to_case` accepts any `NormalizedEventModel.id` (`case_service.py:1051-1141`, lookup at 1081); `GET /cases/{A}/evidence` then returns the full `normalized_payload` (title, entities, source system). Probe output: "outsider sees title: Analyst observation by owner: CONFIDENTIAL: ...". The link is audited in case A, but case B's lead is not told.
- B-02 (tier-1 gets full sensor payloads by self-scoping a case) is the same mechanism on sensor telemetry. That part stays inside ADR-014's accepted risk and is not changed here.

**Does provenance already distinguish case-imported evidence? Yes, by convention (verified in code).**
- The only writer of `source_type="aisop_evidence"` is the domain import (`domain_evidence_service.py:86`). The other `RawEvidence(...)` writers are `ingestion_service.py:206` and `alert_ingestion_service.py:338,495`, which take `request.source_type` but require a registered parser or adapter (`ingestion_service.py:114`, only `SysmonParser` is registered at line 57; `alert_ingestion_service.py:288`) and reject `aisop.evidence/` envelopes since AS-08 (`ingestion_service.py:146-151`, `alert_ingestion_service.py:253-258`).
- The cases a record belongs to are recorded in `case_evidence` (`case_id`, `linked_by_analyst_id`), and each import writes an `IMPORT_ACTION` audit row with up to 100 digests (`domain_evidence_service.py:191-202`). There is no "owning case" column.

## Decision drivers
- Keep ADR-014 Option A for sensor telemetry (approved; no change to triage of the shared queue).
- Make the docstring claim true, or remove it.
- Smallest change; no migration if the existing provenance is sufficient.
- Do not create a new existence oracle: refusals must look like "not found".

## Options
A. **Scope by existing provenance, no migration.** Treat `raw_evidence.source_type == "aisop_evidence"` as case-scoped. (1) Exclude it from `/evidence/events` and entity search for every global role. (2) In `link_evidence_to_case` and `create_case(initial_evidence_ids)`, accept a case-scoped id only if the caller holds an active role on a case that already links it (`case_evidence` join); otherwise answer exactly as for an unknown id (404 `EVIDENCE_NOT_FOUND`). (3) Re-importing identical content through the domain import still links it, because the caller already holds the bytes (B-08 existence disclosure stays, Low).
   - Pros: no schema change; closes the P5 path; small diff in two services. Cons: scope rests on a string convention; a future case-import path must reuse the same `source_type` or the rule silently misses it (mitigated by a test that every `RawEvidence` writer is listed).
B. **Explicit owning-case column.** Add nullable `raw_evidence.scope_case_id` (set by the domain import; NULL = global telemetry). Same rules as A, keyed on the column.
   - Pros: explicit, indexable, independent of `source_type`. Cons: migration; backfill of existing rows is approximate (first `case_evidence.linked_at` per event, or the 100-digest `IMPORT_ACTION` lists), so historical rows may stay NULL = global.
C. **Accept and document.** Leave behaviour; remove the docstring claim; extend ADR-014's residual risk to case-imported evidence.
   - Pros: no code. Cons: case-confidential imports are readable by any tier-1; contradicts the purpose of case scoping.

Linking rule variants (for A or B): (i) caller holds any role on any case already linking the event (recommended); (ii) caller must be lead of the originating case (stricter; needs B to know the origin); (iii) tier-2 or security-admin may always link (break-glass, audited). Variant (iii) is not recommended without an audit notice to the originating case.

## Recommendation (agent; owner decides)
**Option A with linking rule (i)**, and correct the docstring to describe what is enforced. Keep ADR-014 Option A unchanged for sensor telemetry and keep B-02 as an accepted, documented residual risk. Move to Option B only if a second case-scoped import path is added.

## Migration impact
- A: none. Query and service changes only.
- B: one nullable column and an index; approximate backfill; downgrade drops the column.
- C: none.

## Test plan
- API: analyst X (lead of B) imports a domain record. Analyst Y (no role on B) gets zero `aisop_evidence` rows from `/evidence/events` and entity search, and 404 `EVIDENCE_NOT_FOUND` when linking that id or passing it in `initial_evidence_ids`, byte-identical to an unknown id.
- X, also on case C, can link the same id into C; the link is audited.
- Sensor telemetry: unchanged visibility and linking for tier-1, tier-2 and security admin (existing ADR-014 tests stay green).
- Guard test: enumerate every `RawEvidence(` constructor in `backend/app`; fail if a new writer appears without a scoping decision.
- Regression: `test_case_bola_security.py`, `test_case_evidence_api.py`, `test_alert_retrieval.py`, integration suite without live services.

## Risks
- Analysts who relied on finding imported records through global search lose that view (by design).
- Content-addressed import still reveals that identical content exists elsewhere (B-08, Low, accepted).
- Option A depends on the `source_type` convention; the guard test is the control.

## Decision
**Approved** by the Project Owner on 2026-12-08: implement the recommendation in this ADR. ADR-014 remains APPROVED and unchanged until the owner decides.
