# ADR-023: Personal data in the integrity-protected audit log

**Status:** APPROVED, Option A (owner, 2026-12-07). Recommendations 2 (reduce what the audit table stores) and 3 (Option C, crypto-shredding) are NOT approved: each changes the schema and needs its own owner authorization and ADR. Option D stays rejected.
**Date:** 2026-12-06 (proposed)
**Related:** ADR-009 (ledger), ADR-010 (audit-row persistence), ADR-014 (audited linking), ADR-015 (signed approvals), `docs/07_Security/Data_Privacy.md` sections 5 and 8.

ADR-022 is taken by "Deterministic incident priority" (referenced in `backend/app/modules/correlation/priority.py:2`), so this record is ADR-023.

This is an engineering record, not a legal assessment. It makes no claim of GDPR, DPDP or other compliance. Nobody qualified has reviewed it.

## 1. Context

### 1.1 What is actually integrity-protected

The open question was phrased as "the audit log is hash-chained and may contain personal data". The code shows two separate mechanisms, and only one of them is a hash chain.

1. **`case_audit_events` table: append-only, not hash-chained.**
   - Model: `backend/app/models/case.py:262-318` (`CaseAuditEventModel`). Columns: `case_id`, `actor_analyst_id` (FK to `analysts`, `ON DELETE RESTRICT`, line 280-285), `actor_username` (line 286), `action`, `context_sha256`, `details` (JSONB, line 300), `created_at`.
   - Protection: PostgreSQL triggers `trg_case_audit_events_immutable` (BEFORE UPDATE OR DELETE, per row) and `trg_case_audit_events_prevent_truncate` (`backend/app/db/migrations/versions/20261025_0004_p3h2_rbac_case_scoping.py:229-253`). The migration states they do not stop the table owner or a superuser (line 236).
   - Rows are **not** linked to each other by hashes. No `prev_hash` column exists. A deleted or edited row is blocked by the trigger, not detected afterwards.

2. **Investigation ledger: hash-chained, per run, in memory and in one audit row.**
   - `backend/app/modules/correlation/ledger.py:41-42`: `entry_hash = SHA-256(prev_hash + canonical_json({seq, step, details}))`, genesis `"0"*64` (line 25). `verify_chain` (line 71-94) detects edits, insertions, deletions and reordering, and a cut tail only against a trusted `expected_head`.
   - Ledger step contents (`backend/app/modules/correlation/workflow.py:336-429`): counts, source types, adapter names and versions, raw-record SHA-256 digests, incident UUIDs, verdicts, reason codes, assessment and context SHA-256, technique ids and rule ids, workflow version. **No user names, host names, IP addresses or free text** are written into ledger details in the current code.
   - What is persisted: only `head`, `verified` and per-step `{seq, step, entry_hash}` inside the multi-source audit row (`backend/app/services/multisource_investigation_service.py:879-880`). The step `details` are not stored, so the stored ledger can be checked for consistency of the hash list against the head, but not recomputed from stored data alone.

3. **Evidence fingerprint (related, not the audit log).** Raw evidence is stored unchanged with its SHA-256 (`raw_evidence.sha256_hash`). The combined fingerprint of a case's raw digests is written into the investigation audit row (`evidence_fingerprint`, `multisource_investigation_service.py:855`) and re-checked by `backend/app/services/evidence_integrity.py` (audit row at line 103-106). Approvals go stale if the fingerprint changes (`multisource_investigation_service.py:585-597`).

### 1.2 Personal data that can land in `case_audit_events`

| Where | Field | Personal data | Code |
|---|---|---|---|
| Every row | `actor_username`, `actor_analyst_id` | Analyst identity (the `analysts` row also holds `email`, `backend/app/models/analyst.py:43`) | `case.py:280-290`; writers in `case_service.py` (427, 450, 667, 797, 931, 1006, 1106, 1903, 2034, 2046), `multisource_investigation_service.py` (399, 454, 484, 594, 640), `domain_evidence_service.py:199`, `evidence_integrity.py:103` |
| Multi-source run | `details.started_by` | Analyst user name | `multisource_investigation_service.py:396` |
| Multi-source run | `details.incidents[].timeline[].host`, `.user`, `.title` | Host and user names from evidence | `multisource_investigation_service.py:812-813` |
| Multi-source run | `details.incidents[].links[].entities` | Shared entities (IP, host, user, e-mail values) | `multisource_investigation_service.py:819-820` |
| Multi-source run | `details.incidents[].report_markdown`, `details.batch_report_markdown` | Full report text quoting evidence values (bounded by `MAX_REPORT_CHARS`) | `multisource_investigation_service.py:829, 876` |
| Multi-source run | `details.incidents[].analyst_statements[]` (`statement` up to 500 chars, `analyst` up to 60 chars, `entities`) | Free text and analyst names | `multisource_investigation_service.py:832-836` |
| Multi-source run | `details.incidents[].graph`, `enrichments`, `llm` | Entity values, optional model narrative | `multisource_investigation_service.py:830-831` |
| Review decision | `details.note` | Free-text analyst note | `multisource_investigation_service.py:594-597` |
| Metadata update | `details.changes.title/description` (old and new values) | Free text, may name people or hosts | `case_service.py:653-674` |
| Approval | `details.approved_by` | Analyst user name | `multisource_investigation_service.py:640-643` |

The audit table therefore holds the investigation result and report themselves, not only "who did what". Raw evidence and normalized events hold the same personal data in other tables, which have no deletion path either (`Data_Privacy.md` section 5).

### 1.3 The conflict

- Privacy rules of the kind the operator may be subject to (erasure on request, storage limitation, retention periods) require that personal data can be removed or reduced after a time or on request.
- AISOP invariants require preserving raw evidence, SHA-256 and provenance, and an append-only audit trail.
- Today, removing a person's data from `case_audit_events` is possible only by a database owner disabling the triggers (`Data_Privacy.md` section 5, line 88), which defeats the integrity guarantee and leaves no record that it happened.

Because the rows are not hash-chained to each other, the immediate technical obstacle is the trigger and the policy, not a chain that would break. That changes the cost of the options below. If a cross-row chain is added later (`Data_Privacy.md` gap 9), the decision here must be made first, because it fixes what the chain is allowed to hash.

## 2. Options

### Option A: keep everything; document retention and the residual risk

Keep the table as is. Write an operator retention statement: audit rows are kept for the life of the case plus a period the operator chooses; erasure requests for audit content are refused or deferred on the ground that the record is needed for security and legal purposes, and the operator records that decision outside AISOP.

- For: no code, no migration, no new key material, integrity unchanged.
- Against: the table holds full reports and evidence values (1.2), not just actor ids, so the "necessary for the audit" argument is weak for most of the content. No way to honour an erasure request even when the operator decides it must be honoured. Retention without a deletion mechanism is a statement, not a control.
- Effort: documentation only.

### Option B: pseudonymise identifiers at write time with a keyed HMAC

Before a row is written, replace identifiers (analyst user name, evidence user and host names, e-mail, private IPs) with `HMAC-SHA256(k, type || value)` truncated to a label. The key `k` is held outside the database. Any future chain hashes the pseudonyms.

- For: the stored rows no longer contain the clear identifiers. Destroying `k` makes re-identification hard for everyone, which can serve as a bulk erasure. Equality is preserved, so "same user across rows" still works.
- Against:
  - Only fields AISOP knows to be identifiers are covered. Free text (report Markdown, analyst notes, statements, case titles, LLM narrative) is not reliably pseudonymised; the existing export pseudonymiser has the same limit (`Data_Privacy.md` section 6: extracted names only, IPv4 only).
  - Reports and timelines lose readable values in the audit copy, so the analyst views would need to rebuild them from raw evidence, which changes how results are shown and stored (ADR-010).
  - Per-subject erasure is not possible with one key: destroying `k` affects everyone. Per-subject keys turn this into option C.
  - It is pseudonymisation, not anonymisation; with `k` the data is still personal data.
  - Low-entropy identifiers are only as safe as `k`.
- Effort: write-path changes in every writer listed in 1.2, a key-management path, a schema version for `details`, read-path changes in the UI. Migration of existing rows is impossible without disabling the triggers.

### Option C: crypto-shredding (per-subject keys outside the chain)

Store personal fields as ciphertext under a per-subject data key (subject = analyst account, or an evidence entity value per case). Keys live in a separate key table or key store that is **not** append-only. The audit row and any chain hash the ciphertext. Erasure deletes the subject's key: the ciphertext stays, the row and any hash over it still verify, and the plaintext is unrecoverable.

- For: per-subject erasure without touching audit rows or breaking any hash. Retention can be enforced by deleting keys by age. Integrity checks keep working unchanged.
- Against:
  - Same coverage problem as B: free text mixes subjects, so a report or note must be encrypted under a case key (erasing it removes the whole text for everyone in that case) or split, which is not feasible for Markdown.
  - Key store becomes critical: lose it and every audit row's personal content is unreadable; it needs backup, access control and its own audit. Backups that contain the key defeat erasure until they expire.
  - Ciphertext must use a random nonce (AES-GCM or similar) so equal values do not reveal equality; that removes cross-row matching unless a separate HMAC (option B) is stored alongside.
  - Read path decrypts on every view; search over personal fields is lost.
  - New cryptographic dependency or careful use of an existing one; needs owner approval (CLAUDE.md: no new dependency without approval).
  - Whether deleting a key counts as erasure under a given law is a legal question this ADR does not answer.
- Effort: largest. New key table and migration, encryption in every writer, decryption in every reader, key lifecycle tooling, tests. Existing rows stay plaintext unless the triggers are disabled for a one-time re-encryption.

### Option D: redact and re-anchor (recommended for rejection)

Disable the triggers, overwrite personal fields in existing rows, recompute any hashes and record a new anchor ("re-anchoring"), with an audit row describing the redaction.

- For: removes the data from existing rows, including free text.
- Against: it is exactly the operation the append-only design exists to prevent. After a re-anchor, a verifier cannot tell an authorised redaction from tampering except by trusting the party that re-anchored. It requires owner/superuser rights and trigger disabling in production. It invalidates stored fingerprints and approvals that depend on the content. Recommended **rejected** as a routine mechanism. It may remain the documented last resort for a legal order, done manually by the operator with an external record, never as an AISOP feature.

## 3. Evaluation summary

| Criterion | A | B | C | D |
|---|---|---|---|---|
| Integrity of existing rows | kept | kept | kept | broken, re-anchored |
| Per-subject erasure | no | no (bulk only) | yes, structured fields | yes |
| Free text (reports, notes) | kept in clear | kept in clear | only per case key | redacted |
| Readability for analysts | full | reduced | full while key exists | reduced after redaction |
| Schema / migration | none | yes | yes, largest | none, but trigger disabling |
| New dependency | no | no (stdlib `hmac`) | likely | no |
| Works with LLM disabled | yes | yes | yes | yes |

## 4. Recommendation (agent; owner decides)

1. **Now: Option A, made honest.** Document a retention statement and the manual procedure for erasure requests in `Data_Privacy.md` and the legal page, and state clearly that the audit table holds full results and reports, not just actor ids. No code change.
2. **Next, if the owner wants a real erasure path: reduce what the audit table stores before choosing B or C.** The largest personal-data load (report Markdown, timelines, entity lists, analyst statements, 1.2) is derivable from raw evidence and the pinned rule versions. Storing only the fixed-shape facts and hashes (as the ledger already does) in `case_audit_events`, and keeping the full result in a separate, non-append-only results table bound to the audit row by SHA-256, would leave the audit row with mainly `actor_username` and hashes. That is a separate ADR and needs a migration; it is named here because it shrinks B and C to a small, tractable set of fields.
3. **Then Option C for the remaining structured identifiers** (actor identity, approvals, any entity values left in audit rows), with a per-case key for any free text that must stay. Option B alone is not recommended: it gives no per-subject erasure and the same coverage gaps.
4. **Reject Option D** as a feature; keep it only as a documented manual last resort outside AISOP.
5. Decide this **before** adding any cross-row hash chain to `case_audit_events`, so the chain hashes ciphertext or hashes, never clear personal data.

## 5. Migration impact (nothing done; owner authorization required)

- A: none.
- B and C: new `details` schema version; writers in `case_service.py`, `multisource_investigation_service.py`, `domain_evidence_service.py`, `evidence_integrity.py`; readers in `case_service.py:1262-1265` (activity feed), the multi-source section endpoints and export; frontend views that show user, host or analyst values. C adds a key table and a migration. Existing rows cannot be rewritten without disabling the triggers; the realistic path is "new rows only" with old rows covered by option A until they age out under the retention statement.
- Reduction step (recommendation 2): new results table, migration, changes to ADR-010's audit-row persistence; needs its own ADR.
- `actor_analyst_id` has `ON DELETE RESTRICT`: deleting an analyst account is blocked while audit rows reference it. Any erasure design for analysts must keep that FK and erase the identifying fields (user name, e-mail) on the `analysts` row or via its key instead.
- Raw evidence: erasing personal data from `raw_evidence.raw_payload` changes its SHA-256 and therefore the case fingerprint, which marks approvals stale and makes the integrity check report "changed". Evidence erasure is out of scope here and needs its own decision.

## 6. Test plan (for whichever option is approved)

- Unit: `verify_chain` and the evidence integrity check still pass after the change, with fixed vectors.
- B: same input and key give the same pseudonym; different keys give different pseudonyms; no clear identifier from a seeded list appears anywhere in a written `details` (scan the serialised JSON).
- C: write, read back with key, delete key, read back gives a fixed "erased" marker, the row bytes are unchanged and any hash over the row still verifies; nonce uniqueness; key deletion is itself audited without recording the erased value; behaviour when the key store is unavailable fails closed (no plaintext fallback).
- Reduction step: the full result is re-derivable and its SHA-256 matches the hash stored in the audit row; the activity feed and section endpoints return the same views as before for existing fixtures.
- PostgreSQL integration (marked `postgres`, run only with owner authorization): the triggers still block UPDATE, DELETE and TRUNCATE on `case_audit_events` after the migration; the key table allows DELETE.
- Regression: deterministic investigation with the LLM disabled produces the same verdicts, ledger prefix and report as before.

## 7. Decision

2026-12-07, Project Owner: approve **Option A** (recommendation 1). The audit log stays unchanged and append-only; the retention statement and the manual procedure for erasure requests are documented in `docs/07_Security/Data_Privacy.md` (section 5) and on the privacy page (`frontend/src/pages/Legal.tsx`), which now state that the audit table holds full investigation results and reports. No code, schema, migration or trigger change. The residual risk in section 8 (first bullet) is accepted, not mitigated. Recommendations 2 and 3 remain open for a later owner decision.

## 8. Risks

- Treating A as sufficient while the table holds full reports leaves a documented but unmitigated privacy gap.
- B or C applied only to structured fields can give a false sense of erasure while free text still holds the same values.
- C makes the key store a single point of failure and of disclosure; backups can silently undo erasure.
- Any of B, C or the reduction step changes stored formats that existing tests and the UI rely on.
- Legal effect of pseudonymisation or key deletion is not established by this document.
