# ADR-025: Database role separation and a tamper-evident audit log

| Field | Value |
|---|---|
| **ID** | ADR-025 |
| **Status** | **APPROVED** (owner, 2026-12-08; steps 1 and 2 implemented, see Implementation notes) |
| **Date Proposed** | 2026-12-08 |
| **Raised by** | Security audit 2026-12-07 (`D:\AISOP-Backups\AISOP_Dev_Logs\security_audit_20261207\`): AS-01, AS-02 (source findings C-01, C-07, B-06, A-16, E-14) |
| **Relates to** | ADR-010 (audit-row persistence), ADR-023 (personal data in the audit log, Option A approved; its recommendation 5 says the privacy decision comes before any chain), ADR-015 (signed approvals, PROPOSED) |

## Context
Evidence integrity is tamper-evident against API users, not against whoever holds the application's database credential.

- **Trigger-only append-only log.** `backend/app/db/migrations/versions/20261025_0004_p3h2_rbac_case_scoping.py:229-253` blocks UPDATE, DELETE and TRUNCATE on `case_audit_events`. INSERT is open, and the comment at lines 233-236 records that the `GRANT SELECT, INSERT` / `REVOKE` was never applied and that the owner or a superuser can disable the triggers. `raw_evidence` and `normalized_events` have no trigger (A-16).
- **No cross-row chain.** `CaseAuditEventModel` (`backend/app/models/case.py:262-318`) has no `prev_hash`. ADR-023 section 1.1 confirms this; the per-run ledger (`modules/correlation/ledger.py`) is chained but only its head is stored.
- **Client-set time decides "latest".** `created_at` has a Python default only (`case.py:305-310`) and writers pass `created_at=now` explicitly (for example `multisource_investigation_service.py:396-407`). `_latest` orders by `created_at desc` (`multisource_investigation_service.py:276-283`), and the integrity anchor uses it (`evidence_integrity.py:58-74`).
- **Forgery (C-01, confirmed by experiment).** With INSERT and UPDATE: rewrite `raw_evidence.raw_payload` and `sha256_hash`, insert one `case_multisource_investigation` row with a recomputed (unkeyed) fingerprint and a future `created_at`. The integrity check reports `matches`; review and export run on tampered evidence.
- **Roles in use (audit correction 1).** The local demo runs as `aisop_app` (NOSUPERUSER, owns no tables), so it cannot disable triggers (`scripts/demo_up.ps1:51-59`), but it has `SELECT, INSERT, UPDATE, DELETE` on every table (line 58), so AS-01 holds. Render (`render.yaml:12`, `alembic upgrade head && uvicorn`) and the default configuration use one owner role for migrations and runtime, which can also disable triggers.
- **What the app needs.** No explicit UPDATE or DELETE statement on `raw_evidence`, `normalized_events` or `case_audit_events` was found (grep of `update(`/`delete(` under `backend/app`; only `analyst_api_clients.last_used_at` and knowledge embeddings). `security_events` needs DELETE (`security_event_service.py:108`, retention purge); `cases`, assignments and API clients need UPDATE. ORM attribute writes were not exhaustively checked.

## Decision drivers
- Invariant: preserve raw evidence, SHA-256 and provenance; the audit trail must be trustworthy.
- Two attackers: (1) **DB-account attacker** (leaked DSN, SQL access as the app role, no shell); (2) **host attacker** (shell as the owner: `.env`, owner/superuser DB role, the code).
- Student-scale, single-host deployment; smallest change; no new service or dependency.
- ADR-023: a chain must not hash clear personal data in a way that blocks the documented erasure path.

## Options
| | Option | Closes against DB-account attacker | Against host attacker | Migration | Effort |
|---|---|---|---|---|---|
| a | Runtime role without UPDATE/DELETE/TRUNCATE on `raw_evidence`, `normalized_events`, `case_audit_events`; a separate migration/owner role; app never owns tables | Rewriting evidence and deleting audit rows. Does **not** stop inserting a forged audit row (C-01 needs INSERT only on the audit table plus UPDATE on evidence, which (a) removes) | No (host has the owner password) | Ops/grant migration; Render needs a second role and a split start command | S-M |
| b | Server-set `created_at` (`DEFAULT now()` plus a BEFORE INSERT trigger that overwrites any client value) | Future-dating a forged row to become "latest" | No | Small migration; tests that pass explicit times adapt | S |
| c | Per-case hash chain: `prev_hash`, `row_hash` = SHA-256(prev_hash, id, case_id, actor_analyst_id, action, context_sha256, created_at, SHA-256(canonical details)); offline verifier | Detects edits, deletions, reordering inside the chain. An attacker with INSERT can still **append** a consistent forged row, and a cut tail is invisible, unless the head is anchored (e) or keyed (d) | No on its own | Two nullable columns; writers take a per-case lock (`SELECT ... FOR UPDATE` on `cases`) to serialise | M |
| d | HMAC over the same row digest with a key outside the DB (file or env, not in any table) | Forged rows, because the DB-account attacker cannot compute the MAC | No (host reads the key) | One nullable column; key management and rotation | M |
| e | External anchoring: periodic export of each case chain head (or one global digest) to a place the app cannot rewrite (owner-held file, printed report, separate repo) | Yes, up to the last anchor | **Yes, for history before the last anchor** | None beyond (c) | S once (c) exists |

Pros and cons beyond the table:
- (a) is the only option that *prevents* rather than detects, and it costs no code. It needs care with Render (one `DATABASE_URL` today) and with `alembic upgrade head` running as the runtime user. It also removes the owner's ability to disable triggers from the app credential.
- (b) removes the "latest by client time" trick; `_latest` could additionally order by chain position once (c) exists.
- (c) without (d) or (e) is weak against INSERT; with them it is the standard construction. Hashing `SHA-256(details)` rather than the clear `details` keeps ADR-023's erasure procedure distinguishable: an erased `details` shows as "content changed, chain intact", not as a broken chain. The details digest of low-entropy values (user names) can still be brute-forced; this is disclosed, not solved.
- (d) adds a secret to manage; a lost key makes old rows unverifiable (not unreadable).
- (e) is the only defence against the host attacker short of hardware or a remote service, both out of scope.

## Recommendation (agent; owner decides)
Minimal path for the local deployment, in order:
1. **(a) + (b) now.** Apply the commented grants as a migration: runtime role gets `SELECT, INSERT` on `case_audit_events`, `raw_evidence`, `normalized_events`; keeps what other tables need. Add the server-side `created_at` trigger. Document Render as single-role until a second role is configured there.
2. **(c) + (e) next**, after confirming with ADR-023 that the chain hashes only the details digest. Anchor by writing chain heads into a dated file the owner keeps outside the repository (a CLI, no network).
3. **(d) only if** a DB-account-only attacker is judged realistic beyond what (a) already blocks. Not recommended for the student deployment.
Do not claim "tamper-proof" or "blockchain"; claim "append-only for the runtime role, tamper-evident up to the last external anchor".

## Migration impact
- (a): new migration with GRANT/REVOKE (or an ops script for existing databases); `demo_up.ps1:58` changes to per-table grants; Render needs a second role. No data change.
- (b): migration adds a default and a BEFORE INSERT trigger on `case_audit_events`. Existing rows unchanged.
- (c)/(d): nullable columns; **existing rows are not rewritten** (the trigger forbids UPDATE). The first chained row per case links to a **genesis anchor** = SHA-256 over the ordered (id, created_at, details digest) of that case's pre-existing rows, recorded in the first chained row's `details` and in the first external anchor. Rows before the genesis are covered only by the trigger and the anchor.
- No change to `evidence_fingerprint` format is needed for (a)-(e), so stored investigations do not become stale.

## Test plan (postgres-marked tests run only with owner authorisation)
- Postgres: as the runtime role, `UPDATE raw_evidence`, `DELETE FROM case_audit_events`, `ALTER TABLE case_audit_events DISABLE TRIGGER ALL` and `TRUNCATE` all fail; INSERT with `created_at = now() + interval '1 year'` stores server time.
- Postgres: the full demo flow (ingest, case, import, investigate, review, export, security-event purge) passes as the runtime role.
- Unit: verifier detects an edited, deleted, reordered and inserted-in-the-middle row; detects a truncated tail against an anchored head; accepts a chain where only `details` was erased (reported separately).
- Unit: concurrent writers on one case produce one linear chain (lock test).
- Regression: unit and integration suites unchanged; deterministic investigation output unchanged.

## Risks
- Grants that are too narrow break a path not covered by tests (mitigation: run the full demo flow as the runtime role before release).
- The per-case lock adds contention on busy cases (low at student scale).
- Anchors that are never exported give a false sense of protection; the verifier must report "no anchor since <date>".
- The host attacker remains undetected after the last anchor; this must be stated in the security documentation.

## Decision
**Approved** by the Project Owner on 2026-12-08: implement the recommendation in this ADR. Migration explicitly authorised by the owner on 2026-12-08 (local PostgreSQL, backup first).

## Implementation notes
- **Step 1 (2026-12-08, migration `0007_adr025_adr028_provenance`):** options (a) and (b). `aisop_app` has `SELECT, INSERT` only on `raw_evidence`, `normalized_events` and `case_audit_events`. `created_at` and `ingested_at` are set by a BEFORE INSERT trigger (`clock_timestamp()`).
- **Step 2 (2026-12-09, migration `0008_adr025_audit_hash_chain`, owner-approved including the migration):** options (c) and (e). Nullable `chain_seq` (unique), `prev_hash` and `row_hash` on `case_audit_events`, filled by the BEFORE INSERT trigger `trg_case_audit_events_zz_hash_chain`. It fires after the server-time trigger, in name order. Verifier: `backend/app/services/audit_chain.py`, `scripts/verify_audit_chain.ps1` and `GET /api/v1/security/audit-chain` (security admin). Anchors: `scripts/anchor_audit_chain.ps1` writes to `D:\AISOP-Backups\audit_anchors\anchors.log`. Formula, operation and residual risk: `docs/07_Security/Audit_Hash_Chain.md`.
- **Deviations from the option text above, set by the owner's step-2 instruction:** (1) one **global** chain serialised by a transaction-level advisory lock, instead of per-case chains with `SELECT ... FOR UPDATE` on `cases`; (2) genesis `prev_hash` = 64 zeros, with no genesis anchor over pre-existing rows. Older rows are reported as "pre-chain" and protected only by step 1 and backups. (3) The hash also covers `chain_seq` and `actor_username`, and length-prefixes every field. As the ADR proposed, the hash covers the SHA-256 of `details` (ADR-023), never the clear text.
- **Not adopted:** option (d) (HMAC), as recommended. A writer with INSERT can still append valid-looking rows. The database owner can still disable triggers; that is detected only against an anchor recorded earlier.
