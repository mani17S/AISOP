# Audit hash chain and external anchors (ADR-025 step 2, 2026-12-09)

"Who guards the guard?" The case audit log (`case_audit_events`) records who did what to a case. This page states what protects that log, how to check it, and what it does not protect against.

## Layers
1. **Append-only for the application** (ADR-025 step 1, migration 0007). The runtime role `aisop_app` has only `SELECT, INSERT` on the audit table (no `UPDATE`, `DELETE`, `TRUNCATE`, no column-level `UPDATE`). It owns no table, so it cannot disable triggers. Triggers from migration 0004 also refuse `UPDATE`, `DELETE` and `TRUNCATE` for everyone except someone who disables them first.
2. **Database time** (migration 0007). `created_at` is set by the database (`clock_timestamp()`), never by the writer.
3. **Hash chain** (migration 0008). A `BEFORE INSERT` trigger (`trg_case_audit_events_zz_hash_chain`) gives every new row `chain_seq`, `prev_hash` and `row_hash`. Any values the writer sends are replaced. The trigger takes a fixed transaction-level advisory lock (key 250008), so appends form one linear chain. The trigger name sorts after `trg_case_audit_events_server_time`, so the hash covers the database time.
4. **External anchors.** `scripts/anchor_audit_chain.ps1` writes the chain head (seq, hash, UTC time) to `D:\AISOP-Backups\audit_anchors\anchors.log`, outside the repository and outside the database.

## Canonical formula (version `aisop-audit-chain-v1`)
`row_hash = SHA-256(UTF-8 text)`. The text is made of these fields, joined by a newline. Each field is written `-` when NULL, otherwise `<character length>:<value>`:

`aisop-audit-chain-v1`, `chain_seq`, `prev_hash`, `id`, `case_id`, `actor_analyst_id`, `actor_username`, `action`, `context_sha256`, `created_at` (UTC, `YYYY-MM-DDTHH:MM:SS.ffffffZ`), and the SHA-256 hex of `details::text` (PostgreSQL's canonical jsonb text).

The first chained row has `prev_hash` = 64 zeros. Only the digest of `details` is hashed, not the clear text (ADR-023). The same formula is in `backend/app/services/audit_chain.py`, and a PostgreSQL test checks that the trigger and the Python code compute the same value.

**Pre-chain rows.** Rows written before migration 0008 keep NULL chain columns, because they cannot be updated. The verifier counts them as `pre_chain`. Only layers 1 and 2 and the database backup protect them. This deliberately differs from the ADR's proposed "genesis anchor over pre-existing rows": the owner's step-2 instruction set genesis to zeros and treats older rows as pre-chain.

## How to check
- `pwsh -File D:\AISOP\scripts\verify_audit_chain.ps1` (add `-Json` for machine output). It connects as `aisop_app` (read access is enough) and recomputes every chained row. It checks every anchor in the anchor log and prints `status` (`intact` / `broken` / `empty`), counts, the head, the time of the last anchor and the first break. Exit code 2 = broken.
- `pwsh -File D:\AISOP\scripts\anchor_audit_chain.ps1` verifies first and appends an anchor only if the chain is intact. Run it after significant work (for example before and after a demo). Copy the log somewhere the database host cannot rewrite (printout, removable media, another machine).
- `GET /api/v1/security/audit-chain` (security admin only; other roles 403, no key 401) returns `{status, chained, pre_chain, head_seq, head_hash, first_break, notes}`. It never returns audit payload contents. It does not read the anchor log (anchors stay outside the server by design).

## What each break means
| Reason | Likely cause |
|---|---|
| `sequence gap` | a chained row was deleted, or rows were renumbered |
| `prev_hash does not match` | a row was deleted, inserted in the middle, or the order changed |
| `row_hash does not match the row content` | a row's fields or details were changed |
| `written without a chain after the chain started` | rows were inserted with the trigger disabled |
| `anchored hash differs` / `anchored row is missing` | the history up to that anchor was rewritten or cut |

## Residual risk (stated, not solved)
- **The database owner or superuser** (role `aisop`, host access) can disable triggers, rewrite rows and rebuild a self-consistent chain. That is detected only by comparing with an anchor recorded before the rewrite. Changes after the last anchor are not detected. Anchors that are never recorded give no protection, and the verifier says so.
- **A writer with INSERT** (the application or a leaked `aisop_app` credential) can append rows that look valid. The chain proves order and integrity, not truth (ADR-025 option (d), HMAC, was not adopted).
- **Single-role deployments** (Render, default configuration) run migrations and runtime as one owner role, so layer 1 does not apply there.
- The digest of low-entropy `details` values can be brute-forced (ADR-025). It is "tamper-evident up to the last external anchor", not "tamper-proof".
