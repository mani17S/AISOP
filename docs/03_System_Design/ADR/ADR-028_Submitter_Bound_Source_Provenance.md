# ADR-028: Submitter-bound source provenance

| Field | Value |
|---|---|
| **ID** | ADR-028 |
| **Status** | **APPROVED** (owner, 2026-12-08; implementation in progress) |
| **Date Proposed** | 2026-12-08 |
| **Raised by** | Security audit 2026-12-07: AS-07, AS-09 (source findings A-02, A-04; ingest review P2) |
| **Relates to** | ADR-007 (alert ingestion), ADR-011 (evidence domains), ADR-013 (contradiction-aware sufficiency), ADR-017 (vantage-level independence), ADR-015 (HMAC-signed ingestion, PROPOSED), ADR-023 (personal data) |

## Context
Source identity is whatever the payload says, and the credential that submitted it is dropped at the service boundary.

- **Not stored (A-02, probe P2).** `RawEvidence` columns are `source_type, source_identifier, sha256_hash, raw_payload, ingested_at, id` (`backend/app/models/evidence.py:21-40`). `source_identifier` is free text (`schemas/ingest.py:29`, `schemas/alert_ingest.py:29`) stored verbatim (`ingestion_service.py:206-215`; `alert_ingestion_service.py:338, 495`). A stored value `'DC01.corp.local\r\nFAKE'` was observed. After the fact it is impossible to tell which key sent a record.
- **The credential is known at request time.** `AuthenticatedClient.client_id` and `.analyst` (`core/auth.py:61-80`); for database keys `client_id` is the key label `AnalystApiClient.client_name` (`auth.py:298, 385`) and `analyst.analyst_id` is the owner. The key row id (`analyst_api_clients.id`, `models/analyst.py:78-125`) is looked up (`auth.py:280-300`) but not propagated. Keys from configuration (`parse_configured_keys`, `auth.py:83-100`) have a label and no row.
- **Independence follows claimed names (A-04, probe P6).** `source_independence` returns `independent` when `source_system` differs and no upstream id is present (`modules/evidence_domains/contradictions.py:83-90`). The investigation graph counts distinct `source_system` values per node and edge (`graph.py:159, 178`). One analyst importing two sign-ins labelled `entra` and `okta` got `raw_observed` trust and `independent` (the import tags every record `integrity="digest_attested"`, `domain_evidence_service.py:165`). This is a path around "analyst statements never establish technical corroboration".
- ADR-017's vantage cap (`modules/ai/guardrails/sufficiency_gate.py:563-580`) only lowers a verdict when both vantages are known and equal; a second invented name defeats it.
- Already fixed: look-alike Unicode names (3ccf6d3, F8) and envelope schema confusion (AS-08, e1382bb). Genuinely different names from one submitter are not addressed.

## Decision drivers
- Invariants: preserve provenance; duplicates are one piece of evidence; analyst input never corroborates technically; never invent a source identity.
- A payload's source name is a **claim**; the authenticated credential is an **observed fact** about the submission.
- A legitimate forwarder (one SIEM key carrying many hosts and products) must not lose all corroboration.
- Historical rows must not be given an invented submitter.

## Options
1. **Store only.** Add the submitter to `raw_evidence`, show it in the evidence view, no change to corroboration. Closes attribution (A-02), not A-04.
2. **Store, and count independence by (submitter, source).** Two observations are `independent` only if their submitters differ *and* their source names differ; the same submitter under two names is `same_source`. A NULL (historical) submitter gives `unknown`, never `independent`.
   - Pro: closes P6 directly. Con: a single forwarder key carrying genuinely different products loses independence between them.
3. **Option 2 plus a per-key source allow-list.** A key may declare the source names it is entitled to speak for (operator-set). Records from that key under an allowed name keep the name as the independence key; under a name outside the list they are rejected (403) or stored as claim-only. Records from different allowed names of one forwarder count as independent only if the operator marked the key as a multi-source forwarder.
   - Pro: keeps forwarders useful and makes the trust explicit. Con: operator configuration, admin surface (there is no HTTP key-management endpoint today, ADR-015).
4. **Treat analyst domain imports as analyst-supplied.** Everything arriving through `/cases/{id}/evidence/domain` gets `ANALYST_SUPPLIED`, not counting for corroboration, unless it carries a verifiable origin. Closes P6 for the analyst path only; sensor keys still need 2 or 3. Changes many current case results.

## Recommendation (agent; owner decides)
**Option 2 now, Option 3 when a multi-product forwarder is actually connected.** Store, on every new raw record: `submitted_by_client_id` (the `analyst_api_clients.id`, NULL for configured keys), `submitted_by_label` (key label; `config:<label>` for configured keys), and `submission_path` (`sensor_ingest`, `alert_ingest`, `domain_import`). Corroboration and the graph count distinct (submitter, source) pairs; the claimed `source_system` stays visible as a claim. Also constrain `source_identifier` to `^[A-Za-z0-9._:-]{1,255}$` (A-02). Record Option 4 as a separate owner decision because of its effect on existing case results.

## Migration impact
- One migration: three nullable columns on `raw_evidence` (UUID, String(100), String(32)) and an index on `submitted_by_client_id`. FK to `analyst_api_clients.id` with `ON DELETE RESTRICT` (keys are deactivated, not deleted).
- **Historical rows stay NULL = unknown.** No backfill: the `IMPORT_ACTION` audit rows name the importing analyst for up to 100 digests per import, which would be partial and would invent a key. Unknown submitters give `unknown` independence (Option 2), which can only lower a verdict on re-run.
- Small auth change: carry the key row id in `AuthenticatedClient`.
- Changing independence changes results: bump the sufficiency/domain rule table version (as ADR-017 did), so stored investigations show "analysis version changed" and approvals must be given again (as with ADR-019).

## Privacy (ADR-023)
The key id and label identify an analyst or a sensor. Storing the UUID and label, not the user name or e-mail, keeps raw evidence pseudonymous; the mapping lives in `analyst_api_clients`. `raw_evidence` is not under the audit-log triggers, but its digest feeds the fingerprint, so these columns must stay **outside** `sha256_hash` (they are metadata about the submission, not evidence content). ADR-023's retention statement should name the new columns.

## Test plan
- Ingest with key K: the stored row names K's id and label and the path; a configured key stores `config:<label>` and NULL id.
- Two domain records from one analyst with `entra` and `okta`: `same_source`, verdict not raised by corroboration (the P6 probe inverted).
- The same content from two different keys under two names: `independent` (unchanged behaviour for genuine sources).
- Historical row with NULL submitter: `unknown`, never `independent`; no verdict is raised compared with today.
- `source_identifier` with CR/LF or a space: 422.
- `sha256_hash` and the evidence fingerprint are unchanged for the same payload.
- Regression: ADR-013, ADR-017, ADR-020 suites; the 80-capture measurement re-run and differences explained before acceptance.

## Risks
- Verdicts on existing demo cases may fall to LIMITED on re-run; this is the intended correction and must be explained, not hidden.
- One compromised key can still fabricate under its own identity; this ADR makes that attributable, not impossible (ADR-015 HMAC per sensor is the complementary control).
- Option 3's allow-list becomes stale if not maintained.

## Decision
**Approved** by the Project Owner on 2026-12-08: implement the recommendation in this ADR. Migration explicitly authorised by the owner on 2026-12-08 (local PostgreSQL, backup first).
