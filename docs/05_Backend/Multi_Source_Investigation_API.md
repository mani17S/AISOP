# Multi-Source Investigation API (Stage 4, ADR-010)

Status: IMPLEMENTED and tested offline (SQLite, scripted LLM). PostgreSQL behaviour UNVERIFIED. Base path `/api/v1`. Authentication, RBAC and anti-enumeration are those of the existing case router; nothing new is added.

## Endpoints
| Method and path | Roles | Purpose | Success | Notable errors |
|---|---|---|---|---|
| `POST /cases/{case_id}/investigations/multisource` | case investigator or lead (and, for `use_llm`, global tier-1/2/admin via `can_execute_case_synthesis`) | Start, or reuse, a deterministic investigation of the evidence linked to the case | 201 new result stored; 200 identical evidence, stored result returned (`reused: true`) | 401 unauthenticated; 404 unassigned (anti-enumeration); 403 viewer, or `use_llm` without role; 409 case closed/archived, or evidence changed during the run; 413 more than 1,000 evidence items linked to the case; 422 invalid body or id; 500 audit write failed (generic) |
| `POST /cases/{case_id}/investigations/multisource/stress-test` | case investigator or lead | Conclusion stress test: remove one evidence source, then two (when there are 3 to 6 sources), and re-run the deterministic investigation, to show which findings and verdict depend on which source. No model, nothing stored; each run uses the same rules and the same sufficiency gate. Never three or more sources together; also reports the records and sources behind each finding. Systems sharing a declared `upstream_id` are removed as one source; one stress test runs at a time | 200 | 401; 404 unassigned; 403 viewer; 413 more than 300 evidence items; counts against the expensive-request limit |
| `GET /cases/awaiting-review` | any analyst | Open cases the caller leads whose latest multi-source result has no current decision (`not_reviewed` or `stale`), newest first, at most 50 cases checked. Uses the same review-state logic as the case screen. Expensive-route rate limit | 200 | 401 |
| `GET /cases/{case_id}/investigations/multisource/export?privacy_safe=true` | case investigator, lead | The approved report with people, hosts, e-mail addresses and private, loopback or link-local IPv4 addresses replaced by stable labels; domains, public IPs and hashes kept; mapping never included or stored. Pseudonymisation, not anonymisation. Same approval gate as the normal export; the audit row records `privacy_safe` and replacement counts | 200 | 404; 409 not approved or stale |
| `POST /cases/{case_id}/detections/review` | case lead | ADR-012 DE-5: approve or reject one exact candidate rule text (`rule_sha256`), naming the `investigation_id` and `evidence_fingerprint` the reviewer saw. Only a VALIDATED rule can be reviewed. Append-only audit row storing the rule text | 200 | 404 unassigned; 403 not lead; 409 run or evidence changed, rule not a current candidate, or not validated; 422 body |
| `GET /cases/{case_id}/detections/{rule_sha256}/export` | case investigator, lead | The exact approved rule text, re-hashed against the approval, only while the approval covers the current run and evidence. Audited | 200 | 404; 409 not approved, stale, or evidence changed |
| `POST /cases/{case_id}/evidence/integrity-check` | case investigator, lead | Recompute the SHA-256 of every preserved raw record linked to the case: per record, compared with the digest stored beside it (unchanged, changed, missing); and as a whole, the recomputed evidence fingerprint compared with the one the last investigation stored in the append-only audit log (matches, differs), which catches a record rewritten together with its digest. Normalized fields are not covered; changes before ingestion are invisible. Each check is an audit row; raw content is never returned. Expensive-route rate limit | 200 | 403 viewer; 404 unassigned |
| `GET /cases/{case_id}/evidence/integrity-check` | case viewer, investigator, lead | The last 10 integrity checks, newest first | 200 | 404 unassigned |
| `GET /cases/{case_id}/detections/candidates` | case viewer, investigator, lead | ADR-012 slice 1: for each rule-matched finding of the current investigation, a candidate Sigma rule (in-house subset validator, tests against the case records, fixed variants and benign negatives, heuristic false-positive band) or an abstention with a reason code. Read-only: nothing stored, approved or deployed; level always informational | 200 | 401; 404 unassigned or no investigation; 409 evidence changed since the last investigation |
| `GET /cases/{case_id}/investigations/multisource/history` | case viewer, investigator, lead | Verdict history: the case's last 20 stored runs, newest first, each with its verdict and a plain difference from the readable run before it (records, sources, reason codes, rule findings). Read-only; nothing is recomputed; an unreadable run is shown with an unknown verdict and not compared | 200 | 401; 404 unassigned |
| `GET /cases/{case_id}/investigations/multisource/{section}` | case viewer, investigator, lead | Read a section of the latest stored result | 200 | 401, 404 (unassigned, or none started), 422 unknown section |

`section` is one of `status`, `timeline`, `correlation`, `attack`, `sufficiency`, `report`.

## Request body (POST)
```json
{"use_llm": false, "force": false}
```
Both optional, default false, unknown fields rejected (422). `use_llm=true` also runs the gated LLM investigation with the configured provider (default local Ollama; external providers only with explicit opt-in); the deterministic workflow never needs it. `force=true` appends a new audit record even if the evidence is unchanged.

## Result document (POST body, and source of every GET section)
Top level: `schema` ("multisource-v1"), `status` ("completed"), `workflow_version`, `mapping_version`, `rule_version`, `evidence_fingerprint`, `use_llm`, `created_at`, `started_by`, `reused`, `counts` (records_normalized, records_rejected, evidence_clusters, duplicates_collapsed, contradictions, incidents), `sources` (per adapter type: events, distinct raw records), `rejected` (record_index, fixed reason code, raw SHA-256 prefix), `contradictions`, `batch_sufficiency` and `batch_report_markdown` (only when no incident could be formed), `incidents[]`, `ledger` (head, verified, step hashes).
Each incident: `incident_id`, `severity`, `event_count`, `first_seen`, `last_seen`, `hosts`, `users`, `stages`, `escalated`, `link_counts`, `weakly_related`, `context_sha256`, `sufficiency` (`verdict`, `reason_codes`, `reasons[{code, meaning}]`, `abstain`, `counts`, `assessment_sha256`, `evidence_ids`), `timeline[]` (position, timestamp, source_type, host, user, title, stage, severity, outcome, raw_sha256_prefix, membership core or weak_context, duplicates_collapsed, event_id = persisted normalized-event id, contradicts), `links[]` (strong/specific only: strength, cluster pair, shared entities), `weak_link_count`, `mitre[]` (technique, tactics, rule_id, independent_evidence_count, vendor_asserted, limitation, evidence_event_ids), `asserted_only`, `llm_status` (`not_requested`, `abstained`, `validated`, `fallback:<ExceptionType>`), `llm` (null, or decision, summary, claims with category and grounding, uncertainty and data gaps, violated guardrail ids), `report_markdown`.
Not returned or stored: raw payloads, command lines, credentials, exception messages.

## Section views
`status`: run metadata, counts, sources, ledger, per-incident verdict, `stale_evidence`. `timeline`: timeline per incident. `correlation`: sources, contradictions, rejected records, links and link counts. `attack`: mappings and asserted-only techniques. `sufficiency`: verdict and reasons per incident (and the batch verdict). `report`: Markdown report, LLM section, ledger. Every view carries `status`, `created_at` and `stale_evidence` (true when the case evidence changed since the run).

## Behaviour and guarantees (each covered by a test)
* Only evidence linked to the case is read; other cases' evidence never appears.
* Repeating the request for identical evidence writes nothing (200, `reused`); `force` writes a new row.
* New evidence makes `stale_evidence` true and a later POST stores a new result.
* No evidence, or only unparseable evidence, stores an abstention (`batch_sufficiency.verdict = insufficient`) and never calls a model.
* LIMITED and INSUFFICIENT verdicts always carry reason codes and meanings; LIMITED is disclosed in the report text and, with an LLM, in the uncertainty list.
* Gate exception: fail closed (`llm_status = abstained`, reason `GATE_EVALUATION_ERROR`, no provider call). Provider failure: deterministic result plus `fallback:<Type>`.
* An audit-write failure returns 500 with a fixed message and stores nothing.

## Limits
Synchronous execution (no progress state); result size caps: report 60,000 characters per incident, 200 timeline rows, 100 links; storage is one `case_audit_events` row per run (action `case_multisource_investigation`); no pagination of sections.

## Example (from the integrated demo)
`POST /api/v1/cases/{id}/investigations/multisource` with `{}` returned 201 with one incident: 10 events from 4 adapter types, verdict `sufficient`, six rule-derived techniques, hash chain verified; the identical request returned 200 `reused: true`. Full captured outputs: `D:\AISOP-Backups\AISOP_Stage4_Integration_2026-11-12\demo_output\`.

## Stage 5 additions
* **413** when the case has more than 1,000 linked evidence rows (nothing is run or stored).
* **Truncation:** the stored result lists at most 25 incidents, 200 rejected records and 200 contradictions; `truncation` states `*_total` and `*_listed`; the `status` section carries it.
* **New rejection codes** in `rejected[].reason`: `TIMESTAMP_MISSING_OR_INVALID`, `RECORD_TOO_DEEP`, `RECORD_TOO_LARGE`, `RECORD_NOT_SERIALIZABLE` (besides `NOT_AN_OBJECT`, `NO_ADAPTER`, `ADAPTER_ERROR:<Type>`).
* **New reason code** `REPEATED_OBSERVATION_ONLY` (disclosure) and rule version `suff-v3`.
* **LLM bound:** with `use_llm=true` at most 5 incidents are analysed; others report `llm_status = skipped:llm_incident_limit`.
* **Concurrency:** concurrent identical requests for one case are serialised; later ones return the stored result (200, `reused: true`).
* **Run identity and review:** the POST body and the `status` and `report` sections carry `investigation_id` (the stored run). `POST .../investigations/multisource/review` (case lead only) takes `decision`, `evidence_fingerprint`, `investigation_id` and an optional `note`; it returns 409 when that id is not the latest stored run (a `force` run keeps the fingerprint but has a new id) or the evidence changed, and 422 without the id.
* **Activity feed:** `GET /cases/{id}/activity` returns, for action `case_multisource_investigation`, `details = {summary_only: true, schema, evidence_fingerprint, use_llm, counts, verdicts[], ledger_head, ledger_verified}`; use the section endpoints for the full document.

## Incident priority (2026-12-06)
Each incident carries an additive `priority` object (ADR-022, `prio-v1`): `score` (0-100), `band` (P1-P4), `ti_band_cap_applied` and an ordered `factors` list with each contribution and its source. It is `null` for investigations stored before this change until they are rerun with `force`. Priority never changes the verdict, the ATT&CK mapping or any gate; see `docs/05_Backend/Incident_Priority.md`.
