

## Role shown in the interface (2026-11-23)

`GET /api/v1/auth/me` returns the caller's account name, global role and client name, taken from the authenticated key. It never returns a key, a hash, a key prefix or another account. A legacy machine key with no account behind it returns no username and no role.

The interface calls it when a key is set. When the server names a role, the header shows "Signed in as <account>" with the role and the "View as" selector is removed, so a person cannot present themselves as a role they do not hold. When the server cannot say (no key, a machine key, an error, a role the interface does not know) the manual "View as" preview stays, labelled as a preview. A sensor (`ingest`) is shown read-only because it has no analyst screens.

This is presentation only. Authorisation is still decided by the server on every request from the key, so changing what the screen shows grants nothing. The Security tab appears only for a real security admin identity (or the preview role when no identity is known).


## Separation of duties and case-scoped imports (2026-12-08, ADR-026, ADR-027)

- **Approval is a second look (ADR-026).** The case lead may not approve a multi-source result, or a Sigma rule derived from it, when the lead started that run (the run's audit row `actor_analyst_id`). The refusal is HTTP 409 with code `SELF_APPROVAL_REFUSED`. A reused run keeps its original starter; a forced re-run makes its starter the runner. A rejection releases nothing and is not restricted. Only a lead who is a `security_admin` may approve their own run, and only with a break-glass reason (at most 500 characters, control characters removed). The review row stores `runner`, `self_approved`, `break_glass` and the reason, and the released report states "Investigation run by ..." and, for break-glass, "Self-approved under break-glass by ... Reason: ...". For a two-person demo, start the run with one account and approve with the case lead (or hand over with `POST /cases/{id}/lead`). Collusion between two accounts is not prevented.
- **Case-imported evidence is case-scoped (ADR-027, amends ADR-014).** Records imported through `POST /cases/{id}/evidence/domain` (`source_type="aisop_evidence"`) never appear in `GET /evidence/events` or `GET /evidence/entities` for any global role. Linking one to another case (or naming it in `initial_evidence_ids`) is accepted only from an analyst who holds a role on a case that already links it. Anyone else gets the same 404 `EVIDENCE_NOT_FOUND` as for an unknown id; the refusal is written to the server log with reason `CASE_SCOPED_EVIDENCE_NOT_LINKABLE` (not to the case activity feed, which would reveal that the record exists). Sensor telemetry keeps the single global pool of ADR-014. Re-importing identical content still links the existing record (the importer already holds the bytes).

## Acknowledging a platform security alert (2026-12-11)

`POST /api/v1/security/alerts/{alert_id}/acknowledge` is limited to `security_admin`, like the Security page: `analyst_tier_1`, `analyst_tier_2`, `ingest` and legacy machine keys get 403 (checked before the body or the id is validated), and a request with no key gets 401. The acknowledgement is append-only and records the admin's analyst id and username with a reason. Details: [Security_Monitoring.md](Security_Monitoring.md#acknowledging-an-alert-added-2026-12-11-migration-0009).

## Audit chain verification (2026-12-09, ADR-025 step 2)

`GET /api/v1/security/audit-chain` is limited to `security_admin`, like the Security page: other roles and legacy machine keys get 403, and a request with no key gets 401. It returns only counts, the chain head and the first break, never audit payload contents. Design, formula, anchors and residual risk: [Audit_Hash_Chain.md](Audit_Hash_Chain.md).

## Assurance API (2026-12-09)

`GET /api/v1/assurance` and `GET /api/v1/assurance/gate-check` are read-only and open to the human roles `analyst_tier_1`, `analyst_tier_2` and `security_admin`. The `ingest` role and legacy machine keys get 403 ("Insufficient global role permissions."); a request with no key gets 401. Neither route writes to the database or reads case contents.

- `GET /assurance` returns facts computed from the running code at request time: the gate rule version and reason codes, the LLM provider status (from the readiness probe; its free-text detail is never returned), security controls read from live settings and constants, the permission table computed by calling the `app.core.rbac` predicates for each global role, a static no-automation scan of `backend/app` (the panel proof P15 checks), committed evaluation result files with their SHA-256, and documented limits. The audit-chain verdict (the same verifier as `GET /security/audit-chain`) is filled only for `security_admin`; other roles get `visible: false` and nulls. No key, key hash, database URL or internal host name is returned.
- `GET /assurance/gate-check` runs the real `evaluate_sufficiency` on fixed synthetic in-memory scenarios (no database, no LLM) and returns each verdict and reason codes with the expected result.

## Lead hand-over candidates (2026-12-10)

`GET /api/v1/cases/{case_id}/lead-candidates` lets the current case lead see who they may hand the case to before calling `POST /cases/{id}/lead`. Only the active lead of that case may call it: a non-lead member (investigator, viewer) gets 403 like every lead-only case route; a non-member, an unknown case and an `ingest` account get the same 404 ("Case not found or access denied."), the case-route anti-enumeration convention checked by the IDOR matrix; no key gives 401. It returns active analysts whose global role passes `can_transfer_case_lead` (today `analyst_tier_2` and `security_admin`), excluding the caller, sorted by username, each as exactly `analyst_id`, `username` and `global_role`: no email, key, key prefix or other field. It is read-only and writes no audit row; the hand-over itself is still decided and audited by `POST /lead`, which applies the same predicate.

The web app shows a "Hand this case to another lead" control in the case review panel to the current lead only: a candidate select, a required reason of 5 to 500 characters (the `LeadTransferRequest` limits) and a confirm step. When approval is refused with `SELF_APPROVAL_REFUSED`, the panel points at this control.

## Two-step verification for sensitive actions (2026-12-11, ADR-015 option 1)

`/api/v1/mfa/status`, `/mfa/enrol/start`, `/mfa/enrol/confirm` and `/mfa/turn-off` are open to the human roles `analyst_tier_1`, `analyst_tier_2` and `security_admin`; `ingest` gets 403 (checked before the body is validated), a legacy machine key or no key gets 401. Each analyst acts only on their own enrolment.

When `MFA_STEP_UP_ENFORCEMENT` applies (default `enrolled`: only analysts who turned it on), multi-source review and export, detection review and export, and `POST /cases/{id}/lead` need a 6-digit TOTP code in `X-AISOP-TOTP`. The code is checked after authentication and the role and case check (so non-members still get 404 and non-leads 403) and before the business rules (self-approval stays 409 `SELF_APPROVAL_REFUSED` with a valid code). Missing code 401 `MFA_CODE_REQUIRED`, wrong or reused code 401 `MFA_CODE_INVALID`, `required` mode without enrolment 403 `MFA_ENROLMENT_REQUIRED`. The roles that may perform each action are unchanged. Details and threat model: [MFA_Step_Up.md](MFA_Step_Up.md).
