# Data privacy in AISOP

Written 2026-12-05 from the code in the working tree, not from earlier plans. Every statement points to a file. This is an engineering description of how AISOP handles data. It is **not a legal assessment** and makes no claim of compliance with GDPR, the Indian DPDP Act or any other law or standard. Nobody qualified has reviewed it.

Status words:
- **TESTED 2026-12-05**: a unit test that checks the statement exists and passed on 2026-12-05 (571 tests in the 17 files named below, run with `.venv\Scripts\python.exe -m pytest <file> -q`).
- **DOCUMENTED**: recorded in code comments or earlier documents with evidence, not re-tested for this page.
- **GAP**: missing, partial, or weaker than it might sound.

Short version: in the default configuration no evidence, report or prompt leaves the machine. Every path that can send data out is off by default and needs an explicit operator setting. AISOP has no built-in retention policy or deletion feature for evidence, cases, reports or the audit log, and it has no MFA.

## 1. Data AISOP handles

| Data | What it is | May contain personal data? |
|---|---|---|
| Raw evidence | Alert and telemetry records exactly as submitted (SIEM alerts, Sysmon, PowerShell, `aisop.evidence/1` envelopes for identity, cloud audit, network, e-mail, forensic and analyst records) | Yes: user names, host names, IP addresses, e-mail addresses, command lines, file paths |
| Normalized events | A derived summary of each raw record (event type, time, provider, severity, normalized payload) | Yes, the same values in another shape |
| Extracted entities | IP addresses, host names, user names, hashes, domains taken from events | Yes |
| Analyst statements | Notes an analyst submits as an `analyst` evidence record. Shown as context, never counted as corroboration (`backend/app/modules/correlation/report.py`, section "4d") | Possibly, free text |
| Cases and assignments | Case title, status, lead and investigators | Analyst identities |
| Investigation results and reports | Deterministic results, the multi-source report (Markdown), optional AI narrative, review decisions | Yes, they quote evidence values |
| Detection rules | Candidate rule text and the lead's approval or rejection (ADR-012) | Rarely; a rule can embed a host or user value |
| Case audit log | Who did what to which case and when, plus the full stored results of investigations and reports (`details` JSON, section 3) | Yes: analyst identities, evidence ids and hashes, and the entity values (user names, hosts, IP addresses, e-mail addresses), timelines, analyst statements and report text inside those results |
| Security events | Refused requests per minute: source IP, method, path, status, first 160 characters of the user agent | Client IP addresses |
| API key sightings | Per valid key: account name, 16-character key id, addresses used, first and last seen | Client IP addresses |
| Credentials | Analyst API keys; operator secrets for optional external services (Cloudflare token, threat-intelligence API keys, webhook secret) | Secrets |
| Knowledge base | Markdown reference documents in `knowledge_base/` and their embeddings | No case data by design |

## 2. Where each is stored and how integrity is protected

All persistent data is in the operator's PostgreSQL database (tables in `backend/app/models/`). Nothing is stored in a third-party service by AISOP itself.

| Data | Storage | Integrity protection | Status |
|---|---|---|---|
| Raw evidence | `raw_evidence` (`raw_payload`, `sha256_hash`, `source_type`, `source_identifier`, `ingested_at`), `backend/app/models/evidence.py` | Payload kept unchanged with its SHA-256. Malformed records are quarantined and not stored (`backend/app/services/domain_evidence_service.py`). A case integrity check recomputes every digest and compares the combined fingerprint with the one the last investigation wrote to the audit log (`backend/app/services/evidence_integrity.py`) | TESTED 2026-12-05 (`test_evidence_integrity.py`) |
| Normalized events, entities | `normalized_events`, `extracted_entities` | Not hashed. The investigation re-derives observations from the raw records, so a changed normalized row does not change the analysis | DOCUMENTED (`evidence_integrity.py` docstring) |
| Analyst statements | Stored as raw evidence (`source_type="aisop_evidence"`), same SHA-256 handling | As raw evidence | DOCUMENTED |
| Investigation results, reports, review decisions, rule approvals | Rows in `case_audit_events` (`details` JSON), `backend/app/models/case.py`, `backend/app/services/multisource_investigation_service.py` | The table is append-only: PostgreSQL triggers block UPDATE, DELETE and TRUNCATE (`backend/app/db/migrations/versions/20261025_0004_p3h2_rbac_case_scoping.py`). Each multi-source run carries a hash-chained investigation ledger (each step commits to the previous step's hash) whose head and step hashes are stored in the audit row (`backend/app/modules/correlation/ledger.py`) | TESTED 2026-12-05 (`test_multisource_workflow.py` for the ledger). The triggers are tested only by PostgreSQL integration tests, not run for this page |
| Case audit log | `case_audit_events` | Append-only triggers as above. GAP: the triggers do not stop the table owner or a superuser (stated in the migration); rows are not hash-chained to each other, only each run's ledger is chained internally. "Tamper-evident, not immutable" | DOCUMENTED |
| Security events, key sightings | `security_events`, `api_key_sightings` (`backend/app/models/security_event.py`) | None beyond the database | DOCUMENTED |
| Security alert acknowledgements | `security_alert_acknowledgements` (`backend/app/models/security_event.py`, migration 0009): the alert's subject (which can be a source address or an account name), the admin's username and the reason | Append-only: PostgreSQL triggers block UPDATE, DELETE and TRUNCATE; the runtime role holds SELECT and INSERT only. No retention purge (rows are few and written by hand) | TESTED 2026-12-11 offline (`test_security_alert_acknowledgements.py`). The triggers and grants are checked only by `test_postgres_security_alert_acks.py` (postgres-marked, not run here) |
| Two-step verification secrets | `analyst_totp` (`backend/app/models/mfa.py`, migration 0010): per analyst, the AES-GCM ciphertext of the TOTP secret (analyst id as associated data), enabled flag, confirmation time and the last accepted 30-second step. The code and the plain secret are never stored or logged | Encrypted by AISOP under `TOTP_ENCRYPTION_KEY` (host environment only; back it up separately from the database). Rows are never deleted; the runtime role holds SELECT, INSERT, UPDATE | TESTED 2026-12-11 offline (`test_mfa_step_up.py`); grants only by `test_postgres_analyst_totp.py` (postgres-marked, not run here) |
| Analyst API keys | `analyst_api_clients.hashed_secret`: only a hash and a non-secret prefix are stored; comparison is constant time (`backend/app/core/auth.py`) | Hash at rest, expiry, lockout | TESTED 2026-12-05 (`test_api_auth.py`) |
| Operator secrets for external services | Host environment variables only, never in the repository (`backend/app/core/config.py`, `render.yaml` uses `sync: false`) | Cloudflare token held as `SecretStr` and sent only in the Authorization header | TESTED 2026-12-05 (`test_cloudflare_ai.py`). GAP: the threat-intelligence API keys are plain strings in `Settings`, not `SecretStr` |
| Application log | Local file `logs/aisop.log`, rotated at 10 MB, kept 30 days (`LOG_ROTATION`, `LOG_RETENTION`, `backend/app/core/logging.py`) | None | DOCUMENTED. Whether log lines can contain evidence values was not reviewed for this page |
| Browser | The analyst key in the tab's `sessionStorage`; no cookies, no analytics, no third-party requests (`frontend/src/pages/Legal.tsx`) | Strict CSP | DOCUMENTED (SEC-F4) |

GAP: no encryption at rest beyond what the database host provides, no row-level security (scoping is in the application), and the default `docker-compose.yml` database uses a superuser with a default password fallback bound to loopback (`docs/07_Security/Security_Parameters_2026-12-05.md`, section 1).

## 3. What can leave the machine

**Default configuration: nothing leaves.** The model is local Ollama, embeddings are local Ollama, threat-intelligence feeds are local files, the ATT&CK reference is a local file, alert notifications go to the log only.

| Flow | Default | Setting that turns it on | What is sent | What is never sent | Status |
|---|---|---|---|---|---|
| Local model (Ollama) and embeddings | On, to loopback only | none | Prompt with evidence text, to `localhost` / `127.0.0.0/8` / `::1` | A non-loopback `OLLAMA_BASE_URL` is refused; a URL with credentials is always refused; error messages never echo the URL (`backend/app/modules/ai/llm/locality.py`, `manager.py`, `embeddings/embedder.py`) | TESTED 2026-12-05 (`test_local_first_controls.py`) |
| Ollama on another host | Off | `LLM_ALLOW_NON_LOCAL_ENDPOINT=true` | Prompt and evidence text to that host | | TESTED 2026-12-05 (`test_local_first_controls.py`) |
| AI fully off | n/a | `LLM_ENABLED=false` | Nothing: no provider client is built, no model or embedding call is made; the deterministic investigation still runs (`manager.py`, `InertLLMProvider`) | | TESTED 2026-12-05 (`test_local_first_controls.py`) |
| Hosted AI: Cloudflare Workers AI (ADR-016, PROPOSED, implemented) | Off | `LLM_PROVIDER` or `EMBEDDING_PROVIDER=cloudflare_workers_ai` **and** `LLM_ALLOW_EXTERNAL_PROVIDER=true` **and** account id and token. Any one missing fails closed with no fallback (`manager.py: require_external_opt_in`) | The prompt including evidence text, RAG queries and knowledge-base text | The token in a body, log, error or stored response. Calls past `CLOUDFLARE_AI_DAILY_NEURON_LIMIT` are refused without being sent | TESTED 2026-12-05 (`test_cloudflare_ai.py`). **Synthetic data only.** The public demo turned this on until 2026-12-05; `render.yaml` now sets `LLM_ENABLED=false` and `LLM_ALLOW_EXTERNAL_PROVIDER=false` (owner decision, zero billing). Cloudflare's retention terms were not reviewed in depth (`docs/06_AI/Hosted_AI.md`) |
| OpenAI-compatible provider | Off | `LLM_PROVIDER=openai_compatible` with `OPENAI_COMPATIBLE_BASE_URL` and `OPENAI_COMPATIBLE_MODEL`. A loopback URL counts as local; any other host also needs `LLM_ALLOW_EXTERNAL_PROVIDER=true` and https (`manager.py: _openai_compatible_factory`, `backend/app/modules/ai/providers/openai_compatible/provider.py`) | Prompt and evidence text to that endpoint | Credentials in the URL | **Being added** by another work stream on 2026-12-05: the factory and provider file exist in the working tree, uncommitted. Not reviewed or tested for this page |
| External threat intelligence (AbuseIPDB, AlienVault OTX, VirusTotal) | Off | Dual opt-in: `TI_EXTERNAL_ENABLED=true` **and** the source id in `TI_ENABLED_SOURCES`, plus a per-query opt-in. A configured API key never enables a source; unknown ids never enable anything (`backend/app/modules/threatintel/registry.py`) | Public IP addresses and file hashes. Domains only if `TI_ALLOW_PUBLIC_DOMAIN_LOOKUPS=true` | Private, loopback, link-local and reserved IPs; the operator's `TI_INTERNAL_NETWORKS`; internal domain suffixes including `TI_INTERNAL_DOMAIN_SUFFIXES`; **all URLs and all e-mail addresses**; non-canonical IP forms; malformed values. Rejection reasons are fixed codes that never contain the value (`threatintel/disclosure.py`, `threatintel/shield.py`) | TESTED 2026-12-05 (`test_ti_source_registry.py`, `test_ti_external_disclosure_policy.py`, `test_threatintel_private_shield.py`, `test_threatintel_orchestrator.py`, `test_threatintel_otx_virustotal.py`). See GAP below on wiring |
| Local threat-intelligence feeds (Feodo Tracker, Tor exit nodes, abuse.ch MalwareBazaar and URLhaus exports) | On | none | Nothing. Feeds are read from `LOCAL_TI_FEED_DIR`; the source URLs in `feeds/parsers.py` are metadata, the application does not download them | | DOCUMENTED |
| Security alert webhook | Off | `SECURITY_ALERT_WEBHOOK_URL` **and** a signing secret of at least 16 characters; https (http only to loopback); no redirects (`backend/app/core/security_alerts.py`) | Rule, severity, title, subject address or user name, counts, times, recommended action; HMAC-SHA256 signed | API keys, request bodies, headers, paths; never sent unsigned | TESTED 2026-12-05 (`test_security_alerts_channel.py`) |
| Report and rule export | On request by an authorised analyst | Approval required (section 7) | The approved report or rule text to the analyst's browser | | TESTED 2026-12-05 (`test_pseudonymize.py`, `test_detection_review.py`) |

Inside the model call, all evidence, threat intelligence, knowledge and analyst text is placed in roles declared as untrusted data, and model output is never evidence (`docs/07_Security/Security_Parameters_2026-12-05.md`, section 2). New on 2026-12-05: the output guardrail `SEC-GR-PROMPT-INJECTION-SUSPECTED` (`backend/app/modules/ai/guardrails/validator.py`) rejects the model narrative and falls back to the deterministic report when untrusted evidence contains text addressed to an AI model. It is a heuristic (marker phrases), so it can miss rephrased attacks and can fire on benign text; `backend/evaluation_tools/injection_guard_false_positives.py` measures its firing rate on public attack captures. TESTED 2026-12-05 (`test_prompt_injection_guard.py`, 16 tests).

## 4. Access control

| Control | Detail | Status |
|---|---|---|
| Authentication | Every `/api/v1/*` route needs an API key (`API_AUTH_ENABLED=true` by default); keys hashed at rest, with expiry, lockout after repeated failures, and a revoke script; failed keys and lockouts become security events (`backend/app/core/auth.py`, `auth_throttle.py`) | TESTED 2026-12-05 (`test_api_auth.py`) |
| Roles | Global roles (Tier-1, Tier-2, security admin, viewer, ingest) and case roles (lead, investigator) enforced on the server; the interface's "View as" selector grants nothing (`backend/app/core/rbac.py`) | TESTED 2026-12-05 (`test_rbac.py`) |
| Case scoping | A case the caller is not assigned to answers exactly as a case that does not exist; unscoped raw evidence retrieval by id or hash is disabled | TESTED 2026-12-05 (`test_case_bola_security.py`) |
| Evidence pool (ADR-014, APPROVED) | Single-tenant by design: triage evidence is one shared pool that Tier-1, Tier-2 and admin analysts can list, and a case investigator or lead can link any event id into their case. Every link is an audit row | DOCUMENTED. **GAP:** no isolation between teams or for sensitive sources; it must not be claimed |
| Security log access | Security events and key sightings readable by a security admin only (`frontend/src/pages/Legal.tsx`, `backend/app/services/security_event_service.py`) | DOCUMENTED |
| MFA, sessions | Not built (ADR-015, PROPOSED, design only). A stolen API key is enough to act as that analyst until it expires or is revoked | **GAP** |

## 5. Retention and deletion

What exists:
- Security events are purged after 30 days by a background task (`SECURITY_EVENTS_RETENTION_DAYS = 30` in `backend/app/main.py`, `purge_older_than` in `security_event_service.py`). TESTED 2026-12-05 (`test_security_events.py::test_old_rows_are_purged`).
- The application log file is kept 30 days (`LOG_RETENTION`). DOCUMENTED.
- API key sightings are kept while the key exists. DOCUMENTED (privacy page).
- Threat-intelligence lookup results are cached in memory with a time limit (`threatintel/cache/memory_cache.py`) and lost on restart. DOCUMENTED.

What does not exist (**GAP**):
- No retention period and no automatic deletion for raw evidence, normalized events, entities, cases, reports or rules.
- No API endpoint or script that deletes evidence, a case or a report. A case can only be closed or archived (`POST /api/v1/cases/{case_id}/close`), which keeps all its data.
- The audit log, which also holds investigation results and reports, is append-only on purpose. Removing a person's data from it is not possible without a database owner disabling the triggers, which would break the integrity guarantee. Privacy and evidence integrity pull in opposite directions here. Decision (ADR-023, Option A, owner 2026-12-07): the audit log is kept unchanged and append-only; this residual privacy gap is accepted and stated, not hidden. Reducing what the table stores, then per-subject crypto-shredding (ADR-023 recommendations 2 and 3), need their own owner authorization because they change the schema.
- A request to access, correct or delete personal data is handled manually by the operator (`frontend/src/pages/Legal.tsx`, "Retention and deletion"). There is no tooling for it.

Retention statement (ADR-023 Option A, 2026-12-07):
- Raw evidence, normalized events, entities, cases, reports, rules and the case audit log are kept until the operator deletes the deployment's database; AISOP deletes none of them automatically.
- The case audit log holds full investigation results and reports, not only actor ids and counts, and cannot be edited or erased through AISOP.
- Manual procedure for a deletion request: the operator (1) identifies the cases and evidence that hold the person's data; (2) closes or archives those cases; (3) tells the requester which data cannot be erased because it sits in the append-only audit log, and why; (4) records the request and the answer outside AISOP. Erasing audit rows needs a database owner to disable the triggers, which breaks the integrity guarantee; AISOP does not provide or recommend this (ADR-023 Option D, rejected).

## 6. Privacy-safe export (pseudonymisation)

`backend/app/services/pseudonymize.py` produces a copy of an **approved** multi-source report in which e-mail addresses, user names (including the user folder in Windows paths), host names, and private, loopback or link-local IPv4 addresses are replaced with stable labels (`user-1`, `host-1`, ...). Threat indicators (domains, public IPs, hashes) are kept so the recipient can defend. The mapping is never included or stored. A note at the top says it is pseudonymisation, not anonymisation.

It is wired end to end: `GET /api/v1/cases/{case_id}/investigations/multisource/export?privacy_safe=true` (`backend/app/api/v1/endpoints/cases.py`), the same approval gate as the normal export (409 until approved), an audit row recording `privacy_safe` and replacement counts (`multisource_investigation_service.py`), and a button in the case screen (`frontend/src/components/MultiSourcePanel.tsx`). TESTED 2026-12-05 (`test_pseudonymize.py`, including the API path and the approval gate).

Limits (**GAP**):
- It is optional; the normal, unredacted export is also available to the same roles.
- User and host names are replaced only if the deterministic analysis extracted them, or they appear in a `\Users\` path. A name mentioned only in free text is not caught.
- Only IPv4 is matched; private IPv6 addresses are not replaced.
- Context in the text can still identify a person.
- It applies to the multi-source report export only, not to the evidence views, the audit log or the AI prompt.

## 7. Analyst control

- Reports: the multi-source report can be exported only after a case lead approves the exact result; an approval goes stale if the run or the evidence changes (`multisource_investigation_service.py`). TESTED 2026-12-05 (`test_pseudonymize.py` checks the 409 before approval).
- Detection rules: a lead approves or rejects one exact rule text by its SHA-256; export re-hashes it against the approval; AISOP never deploys a rule (ADR-012, `backend/app/services/detection_review.py`). TESTED 2026-12-05 (`test_detection_review.py`).
- AISOP takes no containment or remediation action on its own (`frontend/src/pages/Legal.tsx`, Terms).
- AI output is optional, passes the single evidence-sufficiency gate, is claim-checked against the case's events, and is labelled as inference; with the AI off or failing, the deterministic report is complete (`GatedGenerator`, `docs/07_Security/Security_Parameters_2026-12-05.md`).
- GAP: an approval records the identity the server derived from the API key, with no independent signature (ADR-015).

## 8. Known gaps, in one list

1. **No retention policy or deletion** for evidence, cases, reports, rules or the audit log; deletion requests are manual (section 5).
2. **No login or session lifecycle**; API keys are long-lived bearer secrets. Since 2026-12-11 a TOTP step-up code protects approval, release and lead hand-over for enrolled analysts (ADR-015 option 1, [MFA_Step_Up.md](MFA_Step_Up.md)); it is not phishing-resistant, and SSO/OIDC remains PROPOSED.
3. **Single-tenant evidence pool**: no isolation between teams or sensitive sources (ADR-014).
4. **External threat intelligence is not reachable from the running application today.** The running app builds only the local engine (`backend/app/main.py`, `backend/app/api/dependencies.py: get_threat_intel_engine`); `ThreatIntelOrchestrator`, which applies the dual opt-in and the disclosure gate, is used only in tests. The privacy controls are tested in isolation, not on a live request path. If it is wired later, the same tests must cover that path.
5. **Third-party terms not reviewed**: Cloudflare Workers AI retention terms, and the terms of AbuseIPDB, OTX and VirusTotal (`terms_status=unverified` in `registry.py`).
6. **The hosted Cloudflare option sends case text and knowledge text to Cloudflare when switched on.** Since 2026-12-05 `render.yaml` keeps it off (`LLM_ENABLED=false`); if it is switched on again it is safe only while the demo holds synthetic data, and nothing technical stops a user from uploading real data.
7. **Pseudonymisation is partial** (IPv4 only, extracted names only, optional) (section 6).
8. **No encryption at rest** beyond the database host; no row-level security; the default compose database uses a superuser and a default password fallback.
9. **Audit log is tamper-evident only against non-owners**: triggers can be disabled by the table owner or a superuser; rows are not chained to each other.
10. **Threat-intelligence API keys are plain strings** in `Settings`, unlike the Cloudflare token (`SecretStr`).
11. **Application log content** was not reviewed for evidence values for this page.
12. **The prompt-injection guard is a heuristic** (section 3).
13. **The OpenAI-compatible provider** is still being added and has not been reviewed for this page; recheck its key handling and tests when it lands.
14. No transport security on a production host yet (no domain, so no TLS certificate or HSTS of AISOP's own) (`Security_Parameters_2026-12-05.md`, section 4).

## Tests run for this page (2026-12-05, all passed)

`test_local_first_controls.py`, `test_cloudflare_ai.py`, `test_ti_source_registry.py`, `test_ti_external_disclosure_policy.py`, `test_threatintel_private_shield.py`, `test_threatintel_orchestrator.py`, `test_threatintel_otx_virustotal.py`, `test_case_bola_security.py`, `test_rbac.py`, `test_api_auth.py`, `test_security_events.py`, `test_evidence_integrity.py`, `test_multisource_workflow.py`, `test_detection_review.py`, `test_security_alerts_channel.py`, `test_pseudonymize.py` (555 tests together), and `test_prompt_injection_guard.py` (16 tests). All in `backend/tests/unit/`.
