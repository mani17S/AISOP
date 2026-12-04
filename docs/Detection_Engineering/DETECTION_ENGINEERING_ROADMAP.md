# AISOP Detection Engineering: Implementation Roadmap

Status: **PROPOSAL, not approved.** No milestone below has started. Companion to `DETECTION_ENGINEERING_ARCHITECTURE.md`. Each milestone is small enough to verify offline, ends with an acceptance gate, and does not deploy anything.

## Preconditions (Owner decisions, decided 2026-12-02: see ADR-012)
1. Approve ADR-011 and ADR-012 (PROPOSED).
2. Sigma validation approach: in-house subset validator (recommended first) versus `pySigma` (new dependency, needs review).
3. Persistence: new tables (needs a migration the Owner authorises) versus ADR-010-style audit-row storage for the prototype.
4. Approver policy: may the proposer approve their own rule? (recommended: no).
5. Resolve or accept the Stage 6 sufficiency gap (cross-sensor contradictions are not weighed by the gate); detection candidates must not be built from incidents with unresolved contradictions.

## Milestones
| ID | Scope | Depends on | Acceptance gate (all offline) | Status |
|---|---|---|---|---|
| DE-0 | Canonical `endpoint.process_creation` observation (parent image, image, command line, user, host, hashes), adapter tests, correlation integration, and one new rule-based ATT&CK mapping for process lineage (e.g. T1059 with explicit limitation); sysmon-alert bridge for parent image | Stage 6 baseline | Existing 1509 backend tests still pass; new adapter/graph/ATT&CK tests; no change to sufficiency rules | PROPOSED |
| DE-1 | Finding interface and opportunity identification with abstention reason codes; read-only API `GET .../detections/opportunities` | DE-0 | Refuses stale, INSUFFICIENT, analyst-only and single-victim-constant findings (tests); case isolation tests | PROPOSED |
| DE-2 | Rule model, deterministic template generator, Sigma serialisation, round-trip and determinism tests | DE-1 | parse(serialize(rule)) == rule; hostile values cannot change structure; identical bytes on rerun | PROPOSED |
| DE-3 | Schema and log-source validators; field catalogue; unsupported-field reporting | DE-2 | Fixture corpus of valid and invalid rules; every unsupported field flagged | PROPOSED |
| DE-4 | Matcher, positive and negative test generation, FP assessment; optional pySigma cross-check if approved | DE-3 | Web-server-shell example: positives match, benign negatives do not; no benign corpus gives `NOT_ASSESSED` | PROPOSED |
| DE-5 | Versioning, provenance, review state machine, approval and export APIs, audit rows, persistence per Owner decision | DE-4 + persistence decision | Export refuses unapproved or modified rules; audit failure suppresses state change; RBAC and IDOR tests | PROPOSED |
| DE-6 | Frontend: opportunities, rule view, tests, FP risks, approval and export; AI-skipped states | DE-5 | SSR tests, typecheck, build; escapes untrusted text; shows "validation is not effectiveness" | PROPOSED |
| DE-7 | Optional LLM candidate proposer behind `GatedGenerator`; candidate re-validated; prompt-injection tests | DE-6 | LLM disabled: all earlier gates pass; failure produces no candidate; AI output never reaches APPROVED without human action | PROPOSED |
| DE-8 | Evaluation on synthetic scenarios A/B/C plus new endpoint scenarios; report | DE-7 | Honest report: validity, test results, abstentions; no effectiveness claim | PROPOSED |

## Out of scope for the whole track
Automatic deployment; production tuning; querying customer SIEMs or EDR; GRC, compliance, policy and audit workflows; platform-specific export in the first release (later, optional).

## Risks
* Generated rules look authoritative: mitigated by mandatory test and limitation display and a human gate.
* Over-fitting to one victim: abstention rules and constant detection.
* Telemetry mismatch: unsupported-field blocking.
* Scope creep into SIEM behaviour: hard product boundary.
* Dependency risk if pySigma is adopted: review before use; keep in-house validator as the primary check.

## Next implementation milestone
**DE-0**, because the Stage 6 observation model cannot express process lineage, which is the first behaviour the Detection Engineering acceptance example needs. It is also a self-contained extension of verified code, with no new dependency and no migration.

## Progress (2026-12-02)
- IMPLEMENTED (slice 1, read-only): finding to candidate or abstention for registry Run-key persistence and phishing-domain indicator; in-house Sigma subset validator and matcher (`validation/validator.py`); templates, tests and false-positive band (`sigma/generator.py`); `GET /cases/{id}/detections/candidates`; Detection rules tab. Covers parts of DE-1 to DE-4 and DE-6 for these two behaviour classes.
- Abstentions implemented: insufficient or contradictory evidence, single-hash indicator, tool-asserted only, aggregation needed (MFA burst), uncatalogued cloud log source, no portable discriminator.
- IMPLEMENTED (slice 2, DE-5): case-lead review of one exact rule text bound to the run and evidence fingerprint the reviewer saw; only VALIDATED rules reviewable; export of the exact approved bytes while the evidence is unchanged; audit rows for review and export. Independent review findings fixed: wildcard and shared-hosting domains abstain, draft rules refused server-side, per-value deduplication, condition length guard, expensive-route rate limiting.
- IMPLEMENTED (slice 3, DE-0 first template): process lineage from Sysmon process-creation events. EP-T1047-WMI-PROVIDER-SPAWN (a script interpreter whose parent is WmiPrvSE.exe) becomes a `process_creation` rule on parent and child image only, with three benign look-alikes tested; the evidence reference is the preserved Sysmon record and its SHA-256. Generator `de-templates-v2`; earlier templates' rule text is unchanged. Second endpoint template: EP-T1105-CERTUTIL-DOWNLOAD becomes a rule on the certutil image plus its URL-cache or CTL-verification switch plus a URL scheme; the observed URL and paths stay out of the rule; a renamed certutil and FTP or network-share sources are stated gaps, and a certutil hit with no web address abstains (NO_WEB_ADDRESS). Independent review fixes: the band no longer calls a rule machine-specific when a victim name merely appears inside a generic constant; the cloud template checks every cloud call, and AWS calls without a template no longer claim a catalogue gap.
- IMPLEMENTED (slice 4, first cloud log source): AWS CloudTrail catalogued (`product: aws, service: cloudtrail`). MAP-T1098.003-CLOUD-ROLE-ASSIGNED becomes a rule only when an AWS-managed administrative policy (AdministratorAccess, IAMFullAccess, PowerUserAccess) is attached; any other policy abstains (NO_PORTABLE_DISCRIMINATOR) and other providers' calls stay LOGSOURCE_NOT_CATALOGUED. Account creation abstains as ROUTINE_ADMIN_ACTION. Stated gap: the subset cannot require errorCode to be absent, so failed calls also match.
- IMPLEMENTED (slice 5, table-driven command-line templates): hidden-window PowerShell (T1564.003), encoded PowerShell (T1059.001), scheduled task created to run a script or a program in a user-writable folder (T1053.005, tasks for installed software left out on purpose), mshta with inline script or a web address (T1218.005, local .hta left out), regsvr32 scriptlet or web address (T1218.010). Program name plus the switches only; when the case's own record falls outside the portable rule the finding abstains (OBSERVED_FORM_NOT_COVERED). Encoded PowerShell, regsvr32 and mshta carry the HIGH_RISK band because some match values are very short (-e, /i:, .hta). Review fixes: scheduled tasks also match %APPDATA%, %TEMP% and ProgramData actions; mshta also matches an .hta opened from a user-writable folder; network-share actions, /xml task definitions and the comsvcs ordinal (#24) are stated gaps. LSASS dump command (T1003.001): one rule covering procdump aimed at lsass, rundll32 comsvcs MiniDump and the mimikatz sekurlsa syntax (an either-or condition); it shows the command, not a successful dump; renamed tools and lsass given only as a process id to procdump are stated gaps.
- IMPLEMENTED (slice 6): recovery inhibition (T1490: vssadmin delete shadows, wbadmin delete catalog/backup, bcdedit recovery off, wmic shadowcopy delete; one rule, each tool paired with its own switch), certutil decoding a file (T1140), wevtutil clearing a log (T1070.001, HIGH_RISK band for the short "cl" switch; Security event 1102 is a different log source and not covered). BITS transfers (T1197) deliberately get no template: updaters use BITS constantly and the evidence offers no portable discriminator.
- IMPLEMENTED (slice 7, ADR-019): new mapping rule EP-T1204.002-OFFICE-SPAWNS-INTERPRETER (Sysmon event 1, an Office parent and an interpreter child; endpoint table now `endpoint-attack-v2`, not covered by the held-out score) and its `process_creation` template on parent and child image only. Browsers excluded. An independent review of slices 6 and 7 found five issues, all fixed (see ADR-019 item 4); the endpoint table is now v3. The investigation fingerprint now covers the endpoint and domain table versions too, so a table change makes stored investigations stale.
- NOT YET: further lineage templates; Azure and Google Cloud log sources; rule editing and versions; optional LLM proposer (DE-7); evaluation report (DE-8).
