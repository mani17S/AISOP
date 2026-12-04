# ADR-019: Office Application Starting a Script Interpreter (new endpoint ATT&CK rule)

| Field | Value |
|---|---|
| **ID** | ADR-019 |
| **Status** | **APPROVED 2026-12-02** by the owner ("continue and go ahed with one by one"). Question 1 implemented (table `endpoint-attack-v2`); question 2 held, see Decision. |
| **Date** | 2026-12-02 |
| **Relates to** | ADR-009 (deterministic ATT&CK mapping), ADR-012 (Detection Engineering), `backend/app/modules/correlation/mitre_endpoint.py` (table `endpoint-attack-v1`), `docs/10_Research/Detection_Engineering_Evaluation.md` (frozen-table held-out result), `docs/Detection_Engineering/DETECTION_ENGINEERING_ROADMAP.md` |
| **Would change** | One new rule in the endpoint table, which becomes `endpoint-attack-v2`; one new detection template; possibly the investigation fingerprint (question 2). |
| **Does not change** | The sufficiency gate, the original six rules, existing detection templates, or the held-out result (which stays tied to the v1 file hash). |

## Context
A document that starts a command shell or script host is the most common first step after a phishing attachment is opened. AISOP can already turn a WMI-started interpreter into a Sigma rule (EP-T1047-WMI-PROVIDER-SPAWN), but no evidence-backed mapping rule exists for an Office parent. A detection template needs a mapping rule underneath it (CLAUDE.md: ATT&CK mappings come from evidence-backed rules only), so the template cannot be written first.

Three facts make this more than a one-line change:
1. **The endpoint table is frozen for evaluation.** Its SHA-256 is pinned in the Detection Engineering evaluation, and the held-out score (11 of 34 documented techniques, parent level) only counts for that exact file. No fresh labelled set is left in that source, so a new rule cannot be scored honestly on it.
2. **The investigation fingerprint does not include the endpoint table version.** `fingerprint_from_pairs` (`multisource_investigation_service.py`) covers the workflow, the original table (`MAPPING_VERSION`) and the sufficiency rules, but not `ENDPOINT_MAPPING_VERSION` or `DOMAIN_MAPPING_VERSION`. Today a change to the endpoint table would leave stored investigations looking current when the new table would map them differently. This gap already exists; the new rule would be the first change to hit it.
3. **Approved detection rules are bound to that fingerprint.** If the fingerprint gains the endpoint version, every stored investigation becomes stale once. The rules already approved in the demo case would need a re-run and a fresh human review.

## Proposed rule
`EP-T1204.002-OFFICE-SPAWNS-INTERPRETER`, technique T1204.002 (User Execution: Malicious File), tactic execution.

- **Evidence:** a Sysmon process-creation event (event 1) whose `ParentImage` ends in an Office program (`winword.exe`, `excel.exe`, `powerpnt.exe`, `outlook.exe`, `msaccess.exe`, `mspub.exe`, `onenote.exe`) and whose image is an interpreter or proxy binary (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`).
- **Same shape as the WMI rule:** typed fields only, parent and child image; the command line is not judged.
- **Limitation text:** "An Office program started a script interpreter (Sysmon event 1 with ParentImage). Macros and add-ins used for legitimate work do this; whether the document was malicious is not established. Windows Security 4688 is not used because its parent field is missing on older systems."
- **Why T1204.002 and not T1566.001:** the event shows a file being run by the user's application, not how the file arrived. A phishing claim needs mail or gateway evidence, which a separate rule may supply.

## Proposed detection template
A `process_creation` Sigma rule on `ParentImage|endswith` (the Office list) plus `Image|endswith` (the interpreter list). There are three benign look-alikes as negative tests: Office starting a non-interpreter (`splwow64.exe` print helper), Explorer starting PowerShell, and an interpreter whose parent merely contains "word" in a longer name. The observed host, user, document path and command line stay out of the rule. If the observed child is outside the list, the template abstains with `OBSERVED_FORM_NOT_COVERED`.

## Deliberately excluded
- **Browsers starting an interpreter.** Browsers legitimately start installers, protocol handlers and updaters. The matching technique (T1189 drive-by compromise) needs exploit evidence that a process event does not carry, so there is no portable discriminator.
- **Office writing an executable to disk** (Sysmon event 11). That is a different evidence type; it would need its own rule.

## Evaluation consequence (stated plainly)
The held-out result stays the published number and keeps referring to `endpoint-attack-v1` and its hash. The new rule is tested only with unit fixtures and the synthetic demo; it carries no recovery or precision claim until a different labelled source is converted.

## Questions for the owner
1. **Approve the rule and template as described?** (Recommended: yes. It is the canonical first-stage behaviour, and its limitation is explicit.)
2. **Add `ENDPOINT_MAPPING_VERSION` and `DOMAIN_MAPPING_VERSION` to the investigation fingerprint?** Recommended: yes, as a separate commit first, because the current gap lets a stored result look current under a changed table. Cost: every stored investigation recomputes on next open, and the demo case's approved rules must be reviewed again (a human step, about a minute on screen).
3. **Timing:** do question 2 now, or after the panel demos? If the panel is soon, waiting keeps the approved demo rules intact; the gap is then a stated limitation.

## Decision
Approved 2026-12-02, to be taken one item at a time.
1. **Rule and template: IMPLEMENTED.** `EP-T1204.002-OFFICE-SPAWNS-INTERPRETER` in `mitre_endpoint.py` (table now `endpoint-attack-v2`) and `_office_spawn_candidate` in `sigma/generator.py`, with unit tests for the positives, the look-alikes, browsers and 4688. A test keeps the template's two lists equal to the mapping rule's. Existing rule text and existing approvals are unchanged, because the candidates are re-derived from the stored records and the earlier rules' bytes did not change.
2. **Fingerprint: IMPLEMENTED 2026-12-02** on the owner's instruction ("do the fingerprint now"). `fingerprint_from_pairs` now also covers `ENDPOINT_MAPPING_VERSION` and `DOMAIN_MAPPING_VERSION`; a unit test shows that a change to any of the three table versions changes the fingerprint. Consequence, as expected: every stored investigation became stale once and was re-run; earlier detection approvals show as `stale` and the case lead must approve again on screen (an agent re-runs investigations but never approves).
3. **Timing:** done the same day, before the end of the demos, by the owner's choice.

4. **Independent review follow-up (2026-12-04), all fixed:** (a) the Office template now uses only a record its own rule matches and abstains with `OBSERVED_FORM_NOT_COVERED` for a parent written without a Windows path, instead of showing a draft that fails its own test; (b) the evidence-integrity anchor rebuilds the fingerprint under the analysis versions the stored investigation used (`fingerprint_as_stored`), so a rule-table update is reported as "analysis rules updated, evidence unchanged" and not as a possible rewrite of records; (c) the certutil decode rule matches the switch followed by a space, so a file name like `base64-decoder.exe` no longer matches; (d) the wevtutil clear mapping fires only on the subcommand position (table `endpoint-attack-v3`; an export to a file named `cl.evtx` no longer maps to T1070.001); (e) a log-cleared finding seen only as Security event 1102 now abstains as `LOGSOURCE_NOT_CATALOGUED`. Not changed, stated as gaps: recovery inhibition through `recoveryenabled off`, `vssadmin resize shadowstorage` and `wmic shadowcopy where ... delete`.
