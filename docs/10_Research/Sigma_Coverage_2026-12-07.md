# Sigma candidate coverage after the endpoint-attack-v4 templates (2026-12-07)

Panel claim C11 ("Suggests Sigma rules for analyst review"). The ATT&CK endpoint table became `endpoint-attack-v4` today: ten new mapping rules (`ATTACK_Mapping_Improvement_2026-12-07.md`). Until now the Sigma generator had no template for any of them, so each v4 finding ended in `NO_TEMPLATE`. This note records the templates added for those findings and re-measures coverage with the same offline tool and captures as `Detection_Rules_Evaluation.md`.

**Status:** candidates only. Every rule is `status: experimental`, `level: informational` and `author: AISOP candidate (not reviewed)`. None is stored, approved or deployed by the generator; approval stays with the analyst review flow (`detection_review.py`). No rule has been run in a real SIEM.

## Baseline (rerun today, before any change)
Command: `.venv\Scripts\python.exe backend\evaluation_tools\score_detection_rules.py --out D:\AISOP-Backups\AISOP_Dev_Logs\detection_rules_eval_20261207_baseline.json`. The run used generator `de-templates-v2`, the current mapping table (v4) and the current working tree. Other agents have uncommitted edits in the normaliser and workflow; the baseline and the new run share the same state.

| | Baseline (`de-templates-v2`) |
|---|---|
| Captures used (of 96; 16 unreadable or empty) | 80 |
| Captures with at least one validated rule | **6 (7.5%)** |
| Distinct validated rules | 4 |
| Draft candidates | 0 |
| Abstentions | `CONTRADICTORY_EVIDENCE` 42, `LOGSOURCE_NOT_CATALOGUED` 26, `NO_TEMPLATE` 19 |
| Replay: capture matches / label-consistent / not documented | 14 / 6 / 8 |

`NO_TEMPLATE` was 13 on 2026-12-04 and 19 today. The six extra are v4 findings that had no template.

## Templates added (`backend/app/modules/detection_engineering/sigma/generator.py`, generator `de-templates-v3`)
Each template is written in the existing style:
- Every rule value is a fixed constant. Evidence values never enter the rule. They appear only in the observed-case test event and in the "values unique to this machine" check.
- A rule is offered only if it matches the case's own record. Otherwise the finding abstains (`OBSERVED_FORM_NOT_COVERED`) instead of showing a draft that fails its own test.
- Each rule has one positive test from the evidence, one fixed positive variant and three benign look-alikes.
- Each rule carries a falsepositives list, ATT&CK tags from the mapping (tactics plus technique), and a description that states what the rule does not cover.

| v4 mapping rule | Logsource | Detection (constants only) | FP band |
|---|---|---|---|
| EP-T1105-CERTUTIL-DOWNLOAD-IN-COMMAND | process_creation | command line contains `certutil` + `-urlcache`/`-verifyctl` + `http(s)://`. Abstains with the new code `COVERED_BY_ANOTHER_RULE` when the record is certutil.exe itself, which already gets the narrower process rule. `NO_WEB_ADDRESS` when there is no web address. | lower, unmeasured |
| EP-T1003.001-LSASS-DUMP-FILE | file_event | TargetFilename contains `\lsass` and ends `.dmp`, not written by `\WerFault.exe` | HIGH_RISK (`.dmp` is a short value) |
| EP-T1003.002-HIVE-FILE-COPY | process_creation | `\config\sam\|security\|system` + (`HarddiskVolumeShadowCopy` or esentutl `/y`), excluding `\config\systemprofile` | HIGH_RISK (`/y`) |
| EP-T1003.006-DCSYNC-REPLICATION-RIGHT | windows / security | EventID 4662 + one of the three replication-right GUIDs, SubjectUserName not ending `$` | HIGH_RISK (`$`) |
| EP-T1036.005-OS-PROCESS-NAME-OUTSIDE-WINDOWS | process_creation | Image ends with one of nine core process names and does not contain `:\Windows\` | lower, unmeasured |
| EP-T1135-NET-VIEW-OR-SHARE | process_creation | net/net1 + ` view`, or ` share` without `=` or ` /delete` | HIGH_RISK (`=`) |
| EP-T1053.005-TASK-REGISTERED-EVENT | windows / security | EventID 4698 or 4702, SubjectUserName not ending `$` | HIGH_RISK (`$`) |
| EP-T1562.002-EVENTLOG-REGISTRY | registry_set, registry_add or process_creation (follows the evidence form) | EventLog `Start` = `0x00000004` or a log's `File` value. Or the `\Control\MiniNt` key created (`CreateKey`). Or `reg add` doing either. | lower (registry); HIGH_RISK (`reg add`, short ` add `) |
| EP-T1562.004-FIREWALL-OPEN-OR-OFF | process_creation | netsh `firewall add rule/allowedprogram/portopening`, `set opmode disable`, `advfirewall set … state off`; or PowerShell `Set-NetFirewallProfile -Enabled False/$false/0` | lower, unmeasured |
| EP-T1505.003-WEB-SERVER-SPAWNS-SHELL | process_creation | ParentImage ends with w3wp, httpd, nginx, php-cgi or UMWorkerProcess; Image is one of the eight interpreters | lower, unmeasured |

The validator (`validation/validator.py`) catalogue is now keyed by (category, product, service). It gained `file_event`, `registry_add` and `windows/security` (EventID, SubjectUserName, Properties, TaskName). Fields outside the catalogue still block validation. pySigma is not installed and was not installed (owner decision 2026-12-02: in-house validator).

**About the HIGH_RISK band:** the band is the existing heuristic, unchanged. It flags any value shorter than four characters, including values used only in an exclusion (`$`). For DCSync and the 4698/4702 rule the band is therefore conservative rather than measured. For net view and the task event it is also right in substance: both behaviours are routine administration.

## Tests
New file `backend/tests/unit/test_sigma_v4_templates.py` (41 tests):
- Each template, end to end from raw records: VALIDATED, experimental, informational, correct logsource and tag, YAML round trip, three negatives, no victim value in the detection.
- Abstention tests: `COVERED_BY_ANOTHER_RULE`, `NO_WEB_ADDRESS`, and `OBSERVED_FORM_NOT_COVERED` for an lsass dump without a folder, a web-server parent without a path, and a quoted `reg add /v "File"`.
- Hostile evidence: quotes, CR/LF, a YAML `condition:` injection, anchors, flow syntax and a 10,000-character string. The rule's YAML and id come out byte-identical to the benign case, and every rule value stays at or under 512 characters.
- Missing fields: no template emits when the evidence lacks its required field, or when there is no evidence at all.
- The template's core-process and interpreter lists stay in step with the mapping table.
- The validator accepts the new logsources and rejects a security rule without `service` and an uncatalogued field.

Full unit suite: `1 failed, 4907 passed, 2 skipped, 1 xfailed`. The one failure is `test_typed_field_indicators.py::test_windows_logon_ip_address_indicator`, an untracked test of normaliser indicator parsing (IPv4-mapped IPv6) that another agent is working on. It does not touch the detection modules.

## New coverage (same captures, same tool)
Command: `... score_detection_rules.py --out D:\AISOP-Backups\AISOP_Dev_Logs\detection_rules_eval_20261207_v3.json`. The replay now also reads Sysmon 11 (file created), Sysmon 12 (key created) and Windows Security 4662/4698/4702, so the new rules can be replayed. Existing rules are replayed on the same events as before.

| | Baseline v2 | **v3** |
|---|---|---|
| Captures with at least one validated rule | 6 of 80 (7.5%) | **9 of 80 (11.3%)** |
| Distinct validated rules | 4 | **6** (adds 4698/4702 task by a user account, and firewall) |
| Draft candidates | 0 | 0 |
| `NO_TEMPLATE` abstentions | 19 | 14 |
| `OBSERVED_FORM_NOT_COVERED` | 0 | 1 |
| `CONTRADICTORY_EVIDENCE` / `LOGSOURCE_NOT_CATALOGUED` | 42 / 26 | 42 / 26 |
| Replay: capture matches / label-consistent / not documented | 14 / 6 / 8 | 20 / 9 / 11 |
| Every rule matched its own source capture | yes | yes |

New rules in the replay:
- **Task created or changed by a user account (T1053.005):** matched in 4 captures (78 Security events scanned). 2 document T1053.005. The 2 others document T1021.003 (DCOM lateral movement). Those matches are not counted as false positives, but whether those tasks belong to the attack was not checked.
- **Firewall rule added or turned off (T1562.004):** matched in 2 captures. 1 documents T1562.004. The other is its own source capture, whose authors labelled it T1059.

`NO_TEMPLATE` still remains (14) for v4 findings that ended in contradictory evidence first, and for older findings with no template. The one `OBSERVED_FORM_NOT_COVERED` is an `esentutl /y /vss C:\windows/system32/config/SAM` command (SDWIN-201019002900). It uses forward slashes, which the hive template leaves out by design and states in its description. The template was **not** widened after seeing this capture, because that would be tuning on the evaluation set.

## Limits
- **Candidates only, never deployed.** Human approval is required for anything outward-facing. Nothing here was run in a SIEM or converted to a SIEM query language.
- **Not a detection or false-positive rate.** "Label-consistent" means the capture's authors documented the same parent technique. "Not documented" is not a false positive. There is still no benign corpus.
- **Not held out.** These captures were used to develop and score the ATT&CK table, and both halves had been scored before v4 was written. The templates were written from the technique definitions and the mapping rules, without inspecting the captures.
- **Coverage stays low, by design and by the data.** 42 findings still abstain on contradictory evidence, and 26 on log sources outside the catalogue (Security 1102 and others). Eight of the ten new templates produced no validated candidate on these captures: certutil in a command, lsass dump file, hive copy, DCSync, masquerading, net view/share, event-log registry and web shell. Their findings either did not occur or ended in an earlier abstention, so these eight are tested only on the unit-test samples.
- Each template states what it misses: renamed binaries, extra spaces, forward slashes, PowerShell equivalents, and actions taken as a computer account.
