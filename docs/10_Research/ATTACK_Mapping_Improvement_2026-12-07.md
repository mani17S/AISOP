# ATT&CK mapping improvement, 2026-12-07 (`endpoint-attack-v4`)

Panel claim C5 ("maps attacker behaviour to MITRE ATT&CK") was IMPLEMENTED+TESTED with low measured recall. This round adds ten deterministic rules to the endpoint table (`backend/app/modules/correlation/mitre_endpoint.py`, `endpoint-attack-v3` to `endpoint-attack-v4`). Each rule is written from the public ATT&CK definition of the technique and reads only a canonical observation's command line, process name or whitelisted typed fields. No dataset id, capture string or tool name is used. No model is involved, and nothing is deployed.

## Read this first: what the new numbers are worth
- **Neither measurement below is held out.** Both halves of the OTRF captures (dev and held-out) had been scored before this round, and the misses on both were read while choosing which techniques to cover. The 20 ground-truth scenarios were written by the project author, and their misses were read too. The rules are generic, but the choice of *which* techniques to add came from the misses. The gains are therefore optimistic and are **not** an unbiased recall estimate.
- The only unbiased ATT&CK number is still the frozen `endpoint-attack-v1` held-out result: **11 of 34 (32%, Wilson 95% about 19% to 49%)** (`Detection_Engineering_Evaluation.md`). A new unbiased number needs a new labelled third-party source.
- Two details were changed after looking at the captures, and they are disclosed here. (a) The hive-copy rule accepts `/` as well as `\` as a path separator. Windows accepts both, and one capture used `/`. (b) The scheduled-task-event rule ignores changes made by computer accounts (`...$`). Before that change it fired in 23 of 80 captures on Windows' own task maintenance (`UpdateOrchestrator`, `SoftwareProtectionPlatform`).

## Commands (offline, no database, model or network)
```
.venv\Scripts\python.exe backend\evaluation_tools\score_attack_mapping.py
.venv\Scripts\python.exe backend\evaluation_tools\score_attack_datasets.py --side dev --out <file>
.venv\Scripts\python.exe backend\evaluation_tools\score_attack_datasets.py --side heldout --out <file>
```
The two OTRF sides together are the 80 public captures (46 dev + 34 held-out scored; 16 unreadable or empty, excluded the same way as before).

## Results: baseline (`endpoint-attack-v3`) against new (`endpoint-attack-v4`)
| Measure | Baseline v3 | New v4 |
|---|---|---|
| 20 scenarios: mandatory techniques recovered | 3 of 20 (0.15) | **6 of 20 (0.30)** |
| 20 scenarios: emitted techniques not in the expected list | 2 of 6 (precision 0.67) | 2 of 9 (precision 0.78) |
| 20 scenarios: benign scenarios with any technique | 0 of 5 | **0 of 5** |
| OTRF dev: documented techniques recovered, parent / exact | 24 / 22 of 49 | 26 / 24 of 49 |
| OTRF held-out side (no longer held out): parent / exact | 11 / 9 of 34 | 18 / 16 of 34 |
| OTRF all 80: parent level | 35 of 83 (42%) | **44 of 83 (53%)** |
| OTRF all 80: emitted (capture, technique) pairs on a documented technique | 35 of 104 (0.34) | 44 of 116 (0.38) |
| OTRF all 80: emitted pairs outside the documented technique | 69 | 72 (+3) |

No technique recovered by v3 was lost. The +3 pairs outside the label are: T1053.005 in two DCOM captures, from user-account scheduled-task events (OneDrive updater tasks, which are benign and therefore false positives of this rule), and T1562.004 in the "Python HTTP Server" capture. That one is a real `netsh` firewall allow rule, correct by the rule's definition but not labelled by the capture's author.

## Rule changes
Every rule carries a rule id, a limitation statement and unit tests with benign look-alikes (`backend/tests/unit/test_endpoint_attack_rules.py`). The telemetry each rule needs is listed in the generated `Detection_Coverage_and_Telemetry.md`.

| Rule id | Technique | Evidence required | Fired in the 80 captures (on label / other) |
|---|---|---|---|
| `EP-T1105-CERTUTIL-DOWNLOAD-IN-COMMAND` | T1105 | any command line that itself invokes `certutil` with `-urlcache`/`-verifyctl` (e.g. through `cmd /c`) | 0 / 0 (scenarios: 2 recovered) |
| `EP-T1003.001-LSASS-DUMP-FILE` | T1003.001 | Sysmon 11 `TargetFilename` named `lsass*.dmp`, not written by WerFault | 2 / 0 |
| `EP-T1003.002-HIVE-FILE-COPY` | T1003.002 | command line naming `config\SAM|SECURITY|SYSTEM` inside a shadow copy, or `esentutl /y` on a hive file | 1 / 0 |
| `EP-T1003.006-DCSYNC-REPLICATION-RIGHT` | T1003.006 | Security 4662 `Properties` with a directory-replication right GUID, subject not a computer account | 1 / 0 |
| `EP-T1036.005-OS-PROCESS-NAME-OUTSIDE-WINDOWS` | T1036.005 | process creation of a core OS process name whose path (4688 `NewProcessName`, or absolute path leading the command line) is outside `X:\Windows\` | 0 / 0 (scenarios: 1 recovered) |
| `EP-T1135-NET-VIEW-OR-SHARE` | T1135 | `net view`, or `net share` without creating or deleting | 0 / 0 |
| `EP-T1053.005-TASK-REGISTERED-EVENT` | T1053.005 | Security 4698/4702 by a non-computer account | 2 / 2 |
| `EP-T1562.002-EVENTLOG-REGISTRY` | T1562.002 | Sysmon 12 MiniNt key created; Sysmon 13 EventLog `Start`=4 or a log's `File` value; or the same via `reg add` | 3 / 0 |
| `EP-T1562.004-FIREWALL-OPEN-OR-OFF` | T1562.004 | `netsh` firewall add rule/program/port or profile state off; `Set-NetFirewallProfile -Enabled False` | 1 / 1 |
| `EP-T1505.003-WEB-SERVER-SPAWNS-SHELL` | T1505.003 | Sysmon 1, interpreter child, `ParentImage` w3wp/httpd/nginx/php-cgi/UMWorkerProcess | 1 / 0 |

Rules written, measured and **dropped** because they added emissions outside the label and recovered nothing on the captures:
- `EP-T1033-WHOAMI` (any `whoami.exe`): 0 on label and 13 other, in 13 captures. It recovered T1033 in one scenario. The attack tools really do run `whoami`, but the authors did not label it, and the rule would make every admin session look like discovery.
- `EP-T1569.002-SERVICE-STARTS-INTERPRETER` (`services.exe` parent of a shell): 0 on label and 3 other (PsExec, a Fax service modification and Cobalt Strike, all real service execution). It was dropped under the same rule, not because it was wrong.

Related edits: `ENDPOINT_MAPPING_VERSION` is now `endpoint-attack-v4`. `backend/scripts/detection_coverage.py` lists the telemetry for the six typed-field rules, and `Detection_Coverage_and_Telemetry.md` was regenerated from it. The version string was updated in `test_triage_file.py`, README, `Limitations.md`, `AI_Architecture.md` and `Multi_Source_Investigation_Workflow.md`. The README's outdated "13 evidence-backed rules" now reads 63 rules (6 + 7 + 50).

## Limits and gaps found, not fixed here
- **Scenario records without `Channel`/`SourceName` lose their typed fields.** `normalize._event_data` only reads top-level fields when one of these keys is present. So the 20 scenarios' Sysmon 10 (ATO-005, LSASS read), ParentImage (CHN-005) and similar fields never reach the rules, and those misses are partly a data-shape artefact. Changing the normaliser or the scorer was out of scope. **Fixed later on 2026-12-07, see "Normaliser fix" below.**
- **Fields not on the whitelist block standard rules:** `LogonProcessName` (pass-the-hash, T1550.002), `TicketEncryptionType` (Kerberoasting, T1558.003), `ShareName`/`RelativeTargetName` (remote service control over SMB, T1021.002), and Sysmon `Image` (self-deletion, T1070.004). Adding them is a normaliser change. **Whitelisted later on 2026-12-07; no rule reads them yet**, so the rules for these techniques are still unwritten.
- **Still deliberately not mapped:** a generic `cmd /c` as T1059.003, network C2 to reserved documentation addresses (T1071), and DCOM lateral movement. These either have no specific evidence or have no telemetry.
- The precision figures count a technique outside the author's label as "other", not as a false positive. Only the two OneDrive scheduled-task emissions were checked and found benign. There is still no benign background corpus, so no false-positive *rate* exists.
- The scheduled-task rule misses an attacker acting as SYSTEM. The DCSync rule fires for legitimate directory-sync service accounts. Each limitation statement says this.

## Review fix (2026-12-07): event-log rule rewritten for linear time
In review, the first form of `EP-T1562.002-EVENTLOG-REGISTRY`'s reg.exe branch was one regular expression with several `.*`. On a crafted 10,000-character command line it took 10.8 s, and 0.67 s at 4,000 characters. Evidence text is attacker-controlled, so this could stall an investigation. Command lines are already cut to 500 characters at normalisation (`normalize.py`), which kept the real worst case near 1 ms. The branch is now ordered single-pattern searches (`_eventlog_reg_cmd`): same results on all positive and negative cases, under 1 ms at 4,000 characters. `test_every_rule_stays_fast_on_a_hostile_command_line` times every endpoint rule on hostile 4,000-character input; the old form fails it.

## Normaliser fix (2026-12-07, later): flat records and five more whitelisted fields
What changed in `backend/app/modules/correlation/normalize.py`:
- A flat record (typed fields at the top level, no `Channel`/`SourceName`) now keeps its typed fields **only if it names its provider explicitly**: top-level `provider` equal to `microsoft-windows-sysmon` or `microsoft-windows-security-auditing` (case and surrounding spaces ignored, nothing else accepted). The source is never inferred from an event id. This is the marker the scorers already add to the bare scenario records ("a real sensor labels its source"); no field value is changed.
- `Image`, `LogonProcessName`, `TicketEncryptionType`, `ShareName` and `RelativeTargetName` are on the `source_fields` whitelist, with the same 300-character bound as the other fields, verbatim inert strings. No rule reads them yet.
- Tests: `backend/tests/unit/test_typed_field_indicators.py`.

Re-measured (raw output `D:\AISOP-Backups\AISOP_Dev_Logs\fixAB_before\` and `fixAB_after\`):

| Measure | Before | After |
|---|---|---|
| 20 scenarios: mandatory techniques recovered | 6 of 20 (0.30) | **7 of 20 (0.35)** |
| 20 scenarios: emitted techniques not in the expected list | 2 of 9 (precision 0.78) | 2 of 11 (precision 0.82) |
| 20 scenarios: benign scenarios with any technique | 0 of 5 | 0 of 5 |
| OTRF dev, parent / exact | 26 / 24 of 49 | 26 / 24 of 49 (identical per capture) |
| OTRF held-out side, parent / exact | 18 / 16 of 34 | 18 / 16 of 34 (identical per capture) |

The two new scenario emissions, both from rules that already existed and now see the typed fields: SCN-ATO-005 T1003.001 (`EP-T1003.001-LSASS-MEMORY-READ`, Sysmon 10 against lsass.exe with access 0x1010; recovers the mandatory T1003 at parent level) and SCN-CHN-002 T1204.002 (`EP-T1204.002-OFFICE-SPAWNS-INTERPRETER`, WINWORD.EXE parent of cmd.exe; an optional, uncertain expected technique). The OTRF captures carry `Channel`, so they were never affected. CHN-005's misses (T1021.002, T1569.002) remain: the `services.exe`-parent rule was dropped (see above), and there is no SMB share telemetry in that scenario.

Verdicts on the 20 scenarios and the three evidence-domain scenarios: **no verdict, reason code, incident count or incident size changed.** The assessment digest of the marker-labelled scenarios changed because each Sysmon record's `UtcTime` is now read, so the context no longer carries the `NAIVE_TIMESTAMPS_ASSUMED_UTC` flag for them (Sysmon `UtcTime` is UTC by format definition, the existing Stage 7B rule). New entities appeared where the typed fields were previously lost: process GUIDs and a logon session (ATO-001), DNS query names (ATO-003, BEN-003, BEN-005, CHN-001) and the first public DNS answer (BEN-005). None of them merged or split an incident. Same caveat as above: not held out.
