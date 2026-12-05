# Detection rules replayed on public captures (DE-8, first measurement, 2026-12-04)

Question: when AISOP turns a case into Sigma rule candidates, what happens if those rules are replayed over third-party attack captures, and are the matches consistent with the techniques the capture authors documented?

This is a measurement of the **rule generator**, not of the ATT&CK mapping table (that is `Detection_Engineering_Evaluation.md`). It makes no claim about detecting real attacks.

## Method
`backend/evaluation_tools/score_detection_rules.py` (offline; the captures are already on D: from the earlier runs, nothing was downloaded).
1. Each public capture (OTRF Security-Datasets, MIT, 96 in the split) is treated as a case. The generator produces candidates or abstentions.
2. Each **distinct validated rule** is replayed over **every** capture's Sysmon events of the type it applies to (process creation, registry set, DNS query) with the same matcher used for the rule's own tests.
3. For each rule, matches are counted per capture and compared with the technique the dataset authors documented for that capture (parent level). A match in a capture documenting another technique is reported as **not documented**, not as a false positive: a capture also contains activity its authors did not label.

Result file: `D:\AISOP-Backups\AISOP_Dev_Logs\detection_rules_eval_20261204.json` (outside the repository).
Reproduce: `.venv\Scripts\python.exe backend\evaluation_tools\score_detection_rules.py --out <file>` (about 7 minutes).

## Result
| | |
|---|---|
| Captures in the split | 96 (16 unreadable or empty on this host, as in the earlier runs; 80 used) |
| Captures that produced at least one validated rule | **6 of 80 (7.5%)** |
| Draft candidates (a rule that failed its own tests) | 0 |
| Distinct validated rules | 4: LSASS dump command, scheduled task, encoded PowerShell, mshta |
| Abstentions (events, not captures) | 80: `CONTRADICTORY_EVIDENCE` 41, `LOGSOURCE_NOT_CATALOGUED` 26, `NO_TEMPLATE` 13 |
| Process-creation events replayed | 926 across the 80 captures (Sysmon 1 only); 2,155 once Windows Security 4688 is included (second run, `detection_rules_eval_20261204_b.json`) |
| Every rule matched its own source capture | yes (4 of 4) |

Coverage of what the authors documented: of 83 technique labels (28 distinct techniques) in the 80 captures, **38 labels (46%)** sit on one of the 6 techniques that have a template (parent level: T1003, T1047, T1053, T1059, T1218, T1547); 22 of the 28 distinct documented techniques have no template at all.

Replay, per rule:
| Rule | Band | Captures matched | Documented that technique | Not documented |
|---|---|---|---|---|
| LSASS dump command (T1003.001) | lower risk, unmeasured | 1 | 1 | 0 |
| Scheduled task from a script or user folder (T1053.005) | lower risk, unmeasured | 1 | 1 | 0 |
| Mshta inline script or remote address (T1218.005) | HIGH_RISK | 3 | 3 | 0 |
| PowerShell with an encoded command (T1059.001) | HIGH_RISK | 8 | 1 | 7 |
| **All** | | **13** | **6 (46%)** | **7** |

## Reading it
- **Conservative by design, and the number shows it.** 6 of 80 captures get a rule. Two reasons are visible: 22 of 28 documented techniques have no template, and 41 abstentions are `CONTRADICTORY_EVIDENCE` (the large multi-sensor captures disagree with themselves; why they disagree was not investigated here, so treat the explanation as unverified). A rule that is not produced cannot be wrong, but it also does not help. This is the recall side of the trade-off, and it is low.
- **The 7 "not documented" matches are all from the encoded-PowerShell rule, and the five that were inspected are real encoded PowerShell launchers** (the `-noP -sta -w 1 -enc ...` Empire stager form) in captures whose authors labelled a different technique (lateral movement, WMI, UAC bypass). So the rule is behaving as written; the labels name the goal of each capture, not every command in it. This is why the figure is "label-consistent", not precision.
- **The false-positive band pointed at the right rule.** The two rules that carry the HIGH_RISK band (short match values such as `-e` and `.hta`) are the ones that matched widely. The encoded-PowerShell rule alone produced 8 of the 13 matches. This is the one place the "unmeasured" band was checked against data, and it agreed in direction; it is two rules, not a calibration.
- **Zero draft candidates** means every rule the generator showed had already passed its own observed-case and look-alike tests on these 6 captures. It does not mean the rules are correct.

## What this does not show
No false-positive rate on benign enterprise traffic (there is no such corpus here), no detection of real attacks, nothing about registry or DNS rules (none were generated from these captures), nothing about AWS CloudTrail rules (no CloudTrail data in the captures), and nothing about how the rules help an analyst. Only 926 process-creation events were replayed, because many of these captures record process creation through Windows Security event 4688, which the current rules do not read. The captures were used to develop and to score the ATT&CK mapping table, so they are not a fresh held-out set for that table; the rule templates themselves were written without inspecting these captures.

## Second run: adding Windows Security 4688 (2026-12-05)
Process creation is also logged as Windows Security event 4688 in several captures. Including it widened the replay from 926 to 2,155 process-creation events. The generated rules did not change (the generator reads the same events as before), so coverage is identical: 6 of 80 captures, 4 distinct rules, 0 drafts. The replay now produces 14 capture matches instead of 13: 6 label-consistent, 8 not documented (one more encoded-PowerShell hit). The conclusion above stands; the wider replay adds one match, not a new pattern.

## Next measurement
A benign background corpus (any public, labelled-benign Sysmon or Windows log set) would turn "not documented" into a false-positive rate. Reading Security 4688 would roughly double what can be replayed.
