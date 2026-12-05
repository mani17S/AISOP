# Investigation-effort benchmark on public captures (2026-12-05)

Question: the abstract says AISOP improves SOC investigation efficiency. Without analysts, what can be measured honestly? This benchmark measures **what the deterministic pipeline does for an analyst and how long it takes**. It is **system timing and work counts, not an analyst study**: it does not show that a person investigates faster or more accurately.

## Method
`backend/evaluation_tools/benchmark_investigation_effort.py`, run on this laptop (CPU, no language model, no network, no database) over the 80 readable OTRF Security-Datasets captures already used in `Real_Format_Ingestion_Result.md` (third-party lab attack simulations, MIT). For each capture it runs the product's own `analyze()` and the Sigma candidate generator and counts the output. Result file: `D:\AISOP-Backups\AISOP_Dev_Logs\investigation_effort_benchmark_20261205.json`.
Reproduce: `.venv\Scripts\python.exe backend\evaluation_tools\benchmark_investigation_effort.py --out <file>` from the repository root (about 8 minutes).

## Result
| | |
|---|---|
| Captures processed | 80 of 80 (0 failures) |
| Records read / accepted | 538,326 / 534,539 (99.3%) |
| Condensed into incidents | 3,313 (161 accepted records per incident on average) |
| Distinct entities extracted (hosts, users, processes, addresses, domains, hashes and similar) | 7,869 |
| Timeline entries built | 38,071 |
| Incidents with a written report | 3,313 of 3,313 |
| ATT&CK techniques mapped from evidence-backed rules | 25 distinct, in 40 of 80 captures |
| Verdicts | 3,312 LIMITED, 1 SUFFICIENT |
| Captures with a validated Sigma rule candidate | 6 (abstentions: contradictory evidence 37, log source not catalogued 26, no template 14) |
| Time per capture | median 1.28 s, 95th percentile 35 s, maximum 83 s |
| Time per 1,000 records | median 0.69 s |
| All 80 captures | 484 s |

## Reading it
- **Volume reduction:** half a million raw records became about 3,300 incidents, each with a timeline, its entities, an evidence-sufficiency verdict and a report. That is the work an analyst would otherwise start from raw logs.
- **Speed:** a typical capture (median about 1,900 records) is analysed in about a second; the largest took 83 seconds on a laptop CPU.
- **Caution is visible:** almost every verdict is LIMITED. These are single-lab captures where most activity is seen from one host, so the gate refuses to call it corroborated. The single SUFFICIENT incident (capture SDWIN-191225045202) is image-load activity of `svchost.exe` seen by Sysmon on two different hosts, which counts as two vantage points (ADR-017). It is ordinary Windows behaviour: SUFFICIENT means there is enough independent evidence that the activity happened, not that it is malicious.
- **Detection engineering abstains more than it generates:** rules are only produced when a template exists and its own tests pass; 77 abstentions are reported with reasons instead of weak rules.

## What this does not show
- No analyst was timed; "efficiency" here means work automated and machine time, not human time saved.
- The captures were used during development, so this is not a held-out evaluation.
- Incident counts depend on the correlation rules; fewer, larger incidents are not automatically better.
- ATT&CK coverage is partial: 40 of 80 captures get a mapped technique.
- Timing is one laptop, one run, CPU only.
