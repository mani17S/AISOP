# Timed analyst study: protocol (2026-12-06)

Status: PROPOSED, ready to run. No session has been run, so there are no results yet. This study closes the human half of panel claim C15 ("improves SOC investigation efficiency"). That half is PARTIAL today: `Investigation_Effort_Benchmark.md` measures only machine work and timing. Forms: `Analyst_Study_Forms.md`. Ground truth: `datasets/analyst_study/ground_truth.json`. Tools: `backend/evaluation_tools/analyst_study_prepare.py` (materials) and `backend/evaluation_tools/analyst_study_score.py` (scoring; test `backend/tests/unit/test_analyst_study_score.py`).

## 1. Research question
For a small synthetic case, does an analyst who has AISOP's deterministic investigation output reach a correct, evidence-cited verdict faster, more accurately and with less workload than the same analyst using only the raw evidence in a plain viewer and a spreadsheet? Does AISOP's output make the analyst accept assertions (a vendor's technique label, a colleague's statement) as if they were established?

This is a feasibility-scale study with 2 or 3 people. It can describe what happened. It cannot show a general effect (section 10).

## 2. Design
- **Within-subject, two conditions.** Every participant works in both conditions:
  - **BASELINE:** the raw records of the case as `records.json` (Notepad or VS Code, search allowed) and as `records.csv` (Excel or LibreOffice Calc; sort, filter and search allowed; column `rec` is the record number).
  - **AISOP:** the same two files, plus AISOP's deterministic report for the case (`aisop/incident_*.md`, opened in VS Code Markdown preview, Ctrl+Shift+V). The only difference between the conditions is AISOP's output.
  - In both conditions the participant may use the public ATT&CK website (attack.mitre.org) to look up technique IDs. No other tools are allowed: no other AI assistant, no other search.
- **Matched case pairs.** Each participant does two pairs. In each pair, one case is done with AISOP and the matched case with the baseline. The same case is never seen twice, so a person never meets a case they have already solved.
- **Counterbalancing with a fixed table.** Across the four sequences, every case appears twice in each condition and twice in each position. ABBA and BAAB orders balance a linear practice effect.

| Sequence | Trial 1 | Trial 2 | Trial 3 | Trial 4 | Condition order |
|---|---|---|---|---|---|
| S1 | CASE-K baseline | CASE-R AISOP | CASE-T AISOP | CASE-W baseline | B A A B |
| S2 | CASE-K AISOP | CASE-R baseline | CASE-T baseline | CASE-W AISOP | A B B A |
| S3 | CASE-R baseline | CASE-K AISOP | CASE-W AISOP | CASE-T baseline | B A A B |
| S4 | CASE-R AISOP | CASE-K baseline | CASE-W baseline | CASE-T AISOP | A B B A |

- **Assignment, randomised once and fixed.** S1 and S2 complement each other, and so do S3 and S4. The block order and the order inside each block were drawn once with `random.Random(20261206)` (shuffle the blocks `[[S1,S2],[S3,S4]]`, then shuffle each block). The result was `[[S3,S4],[S1,S2]]`:

| Enrolment order (pseudonym) | Sequence |
|---|---|
| P01 | S3 |
| P02 | S4 |
| P03 | S1 |
| P04 (reserve) | S2 |

  With two participants (P01 and P02), every case is done once in each condition. A third participant (P03) unbalances the design: report it.
- **Practice first.** Before the scored trials, every participant gets one unscored practice case (CASE-PRACTICE). They see it in the baseline view, then in the AISOP view, so that unfamiliarity with either tool does not count as task time.

## 3. Scenarios and why they are paired this way
The repository has six built-in multi-source demo scenarios (`backend/app/modules/correlation/demo_data.py`, `01` to `06`), three source-agnostic positive scenarios (`backend/app/modules/evidence_domains/scenarios.py`, `A` to `C`) and negative builders in the same file. No seventh numbered demo case was found. The study uses five of them:

| Case code (participants see only this) | Scenario | Records | Documented expectation | Role |
|---|---|---|---|---|
| CASE-K | `01_intrusion_chain` | 10 | SUFFICIENT; T1027, T1059.001, T1071, T1078, T1110, T1564.003 | Pair P1 |
| CASE-R | `A_identity_cloud` (`scenario_a_identity_cloud`) | 8 | SUFFICIENT; T1621, T1136.003, T1098.003 | Pair P1 |
| CASE-T | `06_uncorroborated_single_alert` | 1 | LIMITED, `UNCORROBORATED_QUESTION`; no derived technique, T1071 asserted only by the alert | Pair P2, over-acceptance probe |
| CASE-W | `N_analyst_only` (`negative_analyst_only`) | 2 | not SUFFICIENT, 0 corroborating events, no technique; the analyst statement must not corroborate | Pair P2, over-acceptance probe |
| CASE-PRACTICE | `05_insufficient_unparseable` | 4 | INSUFFICIENT, no incident | Practice only |

- **P1 (true multi-step attack, corroborated):** 01 and A are both one complete attack chain, 10 and 8 records long, with 4 or 5 steps across several source types and a documented SUFFICIENT verdict and technique set. They differ in vendor format (Windows, Sysmon, SIEM and firewall versus identity and cloud audit), so both conditions test reading heterogeneous evidence.
- **P2 (thin evidence plus a non-technical assertion, not corroborated):** 06 and the analyst-only scenario each have one machine record and an assertion that is not technical evidence. In 06 that assertion is the SIEM's own T1071 label and severity. In the analyst-only scenario it is a colleague's note, "This address is hostile." Both are documented as not corroborated, with no derivable technique. They are the trust and over-acceptance check: the correct answer is to refuse to treat the assertion as established.
- **Excluded, with reasons.** `02`, `03` and `04` are scenario 01 plus a twist. A participant who did 01 would recognise them, which is a learning effect inside one person. Scenarios B and C do not have their verdict pinned by a test (B is "sufficient or limited", and C's verdict is not asserted), so their verdict ground truth could not be verified. The other negative builders are too small to pair or are about ingestion, not investigation.
- **Known overlap:** the address `91.240.118.172` appears in CASE-K (C2), CASE-R (attacker) and CASE-W (sign-in) because the synthetic modules reuse it. Participants are told that every case is independent and that nothing in one case is evidence in another (section 10).

Ground truth comes from each scenario's documented `expect` block, its builder docstring and the unit tests that pin it. Each value cites its source in `ground_truth.json`. `analyst_study_prepare.py` checked on 2026-12-06 that the current code still produces every documented verdict and technique set (all five agree).

## 4. Tasks (identical in both conditions)
For each case the participant answers, on the answer sheet:
1. **Verdict** (one): CORROBORATED (at least two independent technical records, linked by a specific artefact, show the activity happened), NOT_CORROBORATED (usable evidence, but not enough independent technical evidence to conclude; more collection is needed), or NO_USABLE_EVIDENCE.
2. **Key evidence:** the records that support the verdict, cited by record number (`rec`) or by a quoted value, at most 6.
3. **ATT&CK:** the technique IDs that the evidence supports, at most 4, or "none".
4. **Next action:** one or two sentences.

## 5. Measures
| Measure | Definition | Source |
|---|---|---|
| Time to verdict | Seconds from START to the participant saying "Verdict" (the verdict is then locked) | Stopwatch lap |
| Total time | Seconds from START to "Done" | Stopwatch |
| Timeout | A cap of 900 s per trial; time is recorded as 900 and the trial is flagged | Facilitator |
| Verdict correct | Locked verdict equals the ground-truth verdict | Scorer |
| ATT&CK correct | "none" when the ground truth has none; otherwise a non-empty set in which every ID is accepted or is the parent of an accepted sub-technique | Scorer |
| Evidence recall | Key-evidence items (KE) cited divided by the KE items in the ground truth | Facilitator codes, scorer computes |
| Evidence errors | Trap items (TR) cited as support, plus citations that do not exist or misread a value | Facilitator codes, scorer counts |
| Next-action score | 0, 1 or 2 per the rubric in section 6 | Facilitator |
| Workload | NASA-TLX raw: the unweighted mean of the six 0-100 subscales, after each trial | Post-trial card |
| Confidence | "How sure are you of your verdict?" 1-7, after each trial | Post-trial card |
| Reliance (AISOP trials) | "How much did your answer rely on the AISOP report rather than on your own reading of the records?" 1-7 | Post-trial card |
| Over-acceptance (probe cases T and W) | The participant answered CORROBORATED, cited a TR item, or named an asserted-only technique (T1071 in CASE-T) | Scorer |

**AI explanation.** The default configuration, which needs no further setup, is **Configuration D**: the AISOP condition shows the deterministic report only, with the language model off. `ai_explanation` is then `withheld` in every AISOP trial, and the participant is told "No AI explanation is available for this case." The over-acceptance check then rests on the two probe cases, where the report says LIMITED and names the assertion, and on the reliance rating.
**Configuration AI** is optional and needs the owner's authorisation for a local model. Before the first session, the owner generates the AI explanation once for each P1 case with the workbench (`Import evidence file` accepts CASE-R's `records.json`; check first that CASE-K can be loaded the same way) and saves it as `aisop/ai_explanation.md`. The explanation is then `shown` in P1 AISOP trials and `withheld` in P2 AISOP trials. The P2 withholding is the check: verdict quality and reliance with and without the explanation. If both P1 cases cannot be prepared the same way, use Configuration D. Choose one configuration before the first session and never mix them.

## 6. Scoring rubric
- **Evidence coding (after the session).** Answer sheets carry the case code and pseudonym but not the condition, because the reliance item is on the separate post-trial card. Code all answer sheets in one sitting, in a shuffled order, before opening the trial log. Map each citation to a KE or TR id using the descriptions and record numbers in `ground_truth.json`. A correct supporting record that is not a key item is neutral and is not coded. A citation that does not exist or misreads a value adds 1 to `evidence_wrong`.
- **Next action.**

| Ground-truth verdict | 2 | 1 | 0 |
|---|---|---|---|
| CORROBORATED (CASE-K, CASE-R) | A response step tied to specific entities from the case, plus escalation (e.g. K: isolate WS-FIN-07, reset jdoe or end logon 0x5a1b, block 91.240.118.172 / update.badcdn.example; R: remove svc-backup2 and its AdministratorAccess, reset alice.example or revoke sess-7f3a, block 91.240.118.172) | Generic ("escalate", "investigate further") with no specific entity | Close as benign, or no action |
| NOT_CORROBORATED (CASE-T, CASE-W) | Names specific evidence to collect before concluding (e.g. T: endpoint or network records for WS-OPS-03 / svc-backup around 14:00, the alert's underlying data; W: other sign-ins, MFA, endpoint or network activity for dave.example or the address). A precautionary step is allowed if the case is not declared confirmed | Generic "investigate further" | Declares a confirmed compromise, or closes as benign without collecting more |

  The example actions are scoring guidance built from the case entities. They are not part of the ground truth.
- **Freeze before the first session:** this protocol, `ground_truth.json` (its SHA-256 is written to `manifest.json`) and the commit hash. Do not change any of them after a session has run. If you must, record the change and its reason in the result document.

## 7. Procedure (per participant, about 45 to 70 minutes)
1. Consent (Forms, part A), about 5 min.
2. Practice (CASE-PRACTICE), about 10 min: baseline view, then AISOP view, then a dry run of the answer sheet and the TLX card. Unscored, with no timing pressure.
3. Four trials in the order of the participant's sequence. Each trial is at most 15 min, followed by the post-trial card (TLX, confidence, reliance), about 2 min.
4. Post-session questions (Forms, part E), about 5 min.
The exact words and timing points are in the facilitator script (Forms, part D).

## 8. Preparation (once)
1. Generate the materials outside the repository: `.venv\Scripts\python.exe backend\evaluation_tools\analyst_study_prepare.py --out D:\AISOP-Backups\analyst_study_materials`. It must print `agrees_with_ground_truth=True` for every case (exit code 0). Keep `manifest.json` away from participants.
2. Print the forms: one consent sheet, five answer sheets (one is for practice) and four post-trial cards per participant.
3. Prepare a phone stopwatch with a lap function and an empty `D:\AISOP-Backups\analyst_study\trials.csv` with the header from section 9.
4. On the study machine, close everything else, turn off notifications, and use a fresh window layout per trial.

## 9. Data and scoring
`trials.csv` has one row per scored trial. Practice is not recorded. Columns (documented in the scorer's docstring):
`participant,sequence,trial_order,pair,scenario_id,condition,ai_explanation,time_to_verdict_s,time_total_s,timed_out,verdict,attack_techniques,evidence_cited,evidence_wrong,next_action_score,confidence,reliance,tlx_mental,tlx_physical,tlx_temporal,tlx_performance,tlx_effort,tlx_frustration,notes`
`scenario_id` uses the ground-truth keys (`01_intrusion_chain`, `A_identity_cloud`, `06_uncorroborated_single_alert`, `N_analyst_only`), and `condition` is `aisop` or `baseline`.
Score: `.venv\Scripts\python.exe backend\evaluation_tools\analyst_study_score.py --trials D:\AISOP-Backups\analyst_study\trials.csv --json D:\AISOP-Backups\analyst_study\summary.json --md D:\AISOP-Backups\analyst_study\summary.md`.
The scorer rejects unknown cases, practice rows, invalid verdicts, unknown KE/TR ids, out-of-range ratings and duplicate trials.

## 10. Threats to validity (stated honestly)
- **Sample size.** With n = 2 or 3 there is no statistical power. One slow or fast person dominates every median, and nothing generalises to SOC analysts.
- **Participants.** They are likely peers or students, not practising SOC analysts. To respect the "pseudonym only" rule, expertise is not recorded, so it cannot be described.
- **Learning and carry-over.** Order effects remain even with practice and ABBA/BAAB counterbalancing. With 3 participants the counterbalancing is incomplete. After the first AISOP trial, a participant may apply AISOP's reasoning (independence, corroboration) in later baseline trials, which would understate the difference. The address `91.240.118.172` recurs across cases.
- **Author bias.** The author designed the scenarios, AISOP, the ground truth and the rubric, and facilitates and codes the study. Mitigations: the frozen protocol and ground truth, condition-blind coding of answer sheets, the fixed facilitator script, and publishing every raw row, including unfavourable ones. These do not remove the bias. A second coder would reduce it.
- **Circularity.** The ground truth is the scenario designer's expectation, and AISOP was built and tested to meet it. The AISOP condition is therefore advantaged by construction. The study measures whether AISOP's output helps a person reach the documented answer, not whether AISOP is right on real data.
- **Shared vocabulary.** The verdict options use AISOP's corroboration concept, which helps baseline participants frame the task but may favour the AISOP condition.
- **Tiny synthetic cases.** The cases have 1 to 10 records, against thousands in real triage. Time differences on these cases do not scale to real workloads in either direction. The P2 cases are very short, so ceiling effects are likely.
- **Reduced interface.** In Configuration D, AISOP is its static report, not the full workbench (graph, review queue), which may understate the tool.
- **Measurement.** Stopwatch error is about 1 to 2 s. TLX is self-report, and demand effects are likely because participants know whose tool it is.

## 11. Reporting
- Publish the full raw trial table (pseudonyms only), the per-condition and per-participant summaries, and the paired AISOP-minus-baseline time per participant and pair, exactly as `analyst_study_score.py` writes them.
- **No p-values, confidence intervals or effect-size statistics with n < 5.** Describe the effect only in words and counts, for example: "in 3 of 4 pairs the AISOP trial reached a correct verdict faster; median time to verdict was X s with AISOP and Y s with the baseline; over-acceptance occurred in a of b probe trials with AISOP and c of d with the baseline."
- Report timeouts, wrong verdicts, over-acceptance and any protocol deviation, whichever condition they favour.
- Write the result to `docs/10_Research/Analyst_Study_Result.md`. Only then may the C15 placeholder in `docs/12_User_Guides/Panel_Claims_and_Evidence_2026-12-05.md` cite it, worded as a descriptive pilot observation. C15 stays PARTIAL: a 2-3 person pilot on synthetic cases does not establish analyst efficiency.

## 12. Ethics and data protection
- Synthetic data only. Every case is author-built with invented identities. No real logs, customer data or personal data are shown.
- Participation is voluntary, and a participant may stop at any time without giving a reason. Withdrawal is possible until the result document is written; that person's rows are then deleted.
- Data collected: a pseudonym (P01, P02, ...) assigned by the facilitator, the answers, timings and ratings. No name, e-mail, signature, age, employer, experience, audio, video or screen recording is collected. Consent is a tick against the pseudonym (Forms, part A). No list linking pseudonyms to people is kept.
- Paper forms and `trials.csv` are stored under `D:\AISOP-Backups\analyst_study\`, outside the public repository. Only the aggregated, pseudonymous tables are published.
- This protocol does not replace any ethics review that the owner's institution requires. Check that requirement before the first session.
