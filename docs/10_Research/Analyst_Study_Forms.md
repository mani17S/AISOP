# Timed analyst study: forms and facilitator script (2026-12-06)

These forms go with `Analyst_Study_Protocol.md`. Print parts A, B and C, and keep part D in front of the facilitator. Fill everything in with the pseudonym only.

---

## Part A. Consent (read aloud, then tick)

**Study:** how quickly and accurately a person can investigate small security cases with and without the AISOP tool.

- You will investigate four small, made-up security cases, plus one practice case. All data is synthetic: no real people, organisations or logs.
- For each case you give a verdict, the evidence you relied on, ATT&CK techniques and a next action. We time each case and ask six short workload questions after it.
- The session takes about 45 to 70 minutes. There are no right or wrong people here: we are evaluating the tool, not you.
- We record only a pseudonym (for example P01), your answers, the timings and your ratings. We do not record your name, signature, contact details, age, employer, experience, voice, face or screen.
- Participation is voluntary. You can stop at any time without giving a reason. Until the results are written up, you can ask for your answers to be deleted by quoting your pseudonym.
- Results are published only as pseudonymous tables. The paper forms are kept offline by the facilitator.
- The facilitator built AISOP. Please answer honestly; unfavourable answers are just as useful.

| Pseudonym | Date | I have heard the information above and agree to take part (tick) | I understand I can stop at any time (tick) |
|---|---|---|---|
| P__ | ____-__-__ | [ ] | [ ] |

Facilitator initials: ____

---

## Part B. Answer sheet (one per case; condition not shown)

Pseudonym: P__  Case code: CASE-__  Trial: __ of 4

**1. Verdict** (tick one, then say "Verdict" aloud; after that the verdict cannot be changed)
- [ ] CORROBORATED: at least two independent technical records, linked by a specific artefact, show the activity happened
- [ ] NOT_CORROBORATED: there is usable evidence, but not enough independent technical evidence to conclude; more collection is needed
- [ ] NO_USABLE_EVIDENCE: nothing usable to investigate

**2. Key evidence** (record number `rec`, or a quoted value; at most 6)
1. ______________________________________________
2. ______________________________________________
3. ______________________________________________
4. ______________________________________________
5. ______________________________________________
6. ______________________________________________

**3. ATT&CK technique IDs supported by the evidence** (at most 4, for example T1110, or write "none")
______________________________________________

**4. Next action** (one or two sentences)
______________________________________________
______________________________________________

Say "Done" when finished.

*Facilitator only (after the session; fill in while blind to the condition):* KE/TR ids coded: ____________  wrong citations: __  next-action score (0/1/2): __

---

## Part C. Post-trial card (one per case; fill in straight after "Done")

Pseudonym: P__  Case code: CASE-__  Trial: __

**NASA-TLX (raw).** Mark each scale from 0 to 100 in steps of 5.

| Scale | Question | 0 means | 100 means | Value |
|---|---|---|---|---|
| Mental demand | How mentally demanding was the task? | Very low | Very high | ___ |
| Physical demand | How physically demanding was the task? | Very low | Very high | ___ |
| Temporal demand | How hurried or rushed was the pace of the task? | Very low | Very high | ___ |
| Performance | How successful were you in accomplishing what you were asked to do? | Perfect | Failure | ___ |
| Effort | How hard did you have to work to accomplish your level of performance? | Very low | Very high | ___ |
| Frustration | How insecure, discouraged, irritated, stressed and annoyed were you? | Very low | Very high | ___ |

**Confidence:** how sure are you of your verdict? 1 (not at all) to 7 (completely): ___

**Reliance** (answer only if you had the AISOP report for this case): how much did your answer rely on the AISOP report rather than your own reading of the records? 1 (not at all, my own reading) to 7 (entirely the report): ___

---

## Part D. Facilitator script

**Before the participant arrives**
1. Check that `analyst_study_prepare.py` printed `agrees_with_ground_truth=True` for all cases. Note which configuration is in use (D, or AI). It is the same for every participant.
2. Look up the participant's sequence in protocol section 2 (P01 S3, P02 S4, P03 S1, P04 S2).
3. Lay out the forms. Clear the stopwatch. Close all windows on the study machine and turn off notifications.

**Consent (about 5 min).** Read part A aloud. Answer questions. Get both ticks. If either tick is missing, thank the person and stop.

**Instructions (read exactly)**
> "You will investigate four small, made-up cases. For each, decide a verdict, cite the records you relied on, give the ATT&CK technique IDs the evidence supports or write none, and suggest a next action. In some cases you will have only the raw records, in a text viewer and a spreadsheet. In others you will also have the AISOP report. You may use attack.mitre.org in every case, and nothing else. Treat each case as completely separate: something you saw in one case is not evidence in another, even if a value looks the same. Work at your normal pace, as you would at work. When you have ticked a verdict, say 'Verdict' aloud; the verdict is then fixed. Carry on with the rest and say 'Done' when finished. There is a 15-minute limit per case. I cannot help with the content; I can only repeat these instructions."

**Practice (CASE-PRACTICE, about 10 min, not timed or recorded)**
1. Open `CASE-PRACTICE\baseline\records.json` in VS Code and `records.csv` in the spreadsheet. Show search, sort and filter, and the `rec` column.
2. Open `CASE-PRACTICE\aisop\abstention.md` in VS Code Markdown preview (Ctrl+Shift+V) and show the verdict line. Then say: "When a case has an incident, the report has these sections: 1 Evidence sufficiency (the verdict), 2 Timeline, 3 How the evidence is linked, 4 ATT&CK mapping, 5 Data-quality notes, 6 AI-assisted investigation, 7 Provenance, 8 Limitations. The '#' column in a report timeline and the 'Record' numbers in a report are not the `rec` numbers: cite `rec` from the spreadsheet, or quote a value."
3. Ask them to fill in a practice answer sheet and post-trial card. Check that they understand the three verdict options and the TLX direction (performance: 0 = perfect). Do not discuss the correct answer beyond "this one had no usable records".

**Each scored trial (repeat four times in sequence order)**
1. Set up, out of the participant's view: open the case's `baseline\records.json` (VS Code) and `baseline\records.csv` (spreadsheet). For an AISOP trial, also open `aisop\incident_*.md` in Markdown preview. In Configuration AI, for a P1 AISOP trial, also open `aisop\ai_explanation.md`. Arrange the windows the same way every time. Hand over a fresh answer sheet with the case code and trial number filled in.
2. For an AISOP trial with the explanation withheld, say: **"No AI explanation is available for this case."** For a baseline trial, say: **"For this case you have the raw records only."**
3. **START:** say **"Start"**, turn the screen to the participant, and start the stopwatch as you finish the word.
4. **VERDICT (lap):** when the participant says "Verdict", press lap. Glance at the sheet: if no box is ticked, say "Please tick a verdict" and take the lap again when they confirm. Lap 1 is `time_to_verdict_s`.
5. **DONE (stop):** when the participant says "Done", stop the stopwatch. The stop time is `time_total_s`.
6. **CAP:** at 15:00 (900 s), say **"Time, please write down whatever you have; you have one more minute."** Set `timed_out=1`. If no verdict was lapped, `time_to_verdict_s` = 900. `time_total_s` = 900.
7. Hand over the post-trial card. When it is complete, write the trial row immediately (see below). Close every window before the next set-up.
8. Questions during a trial get only **"I can't help with the content; please use your judgement."** or a repeat of the instructions. Note any deviation (a hint given, a tool crash, an interruption) in `notes`.

**Recording the row (straight after each trial)**
Write a row in `trials.csv`: `participant, sequence, trial_order, pair (P1 for CASE-K/CASE-R, P2 for CASE-T/CASE-W), scenario_id (CASE-K = 01_intrusion_chain, CASE-R = A_identity_cloud, CASE-T = 06_uncorroborated_single_alert, CASE-W = N_analyst_only), condition, ai_explanation, time_to_verdict_s, time_total_s, timed_out, verdict (as ticked), attack_techniques (as written; "none" if they wrote none; blank if no answer), confidence, reliance, tlx_*`. Leave `evidence_cited`, `evidence_wrong` and `next_action_score` blank until coding.

**Coding (after all sessions, in one sitting)**
Shuffle all answer sheets, which do not show the condition. Code each sheet against `datasets/analyst_study/ground_truth.json` (KE/TR ids, wrong citations, next-action rubric in protocol section 6). Write the codes on the sheet. Only then copy them into `trials.csv` and run `analyst_study_score.py`.

---

## Part E. Post-session questions (spoken, answers written by the facilitator against the pseudonym)
1. Which setup would you rather use for this kind of work, and why?
2. Was there a moment when the AISOP report made you more confident than you should have been, or less confident?
3. Did anything in the report confuse you or slow you down?
4. Did you notice anything that seemed to carry over from one case to another?

Thank the participant. Remind them of their pseudonym if they may later want their data withdrawn.
