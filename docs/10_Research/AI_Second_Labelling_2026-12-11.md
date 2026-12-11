# AI second labelling of the sufficiency evaluation (11 Dec 2026)

**Status: EXPLORATORY. AI-generated annotations. This is NOT human inter-rater reliability.**

## Why an AI second labeller
No human second labeller was available. On 11 Dec 2026 the owner asked for an AI second labelling and for it to be stated openly. The owner's own labels (`dev/labels.json`) were not changed. No held-out labels by the owner exist yet.

## How it was made (blind)
- **Annotator:** Claude Opus 5.5 (Anthropic), running as a separate Claude Code subagent.
- **Inputs:** copies of all 115 cases (67 dev, 48 held-out) with the generator metadata removed (`transform`, `family`, `base_scenario_id`, `split`), plus the two rubric files `labelling_guide.md` and `Labelling_Guide_Addendum.md`.
- **No access** to the gate or its results, the owner's labels, the earlier AI annotations, the repository, or the web.
- **Output for each case:** a label, a confidence (high, medium or low) and a one-line justification naming the deciding facts.
- **Files:**
  - `datasets/sufficiency_eval/dev/annotations/ai_claude_67_2026-12-11.json`
  - `datasets/sufficiency_eval/heldout/annotations/ai_claude_48_2026-12-11.json`
- **Both files are marked** `"annotation_type": "AI-generated"` and `"independent_human_reviewer": false`.

| Split | SUFFICIENT | LIMITED | INSUFFICIENT | Low confidence |
|---|---|---|---|---|
| Dev (67) | 11 | 55 | 1 | 11 |
| Held-out (48) | 8 | 40 | 0 | 5 |

## Dev comparison
Produced by `backend/evaluation_tools/annotation_comparison.py`, with output in `datasets/sufficiency_eval/results/annotation_comparison_2026-12-11/`. Before writing, the tool recomputes the gate on all 67 cases and checks that it reproduces the committed baseline exactly.

| Pair | Agreement | Cohen's kappa |
|---|---|---|
| Owner vs AISOP gate | 33 / 67 | 0.004 |
| Owner vs Claude (67) | 34 / 67 | 0.014 |
| Owner vs GPT-6 (67) | 32 / 67 | -0.012 |
| Gate vs Claude (67) | 64 / 67 | 0.866 |
| Gate vs GPT-6 (67) | 60 / 67 | 0.704 |
| Claude (67) vs GPT-6 (67) | 63 / 67 | 0.813 |

**Label counts:**

| Rater | SUFFICIENT | LIMITED | INSUFFICIENT |
|---|---|---|---|
| Owner | 2 | 40 | 25 |
| Gate | 11 | 52 | 4 |
| GPT-6 | 13 | 53 | 1 |
| Claude | 11 | 55 | 1 |

## What this does and does not show
- **The two AI annotators agree with each other and with the gate** (kappa 0.81 to 0.87). This shows that the written rubric is applied consistently: two independent readers of the same rules reach nearly the same labels as the rule table.
- **It does not show the gate is correct.** The rubric and the gate express the same definition, so agreement with the rubric is expected if the gate implements it faithfully. AI annotators can share blind spots.
- **The disagreement with the owner is mostly one boundary: LIMITED vs INSUFFICIENT.** Of the owner's 25 INSUFFICIENT labels, Claude labelled 22 LIMITED and 2 SUFFICIENT. The owner reads "insufficient" more strictly than the written rubric does. Choosing which reading is right is a judgement for the owner, and the rubric should be clarified either way.
- **The three cases where Claude and the gate disagree** (`SUFC-1437506b0b`, `SUFC-9495b34f31`, `SUFC-d6f621ca0d`) are cases where the root event is outside the window or missing. The gate says INSUFFICIENT and Claude says LIMITED. Claude marked these low confidence and noted INSUFFICIENT as a defensible reading.
- **Not done:** a human second labelling.

## One-time held-out run (owner decision, 11 Dec 2026)
The owner chose to run the held-out split now, against the AI labels only, because the owner has not labelled it. Tool: `backend/evaluation_tools/heldout_ai_comparison.py`. Output: `datasets/sufficiency_eval/results/heldout_vs_ai_2026-12-11/`, holding the summary and every case.

| | Result |
|---|---|
| Cases | 48 |
| Gate vs Claude (AI) agreement | **47 / 48**, Cohen's kappa **0.93** |
| Gate said SUFFICIENT where the AI did not | **0** |
| The one disagreement | `SUFC-ae420a3718`: AI says LIMITED (low confidence), gate says INSUFFICIENT. The gate is the more cautious of the two |

**This is the gate's agreement with one AI annotator on unseen cases.** It is not accuracy against human ground truth, and not human inter-rater reliability. The held-out split has now been used, so the gate rules must not be tuned on what it shows. A later human labelling of these 48 cases can still be compared with this run's committed case-level output.

## How to state it
"I had no human second labeller, so I used two AI annotators, GPT-6 and Claude, labelling blind from the written rubric. They agree with each other and with the gate (kappa about 0.8), which shows the rule is applied consistently. They disagree with my own labels mainly on where LIMITED ends and INSUFFICIENT begins. On the 48 held-out cases, which nothing was tuned on, the gate agreed with the blind AI annotator on 47 of 48 (kappa 0.93), and it never said SUFFICIENT where the annotator did not. That is AI agreement, not human inter-rater reliability, and a human second labeller remains the next step."
