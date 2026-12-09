# Exploratory comparison of AI-generated annotations (development split, 2026-12-09)

**Status: EXPLORATORY. This is not human inter-rater reliability.** No independent human second reviewer has labelled these cases. Both second annotation sets below were produced by AI models. They show how a model reads the written rules. They do not validate the owner's labels or the gate.

## Inputs

| Name | File | Produced by | Cases | Rubric |
|---|---|---|---|---|
| Owner labels (frozen, untouched) | `datasets/sufficiency_eval/dev/labels.json` | Owner | 67 | `labelling_guide.md` + addendum (2026-11-24) |
| `ai_claude_17` | `datasets/sufficiency_eval/dev/labels.reviewer2.json` (existing, untouched) | Claude subagent, 2026-11-25; model version not recorded (the commit came from a session running Claude Sonnet 5.5) | 17 (every 4th case) | Same guides |
| `ai_gpt6_67` | `datasets/sufficiency_eval/dev/annotations/ai_gpt6_67_2026-12-09.json` | GPT-6, as reported by the person who ran it; version, settings and prompt not recorded; received 2026-12-09 | 67 | Blind labeller package `AISOP_Second_Labeller_Package.zip` (SHA-256 `60e7eab6…27c36d5`), `INSTRUCTIONS.md` |

The GPT-6 file was converted from the spreadsheet as received. The spreadsheet is stored unchanged beside it (`ai_gpt6_67_source_2026-12-09.xlsx`, SHA-256 `563a0096…6c3c6a885`). Labels and reasons were copied unchanged; labels were upper-cased and trimmed.

`labels.reviewer2.json` keeps its name and content. The evaluator (`sufficiency_evaluator.py`) still reports it under the key `inter_reviewer_agreement`. That key name predates this finding; read it as an AI comparison.

## Gate predictions

The gate (rule table `suff-v7`) was recomputed on all 67 cases. Prediction counts: 52 LIMITED, 11 SUFFICIENT, 4 INSUFFICIENT. The tool requires these counts, and the confusion matrix against the owner's labels, to equal the committed `results/plain_llm_baseline_2026-12-09/summary.json`, and stops if they don't. They are equal.

The prediction for every case is in `datasets/sufficiency_eval/results/annotation_comparison_2026-12-09/case_level.csv`. Each pair's confusion matrix, observed agreement (po) and chance agreement (pe) are in `summary.json`, so every figure below can be checked by hand: kappa = (po − pe) / (1 − pe).

## Results

| Pair | n | Agree | po | pe | Cohen's kappa | Linear-weighted kappa |
|---|---|---|---|---|---|---|
| Owner vs GPT-6 | 67 | 32 | 0.4776 | 0.4836 | −0.0116 | 0.0628 |
| Gate vs GPT-6 | 67 | 60 | 0.8955 | 0.6467 | 0.7043 | 0.7156 |
| Owner vs gate | 67 | 33 | 0.4925 | 0.4905 | 0.0039 | 0.0615 |
| Claude-17 vs GPT-6 | 17 | 15 | 0.8824 | 0.5571 | 0.7344 | 0.75 |
| Owner vs Claude-17 | 17 | 6 | 0.3529 | 0.3633 | −0.0163 | 0.0727 |
| Gate vs Claude-17 | 17 | 16 | 0.9412 | 0.5190 | 0.8777 | 0.8874 |

Check for gate vs GPT-6: po = 60/67 = 0.8955. The gate gives 11 S, 52 L, 4 I; GPT-6 gives 13 S, 53 L, 1 I. So pe = (11·13 + 52·53 + 4·1) / 67² = 2903 / 4489 = 0.6467, and kappa = (0.8955 − 0.6467) / (1 − 0.6467) = 0.7043.

### Owner (rows) vs GPT-6 (columns)

| | S | L | I |
|---|---|---|---|
| **S** | 1 | 1 | 0 |
| **L** | 10 | 30 | 0 |
| **I** | 2 | 22 | 1 |

32 of the 35 disagreements are one step, with the owner stricter: INSUFFICIENT→LIMITED in 22 cases and LIMITED→SUFFICIENT in 10.

### Gate (rows) vs GPT-6 (columns)

| | S | L | I |
|---|---|---|---|
| **S** | 10 | 1 | 0 |
| **L** | 3 | 49 | 0 |
| **I** | 0 | 3 | 1 |

The 7 disagreements (case: gate / GPT-6 / owner):
- SUFC-006960ecf5: L / S / L
- SUFC-1437506b0b: I / L / L
- SUFC-4970f3c8aa: L / S / L
- SUFC-765130a1c5: S / L / L
- SUFC-9495b34f31: I / L / L
- SUFC-d6f621ca0d: I / L / I
- SUFC-ebc6e27f8e: L / S / L

## How to read this

- **Both AI annotators agree with the gate far more than with the owner.** The likely reason: both models applied the written rule literally, and the gate encodes the same rule. That shows the rule is applied consistently. It does not show the rule matches analyst judgement.
- **The owner is systematically one step stricter** than the models. This is a difference in where the thresholds sit, not random noise. Plain kappa penalises a steady shift like this heavily.
- **Not allowed:** treating either AI file as a second human reviewer; replacing or adjusting the owner's labels to match an AI file or the gate; reporting the gate-vs-GPT-6 figure as validation.
- **Still open:** an independent human second reviewer on at least the 17 core cases, followed by adjudication of the disagreements with the reasons recorded.

## Reproduce

```
.venv\Scripts\python.exe backend\evaluation_tools\annotation_comparison.py --out <new empty folder>
.venv\Scripts\python.exe -m pytest backend\tests\unit\test_annotation_comparison.py -q
```

The tool reads the development split only, verifies `MANIFEST.sha256`, never writes into existing label or result files, and refuses a non-empty output folder. The test recomputes every pair from `case_level.csv` with separate code and checks the recorded input hashes.
