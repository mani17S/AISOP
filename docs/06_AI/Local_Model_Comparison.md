# Four local models under the same guardrails (2026-12-05)

Question: the abstract says AISOP is LLM-agnostic and runs local models through Ollama, such as Qwen, Mistral and Llama. Does the same investigation work with each of them, and what do the guardrails let through?

## Method
- Tool: `backend/evaluation_tools/compare_local_models.py`, tests `backend/tests/unit/test_compare_local_models.py`.
- Inputs: the six built-in demo scenarios and the three multi-source scenarios, all synthetic, giving **11 incidents**. Each model ran the same incidents with the AI switched on.
- Path: exactly as the product runs it. That covers deterministic analysis, the evidence-sufficiency gate, the gated model call, parsing, claim verification and the deterministic fallback.
- Setup: Ollama on 127.0.0.1, context window 8,192, timeout 300 s, one retry. Laptop with an RTX 3050 (4 GB). One run per model.
- Result file: `D:\AISOP-Backups\AISOP_Dev_Logs\local_model_comparison_20261205.json`.

## Result
| Model (family) | Size on disk | Answers validated | Fallback to the deterministic report | Claims in the final output, all tied to cited evidence | Time for 11 incidents | Per incident |
|---|---|---|---|---|---|---|
| qwen2.5:1.5b (Qwen) | about 1 GB | **11 of 11** | 0 | 12 | 68 s | about 6 s |
| llama3.2:3b (Llama) | about 2 GB | **11 of 11** | 0 | 10 | 401 s | about 36 s |
| mistral:7b (Mistral) | about 4.4 GB | **10 of 11** | 1 (timeout) | 17 | 2,488 s | about 226 s |
| qwen3:4b (Qwen) | about 2.5 GB | **8 of 11** | 3 (1 timeout, 2 unparseable answers) | 7 | 2,852 s | about 259 s |

- **Verdicts were identical for all four models:** 6 SUFFICIENT and 5 LIMITED. The verdict comes from the deterministic gate before any model is called, so no model can change it.
- **No model-generated claim reached the analyst untied to evidence.** Every claim in a final answer cites real events of the incident (`validated_reference`).
- **When a model failed, the analyst still got a report.** A timeout or an answer that could not be parsed falls back to the deterministic report, with the reason shown in the status (`fallback:LLMTimeoutError`, `fallback:ResponseParsingError`). No investigation was lost.
- **Hardware decides speed.** The 1.5B and 3B models fit the 4 GB GPU. Mistral 7B and Qwen3 4B spilled onto the CPU (60% and 45% CPU in `ollama ps`) and were 35 to 40 times slower. Qwen3 also spends tokens on reasoning before answering, which caused its timeout.

**Consequence:** `llama3.2:3b` and `mistral:7b` were added to the approved local models that an analyst may select per request (`prompt_builder/builder.py`). `qwen2.5:1.5b` stays the default for this laptop.

## What this does not show
- **Answer quality.** "Validated" means the answer was well-formed and its claims were tied to real cited evidence. It does not mean an analyst judged the explanation good.
- **Small sample:** 11 synthetic incidents, one run per model, one machine. Timing on a machine with a larger GPU would differ greatly.
- **Narrow coverage:** only Ollama models were run. The cloud routes are covered in `Hosted_AI.md`.

## Addendum 2026-12-09: DeepSeek-R1 1.5B

Asked at panel preparation: why Qwen and not DeepSeek? Ollama is the runtime and DeepSeek a model family that also runs on it, so the
question is which model. `deepseek-r1:1.5b` (1.12 GB, a reasoning model distilled onto a Qwen 2.5 base) was pulled into the local model
folder and run through the same tool and the same 11 synthetic incidents, with `qwen2.5:1.5b` rerun in the same session for a fair pair.

```
.venv\Scripts\python.exe backend\evaluation_tools\compare_local_models.py --models deepseek-r1:1.5b qwen2.5:1.5b --out <file.json>
```
Result file (outside the repository): `D:\AISOP-Backups\AISOP_Dev_Logs\model_comparison_deepseek_20261209.json`.

| Model | Answers validated | Fallback | Incidents with zero claims | Claims in final outputs (grounding) | Time for 11 incidents | Median per incident |
|---|---|---|---|---|---|---|
| deepseek-r1:1.5b | 10 of 11 | 1 (`ResponseParsingError`) | **9 of 11** | 2 (1 tied to cited evidence, 1 unsupported) | 102 s | about 11 s |
| qwen2.5:1.5b (rerun) | **11 of 11** | 0 | 0 of 11 | 13 (8 tied to cited evidence, 5 contradicted by the evidence and demoted by the claim verifier) | 66 s | about 8 s |

Reading:
- **DeepSeek's "validated" answers were mostly empty.** In 9 of 11 incidents its answer passed the schema but stated no claim at all, so
  it explained almost nothing; one answer could not be parsed and fell back to the deterministic report. Qwen gave content for every
  incident.
- **The verifier did its job on both.** Qwen's 5 contradicted claims and DeepSeek's unsupported claim were caught and demoted; none was
  presented as supported. Verdicts were identical for both models (the gate decides before the model is called).
- **Consequence:** no change. `qwen2.5:1.5b` stays the default; `deepseek-r1:1.5b` is not added to the approved model list.
- **Limits:** one run, 11 synthetic incidents, one laptop (RTX 3050, 4 GB). Larger DeepSeek models (7B and up) were not run on this
  hardware; the full DeepSeek-V3/R1 (671B parameters) cannot run locally here at all. "Validated" means well-formed and grounded, not
  judged good by an analyst.
