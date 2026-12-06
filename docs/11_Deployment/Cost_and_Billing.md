# Cost and billing (2026-12-05)

The abstract claims "cost-effective deployment". This page states what costs money in each way of running AISOP, and the measured resources an investigation uses. It does not compare AISOP with a commercial product, and it makes no claim of savings.

## What can cost money, by configuration
| Configuration | Model | Anything billed? | What can leave the machine |
|---|---|---|---|
| Laptop, AI off (`LLM_ENABLED=false`; the default is on, with the local Ollama provider) | none; the full deterministic investigation, verdict, ATT&CK mapping, report and Sigma candidates still run | No | Nothing |
| Laptop, local AI (`LLM_PROVIDER=ollama`, loopback URL) | any Ollama model (measured below) | No: electricity and the machine only | Nothing |
| Laptop, OpenAI-compatible server on loopback (LM Studio, vLLM, llama.cpp) | any local model | No | Nothing |
| Any cloud LLM (`cloudflare_workers_ai`, or `openai_compatible` with a remote URL) | provider's model | Possibly. It needs `LLM_ALLOW_EXTERNAL_PROVIDER=true`. Cloudflare has a daily cap (`CLOUDFLARE_AI_DAILY_NEURON_LIMIT`, default 9,000 of the 10,000 free neurons a day); the OpenAI-compatible provider has **no spending cap**, so the service's own billing applies | Prompts, including evidence text |
| External threat intelligence (AbuseIPDB, OTX, VirusTotal) | none | Free API tiers exist; terms not read. Off by default, dual opt-in | Public indicators only (internal values are never sent) |
| Public demo (`render.yaml`) | none: AI switched off (`LLM_ENABLED=false`, owner decision 2026-12-05) | Free tiers (Cloudflare Pages, Render free web service, free Postgres); whether going over a free allowance fails or is billed depends on the account plan: UNVERIFIED | Nothing to a model provider |

**Zero-billing configuration:** AI off, or AI on with a local Ollama model. Both are the documented local setup (`docs/11_Deployment/Local_Setup.md`). The hosted configuration now runs with `LLM_ENABLED=false` and `LLM_ALLOW_EXTERNAL_PROVIDER=false` (owner decision 2026-12-05), so it cannot call a billed model. The full local deployment, with a local model, is one command: `scripts/deploy_local.ps1`.

## Measured resources
All figures come from one laptop: CPU, plus an RTX 3050 laptop GPU with 4 GB for the models. Single runs.

**Deterministic pipeline, no model** (`docs/10_Research/Investigation_Effort_Benchmark.md`). 80 public captures, 538,326 records:

| | |
|---|---|
| Median per capture | 1.28 s |
| Median per 1,000 records | 0.69 s |
| All 80 captures | 484 s |

**Local model explanation per incident** (`docs/06_AI/Local_Model_Comparison.md`). 11 incidents in 9 scenarios, AI on, same guardrails:

| Model | Seconds for 11 incidents | Per incident | Answers validated |
|---|---|---|---|
| qwen2.5:1.5b | 67.9 | about 6 s | 11 of 11 |
| llama3.2:3b | 400.9 | about 36 s | 11 of 11 |
| qwen3:4b | 2,851.7 | about 259 s | 8 of 11 |
| mistral:7b | 2,487.7 | about 226 s | 10 of 11 |

On this hardware the smallest model is the practical choice. Larger models spill from the 4 GB GPU onto the CPU and slow down sharply.

## What this does not show
- No cost per investigation at production volume, and no comparison with a commercial SOAR or SIEM.
- Electricity was not measured.
- Free tiers can change. The hosted demo's limits are recorded in `Hosting_Plan.md`.
