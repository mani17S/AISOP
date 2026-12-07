# Cost comparison (2026-12-07)

This page backs panel claim C14, "Cost-effective deployment". The claim was "IMPLEMENTED (zero-billing local deployment, verified; hosted AI off); cost not compared with alternatives". This page adds that comparison. It compares **licence, API and electricity costs only**, using public prices read on 2026-12-07. It is not a total-cost-of-ownership study, and AISOP is not feature-equivalent to any commercial product listed (see [Caveats](#caveats)).

All prices are in USD unless marked otherwise. Every external price was read on **2026-12-07** at the URL in [Sources](#sources). Where a vendor publishes no price, the table says **quote-based**.

## 1. What AISOP itself costs

### Hardware (as used, not bought for the project)
From the repository (`docs/11_Deployment/Cost_and_Billing.md`, `docs/11_Deployment/Local_Setup.md`, `docs/06_AI/AI_Latency.md`):

- One Windows laptop with 13.9 GB of usable memory.
- The deterministic pipeline runs on the CPU. The local model runs through Ollama on an RTX 3050 laptop GPU with 4 GB. Larger models spill onto the CPU and slow down sharply. Note: the repository documents a 4 GB laptop GPU, so "CPU-only" describes the deterministic path, not the measured model runs.
- Model in use: `qwen2.5:1.5b` (about 1 GB), plus `nomic-embed-text` for retrieval. `llama3.2:3b` was also measured.
- Measured times: deterministic investigation, median 1.28 s per capture (80 public captures, 538,326 records). Local model explanation, about 6 s per incident warm and 13.1 s with model load (`qwen2.5:1.5b`, 575 output tokens at 97 tokens/s).

No hardware was bought for AISOP, so the hardware cost is treated as **excluded** (sunk). An organisation without a suitable machine would have to add one; that cost is not estimated here.

### Software: all no-cost licences
| Component | Role in AISOP | Licence | Verified at |
|---|---|---|---|
| PostgreSQL 17 | Database | PostgreSQL Licence (BSD/MIT-like) | [S1] |
| pgvector | Vector search in PostgreSQL | PostgreSQL Licence (repository LICENSE text) | [S2] |
| Ollama | Local model server | MIT | [S3] |
| FastAPI | Backend API | MIT | [S4] |
| Uvicorn | ASGI server | BSD-3-Clause | [S4] |
| SQLAlchemy, Alembic, Pydantic | ORM, migrations, validation | MIT | [S4] |
| psycopg 3 | PostgreSQL driver | LGPL-3.0 | [S4] |
| React | Frontend | MIT | [S5] |
| Vite / TypeScript | Frontend build | MIT / Apache-2.0 | [S4] |
| nginx | Local HTTPS reverse proxy (`scripts/proxy_up.ps1`) | BSD-2-Clause | [S4] |
| Docker (runs the `pgvector/pgvector:pg17` image) | Container runtime | Docker Desktop is free for personal use, education, non-commercial open source and businesses with fewer than 250 employees **and** under $10 M revenue; larger organisations need a paid subscription | [S6] |
| `qwen2.5:1.5b` | Local chat model | Apache 2.0 (Ollama page: all Qwen2.5 sizes except 3B and 72B are Apache 2.0; Hugging Face model card says apache-2.0) | [S7], [S8] |
| `llama3.2:3b` | Measured alternative model | Llama 3.2 Community License Agreement: free use, but requires "Built with Llama" attribution when distributed, compliance with Meta's Acceptable Use Policy, and a separate licence from Meta above 700 million monthly active users | [S9] |
| `nomic-embed-text` | Embeddings | Apache 2.0 | [S10] |

Licence cost: **zero**. Obligations remain: attribution and notice files (MIT, BSD, Apache, Llama), LGPL terms if psycopg is modified, and the Docker Desktop size threshold for a commercial user.

### Electricity: ESTIMATE, not measured
Electricity was not metered (`Cost_and_Billing.md` says so). The figures below are an **estimate** with these stated assumptions:

- A1. Laptop draw while working: 120 W (assumed upper value for a gaming-class laptop under GPU load; not measured).
- A2. Active compute per investigation, typical: 10 s (1.3 s deterministic + about 6 s model + margin). Upper: 60 s (cold model load and several model calls).
- A3. Tariffs: US residential average forecast for 2026, 18.2 US cents/kWh [S11]; UK default-tariff cap for Jan to Mar 2027, 32.69 p/kWh [S12] (used as a high-tariff case).

| Case | Energy per investigation | Per 100 investigations | Cost per 100 at 18.2 c/kWh | Cost per 100 at 32.69 p/kWh |
|---|---|---|---|---|
| Typical (10 s at 120 W) | 0.00033 kWh | 0.033 kWh | about $0.006 | about £0.011 |
| Upper (60 s at 120 W) | 0.0020 kWh | 0.20 kWh | about $0.036 | about £0.065 |

The laptop the analyst uses is switched on anyway, and it would be just as switched on with a cloud copilot. So the marginal electricity cost of AISOP's compute is below one cent per 100 investigations in the typical case.

## 2. Tokens per AISOP investigation (for pricing hosted APIs)
These numbers come from the code and from measurements, not from guesses:

- Evidence budget: `MAX_CONTEXT_CHARS = 8750` (`backend/app/modules/ai/context_builder/context_builder.py`). The context is pruned to fit this budget deterministically, so the prompt does not grow with capture size.
- Measured whole prompt: 14,229 characters = **5,366 prompt tokens** (Qwen tokenizer, `prompt_eval_count`, `docs/06_AI/AI_Latency.md`). `backend/app/core/config.py` says "about 5 400 tokens".
- Output ceiling: `BOUNDED_MAX_TOKENS = 1024` for the multi-source call, `DEFAULT_MAX_TOKENS = 2048` elsewhere (`backend/app/modules/ai/prompt_builder/builder.py`). A valid bounded answer measured 450 to 600 tokens; `qwen2.5:1.5b` produced 575.

Assumptions for pricing:
- **Typical call:** 5,400 input + 600 output tokens, one model call per investigation.
- **Upper call:** 7,000 input (+30 % for a different tokenizer; Anthropic states its newer tokenizer yields about 30 % more tokens for the same text [S14]) + 2,048 output (the largest ceiling in the code).
- No prompt caching and no batch discount (both would lower the hosted prices).
- An investigation with several incidents makes several calls; multiply accordingly.

## 3. Comparison

### (a) Hosted LLM APIs, per investigation and per 100 investigations
Standard-tier list prices per million tokens (input / output), read 2026-12-07.

| Provider and model | Price per 1M tokens (in / out) | Per investigation, typical | Per 100, typical | Per 100, upper |
|---|---|---|---|---|
| **AISOP local (`qwen2.5:1.5b`, Ollama)** | none | $0 billed (electricity about $0.00006) | **$0 billed** (electricity under $0.01) | $0 billed (electricity about $0.04) |
| OpenAI gpt-5-nano [S13] | $0.05 / $0.40 | $0.0005 | $0.05 | $0.12 |
| OpenAI gpt-6.1-sol [S13] | $2.00 / $10.00 | $0.017 | $1.68 | $3.45 |
| OpenAI gpt-6.2-astra [S13] | $8.00 / $40.00 | $0.067 | $6.72 | $13.79 |
| Anthropic Claude Haiku 5.5 (prompts up to 100k) [S14] | $0.10 / $0.50 | $0.0008 | $0.08 | $0.17 |
| Anthropic Claude Sonnet 5.5 [S14] | $2.00 / $10.00 | $0.017 | $1.68 | $3.45 |
| Anthropic Claude Opus 5.5 [S14] | $4.00 / $20.00 | $0.034 | $3.36 | $6.90 |
| Google Gemini 3.5 Flash-Lite [S15] | $0.30 / $2.50 | $0.003 | $0.31 | $0.72 |
| Google Gemini 3.8 Flash [S15] (rises to $1.50 / $7.50 on 2027-01-01) | $0.75 / $3.75 | $0.006 | $0.63 | $1.29 |
| Google Gemini 3.1 Pro Preview (prompts up to 200k) [S15] | $2.00 / $12.00 | $0.018 | $1.80 | $3.86 |

Notes: the Claude API has no free tier and a $5 minimum credit purchase [S14]. Gemini Flash and Flash-Lite have a free tier [S15]. AISOP's own Cloudflare Workers AI path is capped at 9,000 of 10,000 free daily neurons by default (`Cost_and_Billing.md`); the OpenAI-compatible path has **no** spending cap.

**Reading:** at 100 investigations, hosted inference ranges from about $0.05 (smallest model) to about $14 (largest flagship, upper case). Hosted API cost is small in absolute terms. The difference that matters more for AISOP is that a hosted API sends evidence text off the machine; the local configuration sends nothing (`Cost_and_Billing.md`).

### (b) Commercial security copilots and SIEM AI add-ons
| Product | Public price | Notes |
|---|---|---|
| Microsoft Security Copilot | Microsoft's pricing page shows, in a billing example, **$4 per provisioned SCU per hour** and **$6 per overage SCU**, and says rates vary by region [S16]. Eligible Microsoft 365 E5/E7 customers get 400 SCUs per month per 1,000 user licences, capped at 10,000 SCUs/month [S16] | Microsoft's cost estimate assumes provisioned capacity runs 24 hours a day all month [S17]. One provisioned SCU for a 730-hour month is therefore about **$2,920/month**, whether 1 or 100 investigations run (our arithmetic from the published example rate). SCU use per investigation is not published |
| Splunk AI Assistant in Security / Splunk Enterprise Security | **Quote-based**. Splunk prices by ingest, workload, entity or activity and directs buyers to sales [S18], [S19] | No public per-investigation figure found |
| Google Security Operations (SecOps), Gemini in SecOps, agentic Security Tokens | **Quote-based**. Packages (Standard, Enterprise, Enterprise Plus) are priced on ingestion volume through sales [S20]; Security Tokens are an add-on SKU only, no public price [S21] | No public per-investigation figure found |

### (c) Open-source SIEM / SOAR stacks (zero-licence comparators)
| Stack | Licence | Self-hosted licence cost | Paid options |
|---|---|---|---|
| Wazuh (SIEM/XDR) | GPL-2.0 for most of the code; engine AGPL-3.0; some shared libraries GPL-2.0 or AGPL-3.0 (repository LICENSE) [S22] | $0 [S23] | Wazuh Cloud and support: **quote-based** [S23] |
| TheHive 5 (case management) | Proprietary StrangeBee licence; Community edition free on request, on-prem only, intended for non-commercial use (learning, research, home labs) [S24] | $0 (Community, with a licence key) | Gold, Platinum, ONE: **quote-based** [S24] |
| Cortex (TheHive analysers) | AGPL-3.0 [S4] | $0 | none needed |
| Shuffle (SOAR) | AGPL-3.0 core, MIT for modular apps [S4], [S25] | $0 self-hosted | Shuffle cloud: official price page did not render for this review; third-party figures conflict, so treated as **quote-based / unverified** |

These stacks, like AISOP, cost nothing in licences when self-hosted. None of them, as shipped, includes AISOP's evidence-sufficiency gate or claim-verified LLM explanation; equally, AISOP lacks their agents, scale, integrations and maturity.

## 4. Scenario: 100 investigations in one month
Assumptions: one model call per investigation; typical token sizes (section 2); the analyst's laptop exists already; staff time excluded.

| Option | Licence / subscription | AI inference | Electricity (marginal) | Total for 100 |
|---|---|---|---|---|
| **AISOP, local model** | $0 | $0 | under $0.01 (estimate) | **about $0** |
| AISOP, AI off (deterministic only) | $0 | none | less than above | **about $0** |
| AISOP pipeline + hosted API, cheapest listed (gpt-5-nano) | $0 | $0.05 | n/a | **$0.05** |
| AISOP pipeline + hosted API, mid-tier (Sonnet 5.5 / gpt-6.1-sol / Gemini 3.1 Pro) | $0 | $1.68 to $1.80 | n/a | **about $1.70 to $1.80** (upper case about $3.45 to $3.86) |
| AISOP pipeline + hosted API, top tier (gpt-6.2-astra) | $0 | $6.72 | n/a | **$6.72** (upper case $13.79) |
| Microsoft Security Copilot, 1 provisioned SCU | about $2,920/month at the example rate | included in SCU | n/a | **about $2,920** (about $29 per investigation at this volume); E5 allowance may offset |
| Splunk ES + AI Assistant | quote-based | quote-based | n/a | **not computable** |
| Google SecOps + Gemini | quote-based | quote-based | n/a | **not computable** |
| Wazuh + TheHive Community + Cortex + Shuffle (self-hosted) | $0 | none built in | own server, not estimated | **$0 licence**, but hardware and operating effort not included |

**Headline:** for licence and API spend, AISOP's local configuration costs about $0 per 100 investigations. The same prompt on a hosted API would cost between about $0.05 and $14 per 100. A provisioned Microsoft Security Copilot capacity costs about $2,920 per month at Microsoft's published example rate. Splunk and Google SecOps publish no prices.

## Caveats
- **Not feature-equivalent.** AISOP is a research prototype run on one laptop. Microsoft Security Copilot, Splunk and Google SecOps are commercial, supported, multi-tenant products with data integrations, scale, SLAs and threat intelligence that AISOP does not have. Wazuh, TheHive and Shuffle are mature open-source tools with far broader coverage. A lower price does not mean equal capability.
- **Not a quality comparison.** `qwen2.5:1.5b` is a small model. It sometimes fails the strict JSON check, and the report then falls back to the deterministic version (`Local_Setup.md`, `Demo_Runbook.md`). Hosted flagship models would probably write better explanations; this was not measured.
- **Excluded costs:** hardware purchase and depreciation, staff and analyst time, setup and maintenance, storage, backups, networking, and support. For any real deployment these would dominate the figures above.
- **Electricity is an estimate** from assumed wattage and times, not a meter reading.
- **Token counts** come from one measured prompt (5,366 tokens, Qwen tokenizer); other tokenizers count differently. The scenario assumes one model call per investigation.
- **Security Copilot figure** uses the rate Microsoft shows in a billing example; Microsoft says rates vary by region. The 1-SCU minimum and the per-investigation SCU use were not verified.
- **Prices change.** Gemini 3.8 Flash rises on 2027-01-01 [S15]; free tiers and model line-ups change often. All figures are as read on 2026-12-07.
- **Licences are obligations, not only costs.** The Llama 3.2 licence, LGPL psycopg, AGPL Cortex/Shuffle/Wazuh engine, TheHive Community's non-commercial scope and Docker Desktop's company-size threshold each carry conditions for a commercial deployment.
- C14 remains "cost-effective" only in the narrow sense shown here: zero licence and zero inference billing on hardware the user already has. No savings claim against a commercial product is made.

## Sources
All accessed 2026-12-07.

- [S1] PostgreSQL licence: https://www.postgresql.org/about/licence/
- [S2] pgvector LICENSE: https://raw.githubusercontent.com/pgvector/pgvector/master/LICENSE
- [S3] Ollama repository licence (GitHub API): https://api.github.com/repos/ollama/ollama/license
- [S4] GitHub API licence endpoints: https://api.github.com/repos/fastapi/fastapi/license , https://api.github.com/repos/encode/uvicorn/license , https://api.github.com/repos/sqlalchemy/sqlalchemy/license , https://api.github.com/repos/sqlalchemy/alembic/license , https://api.github.com/repos/pydantic/pydantic/license , https://api.github.com/repos/psycopg/psycopg/license , https://api.github.com/repos/vitejs/vite/license , https://api.github.com/repos/microsoft/TypeScript/license , https://api.github.com/repos/nginx/nginx/license , https://api.github.com/repos/TheHive-Project/Cortex/license , https://api.github.com/repos/Shuffle/Shuffle/license
- [S5] React LICENSE: https://raw.githubusercontent.com/facebook/react/main/LICENSE
- [S6] Docker Desktop licence terms: https://docs.docker.com/subscription/desktop-license/
- [S7] Ollama qwen2.5 library page: https://ollama.com/library/qwen2.5
- [S8] Qwen2.5-1.5B-Instruct model card: https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct
- [S9] Llama 3.2 Community License Agreement: https://dev.meta.ai/llama/llama3_2/license (redirected from https://www.llama.com/llama3_2/license/)
- [S10] nomic-embed-text-v1.5 model card: https://huggingface.co/nomic-ai/nomic-embed-text-v1.5
- [S11] US EIA Short-Term Energy Outlook, November 2026, electricity: https://www.eia.gov/outlooks/steo/report/elec_coal_renew.php
- [S12] Ofgem price cap 1 January to 31 March 2027: https://www.ofgem.gov.uk/news/changes-energy-price-cap-between-1-january-and-31-march-2027
- [S13] OpenAI API pricing: https://developers.openai.com/api/docs/pricing
- [S14] Anthropic Claude API pricing: https://platform.claude.com/docs/en/about-claude/pricing
- [S15] Google Gemini API pricing: https://aistudio.google.com/docs/pricing (redirected from https://ai.google.dev/gemini-api/docs/pricing)
- [S16] Microsoft Security Copilot pricing: https://www.microsoft.com/en-us/security/pricing/microsoft-security-copilot/
- [S17] Microsoft Learn, manage SCU usage: https://learn.microsoft.com/en-us/copilot/security/manage-usage
- [S18] Splunk pricing: https://www.splunk.com/en_us/products/pricing.html
- [S19] Splunk security pricing FAQ: https://www.splunk.com/en_us/products/pricing/faqs/cyber-security.html
- [S20] Google SecOps packages: https://docs.cloud.google.com/chronicle/docs/secops/secops-packages
- [S21] Google SecOps Security Tokens pricing and billing: https://docs.cloud.google.com/chronicle/docs/agentic-soc/security-tokens
- [S22] Wazuh LICENSE: https://raw.githubusercontent.com/wazuh/wazuh/main/LICENSE
- [S23] Wazuh home page (free, Wazuh Cloud): https://wazuh.com/
- [S24] TheHive licences (StrangeBee docs): https://docs.strangebee.com/thehive/installation/licenses/about-licenses/
- [S25] Shuffle README: https://github.com/Shuffle/Shuffle/blob/main/README.md

Sources S18, S19, S20 and S25 were seen through search results, not read in full; they support only the "quote-based" or licence statements made here.
