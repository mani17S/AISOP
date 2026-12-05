# Hosted AI for the public demo

Decision record: `docs/03_System_Design/ADR/ADR-016_Opt_In_Hosted_AI_Provider.md`. Local-first is unchanged and remains the default; this is an opt-in for a demo that holds synthetic data only.

**2026-12-05, owner decision (zero billing):** `render.yaml` now runs the hosted service with `LLM_ENABLED=false` and `LLM_ALLOW_EXTERNAL_PROVIDER=false`. The hosted demo is deterministic only; AI explanations with local models are shown on the laptop deployment. The provider and the measurements below remain valid for anyone who opts in again.

## What runs where

| Part | Local stack (your laptop) | Hosted demo (Render API, Cloudflare Pages, Render PostgreSQL) |
|---|---|---|
| Deterministic ingestion, correlation, sufficiency gate, ATT&CK, reports | yes | yes |
| Vector search (pgvector 0.8.x) | yes, 35 chunks embedded with nomic-embed-text (Ollama) | yes, 51 chunks embedded with bge-base-en-v1.5 (Cloudflare) |
| RAG query embedding | Ollama | Cloudflare Workers AI |
| Language model | Ollama, qwen2.5:1.5b (fast) or qwen3:4b (slower, better) | Cloudflare Workers AI, Llama 3.3 70B |
| Claim validation, human approval gates | same code | same code |

Vectors from different embedding models are not comparable, so the two databases are separate and each is embedded with its own model.

## Settings (all off unless set)
`LLM_PROVIDER=cloudflare_workers_ai`, `LLM_ALLOW_EXTERNAL_PROVIDER=true`, `EMBEDDING_PROVIDER=cloudflare_workers_ai`, `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_AI_API_TOKEN` (secret; a token limited to Workers AI, never the deployment token), `CLOUDFLARE_AI_DAILY_NEURON_LIMIT` (default 9000 of the 10,000 free neurons a day). Missing any one fails closed with a typed configuration error and AI actions fall back to the deterministic result.

## Measured on 2026-11-23 (hosted-style backend, production mode, hosted database, one synthetic case with 2 incidents; the database round trip from this machine is about 0.5 s per query)

| Action | Time | Result |
|---|---|---|
| AI case synthesis with RAG | 33 s | decision remediated, 1 claim validated_reference (2 cited events), ATT&CK T1110.001, 5 knowledge chunks retrieved |
| AI report synthesis | 26 s | no fallback, grounding 1.0, model `@cf/meta/llama-3.3-70b-instruct-fp8-fast` |
| AI investigation (2 incidents, one model call each) | 59 s | incident 1 pass, grounding 1.0; incident 2 remediated, 0.5 (one claim needed analyst review) |
| Cost | about 210 to 260 neurons per call | about 40 calls a day inside the free allowance |

Compared with the local small model (about 5 s per call) the hosted model is slower and its output is better written. The retrieval step itself returned five chunks with similarity 0.70 to 0.86 for on-topic queries.

## What this does not show
- Quality across many cases: one case, one run each.
- Time on Render itself: from Render's own region the database part should be much faster; the model part will not change.
- Whether Render's free tier lets a 60 second request finish: unverified. The interface shows elapsed time and a Cancel button for long actions.
- Cloudflare's retention terms for Workers AI inputs were not reviewed in depth. Use synthetic data only.

## Operating notes
- The daily budget is shared process state (the application builds a provider per request, and a per-instance counter would restart every request; a test pins this).
- A model used during testing (`llama-3.1-8b`) was already deprecated on one route, so the model id is a setting, not a constant.
- To load the knowledge base into a hosted database: set `DATABASE_URL`, the three Cloudflare settings and `EMBEDDING_PROVIDER`, then run `backend/scripts/ingest_knowledge_base.py`.

## OpenAI-compatible provider (added 2026-12-05, opt-in)
One provider (`backend/app/modules/ai/providers/openai_compatible/provider.py`) for any service that speaks `POST {base}/chat/completions` with a Bearer key: OpenAI itself, and services or local servers that copy that API (for example LM Studio, vLLM or the llama.cpp server). It implements the same `LLMProvider` protocol as Ollama and Cloudflare. Its output goes through the same `GatedGenerator`, sufficiency gate and claim verification, and any failure falls back to the deterministic result.

- Settings (all empty by default; nothing is active): `LLM_PROVIDER=openai_compatible`, `OPENAI_COMPATIBLE_BASE_URL` (including the version, e.g. `http://127.0.0.1:1234/v1`), `OPENAI_COMPATIBLE_MODEL`, `OPENAI_COMPATIBLE_API_KEY` (secret, optional for local servers), `OPENAI_COMPATIBLE_TIMEOUT_SECONDS` (default 120).
- Guard: a loopback base URL (`localhost`, `127.0.0.0/8`, `::1`) counts as local, as it does for Ollama. Any other host is a third-party service. It needs `LLM_ALLOW_EXTERNAL_PROVIDER=true`, the same opt-in Cloudflare uses, and `https`. Credentials in the URL, missing settings and unknown schemes fail closed with a fixed message that does not echo the URL or key.
- **With a remote base URL the prompt, including evidence text from the case, leaves this machine** and is subject to that service's retention terms and charges. Use synthetic data unless the operator has approved the service.
- Behaviour: JSON schema output (or JSON mode) is requested as for the other providers. The key appears only in the Authorization header, never in logs, errors, health output or stored responses. The response body is capped at 2 MiB. 401/403, 429, 404/410, 5xx, timeouts, unreachable hosts and malformed or oversized answers map to the typed provider errors. Health uses `GET {base}/models`, which runs no inference.
- Evidence: `backend/tests/unit/test_openai_compatible_provider.py` uses a mocked transport only.
- **Not tested against any live service** (OpenAI, Groq, OpenRouter, Together, LM Studio, vLLM or llama.cpp). Whether each one accepts `response_format` with `json_schema` is unverified, and some may support only JSON mode or neither. Output quality and cost behind this layer are unmeasured.
