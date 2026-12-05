# Local setup: database, RAG, ATT&CK, threat intelligence and the local model

These steps were run and checked on 2026-11-20 on a Windows machine with 13.9 GB of memory.

**One command (2026-12-05), once the steps below have been done the first time:** `pwsh -File D:\AISOP\scripts\deploy_local.ps1 [-Restart]`. It starts the database, Ollama with the local models, the backend (supervised) and the frontend, builds the production frontend, and starts the HTTPS proxy. It then checks that the site and API answer at `https://127.0.0.1:8443/`, that the AI provider is the local model and that every service is bound to loopback. Zero billing: no cloud service or account is involved. Verified 2026-12-05 with all checks OK (local model `qwen2.5:1.5b`).

## 1. Database
PostgreSQL 17 with pgvector, from `docker-compose.yml` (host port 5433). Create a database, enable the extension and migrate:

```
docker exec aisop-postgres psql -U <user> -d postgres -c "CREATE DATABASE <db>;"
docker exec aisop-postgres psql -U <user> -d <db> -c "CREATE EXTENSION IF NOT EXISTS vector;"
set DATABASE_URL=postgresql+psycopg://<user>:<password>@127.0.0.1:5433/<db>
.venv\Scripts\python.exe -m alembic upgrade head
```

Use `127.0.0.1` in the connection string, not `localhost`. On Windows with Docker Desktop, `localhost` can resolve to the IPv6 address first, and a new connection to it stalls until the connect timeout. Measured on 2026-11-22: eight simultaneous new connections to `127.0.0.1` took at most 0.13 s; the same test with `localhost` stalled for the full 60 s timeout in every round. This was the cause of the "130 second" stall when several investigations ran at once.

## 2. Local model (Ollama)
Models are stored on D: so nothing is written to C:.

```
set OLLAMA_MODELS=D:\AISOP-External\ollama-models
ollama serve
ollama pull nomic-embed-text      # 768-dimension embeddings, about 270 MB (required for RAG)
ollama pull qwen2.5:1.5b          # chat model, about 1 GB
```

`qwen2.5:1.5b` is on the approved-model list because it fits a low-memory machine. It often fails the strict JSON output check; when it does, the report falls back to the deterministic version and says so (`fallback:ResponseParsingError`). The larger approved models (`qwen3:4b`, `llama3.1:8b`) give better results if the machine has the memory.

## 3. Knowledge base (RAG)
`knowledge_base/` holds playbooks, ATT&CK mapping notes, Sigma examples and an architecture summary. Ingest it with `KnowledgeIngestionService.ingest_directory` (35 chunks at the time of writing). Retrieval is cosine similarity over pgvector; a query about encoded PowerShell returned the matching playbook section at 0.76 similarity.

## 4. MITRE ATT&CK
The pinned Enterprise v20.1 file lives at `D:\AISOP-Reference-Data\MITRE-ATT&CK\Enterprise\v20.1\enterprise-attack-20.1.json`. Set `ATTACK_REFERENCE_PATH` to it. The loader checks the SHA-256 before parsing and refuses a changed file.

## 5. Threat intelligence
- **Local feeds (work offline, no key):** download `https://feodotracker.abuse.ch/downloads/ipblocklist.csv` to `data/feeds/feodo_tracker.csv` and `https://check.torproject.org/torbulkexitlist` to `data/feeds/tor_exit_nodes.txt`. 1,304 indicators loaded; a Tor exit node returned `suspicious`, a public DNS server returned `not_found`.
- **AbuseIPDB (needs your own key):** the adapter exists and is tested with a mock transport only. Set `TI_EXTERNAL_ENABLED=true`, `TI_ENABLED_SOURCES=abuseipdb` and `ABUSEIPDB_API_KEY`. External lookups also need a per-query opt-in and pass the private-network shield first. The running API does not yet route investigations through external providers.
- **AlienVault OTX and VirusTotal (need your own keys):** adapters exist (`AlienVaultOTXProvider`, `VirusTotalProvider`) and are tested with a mock transport only; no live call has been made. Enable the same way: `TI_EXTERNAL_ENABLED=true`, list `alienvault_otx` and/or `virustotal` in `TI_ENABLED_SOURCES`, and set `ALIENVAULT_OTX_API_KEY` / `VIRUSTOTAL_API_KEY`. Types: IPv4, IPv6, domain, MD5/SHA-1/SHA-256 (no URLs). Verdicts are conservative: OTX gives `suspicious` when one or more pulses mention the indicator and `unknown` otherwise (never `malicious` or `benign`); VirusTotal gives `malicious` at 5 or more malicious engine detections, `suspicious` at 1 to 4 malicious or any suspicious detection, otherwise `unknown` (never `benign`). VirusTotal is held to the public quota of 4 requests per minute. Results are threat-intelligence context only and never corroborate observed evidence. Terms of use are UNVERIFIED: the owner must read each provider's terms before enabling it.
- MISP has no adapter.

## 6. Run the backend
```
set API_AUTH_ENABLED=true
set LLM_ENABLED=true
set OLLAMA_MODEL=qwen2.5:1.5b
.venv\Scripts\python.exe backend\run_local.py
```
`run_local.py` selects the Windows selector event loop. Without it every database call fails with "Psycopg cannot use the 'ProactorEventLoop'".
