# Security parameters: database, language model, RAG and web application (2026-12-05)

One consolidated view for the 11 December review. It does not replace the detailed records it draws on:
`Security_Verification_Matrix.md` (2026-10-31 baseline), `Security_Test_Findings.md` (2026-11-20), `Security_Governance_Summary.md` (2026-11-24), `BOLA_IDOR_Verification_Report.md`, and the 2026-11-27 audit (11 leads fixed).

Status words: **TESTED 2026-12-05** (a unit test that checks it passed today: the full backend unit suite, 4,271 tests, passed in the gate run, and the nine security-focused suites, 186 tests, were run again after this document's changes: OWASP probes, BOLA, trust boundary and authentication, single gate, knowledge loader and chunker, embedder, retrieval, case synthesis, RAG metrics), **DOCUMENTED** (recorded earlier with evidence, not re-run today), **GAP** (missing or partial). "Supports" is not "compliant": no certification or external assessment has been made, and no new penetration test was run for this document.

## 1. Database (PostgreSQL 17 with pgvector)
| Parameter | Status | Detail |
|---|---|---|
| Least-privilege application role | DOCUMENTED | The demo stack connects as `aisop_app` (no superuser, createdb or createrole; DML only). The default `docker-compose.yml` and the `aisop_dev` database still use the superuser (SEC-F2, disclosed) |
| Parameterised queries only | DOCUMENTED | Static SQL in code; ORM parameters; injection probes in the OWASP suite |
| Case scoping of evidence (BOLA) | TESTED 2026-12-05 | A case the caller is not assigned to appears not to exist; unscoped raw evidence retrieval by id or hash is disabled |
| Evidence integrity | TESTED 2026-12-05 | Raw record kept verbatim with SHA-256; hash-chained investigation ledger (tamper-evident, not immutable) |
| Backup and restore | DOCUMENTED | Logical backup and an isolated restore drill recorded. GAP: no point-in-time recovery |
| Encryption at rest | GAP | Only what the database host provides; no key management service |
| Row-level security | GAP | Not used; scoping is enforced in the application |
| Default password fallback | GAP | The compose database has a default password fallback, bound to loopback only |

## 2. Language model (local Ollama by default)
| Parameter | Status | Detail |
|---|---|---|
| Local-first endpoint guard | DOCUMENTED (code: `modules/ai/llm/locality.py`, `core/config.py`) | A non-local `OLLAMA_BASE_URL` is refused unless `LLM_ALLOW_NON_LOCAL_ENDPOINT=true` |
| Model choice | DOCUMENTED | Any Ollama tag through `OLLAMA_MODEL`. Run on this machine: `qwen2.5:1.5b` (demo) and `qwen3:4b`. Others not run |
| Global AI switch | DOCUMENTED | With AI disabled no provider client is built and no model or embedding call is made; the deterministic investigation still runs |
| Single gate before any model call | TESTED 2026-12-05 | `GatedGenerator` is the only path; a test fails if production code calls a model's generate outside it |
| Prompt-injection posture | TESTED 2026-12-05 | System instructions and untrusted data are in separate roles; telemetry, knowledge, threat intelligence and analyst guidance are declared untrusted data, never instructions |
| Output handling | TESTED 2026-12-05 | Claims are verified against evidence; unsupported claims are labelled; report cells escape markup (SEC-F1 fixed) |
| Model output is never evidence | TESTED 2026-12-05 | Invariant enforced in the gate and the validator |
| Hosted provider | DOCUMENTED | Cloudflare Workers AI is opt-in only (`LLM_ALLOW_EXTERNAL_PROVIDER`), synthetic data, daily budget (ADR-016, owner confirmation still wanted). No silent cloud fallback |
| Model licences | GAP | Not reviewed |

## 3. RAG (knowledge retrieval)
| Parameter | Status | Detail |
|---|---|---|
| Source control for documents | TESTED 2026-12-05 | Path traversal blocked; Markdown-only whitelist; content hash per chunk |
| Embedding dimension check | TESTED 2026-12-05 | 768 dimensions asserted; a wrong dimension raises immediately |
| Atomic re-indexing | TESTED 2026-12-05 | Old chunks are kept unless the new chunks and embeddings succeed |
| Chunks are untrusted reference | TESTED 2026-12-05 | Placed in `<reference_knowledge>`, declared untrusted, never instructions; a chunk cannot become evidence |
| Retrieval quality | DOCUMENTED 2026-12-05 (manual run with the local embedding model; the unit tests cover only the metric arithmetic and labels) | 36 labelled questions. Production since 2026-12-05 is two-stage (cosine top 20, BM25 + reciprocal rank fusion, keep 5): Hit@1 0.917, Hit@3 1.0, MRR@5 0.958, Recall@5 0.944, nDCG@5 0.921; cosine-only was 0.833, 1.0, 0.912, 0.949, 0.889 (`docs/10_Research/RAG_Retrieval_Evaluation.md`; synthetic, self-authored set). On an independently written held-out set of 30 the two are roughly equal (Hit@1 0.833 vs 0.867, Hit@3 1.0 vs 0.933, MRR 0.917 both) |
| Re-ranker input safety | TESTED 2026-12-05 | The re-ranker only tokenises and counts chunk text (bounded to 20,000 characters per chunk), is deterministic, needs no model and makes no network call |
| **Similarity threshold in production** | **GAP (new, 2026-12-05)** | The investigation calls retrieval with `min_similarity` 0.0, so a question the knowledge base cannot answer still receives five chunks (8 of 8 in the evaluation). The SQL threshold exists but is not used. On the independent held-out set no single threshold separates the groups (unanswerable top similarity up to 0.72), so a threshold alone is not the fix. **Correction to `Security_Verification_Matrix.md` RAG-04**, which describes the threshold as preventing low-similarity chunks: true of the code path, not of the production call |
| **Case scoping of knowledge retrieval** | **Correction** | The knowledge base is shared reference material and the retriever applies no case filter. `Security_Verification_Matrix.md` RAG-01 says vector queries enforce tenant and case filters; that is not what the retriever does. Case evidence is scoped (section 1); knowledge chunks are not, by design, because they hold no case data |
| Poisoning of the knowledge base | GAP | Anyone who can write to `knowledge_base/` changes what the model reads. No signing or review step for knowledge documents |

## 4. Web application (the hosted product)
| Parameter | Status | Detail |
|---|---|---|
| Authentication | TESTED 2026-12-05 | API keys stored only as hashes, with expiry, lockout and a revoke script; failed keys and lockouts recorded as security events |
| Authorisation | TESTED 2026-12-05 | Global and case roles enforced on the server; client role selection grants nothing |
| MFA and session lifecycle | GAP | Not built (ADR-015 proposed). The single largest gap for a multi-user SaaS |
| Browser key storage | DOCUMENTED (SEC-F4) | The analyst key is in `sessionStorage`; mitigated by a strict CSP, no `innerHTML`, no third-party scripts |
| Security headers and CSP | DOCUMENTED (code: `middleware/security_headers.py`) | The production build's CSP still allows only localhost API origins; it needs `VITE_API_BASE_URL` set to the HTTPS API origin (prelaunch check fails until then) |
| Rate limiting | DOCUMENTED (SEC-F5) | 60 requests per minute, in process memory: does not span several workers. Run one worker or enforce at a reverse proxy |
| API documentation exposure | DOCUMENTED | `/docs` disabled outside development |
| Dependency advisories | DOCUMENTED | Python: none known on the pinned list (SEC-F8). Frontend: `vite` and `esbuild` development-server advisories open (SEC-F6, SEC-F7); not in the static production build; dev server bound to 127.0.0.1 |
| Transport security | GAP | No domain yet, so no TLS certificate or HSTS on a production host |
| Security monitoring | DOCUMENTED | Security Events page (probes, failed keys, lockouts, unknown paths, new-address key use); alert notification off by default and untested against a real receiver |

## 5. What to fix first before a public SaaS launch
1. Domain, TLS and the production API origin in the build (blocks deployment).
2. MFA and session lifecycle (ADR-015), or limit the hosted product to a single-operator demo with synthetic data and say so.
3. Least-privilege database role in every deployment, not only the demo stack; remove the default password fallback.
4. Decide a production `min_similarity` for retrieval on a larger, independently written question set.
5. Upgrade `vite` and `esbuild` after the review window.
