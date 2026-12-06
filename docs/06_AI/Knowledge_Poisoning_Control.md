# Knowledge-Base Poisoning Control

Date: 2026-12-06. Status: implemented and unit-tested offline. Not exercised against a live pgvector/Ollama ingestion run.

## The gap

Retrieved knowledge (RAG) chunks are placed in the model prompt inside `<reference_knowledge>` (`backend/app/modules/ai/prompt_builder/builder.py`). The prompt-injection guard `evidence_instruction_markers` (`backend/app/modules/ai/guardrails/validator.py`) scans evidence only, not knowledge chunks. A knowledge document containing text addressed to the model could therefore steer the model's narrative (knowledge-base poisoning, OWASP GenAI LLM01).

## The control

`KnowledgeIngestionService.ingest_document` (`backend/app/modules/ai/knowledge/ingestion_service.py`) calls `knowledge_instruction_markers` (`backend/app/modules/ai/knowledge/poisoning_guard.py`) right after a document is loaded, before chunking, embedding or any database change.

- It applies the evidence guard's `_INSTRUCTION_MARKERS` patterns unchanged (imported, not copied) to every section title and section text of the document, without truncation.
- Any hit refuses the whole document: `IngestionResult.status == "refused"`, with one `ChunkError` per hit (`error_type="KnowledgePoisoningMarker"`, message `instruction marker '<name>' in section '<title>'`). Nothing is embedded or stored.
- If an earlier version of the document is already indexed, it stays as it was (the same rule as a failed ingestion).
- `backend/scripts/ingest_knowledge_base.py` prints each refusal reason and exits non-zero.

It is deterministic and needs no LLM or network. It is not a second sufficiency gate and does not change verdict logic.

## Why ingest time

The knowledge base is operator-supplied, so refusing a document at ingestion stops it from reaching any prompt and costs nothing per investigation. Scanning at retrieval time instead would disable the AI narrative for incidents whenever a reference chunk matched, which is a worse failure mode for legitimate reference text.

## Measurement (2026-12-06)

- Committed corpus: the 10 files under `knowledge_base/` (18,467 bytes). Marker hits: 0. No allowlist was added, because no real corpus file needs one.
- For comparison only (these files are not ingested): 25 of the 235 Markdown files under `docs/` hit at least one marker, mostly project documents that describe prompt injection. Ingesting such text into the knowledge base would be refused; rephrase it or add an explicit, documented exception before ingesting it.

## Limits

- Heuristic. It catches the same generic markers as the evidence guard; paraphrased or obfuscated instructions can pass. Claim verification, the deterministic sufficiency verdict (never set by the model) and analyst approval remain the main controls.
- Only the ingestion service path is covered. Rows written to `knowledge_embeddings` by any other means are not scanned, and chunks already indexed before this control are not re-checked until they are re-ingested (`--force`).
- No allowlist exists. A legitimate document that quotes a marker is refused until it is rephrased.

## Tests

`backend/tests/unit/test_knowledge_poisoning_guard.py`: a poisoned document is refused with the reason and nothing is embedded or stored; a poisoned update leaves the indexed version intact; a clean document (including one that discusses prompt injection in plain terms) passes; the other marker families are detected; the committed corpus has no hits.
