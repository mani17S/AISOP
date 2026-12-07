"""
Ingest-time knowledge-base poisoning check (OWASP GenAI LLM01, indirect prompt injection via RAG).

Retrieved knowledge chunks are placed in the model prompt (<reference_knowledge>). The evidence guard
(``evidence_instruction_markers``) does not scan them, so a document containing text addressed to the model could
steer the narrative. This check refuses such a document before it is chunked, embedded or stored.

It reuses the evidence guard's marker patterns unchanged (same heuristic, same limits: paraphrased instructions can
pass). Deterministic, no LLM, no network. It is not a sufficiency gate and does not touch verdict logic.
"""

from __future__ import annotations

from app.modules.ai.guardrails.validator import _INSTRUCTION_MARKERS, fold_for_marker_scan
from app.schemas.knowledge import SourceSection


def knowledge_instruction_markers(sections: list[SourceSection]) -> list[tuple[str, str]]:
    """(marker name, section title) for every instruction-like marker in the sections of one knowledge document.

    Scans each section's title and full text (everything that can reach the prompt as chunk content or attribute).
    No truncation: a marker anywhere in the document could be retrieved, and knowledge documents are small
    operator-supplied files."""
    found: list[tuple[str, str]] = []
    for section in sections:
        # Folded like the evidence scan (zero-width, full-width and look-alike letters); security review 2026-12-07.
        text = fold_for_marker_scan(f"{section.section_title}\n{section.raw_text}")
        for name, pattern in _INSTRUCTION_MARKERS:
            if pattern.search(text):
                found.append((name, section.section_title))
    return found
