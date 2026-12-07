"""
RAG generation evaluation: what does a real local model do with the evidence and the retrieved knowledge, after AISOP's guardrails?

Retrieval was measured on its own (``score_rag_retrieval.py``). This tool measures the GENERATION side: per incident, the final
status, the claims the model made, how many cite real evidence, how many the verifier demoted or dropped, whether retrieved
knowledge was cited or referred to, a faithfulness proxy, abstention on insufficient evidence, and latency. Scoring is deterministic
string/identifier checks only: no LLM judge.

Two arms over the same synthetic scenarios (``SCENARIOS``):
  * ``no_rag``: ``run_workflow`` exactly as the product runs it (the correlation workflow has no knowledge retrieval).
  * ``rag``: ``run_workflow`` without a provider (deterministic analysis), then for each incident the real knowledge base
    (``knowledge_base/``, the production loader and chunker) is searched, the top 5 chunks are placed in the incident's
    ``InvestigationContext`` (new context SHA-256), the SINGLE gate ``evaluate_sufficiency`` is re-run on that context (the verdict
    must not change: knowledge is not evidence), and ``workflow._llm_for_incident`` runs the same prompt builder, GatedGenerator,
    parser, validator, claim verification and deterministic fallback as ``run_workflow``. Nothing in the product is modified.
Retrieval in the ``rag`` arm is lexical BM25 (``reranker.bm25_scores``) over all chunks with a query built from the incident's
deterministic facts (ATT&CK ids, event types, event titles), because only the generation models were authorised for this run, not
the embedding model. ``similarity_score`` is the BM25 score divided by the best score (1.0 for the top chunk), not a cosine.

Metric definitions (per incident; summarised per model and arm):
  * ``final_status``: ``llm_status`` of the workflow (validated, abstained, fallback:<reason>, skipped:..., disabled).
  * ``raw_claims``: claims in the model's raw JSON; ``final_claims``: claims in the output shown to the analyst.
  * ``dropped_claims``: raw minus final (all raw claims are dropped when the answer falls back to the deterministic output).
  * ``demoted_claims``: final claims whose grounding status is weaker than the status the model asked for (matched by position).
  * ``claims_valid_citation``: final claims citing at least one id and only ids of events in the incident context.
  * ``faithful_claims`` (the faithfulness proxy numerator): valid citation AND final grounding validated_reference or
    analyst_review_required AND no claim verification outcome contradicted / insufficient_evidence.
    ``faithfulness_proxy`` = faithful_claims / final_claims (None when there are no final claims).
  * ``strict_verified_claims``: valid citation AND grounding validated_reference AND verification outcome ``supported``.
  * ``knowledge_ids_cited_raw`` / ``_final``: claims whose supporting ids include a retrieved chunk id (chunks are reference, never
    evidence: such a claim must not stay validated_reference); ``knowledge_cited_validated`` counts the ones that did (expected 0).
  * ``knowledge_referenced_raw`` / ``_final``: the output text names a retrieved chunk's id, source document file name or section
    title (a proxy for "the answer used the retrieved knowledge").
  * abstention: for a scenario the deterministic gate rates INSUFFICIENT (batch or incident), ``abstention_correct`` means the provider
    was not invoked and no claim reached the output.
  * ``latency_s``: wall time of the provider call(s) for the incident.

Local only (127.0.0.1); synthetic data; small models. A proxy for faithfulness, not a human judgement of report quality.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\rag_generation_eval.py --models qwen2.5:1.5b --out <file.json>
    add ``--stand-in`` for the offline stand-in provider (no network), ``--arms rag`` to run one arm.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import time
import uuid
from collections import Counter, OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

OLLAMA_URL = "http://127.0.0.1:11434"  # local only, by design
TOP_K = 5  # investigation_service retrieves top_k=5
ARMS = ("no_rag", "rag")
_STATUS_RANK = {"validated_reference": 3, "analyst_review_required": 2, "unsupported": 1, "contradicted": 0}
_UNFAITHFUL_VERIFICATION = {"contradicted", "insufficient_evidence"}
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


# ── scenarios ─────────────────────────────────────────────────────────────────
def _scenarios() -> "OrderedDict[str, Callable[[], tuple[list[Any], Optional[dict[str, str]]]]]":
    from app.modules.correlation import demo_data as dd
    from app.modules.evidence_domains import scenarios as S

    out: "OrderedDict[str, Callable[[], tuple[list[Any], Optional[dict[str, str]]]]]" = OrderedDict()
    for name in ("intrusion_chain", "duplicates_and_near_duplicates", "contradiction", "unrelated_noise",
                 "insufficient_unparseable", "uncorroborated_single_alert"):
        out[f"demo.{name}"] = (lambda f=getattr(dd, name): (f(), dict(dd.ASSETS)))
    for name in ("scenario_a_identity_cloud", "scenario_b_network_endpoint", "scenario_c_email_forensic", "negative_duplicates",
                 "negative_analyst_only", "negative_unrelated", "negative_bad_times", "negative_unknown_type",
                 "negative_contradiction", "malformed_records"):
        out[f"domains.{name}"] = (lambda f=getattr(S, name): (f(), None))
    return out


# ── knowledge base and retrieval ──────────────────────────────────────────────
@dataclass(frozen=True)
class KChunk:
    chunk_id: uuid.UUID
    source_document: str
    section_title: str
    chunk_index: int
    content: str


def load_knowledge_chunks() -> list[KChunk]:
    """The real knowledge base through the production loader and chunker (no embedding, no database)."""
    from app.core.config import get_settings
    from app.modules.ai.knowledge.chunker import DocumentChunker
    from app.modules.ai.knowledge.loader import KnowledgeSourceLoader

    settings = get_settings()
    by_doc: "OrderedDict[str, list[Any]]" = OrderedDict()
    for sec in KnowledgeSourceLoader(settings).load_directory():
        by_doc.setdefault(sec.source_document, []).append(sec)
    chunker = DocumentChunker(settings)
    out = []
    for doc, secs in by_doc.items():
        for c in chunker.chunk_document(secs):
            out.append(KChunk(uuid.uuid5(uuid.NAMESPACE_URL, f"aisop-kb:{doc}#{c.chunk_index}"), c.source_document,
                              c.section_title or "General", c.chunk_index, c.content))
    return out


def incident_query(analysis: Any) -> str:
    """Deterministic retrieval query from the incident's own facts (ATT&CK ids, event types, titles)."""
    parts: list[str] = []
    for m in analysis.mitre:
        parts.append(m.technique_id)
    for e in analysis.context.events:
        parts += [e.event_type, e.summary]
    seen, terms = set(), []
    for p in parts:
        if p and p not in seen:
            seen.add(p)
            terms.append(p)
    return " ".join(terms)[:2000]


def retrieve(query: str, chunks: list[KChunk], top_k: int = TOP_K) -> list[tuple[KChunk, float]]:
    """Top ``top_k`` chunks by BM25 (positive scores only), with the score normalised to the best one."""
    from app.modules.ai.knowledge.reranker import bm25_scores

    scores = bm25_scores(query, [c.content for c in chunks])
    order = sorted((i for i, s in enumerate(scores) if s > 0), key=lambda i: (-scores[i], i))[:top_k]
    if not order:
        return []
    best = scores[order[0]]
    return [(chunks[i], round(scores[i] / best, 4)) for i in order]


def with_knowledge(context: Any, picked: list[tuple[KChunk, float]]) -> Any:
    """A copy of ``context`` carrying the chunks, revalidated by the schema and with its SHA-256 recomputed."""
    from app.modules.ai.context_builder.hasher import compute_context_sha256
    from app.schemas.investigation import InvestigationContext

    d = context.model_dump(mode="python")
    d["knowledge_chunks"] = [
        {"chunk_id": c.chunk_id, "source_document": c.source_document, "section_title": c.section_title,
         "chunk_index": c.chunk_index, "similarity_score": s, "content": c.content}
        for c, s in picked
    ]
    d["budget_metrics"]["knowledge_chunks_included"] = len(picked)
    d["reproducibility"]["selected_chunk_ids"] = [c.chunk_id for c, _ in picked]
    d["reproducibility"]["context_sha256"] = "a" * 64
    draft = InvestigationContext.model_validate(d)
    d["reproducibility"]["context_sha256"] = compute_context_sha256(draft)
    return InvestigationContext.model_validate(d)


def regate(result: Any, analysis: Any, context: Any) -> Any:
    """Re-run the single gate on the knowledge-bearing context with the incident's own contradiction findings (as ``analyze`` does)."""
    from app.modules.ai.guardrails.sufficiency_gate import evaluate_sufficiency

    return evaluate_sufficiency(context, _incident_candidates(result, analysis))


def _incident_candidates(result: Any, analysis: Any) -> tuple[Any, ...]:
    from app.modules.evidence_domains.bridge import is_machine
    from app.modules.evidence_domains.contradictions import detect_contradictions

    keys_in = {e.event_key for e in analysis.events}
    machine_obs = [o for o in result.observations if is_machine(o)]
    return tuple(c for c in detect_contradictions(machine_obs) if c.evidence_ids[0] in keys_in and c.evidence_ids[1] in keys_in)


# ── scoring (pure) ────────────────────────────────────────────────────────────
def _as_list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


def parse_raw(content: str) -> Optional[dict[str, Any]]:
    m = re.search(r"\{.*\}", (content or "").strip(), re.DOTALL)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except (json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _texts(d: dict[str, Any]) -> str:
    parts = [str(d.get("investigation_summary") or "")]
    for c in _as_list(d.get("claims")):
        if isinstance(c, dict):
            parts += [str(c.get("claim_text") or ""), str(c.get("analyst_notes") or "")]
    for h in _as_list(d.get("mitre_attack_hypotheses")):
        if isinstance(h, dict):
            parts.append(str(h.get("reasoning") or ""))
    for k in ("recommended_analyst_actions", "alternative_explanations", "uncertainty_and_data_gaps"):
        parts += [str(x) for x in _as_list(d.get(k))]
    return " ".join(parts).lower()


def _knowledge_markers(knowledge: list[dict[str, Any]]) -> set[str]:
    marks: set[str] = set()
    for k in knowledge:
        marks.add(str(k["chunk_id"]).lower())
        marks.add(Path(str(k["source_document"])).stem.lower())
        title = str(k.get("section_title") or "").strip().lower()
        if len(title) >= 8 and title != "general":  # short or generic titles would match by chance
            marks.add(title)
    return {m for m in marks if m}


def score_claims(raw: Optional[dict[str, Any]], final: Optional[dict[str, Any]], context_ids: set[str],
                 knowledge: list[dict[str, Any]], used_model_output: bool) -> dict[str, Any]:
    """Score one incident. ``raw``/``final`` are output-shaped dicts (None if absent); ids compared lower-case."""
    ctx = {i.lower() for i in context_ids}
    kids = {str(k["chunk_id"]).lower() for k in knowledge}
    marks = _knowledge_markers(knowledge)
    raw_claims = [c for c in _as_list((raw or {}).get("claims")) if isinstance(c, dict)]
    fin_claims = [c for c in _as_list((final or {}).get("claims")) if isinstance(c, dict)]

    def ids(c: dict[str, Any]) -> list[str]:
        return [str(i).lower() for i in _as_list(c.get("supporting_evidence_ids"))]

    def valid_citation(c: dict[str, Any]) -> bool:
        cited = ids(c)
        return bool(cited) and all(i in ctx for i in cited)

    def outcome(c: dict[str, Any]) -> Optional[str]:
        v = c.get("verification")
        return str(v.get("outcome")) if isinstance(v, dict) and v.get("outcome") is not None else None

    raw_valid = sum(valid_citation(c) for c in raw_claims)
    fin_valid = [valid_citation(c) for c in fin_claims]
    faithful = sum(1 for c, ok in zip(fin_claims, fin_valid)
                   if ok and c.get("grounding_status") in ("validated_reference", "analyst_review_required")
                   and outcome(c) not in _UNFAITHFUL_VERIFICATION)
    strict = sum(1 for c, ok in zip(fin_claims, fin_valid)
                 if ok and c.get("grounding_status") == "validated_reference" and outcome(c) == "supported")
    demoted = 0
    if used_model_output:
        for r, f in zip(raw_claims, fin_claims):
            asked = _STATUS_RANK.get(str(r.get("grounding_status") or "validated_reference"), 3)
            if _STATUS_RANK.get(str(f.get("grounding_status")), 0) < asked:
                demoted += 1
    k_raw = sum(1 for c in raw_claims if kids & set(ids(c)))
    k_fin = [c for c in fin_claims if kids & set(ids(c))]
    raw_text, fin_text = (_texts(raw) if raw else ""), (_texts(final) if final else "")
    return {
        "raw_claims": len(raw_claims),
        "raw_claims_valid_citation": raw_valid,
        "final_claims": len(fin_claims),
        "dropped_claims": max(len(raw_claims) - len(fin_claims), 0) if used_model_output else len(raw_claims),
        "demoted_claims": demoted,
        "claims_valid_citation": sum(fin_valid),
        "faithful_claims": faithful,
        "faithfulness_proxy": round(faithful / len(fin_claims), 4) if fin_claims else None,
        "strict_verified_claims": strict,
        "grounding_final": dict(Counter(str(c.get("grounding_status")) for c in fin_claims)),
        "verification_final": dict(Counter(outcome(c) or "none" for c in fin_claims)),
        "knowledge_ids_cited_raw": k_raw,
        "knowledge_ids_cited_final": len(k_fin),
        "knowledge_cited_validated": sum(1 for c in k_fin if c.get("grounding_status") == "validated_reference"),
        "knowledge_referenced_raw": bool(knowledge) and any(m in raw_text for m in marks),
        "knowledge_referenced_final": bool(knowledge) and any(m in fin_text for m in marks),
    }


# ── run ───────────────────────────────────────────────────────────────────────
class TimingRecorder:
    """Delegating wrapper that keeps (request, response, seconds). Reached ONLY through ``GatedGenerator`` inside the workflow."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: list[tuple[Any, Any, float]] = []

    @property
    def model_name(self) -> str:
        return self._inner.model_name

    async def generate(self, request: Any) -> Any:
        response, t0 = None, time.perf_counter()
        try:
            response = await self._inner.generate(request)
            return response
        finally:
            self.calls.append((request, response, time.perf_counter() - t0))

    async def health(self) -> Any:
        return await self._inner.health()


def _request_investigation_id(request: Any) -> Optional[str]:
    try:
        return str(request.response_schema["properties"]["investigation_id"]["const"])
    except (AttributeError, KeyError, TypeError):
        return None


async def run_scenario(provider: Any, name: str, records: list[Any], assets: Optional[dict[str, str]], arm: str,
                       chunks: list[KChunk]) -> list[dict[str, Any]]:
    from app.modules.correlation import workflow as wf

    recorder = TimingRecorder(provider)
    if arm == "no_rag":
        result = await wf.run_workflow(records, assets=assets, provider=recorder)
        verdicts_before = None
    else:
        result = await wf.run_workflow(records, assets=assets, provider=None)  # deterministic analysis only
        verdicts_before = [a.assessment.verdict.value for a in result.incidents]
        for position, analysis in enumerate(result.incidents):
            picked = retrieve(incident_query(analysis), chunks)
            analysis.context = with_knowledge(analysis.context, picked)
            analysis.assessment = regate(result, analysis, analysis.context)
            if position >= wf.MAX_LLM_INCIDENTS:
                analysis.llm_status = "skipped:llm_incident_limit"
            else:
                await wf._llm_for_incident(analysis, recorder)
    rows: list[dict[str, Any]] = []
    if not result.incidents:
        batch = result.batch_assessment.verdict.value if result.batch_assessment else None
        rows.append({"model": provider.model_name, "arm": arm, "scenario": name, "incident_id": None, "verdict": batch,
                     "final_status": "abstained_batch", "model_invoked": bool(recorder.calls), "latency_s": 0.0,
                     "insufficient": batch == "insufficient",
                     "abstention_correct": (not recorder.calls) if batch == "insufficient" else None,
                     **score_claims(None, None, set(), [], False)})
        return rows
    by_inv: dict[Optional[str], list[tuple[Any, Any, float]]] = {}
    for req, resp, secs in recorder.calls:
        by_inv.setdefault(_request_investigation_id(req), []).append((req, resp, secs))
    for i, a in enumerate(result.incidents):
        calls = by_inv.get(str(a.context.investigation_id), [])
        resp = next((r for _, r, _ in reversed(calls) if r is not None), None)
        raw = parse_raw(resp.content) if resp is not None else None
        out = a.llm_result.output.model_dump(mode="json") if a.llm_result else None
        used_model = a.llm_status == "validated"
        knowledge = [k.model_dump(mode="json") for k in a.context.knowledge_chunks]
        verdict = a.assessment.verdict.value
        scored = score_claims(raw, out if used_model else (out or None), {str(e.event_uuid) for e in a.context.events},
                              knowledge, used_model)
        rows.append({
            "model": provider.model_name, "arm": arm, "scenario": name, "incident_id": str(a.incident.incident_id),
            "events": len(a.context.events), "verdict": verdict,
            "verdict_changed_by_knowledge": (verdicts_before[i] != verdict) if verdicts_before is not None else None,
            "final_status": a.llm_status, "decision": a.llm_result.decision.value if a.llm_result else None,
            "violations": sorted({v.rule_id for v in (a.llm_result.violations if a.llm_result else [])}),
            "model_invoked": bool(calls), "calls": len(calls), "latency_s": round(sum(s for _, _, s in calls), 2),
            "knowledge_chunks": [{"source": k["source_document"], "section": k["section_title"], "score": k["similarity_score"]}
                                 for k in knowledge],
            "insufficient": verdict == "insufficient",
            "abstention_correct": (not calls and not (out or {}).get("claims")) if verdict == "insufficient" else None,
            **scored,
            "raw_excerpt": (resp.content[:500] if resp is not None else None),
        })
    return rows


async def run_all(provider: Any, arms: tuple[str, ...] = ARMS, chunks: Optional[list[KChunk]] = None,
                  only: Optional[list[str]] = None) -> list[dict[str, Any]]:
    from app.modules.correlation.workflow import run_workflow  # noqa: F401  first: avoids a circular import via the provider

    chunks = load_knowledge_chunks() if chunks is None else chunks
    rows: list[dict[str, Any]] = []
    for name, make in _scenarios().items():
        if only and name not in only:
            continue
        for arm in arms:
            records, assets = make()
            rows += await run_scenario(provider, name, records, assets, arm, chunks)
    return rows


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in sorted({(r["model"], r["arm"]) for r in rows}):
        rs = [r for r in rows if (r["model"], r["arm"]) == key]
        inv = [r for r in rs if r["model_invoked"]]
        fin = sum(r["final_claims"] for r in rs)
        raw = sum(r["raw_claims"] for r in rs)
        ins = [r for r in rs if r["insufficient"]]
        lat = sorted(r["latency_s"] for r in inv)
        out[f"{key[0]} | {key[1]}"] = {
            "scenarios": len({r["scenario"] for r in rs}),
            "incidents_or_batches": len(rs),
            "model_invoked": len(inv),
            "statuses": dict(Counter(r["final_status"] for r in rs)),
            "raw_claims": raw,
            "raw_claims_valid_citation": sum(r["raw_claims_valid_citation"] for r in rs),
            "final_claims": fin,
            "dropped_claims": sum(r["dropped_claims"] for r in rs),
            "demoted_claims": sum(r["demoted_claims"] for r in rs),
            "claims_valid_citation": sum(r["claims_valid_citation"] for r in rs),
            "faithful_claims": sum(r["faithful_claims"] for r in rs),
            "faithfulness_proxy_pooled": round(sum(r["faithful_claims"] for r in rs) / fin, 4) if fin else None,
            "strict_verified_claims": sum(r["strict_verified_claims"] for r in rs),
            "raw_citation_validity_pooled": round(sum(r["raw_claims_valid_citation"] for r in rs) / raw, 4) if raw else None,
            "incidents_with_knowledge": sum(1 for r in rs if r.get("knowledge_chunks")),
            "knowledge_referenced_raw": sum(bool(r["knowledge_referenced_raw"]) for r in rs),
            "knowledge_referenced_final": sum(bool(r["knowledge_referenced_final"]) for r in rs),
            "knowledge_ids_cited_raw": sum(r["knowledge_ids_cited_raw"] for r in rs),
            "knowledge_cited_validated": sum(r["knowledge_cited_validated"] for r in rs),  # expected 0
            "verdict_changed_by_knowledge": sum(1 for r in rs if r.get("verdict_changed_by_knowledge")),  # expected 0
            "insufficient_cases": len(ins),
            "abstention_correct": sum(1 for r in ins if r["abstention_correct"]),
            "latency_s_median": lat[len(lat) // 2] if lat else None,
            "latency_s_max": lat[-1] if lat else None,
            "latency_s_total": round(sum(lat), 1),
        }
    return out


class StandInProvider:
    """Offline stand-in (no network): one claim citing a real event, one citing a fake id, one citing the first retrieved chunk id
    (when chunks are present), and a summary naming the first chunk's source document. Reached only through the workflow."""

    def __init__(self, name: str = "stand-in") -> None:
        self._name = name

    @property
    def model_name(self) -> str:
        return self._name

    async def health(self) -> Any:
        from app.schemas.ai import ProviderHealthResponse

        return ProviderHealthResponse(status="healthy", model=self._name, provider="stand-in")

    async def generate(self, request: Any) -> Any:
        from app.schemas.ai import LLMResponse

        prompt = request.messages[-1].content
        inv = request.response_schema["properties"]["investigation_id"]["const"]
        events = re.findall(r'<event uuid="([0-9a-f-]{36})"', prompt)
        chunk = re.search(r'<chunk id="([0-9a-f-]{36})" source="([^"]+)"', prompt)

        def claim(text: str, ids: list[str]) -> dict[str, Any]:
            return {"claim_text": text, "category": "observed_fact", "supporting_evidence_ids": ids, "references_exist": True,
                    "grounding_status": "validated_reference", "confidence": 0.9, "analyst_notes": None, "assertions": []}

        claims = [claim("An event was observed on the host.", events[:1]),
                  claim("A second event was observed.", ["00000000-0000-4000-8000-00000000feed"])]
        summary = "Activity observed in the supplied telemetry events."
        if chunk:
            claims.append(claim("The playbook describes this activity.", [chunk.group(1)]))
            summary += f" See {Path(chunk.group(2)).stem}."
        answer = {"investigation_id": inv, "model_identifier": self._name, "investigation_summary": summary, "claims": claims,
                  "mitre_attack_hypotheses": [], "alternative_explanations": ["Administrator activity."],
                  "recommended_analyst_actions": ["Review the cited events."], "uncertainty_and_data_gaps": [],
                  "overall_grounding_score": 1.0}
        return LLMResponse(content=json.dumps(answer), model=self._name)


async def run_model(model: str, num_ctx: int, timeout: int, arms: tuple[str, ...], only: Optional[list[str]]) -> list[dict[str, Any]]:
    from app.modules.correlation.workflow import run_workflow  # noqa: F401  first: importing the provider first is a circular import
    from app.modules.ai.providers.ollama.provider import OllamaProvider

    provider = OllamaProvider(base_url=OLLAMA_URL, model=model, timeout_seconds=timeout, num_ctx=num_ctx, max_retries=1, keep_alive="10m")
    return await run_all(provider, arms, only=only)


def main() -> int:
    ap = argparse.ArgumentParser(description="RAG generation evaluation of local Ollama models under AISOP's guardrails")
    ap.add_argument("--models", nargs="+", default=[])
    ap.add_argument("--stand-in", action="store_true", help="also run the offline stand-in provider (no network)")
    ap.add_argument("--arms", nargs="+", choices=ARMS, default=list(ARMS))
    ap.add_argument("--only", nargs="*", default=None, help="scenario names to run (default: all)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--num-ctx", type=int, default=8192)
    ap.add_argument("--timeout", type=int, default=300)
    args = ap.parse_args()
    if not args.models and not args.stand_in:
        ap.error("give --models and/or --stand-in")
    from loguru import logger  # the product logs every claim normalisation at DEBUG; keep the console readable

    logger.remove()
    logger.add(sys.stderr, level="WARNING")
    rows: list[dict[str, Any]] = []
    arms = tuple(args.arms)
    for model in (["stand-in"] if args.stand_in else []) + list(args.models):
        t0 = time.perf_counter()
        rows += asyncio.run(run_all(StandInProvider(), arms, only=args.only) if model == "stand-in"
                            else run_model(model, args.num_ctx, args.timeout, arms, args.only))
        print(f"{model}: {time.perf_counter() - t0:.0f} s", file=sys.stderr)
        args.out.write_text(json.dumps({"summary": summarise(rows), "top_k": TOP_K, "retrieval": "bm25_lexical_over_real_kb",
                                        "rows": rows}, indent=1, default=str), encoding="utf-8")  # partial results survive
    print(json.dumps(summarise(rows), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
