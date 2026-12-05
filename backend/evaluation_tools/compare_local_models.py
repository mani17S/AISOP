"""
Run the SAME AI-on investigation with several local Ollama models and compare what the gate and claim verification let through.

For each model and each built-in scenario (the six demo scenarios and the three multi-source envelope scenarios, all synthetic), the
workflow runs exactly as the product does: deterministic analysis, the evidence-sufficiency gate, the gated model call, response parsing
and claim verification. Per incident it records the final status ("validated", "abstained" by the gate, or "fallback:<reason>" when
the model's output was rejected), the claims and how each was grounded, and wall-clock time. Local only: the provider is pinned to
127.0.0.1, nothing is sent to a cloud service. This measures schema compliance and grounding under AISOP's guardrails, not general
model quality, and the scenarios are small and synthetic.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\compare_local_models.py --models qwen2.5:1.5b qwen3:4b --out <file.json>
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

OLLAMA_URL = "http://127.0.0.1:11434"  # local only, by design


def scenarios() -> dict[str, tuple[list[Any], Any]]:
    from app.modules.correlation import demo_data as dd
    from app.modules.evidence_domains import scenarios as S

    out = {f"demo:{k}": (v["build"](), v.get("assets")) for k, v in sorted(dd.SCENARIOS.items())}
    for name in ("scenario_a_identity_cloud", "scenario_b_network_endpoint", "scenario_c_email_forensic"):
        out[f"envelope:{name}"] = (getattr(S, name)(), None)
    return out


async def run_model(model: str, num_ctx: int, timeout: int) -> list[dict[str, Any]]:
    from app.modules.correlation.workflow import run_workflow  # first: importing the provider module first is a circular import
    from app.modules.ai.providers.ollama.provider import OllamaProvider

    provider = OllamaProvider(base_url=OLLAMA_URL, model=model, timeout_seconds=timeout, num_ctx=num_ctx, max_retries=1, keep_alive="10m")
    rows = []
    for name, (records, assets) in scenarios().items():
        t0 = time.perf_counter()
        result = await run_workflow(records, assets=assets, provider=provider)
        elapsed = time.perf_counter() - t0
        for inc in result.incidents:
            out = inc.llm_result.output if inc.llm_result else None
            claims = list(getattr(out, "claims", None) or [])
            rows.append({
                "model": model, "scenario": name, "verdict": inc.assessment.verdict.value, "status": inc.llm_status,
                "claims": len(claims), "grounding": dict(Counter(c.grounding_status.value for c in claims)),
                "scenario_seconds": round(elapsed, 2),
            })
    return rows


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_model: dict[str, dict[str, Any]] = {}
    for model in sorted({r["model"] for r in rows}):
        rs = [r for r in rows if r["model"] == model]
        invoked = [r for r in rs if r["status"] == "validated" or r["status"].startswith("fallback:")]
        statuses = Counter(r["status"] for r in rs)
        grounding: Counter = Counter()
        for r in invoked:
            grounding.update(r["grounding"])
        scen_secs = {r["scenario"]: r["scenario_seconds"] for r in rs}
        by_model[model] = {
            "incidents": len(rs), "model_invoked": len(invoked),
            "validated": statuses.get("validated", 0),
            "validated_share_of_invoked": round(statuses.get("validated", 0) / len(invoked), 3) if invoked else None,
            "abstained_by_gate": statuses.get("abstained", 0), "statuses": dict(statuses), "claim_grounding": dict(grounding),
            "seconds_all_scenarios": round(sum(scen_secs.values()), 1),
        }
    return by_model


def main() -> int:
    ap = argparse.ArgumentParser(description="Compare local Ollama models under AISOP's gate and claim verification")
    ap.add_argument("--models", nargs="+", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--num-ctx", type=int, default=8192)
    ap.add_argument("--timeout", type=int, default=300)
    args = ap.parse_args()
    rows: list[dict[str, Any]] = []
    for model in args.models:
        rows += asyncio.run(run_model(model, args.num_ctx, args.timeout))
        args.out.write_text(json.dumps({"summary": summarise(rows), "incidents": rows}, indent=1), encoding="utf-8")  # partial results survive
    print(json.dumps(summarise(rows), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
