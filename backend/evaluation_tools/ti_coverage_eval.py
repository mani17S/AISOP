#!/usr/bin/env python3
"""
Threat-intelligence coverage, measured offline on the product's own extraction and enrichment code.

Question: of the indicators AISOP extracts, how many does its local threat-intelligence layer have anything to say about, and does
that context ever change a sufficiency verdict or an ATT&CK mapping (it must not: TI is context, never observed evidence, ADR-011)?

Data: (a) synthetic scenarios: the 20 hand-authored ground-truth scenarios (``datasets/ground_truth``) and the three evidence-domain
scenarios (``evidence_domains/scenarios.py``); (b) the 80 readable OTRF Security-Datasets captures under ``D:/AISOP-Reference-Data``
(the same files as ``score_attack_datasets.py``), skipped with a note if they are not on this host.

Feeds: the offline feed directory the app loads (``data/feeds``, ``LOCAL_TI_FEED_DIR``), with the app's default freshness limit. No
external provider is constructed or called: no network, no model, no database.

Two product paths are measured, because they enrich different things:
- ``engine`` path (case and investigation services): ``InvestigationQueryService.enrich_entities_with_threat_intel`` with
  ``LocalThreatIntelEngine`` over each incident's context entities (``ip``, ``domain``, ``file_hash``). Offline the context entities
  come from ``analyze()``; in the running app they come from the stored extracted entities, so this is the closest offline proxy.
- ``multi_source`` path: ``analyze(..., indicators=LocalFeedIndicatorProvider)``, which enriches entities on canonical observations
  and (since 2026-12-07 v2) the validated typed-field ``indicators`` of Sysmon / Windows Security events (public IPs only, domains,
  hashes; URLs are not looked up by the local provider).

Verdict invariance is checked twice per path: with the real feeds and with a PLANTED CONTROL that lists every extracted indicator as
malicious (in memory only, never written as a feed), so the check is not trivially passed because nothing matched.

    .venv\\Scripts\\python.exe backend\\evaluation_tools\\ti_coverage_eval.py --out D:\\AISOP-Backups\\AISOP_Dev_Logs\\ti_coverage_eval_20261207.json
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

IOC_BUCKETS = ("ip_public", "ip_private_or_reserved", "domain", "file_hash", "url")
ENGINE_TYPES = frozenset({"ip", "domain", "file_hash"})  # the types the case/investigation path sends to the engine
MAX_CHANGES_LISTED = 20


# ── pure counting logic (unit-tested) ────────────────────────────────────────────────────────────────────────────────────────


def ioc_bucket(entity_type: str, value: str) -> Optional[str]:
    """Reporting bucket for an extracted entity, or ``None`` if it is not an indicator type (host, user, process, ...)."""
    if entity_type == "ip":
        try:
            return "ip_public" if ipaddress.ip_address(value).is_global else "ip_private_or_reserved"
        except ValueError:
            return None
    if entity_type in ("domain", "file_hash", "url"):
        return entity_type
    return None


class Coverage:
    """Distinct indicators per bucket, which feeds matched each, and incidents with at least one match."""

    def __init__(self) -> None:
        self.iocs: dict[tuple[str, str], set[str]] = {}
        self.incidents = 0
        self.incidents_with_hit = 0

    def add_ioc(self, entity_type: str, value: str, feeds: Iterable[str] = ()) -> None:
        bucket = ioc_bucket(entity_type, value)
        if bucket is None:
            return
        self.iocs.setdefault((bucket, value.lower()), set()).update(feeds)

    def add_incident(self, has_hit: bool) -> None:
        self.incidents += 1
        self.incidents_with_hit += int(bool(has_hit))

    def as_dict(self) -> dict[str, Any]:
        by_type: dict[str, dict[str, Any]] = {}
        for bucket in IOC_BUCKETS:
            keys = [k for k in self.iocs if k[0] == bucket]
            hits = sum(1 for k in keys if self.iocs[k])
            by_type[bucket] = {"distinct": len(keys), "with_hit": hits, "fraction_with_hit": round(hits / len(keys), 4) if keys else None}
        per_feed: Counter = Counter(f for feeds in self.iocs.values() for f in feeds)
        total = len(self.iocs)
        total_hits = sum(1 for v in self.iocs.values() if v)
        return {
            "iocs_distinct": total, "iocs_with_hit": total_hits, "fraction_with_hit": round(total_hits / total, 4) if total else None,
            "by_type": by_type, "distinct_iocs_hit_per_feed": dict(sorted(per_feed.items())),
            "incidents": self.incidents, "incidents_with_hit": self.incidents_with_hit,
        }


class VerdictCheck:
    """Compares per-incident outcomes with TI off against TI on. Any difference is a violation of ADR-011."""

    def __init__(self) -> None:
        self.compared = 0
        self.changed: list[dict[str, Any]] = []
        self.incident_count_mismatch: list[str] = []

    def compare(self, unit: str, off: list[tuple], on: list[tuple]) -> None:
        if len(off) != len(on):
            self.incident_count_mismatch.append(unit)
            return
        for i, (a, b) in enumerate(zip(off, on)):
            self.compared += 1
            if a != b:
                self.changed.append({"unit": unit, "incident_index": i, "off": list(map(str, a)), "on": list(map(str, b))})

    def as_dict(self) -> dict[str, Any]:
        return {"incidents_compared": self.compared, "changed": len(self.changed), "units_with_incident_count_mismatch": self.incident_count_mismatch,
                "examples": self.changed[:MAX_CHANGES_LISTED],
                "invariant_held": not self.changed and not self.incident_count_mismatch}


def incident_signature(inc: Any) -> tuple:
    """What TI must never change: verdict, reason codes, assessment digest and the ATT&CK techniques."""
    a = inc.assessment
    return (a.verdict.value, tuple(a.reason_codes), a.assessment_sha256, tuple(sorted({m.technique_id for m in inc.mitre})))


# ── product calls ────────────────────────────────────────────────────────────────────────────────────────────────────────────


def load_feeds(feed_dir: Path) -> Any:
    from app.core.config import Settings
    from app.modules.threatintel.feeds.manager import LocalFeedManager

    # the configured DEFAULT freshness limit, read from the class so no environment file is loaded
    hours = Settings.model_fields["LOCAL_TI_MAX_FEED_AGE_HOURS"].default
    manager = LocalFeedManager()
    manager.load_feeds_from_directory(feed_dir, max_age_seconds=hours * 3600.0)
    return manager


def feed_summary(manager: Any) -> list[dict[str, Any]]:
    out = []
    for m in manager.list_feed_metadata():
        out.append({"feed": m.feed_name, "indicators": sum(1 for _ in manager._feed_records.get(m.feed_name, {})),  # noqa: SLF001 - read only
                    "retrieved_at": m.retrieved_at.isoformat(), "stale_at_run": manager.is_stale(m.feed_name)})
    return out


def planted_provider(result: Any) -> Any:
    """Positive control for the multi-source path: every eligible observed indicator is 'listed'. In memory only."""
    from app.modules.evidence_domains.ti import IndicatorMatch, StaticIndicatorSet

    table = StaticIndicatorSet()
    for inc in result.incidents:
        for o in inc.observations:
            for t, v in o.entities:
                table.add(t, v, IndicatorMatch(source="planted control", description="planted control, not a real feed", source_id="planted"))
        for e in inc.events:  # typed-field indicators of Sysmon / Windows Security events
            for t, v in e.indicators:
                table.add(t, v, IndicatorMatch(source="planted control", description="planted control, not a real feed", source_id="planted"))
    return table


async def measure_unit(unit: str, records: list[Any], provider: Any, qsvc: Any, cov: dict[str, Coverage], checks: dict[str, VerdictCheck]) -> dict[str, Any]:
    from app.modules.ai.context_builder.context_builder import _normalize_ti_item  # the product's own conversion
    from app.modules.ai.guardrails.sufficiency_gate import evaluate_sufficiency
    from app.modules.correlation.workflow import analyze
    from app.modules.threatintel.models import ThreatIntelLookupStatus
    from app.schemas.investigation import ContextTIFindingItem, ContextTIThreatState, ContextTIVerdict

    keys = [uuid.uuid4() for _ in records]  # fixed across the runs so the outcomes are comparable
    digests: list[Optional[str]] = [None] * len(records)
    t0 = time.perf_counter()
    off = analyze(records, digests=digests, event_keys=keys)
    on = analyze(records, digests=digests, event_keys=keys, indicators=provider)
    control = analyze(records, digests=digests, event_keys=keys, indicators=planted_provider(off))
    checks["multi_source_real_feeds"].compare(unit, [incident_signature(i) for i in off.incidents], [incident_signature(i) for i in on.incidents])
    checks["multi_source_planted_control"].compare(unit, [incident_signature(i) for i in off.incidents], [incident_signature(i) for i in control.incidents])

    ms_hit = eng_hit = 0
    control_enriched = sum(len(i.enrichments) for i in control.incidents)
    for inc in on.incidents:
        # multi-source path: eligible observation entities, matched or not
        enriched = {e.entity: {m.source_id or m.source for m in e.matches} for e in inc.enrichments}
        for o in inc.observations:
            if not o.counts_for_corroboration:
                continue
            for t, v in o.entities:
                cov["multi_source"].add_ioc(t, v, enriched.get((t, v), ()))
        for e in inc.events:  # typed-field indicators of Sysmon / Windows Security events
            for t, v in e.indicators:
                cov["multi_source"].add_ioc(t, v, enriched.get((t, v), ()))
        cov["multi_source"].add_incident(bool(inc.enrichments))
        ms_hit += int(bool(inc.enrichments))

        # engine path (case / investigation services)
        findings = []
        any_hit = False
        for ent in inc.context.entities:
            if ent.entity_type not in ENGINE_TYPES:
                continue
            got = await qsvc.enrich_entities_with_threat_intel([ent])
            feeds: set[str] = set()
            for f in got:
                findings.append(f)
                if f.status == ThreatIntelLookupStatus.SUCCESS:
                    feeds.update(s.get("source_feed") for s in (f.sources or []) if isinstance(s, dict) and s.get("source_feed"))
            any_hit |= bool(feeds)
            cov["engine"].add_ioc(ent.entity_type, ent.entity_value, feeds)
        cov["engine"].add_incident(any_hit)
        eng_hit += int(any_hit)

        # gate invariance on the engine path: the same context with and without TI findings
        base = evaluate_sufficiency(inc.context)
        with_real = evaluate_sufficiency(inc.context.model_copy(update={"threat_intel": [_normalize_ti_item(f) for f in findings]}))
        planted = [ContextTIFindingItem(observable=e.entity_value, observable_type=e.entity_type, verdict=ContextTIVerdict.MALICIOUS,
                                        threat_state=ContextTIThreatState.ACTIVE, source_feeds=["planted"], confidence=1.0)
                   for e in inc.context.entities if e.entity_type in ENGINE_TYPES]
        with_planted = evaluate_sufficiency(inc.context.model_copy(update={"threat_intel": planted}))
        sig = lambda a: (a.verdict.value, tuple(a.reason_codes), a.assessment_sha256)  # noqa: E731
        checks["engine_real_feeds"].compare(unit, [sig(base)], [sig(with_real)])
        checks["engine_planted_control"].compare(unit, [sig(base)], [sig(with_planted)])

    return {"unit": unit, "records": len(records), "accepted": len(on.normalization.events), "incidents": len(on.incidents),
            "incidents_with_hit_multi_source": ms_hit, "incidents_with_hit_engine": eng_hit,
            "planted_control_enrichments": control_enriched, "seconds": round(time.perf_counter() - t0, 2)}


# ── data ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────


def synthetic_units() -> list[tuple[str, list[Any]]]:
    from app.modules.evidence_domains.scenarios import SCENARIOS

    units: list[tuple[str, list[Any]]] = []
    for path in sorted(p for d in ("atomic", "chain", "benign", "adversarial") for p in (ROOT / "datasets" / "ground_truth" / d).glob("SCN-*.json")):
        sc = json.loads(path.read_text(encoding="utf-8"))
        # bare Sysmon fields: add the provider marker a real sensor carries (as score_attack_mapping.py does); no value is changed
        units.append((sc["scenario_id"], [{**e, "provider": "microsoft-windows-sysmon"} for e in sc["raw_telemetry_events"]]))
    for name, build in sorted(SCENARIOS.items()):
        units.append((f"evidence_domain_scenario_{name}", build()))
    return units


def otrf_units() -> tuple[list[tuple[str, Path]], Optional[str]]:
    from evaluation_tools.score_attack_datasets import DATA, SPLIT

    if not SPLIT.is_file():
        return [], f"{SPLIT} not found on this host"
    out = []
    for d in json.loads(SPLIT.read_text(encoding="utf-8")):
        folder = DATA / f"otrf_{d['side']}_20261124" / d["id"]
        if folder.is_dir():
            out.append((d["id"], folder))
    return out, None


async def run(feed_dir: Path, include_otrf: bool) -> dict[str, Any]:
    from app.modules.evidence_domains.ti import LocalFeedIndicatorProvider
    from app.modules.threatintel.local_engine import LocalThreatIntelEngine
    from app.services.query_service import InvestigationQueryService
    from evaluation_tools.score_attack_datasets import load_records

    manager = load_feeds(feed_dir)
    provider = LocalFeedIndicatorProvider(manager)
    qsvc = InvestigationQueryService(threat_intel_engine=LocalThreatIntelEngine(feed_manager=manager))
    corpora: dict[str, Any] = {}

    async def corpus(name: str, units: Iterable[tuple[str, Any]], loader) -> None:
        cov = {"engine": Coverage(), "multi_source": Coverage()}
        checks = {k: VerdictCheck() for k in ("engine_real_feeds", "engine_planted_control", "multi_source_real_feeds", "multi_source_planted_control")}
        rows = []
        for unit, src in units:
            records = loader(src)
            if not records:
                rows.append({"unit": unit, "status": "unreadable_or_empty"})
                continue
            try:
                rows.append(await measure_unit(unit, records, provider, qsvc, cov, checks))
            except Exception as exc:  # noqa: BLE001 - a failing unit is reported, never skipped silently
                rows.append({"unit": unit, "error": type(exc).__name__, "detail": str(exc)[:200]})
            print(json.dumps(rows[-1]), flush=True)
        ok = [r for r in rows if "incidents" in r]
        corpora[name] = {
            "units": len(rows), "units_measured": len(ok), "units_failed_or_empty": len(rows) - len(ok),
            "records": sum(r["records"] for r in ok), "accepted": sum(r["accepted"] for r in ok),
            "coverage": {k: v.as_dict() for k, v in cov.items()},
            "verdict_invariance": {k: v.as_dict() for k, v in checks.items()},
            "planted_control_enrichments": sum(r["planted_control_enrichments"] for r in ok),
            "per_unit": rows,
        }

    await corpus("synthetic", synthetic_units(), lambda recs: recs)
    otrf_note = None
    if include_otrf:
        units, otrf_note = otrf_units()
        await corpus("otrf_public_captures", units, lambda folder: load_records(folder)[0])
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(), "feed_dir": str(feed_dir), "feeds": feed_summary(manager),
        "external_providers_called": False, "otrf_note": otrf_note, "corpora": corpora,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline threat-intelligence coverage (local feeds only, no network)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--feed-dir", type=Path, default=ROOT / "data" / "feeds")
    ap.add_argument("--synthetic-only", action="store_true")
    args = ap.parse_args()
    report = asyncio.run(run(args.feed_dir, include_otrf=not args.synthetic_only))
    args.out.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    brief = {name: {"coverage": c["coverage"], "invariant_held": {k: v["invariant_held"] for k, v in c["verdict_invariance"].items()}}
             for name, c in report["corpora"].items()}
    print(json.dumps({"feeds": report["feeds"], **brief}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
