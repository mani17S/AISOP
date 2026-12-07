"""Counting logic of the offline threat-intelligence coverage tool (backend/evaluation_tools/ti_coverage_eval.py). No network."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

from evaluation_tools.ti_coverage_eval import Coverage, VerdictCheck, ioc_bucket, measure_unit  # noqa: E402


def test_ioc_bucket_splits_public_and_private_ips_and_ignores_non_indicators():
    assert ioc_bucket("ip", "45.77.65.211") == "ip_public"
    assert ioc_bucket("ip", "192.168.1.5") == "ip_private_or_reserved"
    assert ioc_bucket("ip", "198.51.100.45") == "ip_private_or_reserved"  # documentation range is not global
    assert ioc_bucket("ip", "not-an-ip") is None
    assert ioc_bucket("domain", "example.test") == "domain"
    assert ioc_bucket("file_hash", "a" * 64) == "file_hash"
    assert ioc_bucket("url", "http://x.test/a") == "url"
    for t in ("host", "user", "process"):
        assert ioc_bucket(t, "anything") is None


def test_coverage_counts_distinct_iocs_hits_per_type_and_feed():
    c = Coverage()
    c.add_ioc("ip", "45.77.65.211", {"tor_exit_nodes"})
    c.add_ioc("ip", "45.77.65.211", ())  # the same indicator seen again stays one, and keeps its hit
    c.add_ioc("ip", "10.0.0.1", ())
    c.add_ioc("domain", "Example.TEST", ())
    c.add_ioc("domain", "example.test", {"feodo_tracker"})  # case-insensitive: one indicator
    c.add_ioc("host", "ws01", {"tor_exit_nodes"})  # not an indicator type: ignored
    c.add_incident(True)
    c.add_incident(False)
    c.add_incident(False)
    d = c.as_dict()
    assert d["iocs_distinct"] == 3 and d["iocs_with_hit"] == 2 and d["fraction_with_hit"] == round(2 / 3, 4)
    assert d["by_type"]["ip_public"] == {"distinct": 1, "with_hit": 1, "fraction_with_hit": 1.0}
    assert d["by_type"]["ip_private_or_reserved"] == {"distinct": 1, "with_hit": 0, "fraction_with_hit": 0.0}
    assert d["by_type"]["file_hash"]["fraction_with_hit"] is None  # no denominator: not reported as 0%
    assert d["distinct_iocs_hit_per_feed"] == {"feodo_tracker": 1, "tor_exit_nodes": 1}
    assert (d["incidents"], d["incidents_with_hit"]) == (3, 1)


def test_verdict_check_reports_changes_and_incident_count_mismatch():
    v = VerdictCheck()
    v.compare("u1", [("limited", ("A",), "h1", ())], [("limited", ("A",), "h1", ())])
    assert v.as_dict()["invariant_held"] is True and v.compared == 1
    v.compare("u2", [("limited", (), "h", ())], [("sufficient", (), "h2", ())])
    v.compare("u3", [("limited",)], [])
    d = v.as_dict()
    assert d["changed"] == 1 and d["examples"][0]["unit"] == "u2"
    assert d["units_with_incident_count_mismatch"] == ["u3"] and d["invariant_held"] is False


def test_measure_unit_counts_a_real_feed_hit_on_both_paths_without_changing_the_verdict():
    """An in-memory Tor list containing the scenario's public C2 address must be counted as a hit, and must not change anything."""
    from app.modules.evidence_domains.scenarios import C2_IP, scenario_b_network_endpoint
    from app.modules.evidence_domains.ti import LocalFeedIndicatorProvider
    from app.modules.threatintel.feeds.manager import LocalFeedManager
    from app.modules.threatintel.feeds.parsers import TorExitNodeParser
    from app.modules.threatintel.local_engine import LocalThreatIntelEngine
    from app.services.query_service import InvestigationQueryService

    manager = LocalFeedManager()
    manager.update_feed(TorExitNodeParser(), f"{C2_IP}\n")
    cov = {"engine": Coverage(), "multi_source": Coverage()}
    checks = {k: VerdictCheck() for k in ("engine_real_feeds", "engine_planted_control", "multi_source_real_feeds", "multi_source_planted_control")}
    row = asyncio.run(measure_unit("B", scenario_b_network_endpoint(), LocalFeedIndicatorProvider(manager),
                                   InvestigationQueryService(threat_intel_engine=LocalThreatIntelEngine(feed_manager=manager)), cov, checks))
    assert row["incidents"] >= 1 and row["planted_control_enrichments"] >= 1
    for path in ("engine", "multi_source"):
        d = cov[path].as_dict()
        assert d["by_type"]["ip_public"]["with_hit"] == 1, path
        assert d["distinct_iocs_hit_per_feed"] == {"tor_exit_nodes": 1}, path
        assert d["incidents_with_hit"] >= 1, path
    assert all(c.as_dict()["invariant_held"] for c in checks.values())
    assert all(c.compared >= 1 for c in checks.values())
