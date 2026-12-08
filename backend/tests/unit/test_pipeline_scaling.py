"""
Pipeline scaling and output stability (backend/evaluation_tools/pipeline_fingerprint.py).

On 2026-11-24 the correlator and the per-incident graph and report were found to rescan every link for every incident, so 1,500 records took 515 seconds. They
were rewritten to give IDENTICAL output (fingerprints below were captured BEFORE the change and matched after it) and 1,500 records now take about 15 seconds.

Pinned here: (1) the exact output of the demo scenarios, the envelope scenarios and a 600-record log, so a future speed-up cannot change a verdict, a link or an
incident id without this test saying so; (2) a generous time bound that a return to the cubic behaviour would break (800 records took about 100 seconds before).
"""

from __future__ import annotations

import importlib.util
import sys
import time
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_ROOT / "backend" / "scripts"))
_SPEC = importlib.util.spec_from_file_location("pipeline_fingerprint", _ROOT / "backend" / "evaluation_tools" / "pipeline_fingerprint.py")
pf = importlib.util.module_from_spec(_SPEC)
sys.modules["pipeline_fingerprint"] = pf
_SPEC.loader.exec_module(pf)  # type: ignore[union-attr]

from app.modules.correlation import demo_data as dd  # noqa: E402
from app.modules.correlation.workflow import analyze  # noqa: E402
from app.modules.evidence_domains import scenarios as S  # noqa: E402

PINNED = {
    # Re-pinned 2026-12-08 for suff-v7 (ADR-028). Only assessment_sha256 changed (it hashes the rule label): with the label set back to
    # suff-v6 every case reproduces the previous pin exactly. In-request analysis carries no submitter, so verdicts are unchanged.
    # Re-pinned 2026-12-05 for suff-v6 (ADR-020). The only field that changed is assessment_sha256, which hashes the rule label. For every
    # case, with the label set back to suff-v5 the output reproduces the previous pin exactly, so verdicts, findings and contradictions are unchanged.
    "demo:01_intrusion_chain": "7c8c3ffc1434be14d49a999c0f965934a74e217b772a708f3e9e5b82fbedbf06",
    "demo:02_duplicates_near_duplicates": "be87365ee0e6d6edfbe70620df5ee43a79ef0b17d62b289faa7e8530c6d4ddfc",
    "demo:03_contradictory_evidence": "a6b4cc10ff79e2129ac0c2e113d83f90186f2c4a2b81ae3482d1765aafb2dd5c",
    # Re-pinned 2026-11-25: the demo DNS record states severity "informational"; the IDS adapter used to turn that unmapped value into an invented "medium"
    # and now keeps "informational". Verified as the only difference: forcing that one alert back to "medium" reproduces the previous fingerprint 50dacc9c...
    "demo:04_unrelated_and_weak_context": "9c3d61f9e347299e49817070cc50a102b436c2e9cceceb9ed2c2d9c6f6d3cf38",
    "demo:05_insufficient_unparseable": "a78ea9799b6ef5a9ef687cf162b66878a336ed3bfbcdacf11fa637e6f64bf5a6",
    "demo:06_uncorroborated_single_alert": "08f70ced266e3ed167c9dda910027aff58458048ea96cd5a695ffbd811ffe9aa",
    "envelope:scenario_a_identity_cloud": "4d496bf10ff48f897e4f0c7050906cd210ea0c8ed31042260077ca575df11d7d",
    "envelope:scenario_b_network_endpoint": "66a53bd46121ec6e603079fb118d632e962e9c328a1c3b738b6ab716b6198f9c",
    "envelope:scenario_c_email_forensic": "b7346bc30a12bba56023cf4c4d4eb12a7aaec8fb4da1f1ad98039318c1b93257",
    "synthetic_ssh_600": "b1a48e22e101074cca9502677d8c40ebaa33d56acbc68ae5858017ae042916c9",
}


def _records(name: str):
    if name.startswith("demo:"):
        s = dd.SCENARIOS[name.split(":", 1)[1]]
        return s["build"](), s.get("assets")
    if name.startswith("envelope:"):
        return getattr(S, name.split(":", 1)[1])(), None
    return pf.synthetic_ssh(600, 7), None


@pytest.mark.parametrize("name", sorted(PINNED))
def test_the_pipeline_output_is_exactly_what_it_was_before_the_speed_up(name):
    records, assets = _records(name)
    assert pf.fingerprint(analyze(records, assets=assets)) == PINNED[name]


def test_eight_hundred_records_do_not_take_minutes():
    started = time.perf_counter()
    result = analyze(pf.synthetic_ssh(800, 3))
    elapsed = time.perf_counter() - started
    assert len(result.normalization.events) == 800
    assert elapsed < 60, f"800 records took {elapsed:.0f}s; the cubic scan has probably returned (about 100 s before the fix, about 4 s after)"
