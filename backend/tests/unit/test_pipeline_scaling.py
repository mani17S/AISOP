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
    # Re-pinned 2026-12-05 for suff-v6 (ADR-020). The only field that changed is assessment_sha256, which hashes the rule label. For every
    # case, with the label set back to suff-v5 the output reproduces the previous pin exactly, so verdicts, findings and contradictions are unchanged.
    "demo:01_intrusion_chain": "33416ddb81eac9c31c682d6753dd332164641dba094a418802630ac09673dca1",
    "demo:02_duplicates_near_duplicates": "4dd429b5ccbe655af5cd4d4e76999ef3b86befd8d84afd9f695a0a3dfd94a6a9",
    "demo:03_contradictory_evidence": "d605fee7235ab2913a3c4992305784a46fb45cdc2413f105f182019e823a55ae",
    # Re-pinned 2026-11-25: the demo DNS record states severity "informational"; the IDS adapter used to turn that unmapped value into an invented "medium"
    # and now keeps "informational". Verified as the only difference: forcing that one alert back to "medium" reproduces the previous fingerprint 50dacc9c...
    "demo:04_unrelated_and_weak_context": "5c2cf43db1fcfabb785f8f171a92f0391f48d9950e717c36be4a877f258a2a27",
    "demo:05_insufficient_unparseable": "a78ea9799b6ef5a9ef687cf162b66878a336ed3bfbcdacf11fa637e6f64bf5a6",
    "demo:06_uncorroborated_single_alert": "f13216ee4357f56e2fd5b46cf1e67db125bef44f6b3b919aae832fe63a9ed0e8",
    "envelope:scenario_a_identity_cloud": "93e04e79536501dc3ea5e6d5f68084aa2c2ccbca1ec2a40a20e4865cba90e109",
    "envelope:scenario_b_network_endpoint": "eda773410ff19c94b097d8e91af6345e4ab6e32a589d59120d6d29c397ebba26",
    "envelope:scenario_c_email_forensic": "43f639ec6d5064e26d19aec25fd55d5687b2513c7f5520c0bf88d0736582d83b",
    "synthetic_ssh_600": "0bce775dcf7fc7c0bfb9d8e83ff14589ae1b375ab7e7af715ad13f15a8ca047d",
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
