#!/usr/bin/env python3
"""
Seed the two panel demo cases (invoice-phishing chain, evidence_domains/scenarios.py ``scenario_c_email_forensic``) on the
RUNNING local deployment:

  Demo 1A: invoice chain, one submitter        every record imported with the ANALYST key        -> expected LIMITED, SAME_SUBMITTER_ONLY
  Demo 1B: invoice chain, independent sources  e-mail + DNS side pushed by the SENSOR key as mail-gateway / network-sensor alerts,
                                               endpoint forensic side + analyst note imported by the analyst -> expected SUFFICIENT

    .venv\\Scripts\\python.exe scripts\\seed_panel_demo.py [--label rehearsal1] [--base URL] [--max-wait-minutes 60]

Same safety rules as scripts/panel_proof.py: loopback only, keys in memory only and never printed, synthetic data only. Event
times are the scenario's own times (never invented). The specific shared artefacts are the scenario's: the invoice.exe SHA-256,
the domain invoice-portal.test and the attacker IP. Host names and the message id carry the run label so reruns do not collide.
Creates exactly 2 cases (the server allows CASE_CREATE_MAX_PER_HOUR = 20 per account per hour); on CASE_CREATION_LIMIT_REACHED it
waits and retries, saying so.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import time
from pathlib import Path
from typing import Any, Optional

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
import panel_proof as P  # noqa: E402  (shared loopback client, key loading, scrubbing, envelope builder)

ATTACKER_IP = "91.240.118.172"  # scenarios.ATTACKER_IP (synthetic stand-in)
SHA_INVOICE = hashlib.sha256(b"synthetic-invoice-dropper").hexdigest()  # scenarios.SHA_INVOICE
T_EMAIL, T_DNS, T_FILE, T_REG, T_MEM, T_NOTE = ("2026-11-05T08:00:00Z", "2026-11-05T08:20:00Z", "2026-11-05T08:21:00Z",
                                                "2026-11-05T08:23:00Z", "2026-11-05T08:25:00Z", "2026-11-05T09:00:00Z")


def chain(tag: str) -> dict[str, Any]:
    """The scenario C chain with the run label in host names and message id. Returns envelopes and the sensor-alert forms."""
    host, msg = f"ws-hr-02-{tag}", f"<inv-8841-{tag}@invoice-portal.test>"
    email_env = P.env("email.message", "mailgw-synthetic", {
        "message_id": msg, "from": "billing@invoice-portal.test", "to": ["bob@corp.example"], "subject": "Overdue invoice",
        "urls": ["https://invoice-portal.test/pay?id=8841"], "attachments": [{"name": "invoice.exe", "sha256": SHA_INVOICE}],
        "received_from_ip": ATTACKER_IP}, T_EMAIL, f"mail-{tag}")
    dns_env = P.env("network.dns", "resolver-synthetic", {"src_ip": "10.0.8.9", "query": "invoice-portal.test", "answers": [ATTACKER_IP]},
                    T_DNS, f"dns-{tag}")
    forensic = [
        P.env("forensic.file", "dfir-collector-synthetic", {"host": host, "path": "C:\\Users\\bob\\Downloads\\invoice.exe", "sha256": SHA_INVOICE},
              T_FILE, f"file-{tag}", method="triage_collection"),
        P.env("forensic.registry", "dfir-collector-synthetic", {"host": host, "process": "invoice.exe",
                                                               "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"},
              T_REG, f"reg-{tag}", method="triage_collection"),
        P.env("forensic.memory_finding", "memory-tool-synthetic", {"host": host, "tool": "memscan", "finding_type": "injected_code",
                                                                  "process_name": "invoice.exe", "sha256": SHA_INVOICE},
              T_MEM, f"mem-{tag}", method="memory_analysis"),
    ]
    note = P.env("analyst.observation", "analyst-notes", {"analyst": "tier2.example", "statement": "Matches the invoice campaign seen last week.",
                                                          "entities": [{"type": "file_hash", "value": SHA_INVOICE}]},
                 T_NOTE, f"note-{tag}", method="analyst_entry", category="analyst")
    # Same facts, as a mail gateway and a network sensor would push them (adapters email_phishing and firewall_ids).
    email_alert = {"source_type": "email_phishing", "source_identifier": f"mailgw-synthetic-{tag}", "provider": "Synthetic mail gateway",
                   "message_id": msg, "sender": "billing@invoice-portal.test", "recipient": "bob@corp.example", "subject": "Overdue invoice",
                   "timestamp": T_EMAIL, "threat_type": "Malware attachment", "severity": "high", "verdict": "malicious",
                   "attachment": {"name": "invoice.exe", "sha256": SHA_INVOICE},
                   "urls": [{"url": "https://invoice-portal.test/pay?id=8841", "verdict": "malicious"}], "received_from_ip": ATTACKER_IP}
    net_alert = {"source_type": "firewall_ids", "source_identifier": f"network-sensor-synthetic-{tag}", "timestamp": T_DNS,
                 "flow_id": int(hashlib.sha256(tag.encode()).hexdigest()[:12], 16), "event_type": "alert",
                 "src_ip": "10.0.8.9", "src_port": 53001, "dest_ip": ATTACKER_IP, "dest_port": 443, "proto": "TCP", "app_proto": "http",
                 "alert": {"action": "allowed", "signature_id": 9000001, "signature": "Synthetic: workstation contacted invoice-portal.test",
                           "category": "Potentially Bad Traffic", "severity": 2},
                 "http": {"hostname": "invoice-portal.test", "url": "/pay?id=8841"}}
    return {"email_env": email_env, "dns_env": dns_env, "forensic": forensic, "note": note, "email_alert": email_alert, "net_alert": net_alert}


def wait_for_health(base: Optional[str], minutes: float) -> str:
    deadline = time.monotonic() + minutes * 60
    bases = [base] if base else list(P.DEFAULT_BASES)
    said = False
    while True:
        for b in bases:
            try:
                r = httpx.get(b.rstrip("/") + "/health", verify=False if b.startswith("https") else True, timeout=8)
                if r.status_code == 200:
                    return b
            except httpx.HTTPError:
                pass
        if time.monotonic() > deadline:
            sys.exit("Backend did not become healthy in time; nothing was created.")
        if not said:
            P.out("Waiting for the backend to report healthy (it may be restarting)...")
            said = True
        time.sleep(5)


def create_case(api: P.Api, title: str, description: str, max_wait: float) -> dict[str, Any]:
    deadline = time.monotonic() + max_wait * 60
    while True:
        s, b, _ = api.req("analyst", "POST", "/cases", json_body={"title": title, "severity": "high", "description": description})
        if s == 201:
            return b
        if s == 429 and P.code_of(b) == "CASE_CREATION_LIMIT_REACHED" and time.monotonic() < deadline:
            P.out("The analyst account reached its hourly case-creation limit (CASE_CREATE_MAX_PER_HOUR). Waiting 5 minutes, then retrying...")
            time.sleep(300)
            continue
        P.expect(s, b, 201, f"create case {title!r}")


def ingest_alert(api: P.Api, alert: dict[str, Any]) -> str:
    s, b, _ = api.req("sensor", "POST", "/alerts/ingest", json_body={"source_type": alert["source_type"],
                                                                   "source_identifier": alert["source_identifier"], "alerts": [alert]})
    P.expect(s, b, 200, f"sensor ingest ({alert['source_type']})")
    if b.get("alert_ids"):
        return b["alert_ids"][0]
    if b.get("total_skipped_duplicates"):
        raise P.ProofFail(f"the {alert['source_type']} alert for this label was already ingested by an earlier run; rerun with a new --label")
    raise P.ProofFail(f"{alert['source_type']} alert not normalized: errors={b.get('errors')} duplicates={b.get('total_skipped_duplicates')}")


def summarise(api: P.Api, case: dict[str, Any], inv: dict[str, Any], expected: str) -> bool:
    verdict, codes = P.verdict_and_codes(inv)
    ok = verdict == expected.lower() and (expected != "LIMITED" or "SAME_SUBMITTER_ONLY" in codes)
    P.out(f"\n{case['title']}")
    P.out(f"  case id {case['id']}  number {case['case_number']}")
    P.out(f"  verdict {verdict.upper()} (expected {expected})  reason codes {codes or '[]'}  -> {'as expected' if ok else 'NOT AS EXPECTED'}")
    srcs = ", ".join(f"{s.get('source_type')}:{s.get('events')}" for s in inv.get("sources") or [])
    P.out(f"  sources {srcs}")
    for n, inc in enumerate(P.incidents(inv), 1):
        pr = inc.get("priority") or {}
        P.out(f"  incident {n}: {inc.get('event_count')} events, priority {pr.get('band')} score {pr.get('score')} ({pr.get('priority_version')})")
        for f in pr.get("factors") or []:
            P.out(f"      {f.get('contribution'):>3}  {f.get('factor')}: {f.get('detail')}")
    P.out(f"  UI: Cases -> open '{case['title']}' -> Multi-source tab (verdict, rationale, 'Why this priority?')")
    return ok


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Seed Demo 1A / Demo 1B on the local AISOP deployment.")
    ap.add_argument("--label", default=None, help="short label in titles and host names (default: a short run id)")
    ap.add_argument("--base", default=None, help="API base (loopback only)")
    ap.add_argument("--max-wait-minutes", type=float, default=60.0, help="how long to wait for health / the case-creation limit")
    args = ap.parse_args()
    import warnings
    warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    tag = (args.label or P.RUN[-6:]).strip().lower()
    if not tag or not all(c.isalnum() or c == "-" for c in tag) or len(tag) > 24:
        sys.exit("--label must be 1-24 characters: letters, digits or '-'")
    P.KEYS.update(P.load_keys())
    base = wait_for_health(args.base, args.max_wait_minutes)
    P.out(f"Seeding panel demo cases  label={tag}  api={base}  keys: analyst key, sensor key (values never shown)")
    api = P.Api(base)
    c = chain(tag)
    desc = ("Synthetic invoice-phishing chain (scenarios.scenario_c_email_forensic). Created by scripts/seed_panel_demo.py. "
            "Event times are the scenario's own; no real data.")

    # Demo 1A: one submitter.
    a = create_case(api, f"Demo 1A: invoice chain, one submitter ({tag})", desc + " Every record imported with the analyst key.", args.max_wait_minutes)
    s, b, _ = api.req("analyst", "POST", f"/cases/{a['id']}/evidence/domain",
                      json_body={"records": [c["email_env"], c["dns_env"], *c["forensic"], c["note"]]})
    P.expect(s, b, 201, "Demo 1A import")
    s, inv_a, dt_a = api.req("analyst", "POST", f"/cases/{a['id']}/investigations/multisource", json_body={"use_llm": False})
    P.expect(s, inv_a, (200, 201), "Demo 1A investigation")

    # Demo 1B: e-mail and network side from the sensor; endpoint forensic side and the note from the analyst.
    b_case = create_case(api, f"Demo 1B: invoice chain, independent sources ({tag})",
                         desc + " E-mail and network alerts pushed by the sensor key; endpoint forensic records and the note imported by the analyst.",
                         args.max_wait_minutes)
    s, b, _ = api.req("analyst", "POST", f"/cases/{b_case['id']}/evidence/domain", json_body={"records": [*c["forensic"], c["note"]]})
    P.expect(s, b, 201, "Demo 1B import")
    for alert in (c["email_alert"], c["net_alert"]):
        aid = ingest_alert(api, alert)
        s, lb, _ = api.req("analyst", "POST", f"/cases/{b_case['id']}/evidence", json_body={"evidence_id": aid})
        P.expect(s, lb, 201, "link sensor alert to Demo 1B")
    s, inv_b, dt_b = api.req("analyst", "POST", f"/cases/{b_case['id']}/investigations/multisource", json_body={"use_llm": False})
    P.expect(s, inv_b, (200, 201), "Demo 1B investigation")

    ok_a = summarise(api, a, inv_a, "LIMITED")
    ok_b = summarise(api, b_case, inv_b, "SUFFICIENT")

    # Separation of duties on stage (ADR-026), with the existing UI: Demo 1A stays led by the analyst who ran it, so pressing
    # Approve there shows 409 SELF_APPROVAL_REFUSED; Demo 1B is handed to the tier-2 lead, so it appears in that lead's
    # "Awaiting review" and can be approved and exported. The analyst stays on 1B as investigator.
    s, me, _ = api.req("lead", "GET", "/auth/me")
    P.expect(s, me, 200, "tier-2 lead identity")
    s, led, _ = api.req("lead", "GET", "/cases?limit=200")
    P.expect(s, led, 200, "list cases as the tier-2 lead")
    lead_id = next((x["lead_analyst_id"] for x in led.get("items", []) if x.get("lead_analyst_username") == me["username"]), None)
    if lead_id is None:
        P.out("Demo 1B lead NOT transferred: the tier-2 lead leads no case yet, so its id is unknown (run scripts\\panel_proof.ps1 -Only P11 once, then reseed).")
    else:
        s, t, _ = api.req("analyst", "POST", f"/cases/{b_case['id']}/lead", json_body={
            "target_analyst_id": lead_id, "reason": "Panel demo: the tier-2 lead reviews the analyst's investigation (ADR-026)"})
        P.expect(s, t, 200, "hand Demo 1B to the tier-2 lead")
        P.out("Demo 1B handed to the tier-2 lead: approve and export it with the lead key (Awaiting review). "
              "Demo 1A stays with the analyst: Approve there shows the self-approval refusal.")
    P.out(f"\nDeterministic investigation time: 1A {dt_a:.2f} s, 1B {dt_b:.2f} s (use_llm=false).")
    P.out(f"Panel proof P16 reads these two cases: scripts\\panel_proof.ps1 -Only P16  (or --case-1a {a['id']} --case-1b {b_case['id']})")
    return 0 if ok_a and ok_b else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except P.ProofFail as exc:
        P.out(f"FAILED: {exc}")
        raise SystemExit(1)
