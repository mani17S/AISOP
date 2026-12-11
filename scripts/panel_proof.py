#!/usr/bin/env python3
"""
AISOP panel proof: demonstrates each viva claim live against the RUNNING local deployment.

    .venv\\Scripts\\python.exe scripts\\panel_proof.py            # run every proof
    .venv\\Scripts\\python.exe scripts\\panel_proof.py --list     # list the proofs
    .venv\\Scripts\\python.exe scripts\\panel_proof.py --only P06 # one proof (repeatable: --only P10 --only P11)

Every proof prints one line, ``[PASS|FAIL|SKIP] <ID> <claim> — <observed evidence>``, and the run ends with a summary
(exit code 1 if any proof failed).

Safety rules this script keeps:
* Loopback only. The API base must be 127.0.0.1 / localhost / ::1; TLS verification is relaxed only for loopback
  (the local proxy uses a self-signed certificate). No other host is ever contacted.
* The demo API keys are read from the owner's local access file into memory only. A key is never printed, logged or
  written; every line of output is scrubbed for key material before it is shown. Roles appear only as labels.
* Synthetic data only (``*.example`` / ``*.test`` names, documentation-style values). Every record carries a per-run
  marker (``RUN``) so reruns never collide with or deduplicate against an earlier run. The one exception is P12, which
  reads one indicator from the local, already-downloaded threat-intelligence feed file so the server's offline TI
  matches it; it is never contacted.
* At most two rejected credentials per run (P01), well below the lockout threshold. Requests are spaced; 429 and a
  briefly restarting backend are waited out, not hammered.
* Nothing is changed outside the API: no database access, no Docker, no Ollama control, no LLM call (P09 runs the
  AI half only if the model is already unreachable).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[1]
KEY_FILE = Path(r"D:\AISOP-Backups\AISOP_Access\AISOP_API_KEYS_DO_NOT_COMMIT.txt")
DEFAULT_BASES = ("https://127.0.0.1:8443/api/v1", "http://127.0.0.1:8010/api/v1")
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
TOKEN_RE = re.compile(r"aisop_(?:live|test)_[0-9a-f]{16}_[0-9a-f]{64}")
#: Well-formed but unknown key (same shape as backend/scripts/demo_probe_traffic.py): never valid anywhere.
FAKE_KEY = "aisop_live_" + "0" * 16 + "_" + "ab" * 32
#: Header lines in the access file that precede each key, mapped to the role label used in output.
KEY_LABELS = (("ANALYST KEY", "analyst"), ("SENSOR KEY", "sensor"), ("TIER-2 LEAD", "lead"), ("SECURITY ADMIN KEY", "admin"))
ROLE_TEXT = {"analyst": "analyst key (tier-1)", "sensor": "sensor key (ingest)", "lead": "lead key (tier-2)", "admin": "security_admin key"}

RUN = time.strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]
SYNTH_IP = "91.240.118.172"  # synthetic stand-in from backend/app/modules/evidence_domains/scenarios.py (not in any local feed)


class ProofFail(Exception):
    pass


class Skip(Exception):
    pass


# ── keys (memory only) ───────────────────────────────────────────────────────
def load_keys() -> dict[str, str]:
    if not KEY_FILE.is_file():
        sys.exit(f"Access file not found: {KEY_FILE}")
    keys: dict[str, str] = {}
    pending: Optional[str] = None
    for line in KEY_FILE.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        for prefix, role in KEY_LABELS:
            if s.upper().startswith(prefix):
                pending = role
        if pending and TOKEN_RE.fullmatch(s):
            keys[pending] = s
            pending = None
    missing = [r for _, r in KEY_LABELS if r not in keys]
    if missing:
        sys.exit("Access file is missing a key for: " + ", ".join(ROLE_TEXT[m] for m in missing))
    return keys


KEYS: dict[str, str] = {}

# ADR-015 option 1: when a demo identity has enrolled two-step verification, its setup key sits beside the access file
# (AISOP_TOTP_<username>_DO_NOT_COMMIT.txt). The proof computes the current 6-digit code itself (RFC 6238) and sends it
# only on step-up routes. Codes are single-use, so a second step-up call in the same 30 s step waits for the next step.
TOTP_USERS = {"lead": "viva_lead", "analyst": "viva_analyst", "admin": "viva_admin"}
STEP_UP_RE = re.compile(r"/investigations/multisource/(review|export)$|/cases/[^/]+/lead$|/detection[^?]*/(review|export)")
_TOTP_LAST_STEP: dict[str, int] = {}


def totp_secret(role: str) -> Optional[str]:
    f = KEY_FILE.parent / f"AISOP_TOTP_{TOTP_USERS.get(role, '')}_DO_NOT_COMMIT.txt"
    if not f.is_file():
        return None
    for line in f.read_text(encoding="utf-8").splitlines():
        if line.startswith("Key:"):
            return line.split(":", 1)[1].strip()
    return None


def totp_code(secret: str, role: str) -> str:
    import base64, hmac, struct
    step = int(time.time()) // 30
    while step <= _TOTP_LAST_STEP.get(role, -1):
        time.sleep(1)
        step = int(time.time()) // 30
    _TOTP_LAST_STEP[role] = step
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def scrub(text: str) -> str:
    """Remove any key material from text before it is shown (defence in depth: keys are never formatted into output)."""
    text = TOKEN_RE.sub("<key>", text)
    for k in KEYS.values():
        text = text.replace(k, "<key>").replace(k[:27], "<key-prefix>")
    return text


def out(line: str) -> None:
    print(scrub(line), flush=True)


# ── HTTP ─────────────────────────────────────────────────────────────────────
class Api:
    def __init__(self, base: str) -> None:
        host = urlsplit(base).hostname or ""
        if host not in LOOPBACK:
            sys.exit(f"Refusing non-loopback API base host {host!r}: this script only talks to the local deployment.")
        self.base = base.rstrip("/")
        self.client = httpx.Client(verify=False if base.startswith("https") else True, timeout=60.0, follow_redirects=False)

    def req(self, role: Optional[str], method: str, path: str, *, json_body: Any = None, content: Optional[bytes] = None,
            key: Optional[str] = None, headers: Optional[dict[str, str]] = None) -> tuple[int, Any, float]:
        """Send one request; returns (status, parsed body or text, seconds). Waits out a restarting backend and 429."""
        h = {"User-Agent": f"aisop-panel-proof/1.0 run={RUN}"}
        if role is not None:
            h["X-API-Key"] = KEYS[role]
        if key is not None:
            h["X-API-Key"] = key
        h.update(headers or {})
        if role is not None and key is None and STEP_UP_RE.search(path.split("?", 1)[0]):
            secret = totp_secret(role)
            if secret:
                h["X-AISOP-TOTP"] = totp_code(secret, role)  # never printed; scrub() also never sees it in output
        deadline = time.monotonic() + 120
        limited = 0
        while True:
            time.sleep(0.15)  # spacing: stays far below the per-key rate limit
            t0 = time.perf_counter()
            try:
                r = self.client.request(method, self.base + path, headers=h, json=json_body, content=content)
            except (httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError) as exc:
                if time.monotonic() > deadline:
                    raise ProofFail(f"backend unreachable ({type(exc).__name__})") from None
                time.sleep(3)
                continue
            elapsed = time.perf_counter() - t0
            if r.status_code in (502, 503, 504) and "/health" not in path and time.monotonic() < deadline:
                time.sleep(3)  # proxy up, backend restarting
                continue
            if r.status_code == 429 and limited < 3:
                limited += 1
                time.sleep(min(int(r.headers.get("Retry-After", "10") or 10), 30))
                continue
            try:
                body: Any = r.json()
            except ValueError:
                body = r.text[:400]
            return r.status_code, body, elapsed


def code_of(body: Any) -> str:
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict) and err.get("code"):
            return str(err["code"])
        if isinstance(body.get("detail"), dict) and body["detail"].get("code"):
            return str(body["detail"]["code"])
    return "-"


def expect(status: int, body: Any, want: int | tuple[int, ...], what: str) -> None:
    wants = want if isinstance(want, tuple) else (want,)
    if status not in wants:
        detail = body.get("detail") if isinstance(body, dict) else body
        raise ProofFail(f"{what}: expected HTTP {'/'.join(map(str, wants))}, got {status} ({code_of(body)}: {str(detail)[:160]})")


# ── synthetic evidence (aisop.evidence/1 envelopes, shape of evidence_domains/scenarios.py) ──
def env(etype: str, system: str, data: dict[str, Any], t: str, eid: str, method: str = "api_export",
        upstream_id: Optional[str] = None, category: Optional[str] = None) -> dict[str, Any]:
    src: dict[str, Any] = {"system": system, "category": category or etype.split(".")[0], "collection_method": method}
    if upstream_id:
        src["upstream_id"] = upstream_id
    return {"schema": "aisop.evidence/1", "evidence_type": etype, "source": src, "data": data, "event_time": t, "evidence_id": eid}


def identity_records(tag: str, ip: str) -> list[dict[str, Any]]:
    """Identity-provider evidence (Scenario A shape, evidence_domains/scenarios.py): five denied MFA pushes, then a successful
    sign-in, all for one principal from one public IP. Imported by the ANALYST key."""
    user = f"alice.{tag}.example"
    r = [env("identity.mfa", f"idp-{tag}", {"user": user, "ip": ip, "result": "denied"}, f"2026-11-03T09:0{i}:00Z", f"mfa-{tag}-{i}")
         for i in range(2, 7)]
    r.append(env("identity.signin", f"idp-{tag}", {"user": user, "ip": ip, "session_id": f"sess-{tag}", "result": "success"},
                 "2026-11-03T09:07:00Z", f"signin-{tag}"))
    return r


def cloud_alert(tag: str, ip: str) -> dict[str, Any]:
    """A cloud-audit alert (shape of datasets/samples/alerts/cloud_suspicious_login_alert.json, synthetic values) for the same
    principal and IP. Pushed by the SENSOR key, so it reaches the case with a different authenticated submitter (ADR-028)."""
    return {
        "source_type": "cloud_audit", "source_identifier": f"guardduty-{tag}", "id": f"gd-{tag}", "accountId": "123456789012",
        "type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
        "title": "Credentials used from an external IP address (synthetic panel proof)",
        "description": f"Synthetic panel-proof alert {tag}: credentials used from external IP {ip}.", "severity": 8.0,
        "createdAt": "2026-11-03T09:12:00Z",
        "resource": {"resourceType": "AccessKey", "accessKeyDetails": {"accessKeyId": "ASIAIOSFODNN7EXAMPLE", "principalId": f"AROAEXAMPLE:{tag}",
                                                                       "userName": f"alice.{tag}.example", "userType": "AssumedRole"}},
        "service": {"serviceName": "guardduty", "detectorId": "d123456789abcdef", "action": {"actionType": "AWS_API_CALL", "awsApiCallAction": {
            "api": "DescribeInstances", "serviceName": "ec2.amazonaws.com", "callerType": "Remote IP",
            "remoteIpDetails": {"ipAddressV4": ip}, "userAgent": "synthetic-panel-proof/1.0"}}},
    }


def feed_indicator_ip() -> Optional[str]:
    """First IP in the local Feodo Tracker file the server loads offline (data/feeds). Read locally; never contacted."""
    path = ROOT / "data" / "feeds" / "feodo_tracker.csv"
    if not path.is_file():
        return None
    rows = [ln for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln and not ln.startswith("#")]
    for row in csv.DictReader(rows):
        ip = (row.get("dst_ip") or "").strip()
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
            return ip
    return None


# ── shared state, built lazily so --only works for every proof ───────────────
class Ctx:
    def __init__(self, api: Api) -> None:
        self.api = api
        self.memo: dict[str, Any] = {}

    def once(self, name: str, fn: Callable[[], Any]) -> Any:
        if name not in self.memo:
            self.memo[name] = fn()
        return self.memo[name]

    # identities
    def me(self, role: str) -> dict[str, Any]:
        def f() -> dict[str, Any]:
            s, b, _ = self.api.req(role, "GET", "/auth/me")
            expect(s, b, 200, f"/auth/me as {ROLE_TEXT[role]}")
            return b
        return self.once(f"me:{role}", f)

    def lead_analyst_id(self) -> str:
        """viva_lead's analyst id: read from a case it already leads; otherwise it creates one marked case (one per run at most)."""
        def f() -> str:
            username = self.me("lead")["username"]
            s, b, _ = self.api.req("lead", "GET", "/cases?limit=200")
            expect(s, b, 200, "list cases as lead")
            for c in b.get("items", []):
                if c.get("lead_analyst_username") == username:
                    return c["lead_analyst_id"]
            return self.create_case("lead", "id discovery")["lead_analyst_id"]
        return self.once("lead_id", f)

    def create_case(self, role: str, purpose: str) -> dict[str, Any]:
        s, b, _ = self.api.req(role, "POST", "/cases", json_body={
            "title": f"Panel proof {RUN}: {purpose} (synthetic)", "severity": "low",
            "description": f"Created by scripts/panel_proof.py run {RUN}. Synthetic records only."})
        expect(s, b, 201, f"create case ({purpose}) as {ROLE_TEXT[role]}")
        return b

    def import_records(self, case_id: str, records: list[dict[str, Any]], role: str = "analyst") -> dict[str, Any]:
        s, b, _ = self.api.req(role, "POST", f"/cases/{case_id}/evidence/domain", json_body={"records": records})
        expect(s, b, 201, "import evidence envelopes")
        if b.get("quarantined_records"):
            raise ProofFail(f"records quarantined: {[q.get('reason') for q in b['quarantined_records']]}")
        return b

    def investigate(self, case_id: str, use_llm: bool = False, role: str = "analyst") -> tuple[int, dict[str, Any], float]:
        s, b, dt = self.api.req(role, "POST", f"/cases/{case_id}/investigations/multisource", json_body={"use_llm": use_llm})
        expect(s, b, (200, 201), f"multi-source investigation (use_llm={str(use_llm).lower()})")
        return s, b, dt

    def sensor_alert_id(self, tag: str, ip: str) -> str:
        """Push one synthetic cloud-audit alert with the sensor key; returns its normalized event id."""
        alert = cloud_alert(tag, ip)
        s, b, _ = self.api.req("sensor", "POST", "/alerts/ingest", json_body={
            "source_type": "cloud_audit", "source_identifier": alert["source_identifier"], "alerts": [alert]})
        expect(s, b, 200, "sensor ingest of the cloud-audit alert")
        if not b.get("alert_ids"):
            raise ProofFail(f"sensor alert not normalized: errors={b.get('errors')} duplicates={b.get('total_skipped_duplicates')}")
        return b["alert_ids"][0]

    def case_with(self, name: str, purpose: str, records: list[dict[str, Any]], alert: Optional[tuple[str, str]] = None,
                  use_llm: bool = False) -> dict[str, Any]:
        """Create a case (analyst), import the envelopes (analyst), optionally link a sensor-pushed alert (tag, ip), then run the
        investigation. Memoised per name."""
        def f() -> dict[str, Any]:
            case = self.create_case("analyst", purpose)
            imp = self.import_records(case["id"], records)
            if alert is not None:
                aid = self.sensor_alert_id(*alert)
                s, b, _ = self.api.req("analyst", "POST", f"/cases/{case['id']}/evidence", json_body={"evidence_id": aid})
                expect(s, b, 201, "link the sensor alert to the case")
            status, inv, dt = self.investigate(case["id"], use_llm=use_llm)
            return {"case": case, "import": imp, "inv": inv, "status": status, "seconds": dt}
        return self.once(f"case:{name}", f)

    def main_case(self) -> dict[str, Any]:
        """P07's case: identity evidence imported by the analyst + a cloud-audit alert pushed by the sensor, sharing a public IP and
        the principal (two authenticated submitters, two vantages). Also the case for P03 and P09-P13."""
        ip = feed_indicator_ip() or SYNTH_IP
        tag = f"m{RUN}"
        return self.case_with("main", "independent corroboration", identity_records(tag, ip), alert=(tag, ip)) | {"ip": ip}

    def approved_and_exported(self) -> dict[str, Any]:
        """P11 flow on the main case: self-approval refused, lead transfer, approval by the other lead, export."""
        def f() -> dict[str, Any]:
            m = self.main_case()
            cid, inv = m["case"]["id"], m["inv"]
            review = {"decision": "approved", "investigation_id": inv["investigation_id"], "evidence_fingerprint": inv["evidence_fingerprint"],
                      "note": f"panel proof {RUN}"}
            s1, b1, _ = self.api.req("analyst", "POST", f"/cases/{cid}/investigations/multisource/review", json_body=review)
            target = self.lead_analyst_id()
            s2, b2, _ = self.api.req("analyst", "POST", f"/cases/{cid}/lead", json_body={
                "target_analyst_id": target, "reason": f"Panel proof {RUN}: hand the case to a tier-2 lead for independent approval"})
            expect(s2, b2, 200, "transfer case lead to the tier-2 lead")
            s3, b3, _ = self.api.req("lead", "POST", f"/cases/{cid}/investigations/multisource/review", json_body=review)
            s4, b4, _ = self.api.req("lead", "GET", f"/cases/{cid}/investigations/multisource/export")
            return {"self": (s1, b1), "transfer": (s2, b2), "approve": (s3, b3), "export": (s4, b4)}
        return self.once("approved", f)


def incidents(inv: dict[str, Any]) -> list[dict[str, Any]]:
    return inv.get("incidents") or []


def verdict_and_codes(inv: dict[str, Any]) -> tuple[str, list[str]]:
    """Case-level verdict: the strongest incident verdict, or the batch verdict when no incident formed; codes are the union."""
    rank = {"sufficient": 3, "limited": 2, "insufficient": 1}
    incs = incidents(inv)
    if incs:
        best = max(incs, key=lambda i: rank.get(str((i.get("sufficiency") or {}).get("verdict")).lower(), 0))
        codes = sorted({c for i in incs for c in ((i.get("sufficiency") or {}).get("reason_codes") or [])})
        return str((best.get("sufficiency") or {}).get("verdict")).lower(), codes
    batch = inv.get("batch_sufficiency") or {}
    return str(batch.get("verdict")).lower(), list(batch.get("reason_codes") or [])


# ── proofs ───────────────────────────────────────────────────────────────────
def p01(ctx: Ctx) -> str:
    s1, b1, _ = ctx.api.req(None, "GET", "/cases")
    expect(s1, b1, 401, "no key")
    s2, b2, _ = ctx.api.req(None, "GET", "/cases", key=FAKE_KEY)
    expect(s2, b2, 401, "wrong key")
    return f"GET /cases with no key -> {s1} {code_of(b1)}; with a well-formed unknown key -> {s2} {code_of(b2)} (2 rejected attempts, lockout threshold not approached)"


def p02(ctx: Ctx) -> str:
    s1, b1, _ = ctx.api.req("sensor", "GET", "/cases")
    # The case list is scoped to the caller's assignments; an ingest identity can never be assigned, so it must see nothing.
    # Observed 2026-12-09: the list answers 200 with zero items rather than 403 (reported as a finding, see Panel_Proof_Map.md).
    expect(s1, b1, (200, 403), "sensor key listing cases")
    if s1 == 200 and (b1.get("total") or b1.get("items")):
        raise ProofFail(f"sensor key can see {b1.get('total')} case(s)")
    s4, b4, _ = ctx.api.req("sensor", "POST", "/cases", json_body={"title": f"Panel proof {RUN}: must be refused"})
    expect(s4, b4, 403, "sensor key creating a case")
    s5, b5, _ = ctx.api.req("sensor", "GET", "/alerts")
    expect(s5, b5, 403, "sensor key opening the alert triage queue")
    s2, b2, _ = ctx.api.req("analyst", "GET", "/security/overview")
    expect(s2, b2, (403, 404), "analyst key opening the Security page API")
    s3, b3, _ = ctx.api.req("admin", "GET", "/security/overview?hours=1")
    expect(s3, b3, 200, "security_admin opening the Security page API")
    listed = f"{s1} {code_of(b1)}" if s1 == 403 else f"{s1} with 0 cases (assignment-scoped list; not a 403)"
    return (f"sensor key: GET /cases -> {listed}; POST /cases -> {s4} {code_of(b4)}; GET /alerts -> {s5} {code_of(b5)}. "
            f"analyst key GET /security/overview -> {s2} {code_of(b2)}; security_admin key same endpoint -> {s3} (control)")


def p03(ctx: Ctx) -> str:
    m = ctx.main_case()
    cid = m["case"]["id"]
    s0, _, _ = ctx.api.req("analyst", "GET", f"/cases/{cid}")
    expect(s0, _, 200, "creator reading own case")
    s1, b1, _ = ctx.api.req("lead", "GET", f"/cases/{cid}")
    expect(s1, b1, 404, "tier-2 lead (not a member) reading the case")
    s2, b2, _ = ctx.api.req("admin", "GET", f"/cases/{cid}")
    expect(s2, b2, 404, "security_admin (not a member) reading the case")
    s3, b3, _ = ctx.api.req("lead", "GET", f"/cases/{uuid.uuid4()}")
    expect(s3, b3, 404, "random case id")
    same = (b1.get("detail") if isinstance(b1, dict) else b1) == (b3.get("detail") if isinstance(b3, dict) else b3)
    if not same:
        raise ProofFail("non-member response differs from the response for a case that does not exist (enumeration signal)")
    return (f"case {m['case']['case_number']}: creator (analyst) -> {s0}; tier-2 lead not assigned -> {s1}; security_admin not assigned -> {s2}; "
            f"non-existent id -> {s3} with the identical body (no enumeration signal)")


def p04(ctx: Ctx) -> str:
    big = b'{"pad":"' + b"A" * (1536 * 1024) + b'"}'  # 1.5 MiB
    s1, b1, dt1 = ctx.api.req(None, "POST", "/evidence/events", content=big, headers={"Content-Type": "application/json"})
    expect(s1, b1, 413, "1.5 MiB unauthenticated body to a default-cap route")
    s2, b2, dt2 = ctx.api.req("analyst", "POST", "/cases", content=big, headers={"Content-Type": "application/json"})
    expect(s2, b2, 413, "1.5 MiB body to POST /cases")
    layer = "application middleware (JSON error code PAYLOAD_TOO_LARGE)" if code_of(b1) == "PAYLOAD_TOO_LARGE" else "reverse proxy (non-JSON 413)"
    return (f"1.5 MiB to POST /evidence/events without a key -> {s1} {code_of(b1)} ({dt1:.2f}s, refused before authentication and parsing); "
            f"1.5 MiB to POST /cases with the analyst key -> {s2} {code_of(b2)}; refused by: {layer}")


def p05(ctx: Ctx) -> str:
    alert = {"provider": "Synthetic SIEM", "rule_id": f"panel-proof-{RUN}", "rule_name": "Synthetic panel-proof correlation",
             "description": f"Synthetic alert for panel proof run {RUN}; no real system involved.", "severity": "low",
             "category": "credential_access", "timestamp": "2026-11-03T09:07:00Z", "host": f"ws-{RUN}.corp.test",
             "user": f"alice.{RUN}.example", "src_ip": "198.51.100.23", "dest_ip": "10.0.2.50"}
    body = {"source_type": "generic_siem", "source_identifier": f"panel-proof-{RUN}", "alerts": [alert]}
    s1, b1, _ = ctx.api.req("sensor", "POST", "/alerts/ingest", json_body=body)
    expect(s1, b1, 200, "first ingest as sensor")
    if b1.get("total_normalized") != 1 or not b1.get("alert_ids"):
        raise ProofFail(f"first ingest not accepted: normalized={b1.get('total_normalized')} errors={b1.get('errors')}")
    s2, b2, _ = ctx.api.req("sensor", "POST", "/alerts/ingest", json_body=body)
    expect(s2, b2, 200, "identical second ingest")
    if b2.get("total_skipped_duplicates") != 1 or b2.get("alert_ids"):
        raise ProofFail(f"identical alert not deduplicated: skipped={b2.get('total_skipped_duplicates')} new={b2.get('alert_ids')}")
    alert_id = b1["alert_ids"][0]
    raw_ids = b2.get("existing_evidence_ids") or []
    if len(raw_ids) != 1:
        raise ProofFail(f"the duplicate did not reference exactly one existing raw record: {raw_ids}")
    # SHA-256 half: the ingest response carries no digest and unscoped raw retrieval is disabled (Gate D.2.3.2), so the digest is
    # shown through the case-scoped import: the server's SHA-256 of a record must equal the SHA-256 computed here over the
    # canonical JSON we sent (backend/app/modules/evidence/hasher.py), and an identical resend must return the same record.
    dup = dup_case(ctx)
    first = dup["records"][0]
    local = local_sha256(first)
    stored = (dup["import"].get("evidence") or [{}])[0]
    s3, b3, _ = ctx.api.req("analyst", "POST", f"/cases/{dup['case']['id']}/evidence/domain", json_body={"records": [first]})
    expect(s3, b3, 201, "identical evidence resend")
    again = (b3.get("evidence") or [{}])[0]
    if stored.get("sha256") != local:
        raise ProofFail(f"server SHA-256 {str(stored.get('sha256'))[:16]} != locally computed {local[:16]}")
    if again.get("sha256") != local or again.get("evidence_id") != stored.get("evidence_id") or again.get("duplicate") is not True:
        raise ProofFail(f"resend not reused: {json.dumps(again)[:200]}")
    return (f"sensor alert ingest #1 -> normalized 1 (alert {alert_id[:8]}); identical ingest #2 -> skipped_duplicates 1, no new alert, "
            f"points at existing raw record {str(raw_ids[0])[:8]}. Envelope import: server SHA-256 {local[:16]}... equals the SHA-256 computed "
            f"locally over the canonical JSON sent (raw kept unchanged); identical resend -> duplicate=true, same evidence id {again['evidence_id'][:8]}, same hash")


def local_sha256(record: dict[str, Any]) -> str:
    """Same canonical form as backend/app/modules/evidence/hasher.py: sorted keys, compact separators, UTF-8."""
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def dup_case(ctx: Ctx) -> dict[str, Any]:
    """P06's case: one sign-in event plus three relayed copies that declare the same upstream collection id."""
    def f() -> dict[str, Any]:
        tag = f"d{RUN}"
        user, up = f"carol.{tag}.example", f"idp-event-{tag}"
        base = env("identity.signin", f"idp-{tag}", {"user": user, "ip": SYNTH_IP, "result": "success"}, "2026-11-06T09:00:00Z", f"evt-{tag}", upstream_id=up)
        copies = [env("identity.signin", f"siem-relay-{i}-{tag}", {"user": user, "ip": SYNTH_IP, "result": "success"}, "2026-11-06T09:00:00Z",
                      f"evt-{tag}-fwd{i}", method="forwarded", upstream_id=up) for i in range(1, 4)]
        records = [base] + copies
        return ctx.case_with("dup", "one event plus three forwarded copies", records) | {"records": records}
    return ctx.once("dup", f)


def suff_counts(ctx: Ctx, case_id: str) -> tuple[dict[str, Any], list[str]]:
    """Gate counts of the first incident and the collapse bases, from the stored sufficiency section."""
    s, b, _ = ctx.api.req("analyst", "GET", f"/cases/{case_id}/investigations/multisource/sufficiency")
    expect(s, b, 200, "sufficiency section")
    inc = (b.get("incidents") or [{}])[0].get("sufficiency") or {}
    basis = sorted({x for c in (inc.get("rationale") or {}).get("collapsed") or [] for x in c.get("basis") or []})
    return inc.get("counts") or {}, basis


def p06(ctx: Ctx) -> str:
    c = dup_case(ctx)
    stored = c["import"].get("evidence") or []
    digests = {e.get("sha256") for e in stored}
    verdict, codes = verdict_and_codes(c["inv"])
    if len(digests) != 4:
        raise ProofFail(f"expected 4 distinct preserved raw records, got {len(digests)}")
    if verdict == "sufficient" or "DUPLICATE_EVIDENCE_COLLAPSED" not in codes:
        raise ProofFail(f"verdict {verdict} codes {codes}")
    counts, basis = suff_counts(ctx, c["case"]["id"])
    if counts.get("evidence_units") != 1 or counts.get("corroborating"):
        raise ProofFail(f"copies were not collapsed into one evidence unit: {counts}")
    return (f"4 records preserved with 4 distinct SHA-256 (one event + 3 relayed copies declaring the same upstream_id) -> "
            f"events={counts.get('events')}, evidence_units={counts.get('evidence_units')}, corroborating={counts.get('corroborating')}, "
            f"collapse basis {basis}; verdict {verdict.upper()}, codes {codes}")


def p07(ctx: Ctx) -> str:
    m = ctx.main_case()
    verdict, codes = verdict_and_codes(m["inv"])
    if verdict != "sufficient":
        raise ProofFail(f"verdict {verdict} codes {codes}")
    sources = [f"{s.get('source_type')}:{s.get('events')}" for s in m["inv"].get("sources") or []]
    counts, _ = suff_counts(ctx, m["case"]["id"])
    return (f"case {m['case']['case_number']}: 6 identity records imported by the analyst key + 1 cloud-audit alert pushed by the sensor key, "
            f"sharing one public IP and principal (2 submitters, 2 vantages) -> verdict SUFFICIENT, codes {codes or '[]'}, "
            f"sources {sources}, gate counts {json.dumps(counts)}")


def p08(ctx: Ctx) -> str:
    tag = f"c{RUN}"
    recs = identity_records(tag, SYNTH_IP)
    recs.append(env("identity.signin", f"idp2-{tag}", {"user": f"alice.{tag}.example", "ip": SYNTH_IP, "session_id": f"sess-{tag}", "result": "failure"},
                    "2026-11-03T09:07:00Z", f"signin-fail-{tag}"))
    c = ctx.case_with("contra", "material contradiction", recs, alert=(tag, SYNTH_IP))
    verdict, codes = verdict_and_codes(c["inv"])
    if verdict == "sufficient" or not any(x.startswith("CONTRADICTORY_EVIDENCE") for x in codes):
        raise ProofFail(f"verdict {verdict} codes {codes}")
    return (f"the P07 evidence (analyst + sensor) plus a second identity system reporting 'failure' for the same sign-in -> verdict "
            f"{verdict.upper()}, codes {codes}, contradictions={(c['inv'].get('counts') or {}).get('contradictions')} "
            f"(the contradiction alone caps evidence that is otherwise SUFFICIENT, see P07)")


def p09(ctx: Ctx) -> list[tuple[str, str, str]]:
    m = ctx.main_case()
    inc = incidents(m["inv"])[0]
    report = inc.get("report_markdown") or ""
    rows: list[tuple[str, str, str]] = []
    ok = m["seconds"] < 3.0 and len(report) > 200 and inc.get("llm_status") == "not_requested" and m["inv"].get("use_llm") is False
    rows.append(("PASS" if ok else "FAIL", "P09a", f"use_llm=false investigation (HTTP {m['status']}) took {m['seconds']:.2f}s, "
                 f"llm_status={inc.get('llm_status')}, deterministic report {len(report)} chars, ledger verified="
                 f"{(m['inv'].get('ledger') or {}).get('verified')}"))
    s, b, _ = ctx.api.req(None, "GET", "/health/ready")
    llm = ((b.get("detail") if isinstance(b, dict) and "detail" in b else b) or {}).get("checks", {}).get("llm_provider") if isinstance(b, dict) else None
    if llm and llm.get("status") == "healthy":
        rows.append(("SKIP", "P09b", f"the local model is reachable ({llm.get('provider')}/{llm.get('model')}); this script never stops it or "
                     "spends inference. To show the fail-safe: stop Ollama and rerun --only P09"))
        return rows
    tag = f"f{RUN}"
    c = ctx.case_with("fallback", "LLM unreachable fallback", identity_records(tag, SYNTH_IP), alert=(tag, SYNTH_IP), use_llm=True)
    st, inv, dt = c["status"], c["inv"], c["seconds"]
    statuses = [i.get("llm_status") for i in incidents(inv)]
    verdict, _codes = verdict_and_codes(inv)
    good = bool(statuses) and all(str(x).startswith("fallback:") or x == "disabled" for x in statuses) and all(i.get("report_markdown") for i in incidents(inv))
    rows.append(("PASS" if good else "FAIL", "P09b", f"model unreachable (readiness: {llm.get('status') if llm else 'no llm check'}); use_llm=true -> "
                 f"HTTP {st} in {dt:.2f}s, llm_status={statuses}, verdict {verdict.upper()} unchanged, deterministic report kept"))
    return rows


def p10(ctx: Ctx) -> str:
    m = ctx.main_case()
    if "approved" in ctx.memo:
        raise Skip("the main case was already approved in this run; P10 must run before P11 (run the full script or --only P10)")
    s, b, _ = ctx.api.req("analyst", "GET", f"/cases/{m['case']['id']}/investigations/multisource/export")
    expect(s, b, 409, "export before approval")
    return f"GET .../investigations/multisource/export before any approval -> {s}: \"{(b.get('detail') if isinstance(b, dict) else b)}\""


def p11(ctx: Ctx) -> str:
    r = ctx.approved_and_exported()
    (s1, b1), (s3, b3), (s4, b4) = r["self"], r["approve"], r["export"]
    expect(s1, b1, 409, "self-approval by the analyst who ran the investigation")
    if code_of(b1) != "SELF_APPROVAL_REFUSED":
        raise ProofFail(f"self-approval refused with the wrong code {code_of(b1)}")
    expect(s3, b3, 200, "approval by the other (tier-2) lead")
    expect(s4, b4, 200, "export after approval")
    md = json.dumps(b4)
    return (f"analyst (case lead, ran the run) approves -> {s1} {code_of(b1)}; lead transferred to the tier-2 lead (HTTP {r['transfer'][0]}); "
            f"tier-2 lead approves -> {s3} state={b3.get('state') if isinstance(b3, dict) else '?'}; export -> {s4} ({len(md)} bytes)")


def p12(ctx: Ctx) -> str:
    m = ctx.main_case()
    if m["ip"] == SYNTH_IP:
        raise Skip("no local feed file data/feeds/feodo_tracker.csv to take an indicator from")
    with_ti = sum(len(i.get("enrichments") or []) for i in incidents(m["inv"]))
    if with_ti == 0:
        raise Skip("the running backend produced no TI context for a local-feed indicator (local feeds not loaded), so there is nothing to toggle")
    tag = f"t{RUN}"
    twin = ctx.case_with("twin", "twin without threat-intel match", identity_records(tag, SYNTH_IP), alert=(tag, SYNTH_IP))
    without_ti = sum(len(i.get("enrichments") or []) for i in incidents(twin["inv"]))
    v1, c1 = verdict_and_codes(m["inv"])
    v2, c2 = verdict_and_codes(twin["inv"])
    if without_ti != 0:
        raise ProofFail(f"twin case unexpectedly has {without_ti} TI enrichments")
    if (v1, c1) != (v2, c2):
        raise ProofFail(f"verdict changed with TI: with {v1} {c1} vs without {v2} {c2}")
    return (f"same evidence shape, source IP from the local TI feed (TI enrichments={with_ti}) vs a synthetic IP (enrichments=0): "
            f"verdict {v1.upper()} {c1 or '[]'} in both; TI is shown as context and did not move the verdict")


def p13(ctx: Ctx) -> str:
    m = ctx.main_case()
    ctx.approved_and_exported()
    s, b, _ = ctx.api.req("lead", "GET", f"/cases/{m['case']['id']}/activity")
    expect(s, b, 200, "case activity as the case lead")
    rows = sorted(b, key=lambda r: r["created_at"])
    seq = [(r["action"], r["actor_username"]) for r in rows]
    want = ["case_domain_evidence_imported", "case_multisource_investigation", "case_multisource_review", "case_multisource_export"]
    actions = [a for a, _ in seq]
    pos = []
    for w in want:
        if w not in actions:
            raise ProofFail(f"activity has no {w} row; actions: {actions}")
        pos.append(actions.index(w))
    if pos != sorted(pos):
        raise ProofFail(f"rows out of order: {actions}")
    shown = " -> ".join(f"{a}({u})" for a, u in seq)
    return f"{len(rows)} audit rows, in order: {shown}"


def p14(ctx: Ctx) -> str:
    s, b, _ = ctx.api.req("admin", "GET", "/security/audit-chain")
    if s == 404 and code_of(b) in ("RESOURCE_NOT_FOUND", "-") and "detail" in (b if isinstance(b, dict) else {}) and str(b.get("detail")) == "Not Found":
        raise Skip("GET /api/v1/security/audit-chain is not yet deployed on the running backend")
    expect(s, b, 200, "audit chain status as security_admin")
    status = str(b.get("status")) if isinstance(b, dict) else "?"
    if status != "intact":
        raise ProofFail(f"audit chain status {status}: chained={b.get('chained')} first_break={b.get('first_break')} notes={b.get('notes')}")
    s2, b2, _ = ctx.api.req("analyst", "GET", "/security/audit-chain")
    expect(s2, b2, 403, "analyst key reading the audit chain")
    head = str(b.get("head_hash") or "")
    return (f"GET /security/audit-chain as security_admin -> 200 status=intact, chained rows={b.get('chained')}, pre-chain rows={b.get('pre_chain')}, "
            f"head seq {b.get('head_seq')} hash {head[:16]}..., first_break={b.get('first_break')}; analyst key -> {s2} (admin only)")


def p15(_ctx: Ctx) -> str:
    app = ROOT / "backend" / "app"
    py = [p for p in app.rglob("*.py") if "__pycache__" not in p.parts]
    shell = re.compile(r"\b(subprocess|os\.system|os\.popen|Popen\(|pty\.spawn|asyncio\.create_subprocess)")
    action = re.compile(r"def\s+(block_|isolate_|quarantine_|contain_|disable_(user|account|host|device)|kill_process|deploy_rule|push_rule)", re.I)
    route = re.compile(r"@router\.(post|put|patch|delete)\(\s*[\"'][^\"']*(block|isolat|quarantin|contain|disable|deploy)", re.I)
    http = re.compile(r"^\s*(import httpx|from httpx|import aiohttp|import requests|from urllib\.request|import urllib\.request)", re.M)
    # Every module allowed to open an outbound connection, and why. Anything else importing an HTTP client fails the proof.
    allowed = {"modules/ai/providers": "LLM provider (local Ollama by default)", "modules/ai/embeddings": "embedding provider",
               "modules/threatintel": "TI lookups (external TI off by default)", "core/security_alerts.py": "owner notification webhook (opt-in)",
               "core/errors.py": "error-text sanitiser (names httpx, no client)", "middleware/rate_limit.py": "no client (text match only)"}
    shell_hits, action_hits, route_hits, http_files = [], [], [], []
    for p in py:
        text = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(app).as_posix()
        shell_hits += [f"{rel}" for _ in shell.finditer(text)]
        action_hits += [f"{rel}:{m.group(0)}" for m in action.finditer(text)]
        route_hits += [f"{rel}:{m.group(0)}" for m in route.finditer(text)]
        if http.search(text):
            http_files.append(rel)
    unexpected = [f for f in http_files if not any(f.startswith(a) for a in allowed)]
    pb = ROOT / "knowledge_base" / "playbooks"
    pb_files = [p for p in pb.rglob("*") if p.is_file()] if pb.is_dir() else []
    pb_exec = [p.name for p in pb_files if p.suffix.lower() not in (".md", ".txt")]
    if shell_hits or action_hits or route_hits or unexpected or pb_exec:
        raise ProofFail(f"shell={shell_hits[:3]} actions={action_hits[:3]} routes={route_hits[:3]} unexpected_http={unexpected[:3]} playbook_non_docs={pb_exec[:3]}")
    return (f"scanned {len(py)} backend/app modules: 0 shell/process calls, 0 block/isolate/disable/quarantine/deploy functions, 0 such API routes; "
            f"outbound HTTP only in {len(http_files)} allow-listed modules (LLM, embeddings, TI, opt-in owner webhook); "
            f"knowledge_base/playbooks: {len(pb_files)} Markdown files, 0 executable (guidance for the analyst, retrieved as text)")


SEEDED: dict[str, Optional[str]] = {"1A": None, "1B": None}


def p16(ctx: Ctx) -> str:
    """Read-only: reuses the Demo 1A / 1B cases made by scripts/seed_panel_demo.py (newest by title, or --case-1a/--case-1b)."""
    ids = dict(SEEDED)
    if not (ids["1A"] and ids["1B"]):
        s, b, _ = ctx.api.req("analyst", "GET", "/cases?limit=200")
        expect(s, b, 200, "list cases")
        for key, prefix in (("1A", "Demo 1A: invoice chain"), ("1B", "Demo 1B: invoice chain")):
            if not ids[key]:
                hits = sorted((c for c in b.get("items", []) if str(c.get("title", "")).startswith(prefix)), key=lambda c: c["created_at"])
                ids[key] = hits[-1]["id"] if hits else None
    if not (ids["1A"] and ids["1B"]):
        raise Skip("no seeded Demo 1A / 1B cases found; run scripts\\seed_panel_demo.ps1 first (creates 2 cases)")
    out_: dict[str, tuple[str, list[str], Any]] = {}
    for key in ("1A", "1B"):
        s, b, _ = ctx.api.req("analyst", "GET", f"/cases/{ids[key]}/investigations/multisource/sufficiency")
        expect(s, b, 200, f"Demo {key} sufficiency section")
        incs = b.get("incidents") or []
        rank = {"sufficient": 3, "limited": 2, "insufficient": 1}
        best = max(incs, key=lambda i: rank.get((i.get("sufficiency") or {}).get("verdict"), 0)) if incs else {}
        verdict = str((best.get("sufficiency") or {}).get("verdict")).lower()
        codes = sorted({r.get("code") for i in incs for r in (i.get("sufficiency") or {}).get("reasons") or []})
        out_[key] = (verdict, codes, b.get("stale_evidence"))
    (va, ca, sa), (vb, cb, sb) = out_["1A"], out_["1B"]
    if va != "limited" or "SAME_SUBMITTER_ONLY" not in ca:
        raise ProofFail(f"Demo 1A: {va} {ca}")
    if vb != "sufficient":
        raise ProofFail(f"Demo 1B: {vb} {cb}")
    if sa or sb:
        raise ProofFail("a seeded case's stored run is stale; re-run its investigation")
    return (f"same invoice chain: Demo 1A (all records via the analyst key) -> LIMITED {ca}; Demo 1B (e-mail + network alerts via the "
            f"sensor key, endpoint forensics via the analyst) -> SUFFICIENT {cb or '[]'} (read-only; no case created)")


PROOFS: list[tuple[str, str, Callable[[Ctx], Any]]] = [
    ("P01", "Authentication: no key and a wrong key are refused", p01),
    ("P02", "RBAC: the sensor key cannot read or create cases; the analyst cannot open the Security page", p02),
    ("P03", "Case isolation: a non-member gets 404, indistinguishable from a missing case", p03),
    ("P04", "Body cap: an oversized body is refused with 413 before parsing", p04),
    ("P05", "Evidence preservation + dedup: raw kept with SHA-256; an identical resend is reused", p05),
    ("P06", "Duplicates are not corroboration", p06),
    ("P07", "Independent corroboration reaches SUFFICIENT", p07),
    ("P08", "A material contradiction caps the verdict", p08),
    ("P09", "AI is optional and fails safe", p09),
    ("P10", "Export is gated on approval", p10),
    ("P11", "Separation of duties: the runner cannot approve; another lead can", p11),
    ("P12", "Threat intelligence never changes the verdict", p12),
    ("P13", "Audit trail records investigation, review and export in order", p13),
    ("P14", "Audit hash chain verifies intact", p14),
    ("P15", "No automated containment code paths", p15),
    ("P16", "Same chain: one submitter -> LIMITED SAME_SUBMITTER_ONLY; independent submitters -> SUFFICIENT", p16),
]


def pick_base(explicit: Optional[str]) -> str:
    for base in ([explicit] if explicit else list(DEFAULT_BASES)):
        host = urlsplit(base).hostname or ""
        if host not in LOOPBACK:
            sys.exit(f"Refusing non-loopback API base host {host!r}.")
        try:
            r = httpx.get(base.rstrip("/") + "/health", verify=False if base.startswith("https") else True, timeout=10)
            if r.status_code == 200:
                return base
        except httpx.HTTPError:
            pass
    sys.exit("No reachable AISOP API (tried: " + ", ".join([explicit] if explicit else DEFAULT_BASES) + "). Start it with scripts\\deploy_local.ps1.")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Live panel proofs against the local AISOP deployment.")
    ap.add_argument("--only", action="append", default=[], metavar="ID", help="run one proof (repeatable), e.g. --only P06")
    ap.add_argument("--list", action="store_true", help="list the proofs and exit")
    ap.add_argument("--base", default=os.environ.get("AISOP_PROOF_BASE"), help="API base (loopback only); default tries "
                    + " then ".join(DEFAULT_BASES))
    ap.add_argument("--case-1a", default=None, help="P16: Demo 1A case id (default: newest case titled 'Demo 1A: invoice chain...')")
    ap.add_argument("--case-1b", default=None, help="P16: Demo 1B case id (default: newest case titled 'Demo 1B: invoice chain...')")
    args = ap.parse_args()
    SEEDED.update({"1A": args.case_1a, "1B": args.case_1b})
    if args.list:
        for pid, claim, _ in PROOFS:
            print(f"{pid}  {claim}")
        return 0
    only = {o.upper() for o in args.only}
    unknown = only - {p for p, _, _ in PROOFS}
    if unknown:
        sys.exit(f"Unknown proof id(s): {', '.join(sorted(unknown))}. Use --list.")
    KEYS.update(load_keys())
    import warnings
    warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    base = pick_base(args.base)
    out(f"AISOP panel proof  run={RUN}  api={base}  keys loaded: {', '.join(ROLE_TEXT[r] for _, r in KEY_LABELS)} (values never shown)")
    ctx = Ctx(Api(base))
    tally = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    for pid, claim, fn in PROOFS:
        if only and pid not in only:
            continue
        try:
            result = fn(ctx)
            rows = result if isinstance(result, list) else [("PASS", pid, result)]
        except Skip as exc:
            rows = [("SKIP", pid, str(exc))]
        except ProofFail as exc:
            rows = [("FAIL", pid, str(exc))]
        except Exception as exc:  # noqa: BLE001 - a proof must report, never crash the run
            rows = [("FAIL", pid, f"{type(exc).__name__}: {str(exc)[:200]}")]
        for verdict, rid, evidence in rows:
            tally[verdict] += 1
            out(f"[{verdict}] {rid} {claim} — {evidence}")
    out(f"\nSummary: {tally['PASS']} PASS, {tally['FAIL']} FAIL, {tally['SKIP']} SKIP  (run {RUN}; synthetic cases are titled 'Panel proof {RUN}')")
    return 1 if tally["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
