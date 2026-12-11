"""
TOTP step-up second factor (ADR-015 option 1, migration 0010).

Offline (SQLite, no live services): RFC 6238 vectors, the window, replay refusal, the wrong-code throttle, secret encryption, the
enrolment API, enforcement off / enrolled / required on lead transfer, multi-source review and export and detection review and export,
check order (case access before MFA, MFA before business rules), audit details, logging, the operator reset, and the migration source.
The encryption key used here is generated per run; no real key exists in the repository.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import uuid
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from loguru import logger
from sqlalchemy import select

import app.services.mfa_service as mfa_service
from app.core import totp
from app.core.config import Settings
from app.models.case import CaseAuditEventModel
from app.models.mfa import AnalystTotpModel
from app.modules.correlation.demo_data import intrusion_chain
from app.modules.evidence_domains import scenarios as S
from tests.unit.test_case_synthesis_api import app_instance, seed_case_with_lead  # noqa: F401  (fixture)
from tests.unit.test_multisource_api import START, Keep, add_member, bearer, seed_analyst_with_token, setup

BACKEND = Path(__file__).resolve().parents[2]
REVISION = "0010_analyst_totp"
MIGRATION = BACKEND / "app" / "db" / "migrations" / "versions" / "20261211_0010_analyst_totp.py"
TEST_KEY = base64.b64encode(os.urandom(32)).decode()
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()
HEADER = "X-AISOP-TOTP"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def mfa_mode() -> str:
    return "enrolled"


@pytest.fixture
def mfa_key() -> str | None:
    return TEST_KEY


@pytest.fixture
def auth_settings(mfa_mode, mfa_key) -> Settings:
    return Settings(
        _env_file=None, API_AUTH_ENABLED=True, API_AUTH_ALLOW_LEGACY_KEYS=True, RATE_LIMIT_ENABLED=False,
        API_AUTH_KEYS=["legacy-machine:legacy-machine-key-999", *[f"sensor-{i}:sensor-key-{i}-adr028" for i in range(16)]],
        MFA_STEP_UP_ENFORCEMENT=mfa_mode, TOTP_ENCRYPTION_KEY=mfa_key,
    )


class Clock:
    def __init__(self) -> None:
        self.t = 1_800_000_000.0

    def code(self, secret: str) -> str:
        """A code for a new step (the previous one was used)."""
        self.t += totp.PERIOD_SECONDS
        return totp.code_at(secret, self.t)


@pytest.fixture
def clock(monkeypatch) -> Clock:
    c = Clock()
    monkeypatch.setattr(mfa_service, "_now", lambda: c.t)
    return c


def _client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def enrol(c, token: str, clock: Clock) -> str:
    r = await c.post("/api/v1/mfa/enrol/start", headers=bearer(token))
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    ok = await c.post("/api/v1/mfa/enrol/confirm", json={"code": clock.code(secret)}, headers=bearer(token))
    assert ok.status_code == 200 and ok.json()["enabled"] is True, ok.text
    return secret


def _code(r) -> str:
    return r.json()["error"]["code"]


# ── RFC 6238 and the code check ─────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("t,expected", [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                                        (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")])
def test_rfc6238_appendix_b_sha1_vectors(t, expected):
    assert totp.hotp(b"12345678901234567890", totp.step_at(t), digits=8) == expected
    assert totp.code_at(RFC_SECRET, t) == expected[-6:]


def test_window_is_one_step_either_side():
    now = 1_700_000_000.0
    step = totp.step_at(now)
    for delta, ok in ((-60, False), (-30, True), (0, True), (30, True), (60, False)):
        got = totp.matching_step(RFC_SECRET, totp.code_at(RFC_SECRET, now + delta), last_used_step=None, now=now)
        assert (got is not None) is ok, delta
        if ok:
            assert got == step + delta // 30


def test_replayed_or_older_step_is_refused_and_malformed_codes_never_match():
    now = 1_700_000_000.0
    code = totp.code_at(RFC_SECRET, now)
    step = totp.matching_step(RFC_SECRET, code, last_used_step=None, now=now)
    assert totp.matching_step(RFC_SECRET, code, last_used_step=step, now=now) is None
    assert totp.matching_step(RFC_SECRET, totp.code_at(RFC_SECRET, now - 30), last_used_step=step, now=now) is None
    assert totp.matching_step(RFC_SECRET, totp.code_at(RFC_SECRET, now + 30), last_used_step=step, now=now) == step + 1
    for bad in ("", "12345", "1234567", "abcdef", "12 456", None, "１２３４５６"):
        assert totp.matching_step(RFC_SECRET, bad, last_used_step=None, now=now) is None


def test_new_secret_and_otpauth_uri():
    s = totp.new_secret()
    assert len(base64.b32decode(s + "=" * (-len(s) % 8))) == 20 and s != totp.new_secret()
    uri = totp.otpauth_uri("jdoe", s)
    assert uri == f"otpauth://totp/AISOP:jdoe?secret={s}&issuer=AISOP&digits=6&period=30&algorithm=SHA1"


def test_encryption_round_trip_tamper_wrong_analyst_and_wrong_key():
    key, a, b = totp.load_key(TEST_KEY), uuid.uuid4(), uuid.uuid4()
    s = totp.new_secret()
    c1, c2 = totp.encrypt_secret(key, a, s), totp.encrypt_secret(key, a, s)
    assert c1 != c2, "a fresh nonce per encryption"
    assert s not in c1 and totp.decrypt_secret(key, a, c1) == s
    with pytest.raises(totp.SecretUnreadable):
        totp.decrypt_secret(key, b, c1)  # associated data binds it to the analyst
    raw = bytearray(base64.b64decode(c1[3:]))
    raw[-1] ^= 1
    with pytest.raises(totp.SecretUnreadable):
        totp.decrypt_secret(key, a, "v1:" + base64.b64encode(bytes(raw)).decode())
    with pytest.raises(totp.SecretUnreadable):
        totp.decrypt_secret(os.urandom(32), a, c1)
    for junk in ("", "v1:", "v1:!!!", "v2:" + c1[3:], "v1:" + base64.b64encode(b"short").decode()):
        with pytest.raises(totp.SecretUnreadable):
            totp.decrypt_secret(key, a, junk)


@pytest.mark.parametrize("raw", [None, "", "   ", "not base64 !!", base64.b64encode(b"x" * 16).decode(), base64.b64encode(b"x" * 33).decode()])
def test_missing_or_malformed_key_fails_closed_without_echoing_it(raw):
    with pytest.raises(totp.MfaNotConfigured) as exc:
        totp.load_key(raw)
    if raw and raw.strip():
        assert raw.strip() not in str(exc.value)


def test_throttle_locks_after_five_failures_and_unlocks_after_the_lockout():
    now = [0.0]
    th = totp.MfaFailureThrottle(time_func=lambda: now[0])
    who = uuid.uuid4()
    for _ in range(4):
        th.record_failure(who)
    assert th.retry_after(who) == 0
    th.record_success(who)  # a correct code clears the count
    for _ in range(4):
        th.record_failure(who)
    assert th.retry_after(who) == 0
    th.record_failure(who)
    assert 299 <= th.retry_after(who) <= 301
    assert th.retry_after(uuid.uuid4()) == 0, "per analyst"
    now[0] = 301.0
    assert th.retry_after(who) == 0


def test_app_starts_with_enforcement_on_and_no_key():
    from app.main import create_app

    s = Settings(_env_file=None)
    assert s.MFA_STEP_UP_ENFORCEMENT == "enrolled" and s.TOTP_ENCRYPTION_KEY is None
    assert create_app() is not None


# ── enrolment API ───────────────────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.anyio
async def test_no_key_is_401_and_ingest_is_403(app_instance, db_session):
    ing, _ = await seed_analyst_with_token(db_session, prefix="mfa-ing", username="mfa_ing", global_role="ingest")
    async with _client(app_instance) as c:
        assert (await c.get("/api/v1/mfa/status")).status_code == 401
        for method, path, body in (("GET", "/api/v1/mfa/status", None), ("POST", "/api/v1/mfa/enrol/start", None),
                                   ("POST", "/api/v1/mfa/enrol/confirm", {"code": "123456"}), ("POST", "/api/v1/mfa/turn-off", {})):
            r = await c.request(method, path, json=body, headers=bearer(ing))
            assert r.status_code == 403, path
        assert (await c.get("/api/v1/mfa/status", headers={"Authorization": "Bearer legacy-machine-key-999"})).status_code == 401


@pytest.mark.anyio
async def test_enrolment_flow_and_secret_handling(app_instance, db_session, clock):
    tok, analyst = await seed_analyst_with_token(db_session, prefix="mfa-e1", username="mfa_e1", global_role="analyst_tier_1")
    messages = []
    sink = logger.add(lambda m: messages.append(m), level="DEBUG")
    try:
        async with _client(app_instance) as c:
            st = (await c.get("/api/v1/mfa/status", headers=bearer(tok))).json()
            assert st == {"enrolled": False, "enabled": False, "enforcement": "enrolled", "required_for": [], "server_configured": True}
            assert _code(await c.post("/api/v1/mfa/enrol/confirm", json={"code": "123456"}, headers=bearer(tok))) == "MFA_NOT_ENROLLED"
            first = (await c.post("/api/v1/mfa/enrol/start", headers=bearer(tok))).json()
            again = (await c.post("/api/v1/mfa/enrol/start", headers=bearer(tok))).json()  # restart replaces the unconfirmed secret
            secret = again["secret"]
            assert first["secret"] != secret and again["otpauth_uri"] == totp.otpauth_uri("mfa_e1", secret)
            st = (await c.get("/api/v1/mfa/status", headers=bearer(tok))).json()
            assert st["enrolled"] is True and st["enabled"] is False and st["required_for"] == []
            stale = await c.post("/api/v1/mfa/enrol/confirm", json={"code": clock.code(first["secret"])}, headers=bearer(tok))
            assert stale.status_code == 401 and _code(stale) == "MFA_CODE_INVALID"
            code = clock.code(secret)
            ok = await c.post("/api/v1/mfa/enrol/confirm", json={"code": code}, headers=bearer(tok))
            assert ok.status_code == 200 and ok.json()["enabled"] is True and "secret" not in ok.text
            assert ok.json()["required_for"] == list(mfa_service.SENSITIVE_ACTIONS)
            r = await c.post("/api/v1/mfa/enrol/start", headers=bearer(tok))
            assert r.status_code == 409 and _code(r) == "MFA_ALREADY_ENABLED" and secret not in r.text
            assert secret not in (await c.get("/api/v1/mfa/status", headers=bearer(tok))).text
            assert (await c.post("/api/v1/mfa/enrol/confirm", json={"code": "12ab56"}, headers=bearer(tok))).status_code == 422
    finally:
        logger.remove(sink)
    row = (await db_session.execute(select(AnalystTotpModel).where(AnalystTotpModel.analyst_id == analyst.id))).scalars().one()
    assert row.enabled is True and row.confirmed_at is not None and row.last_used_step == totp.step_at(clock.t)
    assert secret not in row.secret_ciphertext and totp.decrypt_secret(totp.load_key(TEST_KEY), analyst.id, row.secret_ciphertext) == secret
    blob = " ".join(str(m) + str(m.record["extra"]) for m in messages)
    for needle in (secret, first["secret"], code, TEST_KEY):
        assert needle not in blob


@pytest.mark.anyio
async def test_disable_needs_a_valid_code_and_clears_the_secret(app_instance, db_session, clock):
    tok, analyst = await seed_analyst_with_token(db_session, prefix="mfa-d1", username="mfa_d1")
    async with _client(app_instance) as c:
        assert _code(await c.post("/api/v1/mfa/turn-off", json={"code": "123456"}, headers=bearer(tok))) == "MFA_NOT_ENROLLED"
        secret = await enrol(c, tok, clock)
        assert (await c.post("/api/v1/mfa/turn-off", json={"code": "000000" if clock.code(secret) != "000000" else "111111"},
                             headers=bearer(tok))).status_code == 401
        replay = totp.code_at(secret, clock.t - 30)  # the step used to confirm
        assert (await c.post("/api/v1/mfa/turn-off", json={"code": replay}, headers=bearer(tok))).status_code == 401
        r = await c.post("/api/v1/mfa/turn-off", json={"code": totp.code_at(secret, clock.t)}, headers=bearer(tok))
        assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["enrolled"] is False
    row = (await db_session.execute(select(AnalystTotpModel).where(AnalystTotpModel.analyst_id == analyst.id))).scalars().one()
    assert row.enabled is False and row.secret_ciphertext == ""


@pytest.mark.anyio
async def test_five_wrong_codes_give_429_with_retry_after_even_for_a_correct_code(app_instance, db_session, clock):
    tok, _ = await seed_analyst_with_token(db_session, prefix="mfa-t1", username="mfa_t1")
    async with _client(app_instance) as c:
        secret = (await c.post("/api/v1/mfa/enrol/start", headers=bearer(tok))).json()["secret"]
        good = totp.code_at(secret, clock.t)
        wrong = "000000" if good != "000000" else "111111"
        for _ in range(5):
            assert (await c.post("/api/v1/mfa/enrol/confirm", json={"code": wrong}, headers=bearer(tok))).status_code == 401
        r = await c.post("/api/v1/mfa/enrol/confirm", json={"code": good}, headers=bearer(tok))
        assert r.status_code == 429 and _code(r) == "MFA_TOO_MANY_ATTEMPTS" and int(r.headers["Retry-After"]) > 0


@pytest.mark.anyio
@pytest.mark.parametrize("mfa_key", [None])
async def test_missing_key_fails_closed_only_when_needed(app_instance, db_session, mfa_key):
    lead_tok, lead = await seed_analyst_with_token(db_session, prefix="mfa-k1", username="mfa_k1")
    _, target = await seed_analyst_with_token(db_session, prefix="mfa-k2", username="mfa_k2")
    enrolled_tok, enrolled = await seed_analyst_with_token(db_session, prefix="mfa-k3", username="mfa_k3")
    case = await seed_case_with_lead(db_session, lead=lead)
    case2 = await seed_case_with_lead(db_session, lead=enrolled)
    # an enrolment made while a key was configured; the key is now missing
    db_session.add(AnalystTotpModel(analyst_id=enrolled.id, enabled=True,
                                    secret_ciphertext=totp.encrypt_secret(totp.load_key(TEST_KEY), enrolled.id, totp.new_secret())))
    await db_session.commit()
    async with _client(app_instance) as c:
        st = (await c.get("/api/v1/mfa/status", headers=bearer(lead_tok))).json()
        assert st["server_configured"] is False and st["enabled"] is False
        r = await c.post("/api/v1/mfa/enrol/start", headers=bearer(lead_tok))
        assert r.status_code == 503 and _code(r) == "MFA_NOT_CONFIGURED"
        # nobody enrolled on this action: works without the key
        t = await c.post(f"/api/v1/cases/{case.id}/lead", json={"target_analyst_id": str(target.id), "reason": "handover"}, headers=bearer(lead_tok))
        assert t.status_code == 200, t.text
        r = await c.post(f"/api/v1/cases/{case2.id}/lead", json={"target_analyst_id": str(target.id), "reason": "handover"},
                         headers={**bearer(enrolled_tok), HEADER: "123456"})
        assert r.status_code == 503 and _code(r) == "MFA_NOT_CONFIGURED"


# ── enforcement on lead transfer, and check order ───────────────────────────────────────────────────────────────────────────
async def _transfer(c, case, target, tok, code=None):
    headers = {**bearer(tok), **({HEADER: code} if code else {})}
    return await c.post(f"/api/v1/cases/{case.id}/lead", json={"target_analyst_id": str(target.id), "reason": "handover"}, headers=headers)


async def _audit(db_session, case, action):
    return (await db_session.execute(select(CaseAuditEventModel).where(CaseAuditEventModel.case_id == case.id,
                                                                       CaseAuditEventModel.action == action))).scalars().all()


@pytest.mark.anyio
@pytest.mark.parametrize("mfa_mode", ["off"])
async def test_enforcement_off_ignores_an_enrolled_analyst(app_instance, db_session, clock, mfa_mode):
    tok, lead = await seed_analyst_with_token(db_session, prefix="mfa-o1", username="mfa_o1")
    _, target = await seed_analyst_with_token(db_session, prefix="mfa-o2", username="mfa_o2")
    case = await seed_case_with_lead(db_session, lead=lead)
    async with _client(app_instance) as c:
        await enrol(c, tok, clock)
        assert (await c.get("/api/v1/mfa/status", headers=bearer(tok))).json()["required_for"] == []
        assert (await _transfer(c, case, target, tok)).status_code == 200
    assert "mfa" not in (await _audit(db_session, case, "lead_transferred"))[0].details


@pytest.mark.anyio
async def test_enrolled_mode_lead_transfer(app_instance, db_session, clock):
    tok, lead = await seed_analyst_with_token(db_session, prefix="mfa-l1", username="mfa_l1")
    plain_tok, plain = await seed_analyst_with_token(db_session, prefix="mfa-l3", username="mfa_l3")
    _, target = await seed_analyst_with_token(db_session, prefix="mfa-l2", username="mfa_l2")
    case = await seed_case_with_lead(db_session, lead=lead)
    plain_case = await seed_case_with_lead(db_session, lead=plain)
    async with _client(app_instance) as c:
        assert (await _transfer(c, plain_case, target, plain_tok)).status_code == 200, "not enrolled: unaffected"
        secret = await enrol(c, tok, clock)
        r = await _transfer(c, case, target, tok)
        assert r.status_code == 401 and _code(r) == "MFA_CODE_REQUIRED"
        good = clock.code(secret)
        r = await _transfer(c, case, target, tok, "000000" if good != "000000" else "111111")
        assert r.status_code == 401 and _code(r) == "MFA_CODE_INVALID"
        r = await _transfer(c, case, target, tok, good)
        assert r.status_code == 200, r.text
    rows = await _audit(db_session, case, "lead_transferred")
    assert len(rows) == 1 and rows[0].details["mfa"] == "totp" and good not in json.dumps(rows[0].details)
    assert "mfa" not in (await _audit(db_session, plain_case, "lead_transferred"))[0].details


@pytest.mark.anyio
@pytest.mark.parametrize("mfa_mode", ["required"])
async def test_required_mode_refuses_the_unenrolled(app_instance, db_session, clock, mfa_mode):
    tok, lead = await seed_analyst_with_token(db_session, prefix="mfa-r1", username="mfa_r1")
    _, target = await seed_analyst_with_token(db_session, prefix="mfa-r2", username="mfa_r2")
    case = await seed_case_with_lead(db_session, lead=lead)
    async with _client(app_instance) as c:
        st = (await c.get("/api/v1/mfa/status", headers=bearer(tok))).json()
        assert st["enforcement"] == "required" and st["required_for"] == list(mfa_service.SENSITIVE_ACTIONS)
        r = await _transfer(c, case, target, tok, "123456")
        assert r.status_code == 403 and _code(r) == "MFA_ENROLMENT_REQUIRED"
        secret = await enrol(c, tok, clock)
        assert (await _transfer(c, case, target, tok)).status_code == 401
        assert (await _transfer(c, case, target, tok, clock.code(secret))).status_code == 200


@pytest.mark.anyio
async def test_case_access_is_checked_before_the_code(app_instance, db_session, clock):
    tok, lead = await seed_analyst_with_token(db_session, prefix="mfa-c1", username="mfa_c1")
    out_tok, _ = await seed_analyst_with_token(db_session, prefix="mfa-c2", username="mfa_c2")
    _, target = await seed_analyst_with_token(db_session, prefix="mfa-c3", username="mfa_c3")
    ing, _ = await seed_analyst_with_token(db_session, prefix="mfa-c4", username="mfa_c4", global_role="ingest")
    case = await seed_case_with_lead(db_session, lead=lead)
    inv_tok, _inv = await add_member(db_session, case, "mfa_c5")
    async with _client(app_instance) as c:
        await enrol(c, out_tok, clock)
        await enrol(c, inv_tok, clock)
        assert (await _transfer(c, case, target, out_tok)).status_code == 404, "non-member: 404, not a code prompt"
        assert (await _transfer(c, case, target, inv_tok)).status_code == 403, "not the lead: 403, not a code prompt"
        assert (await _transfer(c, case, target, ing, "123456")).status_code == 404
        assert (await c.post(f"/api/v1/cases/{case.id}/lead", json={"target_analyst_id": str(target.id), "reason": "x"})).status_code == 401


# ── review, export, detection review and export ─────────────────────────────────────────────────────────────────────────────
REVIEW = "/api/v1/cases/{cid}/investigations/multisource/review"
STATUS = "/api/v1/cases/{cid}/investigations/multisource/status"
EXPORT = "/api/v1/cases/{cid}/investigations/multisource/export"


@pytest.mark.anyio
async def test_review_and_export_need_a_code_and_self_approval_stays_409(db_session, app_instance, clock):
    client, lead_tok, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="mfarev")
    inv_tok, _inv = await add_member(db_session, case, "mfarevinv")
    async with Keep(client) as c:
        assert (await c.post(START.format(cid=case.id), json={}, headers=bearer(lead_tok))).status_code == 201
        st = (await c.get(STATUS.format(cid=case.id), headers=bearer(lead_tok))).json()
        body = {"decision": "approved", "evidence_fingerprint": st["evidence_fingerprint"], "investigation_id": st["investigation_id"]}
        secret = await enrol(c, lead_tok, clock)
        r = await c.post(REVIEW.format(cid=case.id), json=body, headers=bearer(lead_tok))
        assert r.status_code == 401 and _code(r) == "MFA_CODE_REQUIRED"
        code = clock.code(secret)
        r = await c.post(REVIEW.format(cid=case.id), json=body, headers={**bearer(lead_tok), HEADER: code})
        assert r.status_code == 409 and _code(r) == "SELF_APPROVAL_REFUSED", "a valid code does not lift separation of duties"
        r = await c.post(REVIEW.format(cid=case.id), json={**body, "decision": "rejected"}, headers={**bearer(lead_tok), HEADER: code})
        assert r.status_code == 401 and _code(r) == "MFA_CODE_INVALID", "the code was used by the refused request"
        # the investigator re-runs; now the lead may approve, with a fresh code
        assert (await c.post(START.format(cid=case.id), json={"force": True}, headers=bearer(inv_tok))).status_code == 201
        st = (await c.get(STATUS.format(cid=case.id), headers=bearer(lead_tok))).json()
        body = {**body, "evidence_fingerprint": st["evidence_fingerprint"], "investigation_id": st["investigation_id"]}
        code = clock.code(secret)
        ok = await c.post(REVIEW.format(cid=case.id), json=body, headers={**bearer(lead_tok), HEADER: code})
        assert ok.status_code == 200 and ok.json()["state"] == "approved", ok.text
        # export: the investigator is not enrolled (unaffected); the enrolled lead needs a code
        assert (await c.get(EXPORT.format(cid=case.id), headers=bearer(inv_tok))).status_code == 200
        r = await c.get(EXPORT.format(cid=case.id), headers=bearer(lead_tok))
        assert r.status_code == 401 and _code(r) == "MFA_CODE_REQUIRED"
        export_code = clock.code(secret)
        assert (await c.get(EXPORT.format(cid=case.id), headers={**bearer(lead_tok), HEADER: export_code})).status_code == 200
    reviews = await _audit(db_session, case, "case_multisource_review")
    assert [r.details.get("mfa") for r in reviews] == ["totp"] and code not in json.dumps(reviews[0].details)
    exports = sorted(await _audit(db_session, case, "case_multisource_export"), key=lambda r: r.created_at)
    assert [e.details.get("mfa") for e in exports] == [None, "totp"] and export_code not in json.dumps(exports[1].details)


@pytest.mark.anyio
@pytest.mark.parametrize("mfa_mode", ["required"])
async def test_required_mode_refuses_an_unenrolled_reviewer_and_exporter(db_session, app_instance, mfa_mode):
    client, lead_tok, _lead, case = await setup(db_session, app_instance, intrusion_chain(), prefix="mfareq")
    async with Keep(client) as c:
        assert (await c.post(START.format(cid=case.id), json={}, headers=bearer(lead_tok))).status_code == 201
        st = (await c.get(STATUS.format(cid=case.id), headers=bearer(lead_tok))).json()
        body = {"decision": "rejected", "evidence_fingerprint": st["evidence_fingerprint"], "investigation_id": st["investigation_id"]}
        r = await c.post(REVIEW.format(cid=case.id), json=body, headers=bearer(lead_tok))
        assert r.status_code == 403 and _code(r) == "MFA_ENROLMENT_REQUIRED"
        assert _code(await c.get(EXPORT.format(cid=case.id), headers=bearer(lead_tok))) == "MFA_ENROLMENT_REQUIRED"


@pytest.mark.anyio
async def test_detection_review_and_export_need_a_code(db_session, app_instance, clock):
    client, lead_tok, _lead, case = await setup(db_session, app_instance, [], prefix="mfadet")
    inv_tok, _inv = await add_member(db_session, case, "mfadetinv")
    base = f"/api/v1/cases/{case.id}"
    async with Keep(client) as c:
        assert (await c.post(f"{base}/evidence/domain", headers=bearer(lead_tok), json={"records": S.scenario_c_email_forensic()[:5]})).status_code == 201
        assert (await c.post(f"{base}/investigations/multisource", headers=bearer(inv_tok), json={})).status_code == 201
        payload = (await c.get(f"{base}/detections/candidates", headers=bearer(lead_tok))).json()
        rule = next(x for x in payload["candidates"] if x["state"] == "VALIDATED")
        body = {"rule_sha256": rule["rule_sha256"], "decision": "approved", "investigation_id": payload["investigation_id"],
                "evidence_fingerprint": payload["evidence_fingerprint"]}
        secret = await enrol(c, lead_tok, clock)
        r = await c.post(f"{base}/detections/review", headers=bearer(lead_tok), json=body)
        assert r.status_code == 401 and _code(r) == "MFA_CODE_REQUIRED"
        ok = await c.post(f"{base}/detections/review", headers={**bearer(lead_tok), HEADER: clock.code(secret)}, json=body)
        assert ok.status_code == 200 and ok.json()["state"] == "approved", ok.text
        url = f"{base}/detections/{rule['rule_sha256']}/export"
        r = await c.get(url, headers=bearer(lead_tok))
        assert r.status_code == 401 and _code(r) == "MFA_CODE_REQUIRED"
        assert (await c.get(url, headers={**bearer(lead_tok), HEADER: clock.code(secret)})).status_code == 200
    assert [r.details.get("mfa") for r in await _audit(db_session, case, "case_detection_rule_review")] == ["totp"]
    assert [r.details.get("mfa") for r in await _audit(db_session, case, "case_detection_rule_export")] == ["totp"]


# ── operator reset ──────────────────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.anyio
async def test_reset_script_dry_run_then_reset(app_instance, db_session, clock):
    import importlib.util as iu

    spec = iu.spec_from_file_location("reset_mfa_script", BACKEND / "scripts" / "reset_mfa.py")
    mod = iu.module_from_spec(spec)
    spec.loader.exec_module(mod)
    tok, analyst = await seed_analyst_with_token(db_session, prefix="mfa-x1", username="mfa_x1")
    async with _client(app_instance) as c:
        secret = await enrol(c, tok, clock)
    code, msg = await mod.run(db_session, "nobody_here", dry_run=True)
    assert code == 1 and "No analyst" in msg
    code, msg = await mod.run(db_session, "mfa_x1", dry_run=True)
    assert code == 0 and msg.startswith("Dry run") and secret not in msg
    row = (await db_session.execute(select(AnalystTotpModel).where(AnalystTotpModel.analyst_id == analyst.id))).scalars().one()
    assert row.enabled is True
    code, msg = await mod.run(db_session, "mfa_x1", dry_run=False)
    assert code == 0 and "now off" in msg and secret not in msg
    await db_session.refresh(row)
    assert row.enabled is False and row.secret_ciphertext == ""
    code, msg = await mod.run(db_session, "mfa_x1", dry_run=False)
    assert "nothing to reset" in msg


# ── migration ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _alembic() -> Config:
    ini = BACKEND / "alembic.ini"
    return Config(str(ini if ini.exists() else BACKEND.parent / "alembic.ini"))


def test_migration_is_the_single_head_chained_on_0009():
    script = ScriptDirectory.from_config(_alembic())
    assert script.get_heads() == [REVISION]
    assert script.get_revision(REVISION).down_revision == "0009_security_alert_acks"
    spec = importlib.util.spec_from_file_location("mig0010", MIGRATION)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == REVISION and len(mod.FK_ANALYST) <= 63


def test_offline_sql_creates_the_table_and_grants_no_delete(capsys):
    command.upgrade(_alembic(), "0009_security_alert_acks:head", sql=True)
    sql = capsys.readouterr().out
    for needle in ("CREATE TABLE analyst_totp", "analyst_id UUID NOT NULL", "secret_ciphertext TEXT NOT NULL",
                   "enabled BOOLEAN DEFAULT false NOT NULL", "created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL",
                   "confirmed_at TIMESTAMP WITH TIME ZONE", "last_used_step BIGINT", "ON DELETE RESTRICT", "PRIMARY KEY (analyst_id)",
                   "REVOKE DELETE, TRUNCATE ON analyst_totp FROM aisop_app", "GRANT SELECT, INSERT, UPDATE ON analyst_totp TO aisop_app"):
        assert needle in sql, needle
    assert "GRANT DELETE" not in sql and "DELETE ON analyst_totp TO" not in sql


def test_offline_sql_downgrade_drops_the_table(capsys):
    command.downgrade(_alembic(), f"{REVISION}:0009_security_alert_acks", sql=True)
    assert "DROP TABLE analyst_totp" in capsys.readouterr().out
