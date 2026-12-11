"""
ADR-025 step 1 (runtime role append-only, DB-set row time) and ADR-028 (submitter-bound source provenance).

Unit level (SQLite, no live services): the migration chain and its source, the submitter derived from the authenticated principal,
storage of the submitter by both ingestion services, independence by (submitter, source), the gate cap and the rule-version bump.
The PostgreSQL grant/trigger check is marked ``postgres`` and does not run without an authorised disposable database.
"""

from __future__ import annotations

import importlib.util
import uuid
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import select

from app.core.auth import AuthenticatedClient, submitter_of
from app.models.evidence import RawEvidence
from app.modules.correlation.demo_data import intrusion_chain
from app.modules.correlation.workflow import analyze
from app.modules.evidence_domains import scenarios as S
from app.modules.evidence_domains.contradictions import corroboration_independence, observations_from_stored, source_independence
from app.modules.evidence_domains.model import SUBMITTER_UNKNOWN, submitter_key
from app.schemas.alert_ingest import AlertIngestRequest
from app.schemas.ingest import IngestRequest
from app.schemas.sufficiency import SUFFICIENCY_RULE_VERSION
from app.services.alert_ingestion_service import AlertIngestionService
from app.services.ingestion_service import IngestionService
from app.services.multisource_investigation_service import MultiSourceInvestigationService

BACKEND = Path(__file__).resolve().parents[2]
REVISION = "0007_adr025_adr028_provenance"
MIGRATION = BACKEND / "app" / "db" / "migrations" / "versions" / "20261208_0007_adr025_runtime_grants_adr028_submitter.py"


@pytest.fixture
def anyio_backend():
    return "asyncio"


# ── migration: chained, single head, importable, scoped ─────────────────────────────────────────────────────────────────
def _alembic() -> Config:
    ini = BACKEND / "alembic.ini"
    return Config(str(ini if ini.exists() else BACKEND.parent / "alembic.ini"))


def test_migration_is_chained_on_0006_and_followed_by_0008():
    script = ScriptDirectory.from_config(_alembic())
    assert script.get_revision(REVISION).nextrev == {"0008_adr025_audit_hash_chain"}  # ADR-025 step 2 (2026-12-09) follows 0007; 0007 itself is unchanged
    rev = script.get_revision(REVISION)
    assert rev.down_revision == "0006_api_key_sightings"


def test_migration_module_imports_and_has_upgrade_and_downgrade():
    spec = importlib.util.spec_from_file_location("mig0007", MIGRATION)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert callable(mod.upgrade) and callable(mod.downgrade)
    assert mod.revision == REVISION and mod.down_revision == "0006_api_key_sightings"
    assert mod.APPEND_ONLY_TABLES == ("raw_evidence", "normalized_events", "case_audit_events")
    block = mod._grant_block("REVOKE UPDATE, DELETE, TRUNCATE ON {tables} FROM {role}")
    # only if the role exists and does not own the tables (single-owner setups: no-op)
    assert "pg_roles WHERE rolname = 'aisop_app'" in block and "tableowner = 'aisop_app'" in block
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON raw_evidence, normalized_events, case_audit_events FROM aisop_app;" in block


def test_offline_sql_has_triggers_grants_and_columns(capsys):
    from alembic import command

    command.upgrade(_alembic(), "0006_api_key_sightings:0007_adr025_adr028_provenance", sql=True)
    sql = capsys.readouterr().out
    for needle in ("submitted_by_client_id", "submitted_by_label", "submission_path", "ix_raw_evidence_submitted_by_client_id",
                   "ON DELETE RESTRICT", "trg_case_audit_events_server_time", "trg_raw_evidence_server_time", "clock_timestamp()",
                   "GRANT SELECT, INSERT ON raw_evidence, normalized_events, case_audit_events TO aisop_app"):
        assert needle in sql, needle
    # step 1 only: the hash chain is revision 0008, not this one
    assert "prev_hash" not in sql and "row_hash" not in sql


def test_offline_sql_downgrade_reverses_everything(capsys):
    from alembic import command

    command.downgrade(_alembic(), f"{REVISION}:0006_api_key_sightings", sql=True)
    sql = capsys.readouterr().out
    for needle in ("DROP TRIGGER IF EXISTS trg_raw_evidence_server_time", "DROP FUNCTION IF EXISTS fn_case_audit_events_server_time",
                   "GRANT UPDATE, DELETE ON raw_evidence, normalized_events, case_audit_events TO aisop_app",
                   "DROP COLUMN submitted_by_client_id"):
        assert needle in sql, needle


def test_no_runtime_update_or_delete_on_the_append_only_tables():
    """ADR-025 (a) relies on this: the app never issues UPDATE/DELETE on raw_evidence, normalized_events or case_audit_events."""
    import re

    offenders = []
    pattern = re.compile(r"\b(update|delete)\(\s*(RawEvidence|NormalizedEventModel|CaseAuditEventModel)\b|session\.delete\(")
    for path in (BACKEND / "app").rglob("*.py"):
        if "migrations" in path.parts:
            continue
        if pattern.search(path.read_text(encoding="utf-8")):
            offenders.append(str(path))
    assert offenders == []


# ── submitter from the authenticated principal ──────────────────────────────────────────────────────────────────────────
def test_submitter_of_database_key_configured_key_and_unauthenticated():
    row = uuid.uuid4()
    assert submitter_of(AuthenticatedClient(client_id="sensor-dc01", api_client_row_id=row)) == (row, "sensor-dc01")
    assert submitter_of(AuthenticatedClient(client_id="sensor-01")) == (None, "config:sensor-01")
    assert submitter_of(AuthenticatedClient(client_id="anonymous-dev", authenticated=False)) == (None, None)
    assert submitter_of(None) == (None, None)


def test_submitter_key_never_invents_an_identity():
    row = uuid.uuid4()
    assert submitter_key(row, "label") == f"id:{row}"
    assert submitter_key(None, "config:sensor-01") == "config:sensor-01"
    assert submitter_key(None, None) == SUBMITTER_UNKNOWN
    assert submitter_key(None, "free text") == SUBMITTER_UNKNOWN


# ── both ingestion services store the submitter; the digest does not change ─────────────────────────────────────────────
SYSMON = {"EventID": 1, "UtcTime": "2026-11-07 09:00:00.000", "Computer": "ws5", "Image": "C:\\Windows\\System32\\cmd.exe",
          "ProcessGuid": "{11111111-1111-1111-1111-111111111111}", "ProcessId": 4242, "CommandLine": "cmd.exe /c whoami", "User": "corp\\u"}


@pytest.mark.anyio
async def test_sensor_ingest_stores_submitter_and_keeps_the_digest(db_session):
    from app.models.analyst import Analyst, AnalystApiClient

    analyst = Analyst(id=uuid.uuid4(), username=f"sub-{uuid.uuid4().hex[:6]}", email=f"{uuid.uuid4().hex[:6]}@x.test",
                      global_role="ingest", is_active=True)
    db_session.add(analyst)
    await db_session.flush()
    key = AnalystApiClient(id=uuid.uuid4(), analyst_id=analyst.id, client_name="sensor-ws5", token_prefix=uuid.uuid4().hex[:16],
                           hashed_secret="0" * 64, is_active=True)
    db_session.add(key)
    await db_session.commit()

    req = IngestRequest(source_type="sysmon", source_identifier="ws5", events=[SYSMON])
    resp = await IngestionService().ingest_batch(db_session, req, submitter=(key.id, "sensor-ws5"))
    assert resp.total_normalized == 1
    row = (await db_session.execute(select(RawEvidence).where(RawEvidence.source_identifier == "ws5"))).scalars().first()
    assert row.submitted_by_client_id == key.id and row.submitted_by_label == "sensor-ws5" and row.submission_path == "sensor_ingest"

    from app.modules.evidence.hasher import compute_sha256

    assert row.sha256_hash == compute_sha256(SYSMON)  # ADR-028: the submitter is metadata, outside the evidence digest


@pytest.mark.anyio
async def test_alert_ingest_stores_configured_submitter_and_default_is_unknown(db_session):
    alert = {"source_type": "generic_siem", "rule_id": "R-ADR028", "rule_name": "adr028 probe", "severity": "low",
             "timestamp": "2026-11-07T09:30:00Z", "host": "h-adr028", "user": "y"}
    other = {**alert, "rule_id": "R-ADR028-B", "host": "h-adr028-b"}
    svc = AlertIngestionService()
    await svc.ingest_batch(db_session, AlertIngestRequest(source_type="auto", source_identifier="fwd-adr028", alerts=[alert]),
                           submitter=(None, "config:forwarder"))
    await svc.ingest_batch(db_session, AlertIngestRequest(source_type="auto", source_identifier="fwd-adr028-b", alerts=[other]))
    a = (await db_session.execute(select(RawEvidence).where(RawEvidence.source_identifier == "fwd-adr028"))).scalars().one()
    b = (await db_session.execute(select(RawEvidence).where(RawEvidence.source_identifier == "fwd-adr028-b"))).scalars().one()
    assert (a.submitted_by_client_id, a.submitted_by_label, a.submission_path) == (None, "config:forwarder", "alert_ingest")
    assert (b.submitted_by_client_id, b.submitted_by_label) == (None, None)  # unknown, never invented
    assert submitter_key(b.submitted_by_client_id, b.submitted_by_label) == SUBMITTER_UNKNOWN


# ── independence by (submitter, source) ─────────────────────────────────────────────────────────────────────────────────
def _pair(sub_a, sub_b, sys_a="entra", sys_b="okta"):
    recs = [S.env("identity.signin", sys_a, {"user": "u.example", "ip": S.ATTACKER_IP, "result": "success"}, t="2026-11-07T09:00:00Z"),
            S.env("identity.signin", sys_b, {"user": "u.example", "ip": S.ATTACKER_IP, "result": "failure"}, t="2026-11-07T09:00:01Z")]
    from app.modules.correlation.normalize import raw_digest

    rows = [(uuid.uuid4(), r, raw_digest(r), s) for r, s in zip(recs, (sub_a, sub_b))]
    return observations_from_stored(rows)


def test_same_submitter_under_two_source_names_is_same_source():
    a, b = _pair("id:k1", "id:k1")
    assert corroboration_independence(a, b) == "same_source"  # the P6 probe, inverted
    # contradictions keep D5: narrowing independence there would hide a conflict and could only raise a verdict
    assert source_independence(a, b) == "independent"


def test_two_submitters_under_two_names_are_independent():
    a, b = _pair("id:k1", "id:k2")
    assert corroboration_independence(a, b) == "independent"


def test_two_submitters_under_one_name_stay_same_source():
    a, b = _pair("id:k1", "id:k2", sys_b="entra")
    assert corroboration_independence(a, b) == "same_source"


def test_unknown_submitter_is_never_independent():
    for subs in ((None, "id:k2"), ("id:k1", None), (None, None)):
        a, b = _pair(*subs)
        assert a.submitter is not None and corroboration_independence(a, b) == "unknown"


def test_observations_not_from_storage_keep_the_d5_rule():
    from app.modules.correlation.normalize import raw_digest

    recs = [S.env("identity.signin", s, {"user": "u", "ip": S.ATTACKER_IP, "result": "success"}, t="2026-11-07T09:00:00Z") for s in ("entra", "okta")]
    a, b = observations_from_stored([(uuid.uuid4(), r, raw_digest(r)) for r in recs])
    assert a.submitter is None and corroboration_independence(a, b) == source_independence(a, b) == "independent"


# ── the gate: corroboration counts distinct (submitter, source) for stored evidence ───────────────────────────────────────
_RANK = {"insufficient": 0, "limited": 1, "sufficient": 2}


def _verdicts(records, submitters):
    res = analyze(records, submitters=submitters)
    return [(i.assessment.verdict.value, list(i.assessment.reason_codes)) for i in res.incidents]


def test_one_submitter_for_every_source_never_raises_and_caps_corroboration():
    records = intrusion_chain()
    base = _verdicts(records, None)
    one = _verdicts(records, ["id:forwarder"] * len(records))
    assert len(base) == len(one)
    for (bv, _br), (ov, orc) in zip(base, one):
        assert _RANK[ov] <= _RANK[bv]
        assert _RANK[ov] <= _RANK["limited"]
    assert any("SAME_SUBMITTER_ONLY" in rc for _v, rc in one)


def test_unknown_submitters_never_raise_a_verdict():
    records = intrusion_chain()
    base = _verdicts(records, None)
    unknown = _verdicts(records, [None] * len(records))
    for (bv, _), (uv, _) in zip(base, unknown):
        assert _RANK[uv] <= _RANK[bv] and _RANK[uv] <= _RANK["limited"]


def test_distinct_submitter_per_record_matches_todays_verdict():
    records = intrusion_chain()
    base = _verdicts(records, None)
    distinct = _verdicts(records, [f"id:{i}" for i in range(len(records))])
    assert [v for v, _ in distinct] == [v for v, _ in base]
    assert not any("SAME_SUBMITTER_ONLY" in rc for _v, rc in distinct)


# ── stored investigations go stale: rule version bumped ───────────────────────────────────────────────────────────────
def test_rule_version_bumped_so_older_runs_are_stale():
    assert SUFFICIENCY_RULE_VERSION == "suff-v7"
    pairs = [("e1", "a" * 64)]
    now = MultiSourceInvestigationService.fingerprint_from_pairs(pairs, False)
    stored = {"workflow_version": "multi-source-v2", "mapping_version": "x", "rule_version": "suff-v6", "use_llm": False,
              "evidence_fingerprint": "not-this"}
    assert MultiSourceInvestigationService.fingerprint_as_stored(pairs, stored) != now


# ── end to end: the endpoints pass the authenticated principal ────────────────────────────────────────────────────────
from tests.unit.test_case_synthesis_api import app_instance, auth_settings, seed_analyst_with_token  # noqa: E402,F401


@pytest.mark.anyio
async def test_ingest_endpoints_store_the_authenticated_key(db_session, app_instance):
    import httpx

    from app.models.analyst import AnalystApiClient

    token, analyst = await seed_analyst_with_token(db_session, prefix="adr028-e2e", username="adr028e2e", global_role="ingest")
    key = (await db_session.execute(select(AnalystApiClient).where(AnalystApiClient.analyst_id == analyst.id))).scalars().one()
    alert = {"source_type": "generic_siem", "rule_id": "R-E2E-028", "rule_name": "e2e", "severity": "low",
             "timestamp": "2026-11-07T09:30:00Z", "host": "h-e2e-028", "user": "y"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_instance), base_url="http://test") as client:
        r = await client.post("/api/v1/evidence/ingest", headers={"Authorization": f"Bearer {token}"},
                              json={"source_type": "sysmon", "source_identifier": "ws-e2e-028", "events": [SYSMON]})
        assert r.status_code == 200, r.text
        r = await client.post("/api/v1/alerts/ingest", headers={"Authorization": "Bearer legacy-machine-key-999"},
                              json={"source_type": "auto", "source_identifier": "fwd-e2e-028", "alerts": [alert]})
        assert r.status_code == 200, r.text
    db_session._sync.expire_all()
    sensor = (await db_session.execute(select(RawEvidence).where(RawEvidence.source_identifier == "ws-e2e-028"))).scalars().one()
    fwd = (await db_session.execute(select(RawEvidence).where(RawEvidence.source_identifier == "fwd-e2e-028"))).scalars().one()
    assert (sensor.submitted_by_client_id, sensor.submitted_by_label, sensor.submission_path) == (key.id, "adr028e2e-client", "sensor_ingest")
    assert (fwd.submitted_by_client_id, fwd.submitted_by_label, fwd.submission_path) == (None, "config:legacy-machine", "alert_ingest")


def test_submitter_of_analyst_for_the_domain_import_path():
    from app.core.auth import submitter_of_analyst
    from app.core.rbac import AuthenticatedAnalyst, GlobalRole

    row = uuid.uuid4()
    a = AuthenticatedAnalyst(analyst_id=uuid.uuid4(), username="u", global_role=GlobalRole.ANALYST_TIER_2, client_id="u-client",
                             api_client_row_id=row)
    assert submitter_of_analyst(a) == (row, "u-client")
    assert submitter_of_analyst(a.model_copy(update={"api_client_row_id": None})) == (None, None)
    assert submitter_of_analyst(None) == (None, None)
