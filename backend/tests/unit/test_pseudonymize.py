"""Privacy-safe report copy: people, hosts and internal addresses get stable labels; threat indicators are kept."""

from app.services.pseudonymize import names_from_payload, pseudonymize

REPORT = (
    "Mail from billing@invoice-portal.test to bob@corp.example. DNS query invoice-portal.test from 10.0.8.9 resolved to "
    "91.240.118.172. File C:\\Users\\bob\\Downloads\\invoice.exe on ws-hr-02 (sha256 83c9453ca5a6). Host ws-hr-02 again; "
    "user bob logged on. Unrelated word bobbin stays."
)


def test_people_hosts_and_internal_addresses_are_replaced_consistently():
    out, counts = pseudonymize(REPORT, users={"bob"}, hosts={"ws-hr-02"})
    for secret in ("bob@corp.example", "10.0.8.9", "ws-hr-02", "\\Users\\bob\\", " bob "):
        assert secret not in out, secret
    assert out.count("host-1") == 2 and "user-1" in out and "\\Users\\user-1\\" in out
    assert counts == {"user": 1, "host": 1, "email": 2, "internal_ip": 1}


def test_threat_indicators_and_unrelated_words_are_kept():
    out, _ = pseudonymize(REPORT, users={"bob"}, hosts={"ws-hr-02"})
    for kept in ("invoice-portal.test", "91.240.118.172", "83c9453ca5a6", "invoice.exe", "bobbin"):
        assert kept in out, kept


def test_the_same_value_gets_the_same_label_and_case_does_not_matter():
    out, _ = pseudonymize("WS-HR-02 and ws-hr-02 and Bob and bob", users={"bob"}, hosts={"ws-hr-02"})
    assert out == "host-1 and host-1 and user-1 and user-1"


def test_names_come_from_the_stored_analysis():
    payload = {"incidents": [{"users": ["alice"], "hosts": ["ws-1"], "timeline": [{"user": "bob", "host": "-"}, {"host": "srv-2"}]}]}
    users, hosts = names_from_payload(payload)
    assert users == {"alice", "bob"} and hosts == {"ws-1", "srv-2"}


import pytest  # noqa: E402

from app.modules.evidence_domains import scenarios as S  # noqa: E402
from tests.unit.test_case_synthesis_api import app_instance, auth_settings  # noqa: E402,F401
from tests.unit.test_multisource_api import Keep, add_member, anyio_backend, bearer, setup  # noqa: E402,F401


@pytest.mark.anyio
async def test_the_approved_report_can_be_released_as_a_privacy_safe_copy(db_session, app_instance):
    client, token, _lead, case = await setup(db_session, app_instance, [], prefix="privacy")
    runner, _ = await add_member(db_session, case, "privacyrun")  # ADR-026: the lead approves a run someone else started
    base = f"/api/v1/cases/{case.id}"
    ms = f"{base}/investigations/multisource"
    async with Keep(client):
        assert (await client.post(f"{base}/evidence/domain", headers=bearer(token), json={"records": S.scenario_c_email_forensic()})).status_code == 201
        run = (await client.post(ms, headers=bearer(runner), json={})).json()
        assert (await client.get(f"{ms}/export?privacy_safe=true", headers=bearer(token))).status_code == 409  # still needs approval
        review = {"decision": "approved", "evidence_fingerprint": run["evidence_fingerprint"], "investigation_id": run["investigation_id"]}
        assert (await client.post(f"{ms}/review", headers=bearer(token), json=review)).status_code == 200
        full = (await client.get(f"{ms}/export", headers=bearer(token))).json()
        safe = (await client.get(f"{ms}/export?privacy_safe=true", headers=bearer(token))).json()
        assert "ws-hr-02" in full["markdown"] and "ws-hr-02" not in safe["markdown"]
        assert "host-1" in safe["markdown"] and safe["privacy_safe"] is True and safe["replaced"].get("host") == 1
        assert "invoice-portal.test" in safe["markdown"]  # indicators kept
        assert safe["filename"].endswith("-privacy-safe.md")
