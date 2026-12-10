"""
Security audit 2026-12-07, AS-35 (source findings A-14, B-11, API review P6): telemetry ingest must fail closed.

* B-11 / P6: ``API_AUTH_ENABLED=false`` is refused outside development (staging was allowed before; production already was).
* A-14: the ingest role check no longer skips every principal without an analyst identity. An analyst needs an ingest-capable role;
  without an analyst, only a verified configured machine key or the development auth-disabled mode may ingest.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

import app.core.auth as auth_module
from app.core.auth import AuthenticatedClient, may_ingest_telemetry, verify_api_key
from app.core.config import Settings
from app.core.rbac import AuthenticatedAnalyst, GlobalRole
from app.db.session import get_db_session
from app.main import create_app


def _analyst(role: GlobalRole) -> AuthenticatedAnalyst:
    return AuthenticatedAnalyst(analyst_id=uuid.uuid4(), username="u", global_role=role, client_id="c")


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_auth_disabled_is_refused_outside_development(environment):
    with pytest.raises(ValueError, match="API_AUTH_ENABLED"):
        Settings(_env_file=None, ENVIRONMENT=environment, API_AUTH_ENABLED=False)


def test_auth_disabled_still_allowed_in_development():
    assert Settings(_env_file=None, ENVIRONMENT="development", API_AUTH_ENABLED=False).API_AUTH_ENABLED is False


def test_analyst_identity_needs_an_ingest_role():
    assert may_ingest_telemetry(AuthenticatedClient(analyst=_analyst(GlobalRole.INGEST)))
    assert not may_ingest_telemetry(AuthenticatedClient(analyst=_analyst(GlobalRole.ANALYST_TIER_1)))


def test_verified_configured_machine_key_may_ingest():
    # A legacy key is verified by constant-time comparison and named in API_AUTH_KEYS; it has no analyst identity.
    assert may_ingest_telemetry(AuthenticatedClient(client_id="legacy-machine", authenticated=True, analyst=None))


def test_unverified_client_only_in_development_auth_disabled_mode():
    anonymous = AuthenticatedClient(client_id="anonymous-dev", authenticated=False, analyst=None)
    assert may_ingest_telemetry(anonymous, Settings(_env_file=None, ENVIRONMENT="development", API_AUTH_ENABLED=False))
    # Auth enabled (the unverified client should not exist, but fail closed if it does) and non-development settings built
    # without validation (model_construct bypasses the validators) are both refused.
    assert not may_ingest_telemetry(anonymous, Settings(_env_file=None, ENVIRONMENT="development", API_AUTH_ENABLED=True))
    staging = Settings.model_construct(ENVIRONMENT="staging", API_AUTH_ENABLED=False)
    assert not may_ingest_telemetry(anonymous, staging)


@pytest.mark.parametrize("path,body", [
    ("/api/v1/evidence/ingest", {"source_type": "sysmon", "source_identifier": "s", "events": [{"EventID": 1}]}),
    ("/api/v1/alerts/ingest", {"source_type": "generic_siem", "source_identifier": "s", "alerts": [{"a": 1}]}),
])
def test_ingest_routes_refuse_an_unverified_client_outside_development(monkeypatch, path, body):
    staging = Settings.model_construct(ENVIRONMENT="staging", API_AUTH_ENABLED=False)
    monkeypatch.setattr(auth_module, "get_settings", lambda: staging)
    app = create_app()

    async def _no_session():
        yield None

    app.dependency_overrides[verify_api_key] = lambda: AuthenticatedClient(client_id="anonymous-dev", authenticated=False, analyst=None)
    app.dependency_overrides[get_db_session] = _no_session
    response = TestClient(app).post(path, json=body)
    assert response.status_code == 403 and "Insufficient global role" in response.text, response.text
