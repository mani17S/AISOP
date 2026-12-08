"""
Security audit 2026-12-07, AS-18 (source finding E-03): no weak default PostgreSQL password outside development.

* The start-up gate (``validate_production_settings``) now refuses staging as well as production when DATABASE_URL has no explicit
  password or a weak/default one (including the shipped default URL). Development keeps working with the default; SQLite is exempt.
* docker-compose.yml requires POSTGRES_PASSWORD (no ``:-`` fallback); scripts/demo_up.ps1 has no hard-coded fallback password.
No real password is used: the "strong" value below is a test-only literal.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.core.config import ProductionConfigError, Settings, validate_production_settings

ROOT = Path(__file__).resolve().parents[3]
STRONG_TEST_ONLY = "postgresql+psycopg://aisop_app:" + "t3st-only-Not-A-Real-Secret-9q" + "@127.0.0.1:5433/aisop"


@pytest.mark.parametrize("environment", ["staging", "production"])
@pytest.mark.parametrize("url", [
    None,                                                           # the shipped default DATABASE_URL (weak password)
    "postgresql+psycopg://aisop@127.0.0.1:5433/aisop_dev",          # no password at all
    "postgresql+psycopg://aisop:aisop@127.0.0.1:5433/aisop_dev",
])
def test_non_development_refuses_missing_or_weak_database_password(environment, url):
    kwargs = {"_env_file": None, "ENVIRONMENT": environment, "API_AUTH_ENABLED": True}
    if url is not None:
        kwargs["DATABASE_URL"] = url
    with pytest.raises(ProductionConfigError) as exc:
        validate_production_settings(Settings(**kwargs))
    assert "aisop:aisop" not in str(exc.value) and environment in str(exc.value)


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_non_development_accepts_an_explicit_strong_password_and_sqlite(environment):
    validate_production_settings(Settings(_env_file=None, ENVIRONMENT=environment, API_AUTH_ENABLED=True, DATABASE_URL=STRONG_TEST_ONLY))
    validate_production_settings(Settings(_env_file=None, ENVIRONMENT=environment, API_AUTH_ENABLED=True, DATABASE_URL="sqlite+aiosqlite:///./x.db"))


def test_development_keeps_the_local_default():
    validate_production_settings(Settings(_env_file=None, ENVIRONMENT="development"))  # no exception: local dev/test unaffected


def test_compose_requires_postgres_password_without_a_default():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    line = next(l for l in text.splitlines() if l.strip().startswith("POSTGRES_PASSWORD:"))
    assert ":-" not in line and re.search(r"\$\{POSTGRES_PASSWORD:\?[^}]+\}", line)


def test_demo_up_has_no_hard_coded_fallback_password():
    text = (ROOT / "scripts" / "demo_up.ps1").read_text(encoding="utf-8")
    assert not re.search(r"else\s*\{\s*\"aisop\"\s*\}", text)
    assert "RandomNumberGenerator" in text
