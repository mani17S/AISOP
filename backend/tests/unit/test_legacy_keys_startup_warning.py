"""API_AUTH_ALLOW_LEGACY_KEYS: off by default, and a startup WARNING when an operator turns it on (security audit 2026-12-07). No key value is logged."""

from __future__ import annotations

from loguru import logger

from app.core.config import Settings
from app.main import warn_if_legacy_keys_enabled


def _captured(settings: Settings) -> tuple[bool, str]:
    sink: list[str] = []
    hid = logger.add(lambda m: sink.append(str(m)), level="WARNING")
    try:
        warned = warn_if_legacy_keys_enabled(settings)
    finally:
        logger.remove(hid)
    return warned, "".join(sink)


def test_legacy_keys_are_off_by_default_and_nothing_is_logged():
    settings = Settings(_env_file=None)
    assert settings.API_AUTH_ALLOW_LEGACY_KEYS is False
    assert _captured(settings) == (False, "")


def test_enabling_legacy_keys_logs_a_warning_without_the_key():
    secret = "legacy-static-secret-value-0123456789"
    warned, text = _captured(Settings(_env_file=None, API_AUTH_ALLOW_LEGACY_KEYS=True, API_AUTH_KEYS=[f"sensor:{secret}"]))
    assert warned and "WARNING" in text and "API_AUTH_ALLOW_LEGACY_KEYS=true" in text
    assert secret not in text
