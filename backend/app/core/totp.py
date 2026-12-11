"""
TOTP (RFC 6238) step-up second factor: code generation and checking, and encryption of the stored secret (ADR-015 option 1).

- Codes: 6 digits, 30-second period, HMAC-SHA1 (what authenticator apps use by default). One step either side of the current one is
  accepted for clock drift. Comparison is constant time. A step at or before the last accepted step is refused (no replay).
- Secrets: 20 random bytes, shown to the analyst once as base32 while enrolment is unconfirmed. At rest they are encrypted with
  AES-GCM: a fresh 96-bit nonce per encryption and the analyst id as associated data, so a ciphertext copied to another analyst's
  row does not decrypt. The key is TOTP_ENCRYPTION_KEY (base64 of 32 bytes) and is only needed when a secret is created or checked.

Nothing here logs. Callers must never log a code, a secret or the key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import struct
import threading
import time
import uuid
from collections import deque
from typing import Optional
from urllib.parse import quote, urlencode

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DIGITS = 6
PERIOD_SECONDS = 30
WINDOW_STEPS = 1
SECRET_BYTES = 20
ISSUER = "AISOP"
_CODE = re.compile(r"^[0-9]{6}$")
_CIPHER_PREFIX = "v1:"
_AAD_PREFIX = b"aisop-totp-v1:"


class MfaNotConfigured(RuntimeError):
    """TOTP_ENCRYPTION_KEY is missing or malformed. Enrolment and verification fail closed; nothing else is affected."""


class SecretUnreadable(RuntimeError):
    """The stored ciphertext does not decrypt with this key and analyst (tampered, moved to another row, or a different key)."""


# ── codes ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def new_secret() -> str:
    """A new random secret, base32 without padding (what authenticator apps expect for manual entry)."""
    return base64.b32encode(secrets.token_bytes(SECRET_BYTES)).decode("ascii").rstrip("=")


def _key_bytes(secret_b32: str) -> bytes:
    cleaned = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))


def hotp(key: bytes, counter: int, digits: int = DIGITS, digest=hashlib.sha1) -> str:
    """RFC 4226 HOTP value for one counter, zero-padded to ``digits``."""
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**digits)).zfill(digits)


def step_at(unix_time: float, period: int = PERIOD_SECONDS) -> int:
    return int(unix_time // period)


def code_at(secret_b32: str, unix_time: float) -> str:
    """The 6-digit code for a moment in time (used by tests and by nothing else in the application)."""
    return hotp(_key_bytes(secret_b32), step_at(unix_time))


def is_well_formed(code: Optional[str]) -> bool:
    return isinstance(code, str) and bool(_CODE.match(code))


def matching_step(secret_b32: str, code: str, *, last_used_step: Optional[int], now: Optional[float] = None) -> Optional[int]:
    """The time step the code belongs to, or None if it is wrong, outside the window, or not newer than ``last_used_step``.

    Every step in the window is compared (constant time each), so the time taken does not tell which step matched."""
    if not is_well_formed(code):
        return None
    key = _key_bytes(secret_b32)
    current = step_at(time.time() if now is None else now)
    matched: Optional[int] = None
    for step in range(current - WINDOW_STEPS, current + WINDOW_STEPS + 1):
        if hmac.compare_digest(hotp(key, step).encode("ascii"), code.encode("ascii")) and matched is None:
            matched = step
    if matched is None:
        return None
    if last_used_step is not None and matched <= last_used_step:
        return None
    return matched


def otpauth_uri(username: str, secret_b32: str) -> str:
    """otpauth:// URI for manual entry or a QR code. Only ever returned while enrolment is unconfirmed."""
    label = quote(f"{ISSUER}:{username}", safe=":@")
    query = urlencode({"secret": secret_b32, "issuer": ISSUER, "digits": DIGITS, "period": PERIOD_SECONDS, "algorithm": "SHA1"})
    return f"otpauth://totp/{label}?{query}"


# ── secret encryption ────────────────────────────────────────────────────────────────────────────────────────────────────────
def load_key(raw: Optional[str]) -> bytes:
    """Decode TOTP_ENCRYPTION_KEY. Raises MfaNotConfigured (with no part of the value in the message) when missing or malformed."""
    if not raw or not raw.strip():
        raise MfaNotConfigured("TOTP_ENCRYPTION_KEY is not set.")
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise MfaNotConfigured("TOTP_ENCRYPTION_KEY is not valid base64.") from None
    if len(key) != 32:
        raise MfaNotConfigured("TOTP_ENCRYPTION_KEY must decode to exactly 32 bytes.")
    return key


def _aad(analyst_id: uuid.UUID) -> bytes:
    return _AAD_PREFIX + str(analyst_id).encode("ascii")


def encrypt_secret(key: bytes, analyst_id: uuid.UUID, secret_b32: str) -> str:
    nonce = secrets.token_bytes(12)
    sealed = AESGCM(key).encrypt(nonce, secret_b32.encode("ascii"), _aad(analyst_id))
    return _CIPHER_PREFIX + base64.b64encode(nonce + sealed).decode("ascii")


def decrypt_secret(key: bytes, analyst_id: uuid.UUID, ciphertext: str) -> str:
    if not isinstance(ciphertext, str) or not ciphertext.startswith(_CIPHER_PREFIX):
        raise SecretUnreadable("Stored TOTP secret has an unknown format.")
    try:
        blob = base64.b64decode(ciphertext[len(_CIPHER_PREFIX):], validate=True)
        if len(blob) < 12 + 16:
            raise SecretUnreadable("Stored TOTP secret is truncated.")
        return AESGCM(key).decrypt(blob[:12], blob[12:], _aad(analyst_id)).decode("ascii")
    except (InvalidTag, binascii.Error, ValueError, UnicodeDecodeError):
        raise SecretUnreadable("Stored TOTP secret could not be decrypted.") from None


# ── wrong-code throttle ──────────────────────────────────────────────────────────────────────────────────────────────────────
class MfaFailureThrottle:
    """In-memory, per-process: 5 wrong codes within 5 minutes for one analyst lock that analyst's code checks for 5 minutes.

    Keyed on the analyst id only (the caller is already authenticated, so nobody else can spend this budget). While locked even a
    correct code is refused, so guessing cannot continue. A correct code clears the count. Same spirit as core/auth_throttle.py."""

    def __init__(self, *, max_failures: int = 5, window_seconds: float = 300.0, lockout_seconds: float = 300.0, time_func=None) -> None:
        self.max_failures = max_failures
        self.window = window_seconds
        self.lockout = lockout_seconds
        self._now = time_func or time.monotonic
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def retry_after(self, analyst_id: uuid.UUID) -> int:
        now = self._now()
        key = str(analyst_id)
        with self._lock:
            until = self._locked_until.get(key)
            if until is None:
                return 0
            if until <= now:
                del self._locked_until[key]
                return 0
            return int(until - now) + 1

    def record_failure(self, analyst_id: uuid.UUID) -> None:
        now = self._now()
        key = str(analyst_id)
        with self._lock:
            if len(self._failures) > 50_000:  # bounded: one entry per analyst who recently mistyped
                self._failures = {k: q for k, q in self._failures.items() if q and q[-1] >= now - self.window}
            q = self._failures.setdefault(key, deque())
            q.append(now)
            while q and q[0] < now - self.window:
                q.popleft()
            if len(q) >= self.max_failures:
                self._locked_until[key] = now + self.lockout
                q.clear()

    def record_success(self, analyst_id: uuid.UUID) -> None:
        with self._lock:
            self._failures.pop(str(analyst_id), None)


__all__ = [
    "DIGITS", "PERIOD_SECONDS", "WINDOW_STEPS", "ISSUER", "MfaNotConfigured", "SecretUnreadable", "MfaFailureThrottle",
    "new_secret", "hotp", "step_at", "code_at", "is_well_formed", "matching_step", "otpauth_uri",
    "load_key", "encrypt_secret", "decrypt_secret",
]
