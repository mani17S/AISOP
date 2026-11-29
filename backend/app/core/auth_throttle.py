"""
AISOP API-key brute-force protection (OWASP API2:2023, API4:2023).

In-memory, per-process, sliding-window failure counter with a lockout that doubles on repeat offences. It is keyed on the
client address (and on the (address, key prefix) pair), never on the key prefix alone, so an attacker who knows or guesses
a prefix cannot lock the legitimate owner out from another address. Only credentials that were actually presented and
rejected count; requests with no credential do not. A successful authentication clears the (address, prefix) counter.
Many clients can share one address behind a proxy, so the address-only lock never refuses a canonical key that verifies;
the (address, prefix) lock still does, and keeps counting while the address is locked. That same tolerance means a
canonical-shaped token with a prefix nobody has ever seen must still be looked up once to find out it is fake, so an
address that is already locked is also given a small, separate budget (``probe_*``) for such unrecognized-prefix
lookups, and a prefix a lookup ever actually found (``mark_prefix_known``) always bypasses that budget: an address can
no longer draw unlimited free database lookups from an endless stream of synthetic tokens once it is locked.

Nothing here stores or logs a secret: keys are never seen by this module, only the non-secret address and prefix strings.
State lives on ``app.state.auth_throttle`` so each application instance (and each test) has its own.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Callable

MAX_LOCKOUT_SECONDS = 900.0
_MAX_TRACKED_KEYS = 50_000


class AuthFailureThrottle:
    def __init__(
        self,
        *,
        max_failures_per_ip: int = 20,
        max_failures_per_key: int = 5,
        max_probes_per_ip: int = 10,
        window_seconds: float = 300.0,
        lockout_seconds: float = 60.0,
        time_func: Callable[[], float] | None = None,
    ) -> None:
        self.max_per_ip = max(1, int(max_failures_per_ip))
        self.max_per_key = max(1, int(max_failures_per_key))
        self.max_per_probe = max(1, int(max_probes_per_ip))
        self.window = float(window_seconds)
        self.lockout = float(lockout_seconds)
        self._now = time_func or time.monotonic
        self._failures: dict[str, deque[float]] = {}
        self._locked_until: dict[str, float] = {}
        self._strikes: dict[str, int] = {}
        self._known_prefixes: set[str] = set()
        self._lock = threading.Lock()

    @staticmethod
    def _keys(ip: str, prefix: str | None, address: bool = True) -> list[tuple[str, int | None]]:
        keys: list[tuple[str, int | None]] = [(f"ip:{ip}", None)] if address else []
        if prefix:
            keys.append((f"pair:{ip}:{prefix}", -1))
        return keys

    def _limit_for(self, key: str) -> int:
        if key.startswith("pair:"):
            return self.max_per_key
        if key.startswith("probe:"):
            return self.max_per_probe
        return self.max_per_ip

    def retry_after(self, ip: str, prefix: str | None = None, address: bool = True) -> int:
        """Seconds the caller must wait, or 0 when it may attempt authentication."""
        now = self._now()
        with self._lock:
            wait = 0.0
            for key, _ in self._keys(ip, prefix, address):
                until = self._locked_until.get(key)
                if until is not None:
                    if until > now:
                        wait = max(wait, until - now)
                    else:
                        del self._locked_until[key]
            return int(wait) + 1 if wait > 0 else 0

    def record_failure(self, ip: str, prefix: str | None = None, address: bool = True) -> None:
        now = self._now()
        with self._lock:
            if len(self._failures) > _MAX_TRACKED_KEYS:
                self._evict(now)
            for key, _ in self._keys(ip, prefix, address):
                q = self._failures.setdefault(key, deque())
                q.append(now)
                while q and q[0] < now - self.window:
                    q.popleft()
                if len(q) >= self._limit_for(key):
                    strikes = self._strikes.get(key, 0)
                    self._strikes[key] = strikes + 1
                    self._locked_until[key] = now + min(self.lockout * (2**strikes), MAX_LOCKOUT_SECONDS)
                    q.clear()

    def record_success(self, ip: str, prefix: str | None = None) -> None:
        with self._lock:
            if prefix:
                pair = f"pair:{ip}:{prefix}"
                self._failures.pop(pair, None)
                self._strikes.pop(pair, None)

    def mark_prefix_known(self, prefix: str) -> None:
        """A lookup found a real row for this prefix (whatever the secret match outcome): it can never again count
        against the probe budget below, from any address. Bounded so an endless stream of synthetic prefixes cannot
        grow this set; it only ever grows from real, existing rows."""
        with self._lock:
            if len(self._known_prefixes) < _MAX_TRACKED_KEYS:
                self._known_prefixes.add(prefix)

    def is_prefix_known(self, prefix: str) -> bool:
        with self._lock:
            return prefix in self._known_prefixes

    def probe_retry_after(self, ip: str) -> int:
        """Like ``retry_after``, for the separate, smaller budget of unrecognized-prefix lookups an already address-
        locked caller is given. 0 when that budget is not (yet) spent."""
        now = self._now()
        with self._lock:
            until = self._locked_until.get(f"probe:{ip}")
            if until is None:
                return 0
            if until <= now:
                del self._locked_until[f"probe:{ip}"]
                return 0
            return int(until - now) + 1

    def record_probe(self, ip: str) -> None:
        """One more canonical-shaped lookup, for a prefix not (yet) known to exist, from an address that is already
        failure-locked. Call only after confirming the address is locked and the prefix is not known."""
        now = self._now()
        with self._lock:
            key = f"probe:{ip}"
            q = self._failures.setdefault(key, deque())
            q.append(now)
            while q and q[0] < now - self.window:
                q.popleft()
            if len(q) >= self._limit_for(key):
                strikes = self._strikes.get(key, 0)
                self._strikes[key] = strikes + 1
                self._locked_until[key] = now + min(self.lockout * (2**strikes), MAX_LOCKOUT_SECONDS)
                q.clear()

    def _evict(self, now: float) -> None:
        """Drop expired state; if the table is still too large (address-spraying flood) drop the oldest half."""
        for key in [k for k, q in self._failures.items() if not q or q[-1] < now - self.window]:
            self._failures.pop(key, None)
        for key in [k for k, t in self._locked_until.items() if t <= now]:
            self._locked_until.pop(key, None)
            self._strikes.pop(key, None)
        if len(self._failures) > _MAX_TRACKED_KEYS:
            for key in sorted(self._failures, key=lambda k: self._failures[k][-1] if self._failures[k] else 0.0)[: _MAX_TRACKED_KEYS // 2]:
                if key not in self._locked_until:
                    self._failures.pop(key, None)


__all__ = ["AuthFailureThrottle"]
