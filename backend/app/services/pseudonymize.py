"""
Privacy-safe copy of a released report: people, hosts and internal addresses are replaced with stable labels.

Replaced: e-mail addresses, user names (including the user folder in Windows paths), host names, and private, loopback
or link-local IPv4 addresses, each with the same label everywhere in the document (user-1, host-1, ...). Kept: threat
indicators (domains, public IP addresses, hashes), because the recipient needs them to defend. The mapping is never
included or stored. This is pseudonymisation, not anonymisation: context in the text may still identify someone.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USER_PATH = re.compile(r"(?i)(\\users\\)([^\\\s/|`]+)")
NOTE = ("Privacy-safe copy: people, hosts and internal addresses are replaced with stable labels; the mapping is not included. "
        "Threat indicators (domains, public IP addresses, hashes) are kept. This is pseudonymisation, not anonymisation.")


def _internal_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def pseudonymize(markdown: str, users: Iterable[str] = (), hosts: Iterable[str] = ()) -> tuple[str, dict[str, int]]:
    """Return the pseudonymised text and counts per kind. ``users`` and ``hosts`` are names known from the evidence."""
    labels: dict[str, str] = {}
    counters = {"user": 0, "host": 0, "email": 0, "internal_ip": 0}

    def label(kind: str, value: str) -> str:
        key = f"{kind}:{value.lower()}"
        if key not in labels:
            counters[kind] += 1
            labels[key] = f"{kind.replace('_', '-')}-{counters[kind]}"
        return labels[key]

    text = _EMAIL.sub(lambda m: label("email", m.group(0)) + "@redacted.invalid", markdown)
    text = _IPV4.sub(lambda m: label("internal_ip", m.group(0)) if _internal_ip(m.group(0)) else m.group(0), text)
    names: dict[str, str] = {}
    for u in users:
        if u and len(u.strip()) >= 2:
            names[u.strip()] = "user"
    for h in hosts:
        if h and len(h.strip()) >= 2:
            names[h.strip()] = "host"
    path_users = {m.group(2) for m in _USER_PATH.finditer(text)} - {"public", "default", "all users"}
    for u in path_users:
        names.setdefault(u, "user")
    for value in sorted(names, key=len, reverse=True):  # longest first, so "ws-hr-02" is replaced before "ws"
        kind = names[value]
        text = re.sub(rf"(?i)(?<![A-Za-z0-9_.-]){re.escape(value)}(?![A-Za-z0-9_-])", lambda m, v=value, k=kind: label(k, v), text)
    return text, {k: v for k, v in counters.items() if v}


def names_from_payload(payload: dict[str, Any]) -> tuple[set[str], set[str]]:
    """User and host names the deterministic analysis already extracted (stored incident and timeline fields)."""
    users: set[str] = set()
    hosts: set[str] = set()
    for inc in payload.get("incidents", []) or []:
        if not isinstance(inc, dict):
            continue
        users.update(str(u) for u in inc.get("users", []) or [] if u)
        hosts.update(str(h) for h in inc.get("hosts", []) or [] if h)
        for t in inc.get("timeline", []) or []:
            if isinstance(t, dict):
                if t.get("user"):
                    users.add(str(t["user"]))
                if t.get("host"):
                    hosts.add(str(t["host"]))
    return {u for u in users if u not in ("-", "unknown")}, {h for h in hosts if h not in ("-", "unknown")}
