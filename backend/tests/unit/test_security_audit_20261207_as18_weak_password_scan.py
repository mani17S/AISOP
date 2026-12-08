"""
Security audit 2026-12-07, AS-18 remainder: the weak default PostgreSQL password must not appear as a password VALUE in shipped code,
scripts or configuration templates. ``aisop`` stays legitimate as a user name, a database name prefix or a product name; only password
positions are matched (URL userinfo ``user:<pw>@``, ``*PASSWORD*=<pw>`` / ``: <pw>``, environment fallbacks such as
``get("POSTGRES_PASSWORD", "<pw>")``, ``else { "<pw>" }`` and ``${VAR:-<pw>}``).

Scope: code and configuration under the repository (tests excluded: they use the literal on purpose to prove it is refused). Not scanned:
Markdown (historical reports quote old commands), and secret files (``.env`` and the like are never opened). One documented exception:
``backend/app/core/config.py`` keeps the local-development default URL, which the AS-18 start-up gate refuses in staging and production
(``test_security_audit_20261207_as18.py``).
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
WEAK = "ais" + "op"  # split so this file does not match its own scan

_PATTERNS = [
    re.compile(r"://[^/\s:@'\"]+:" + WEAK + r"@", re.I),
    re.compile(r"(?:password|passwd|pwd)\w*['\"]?\s*[:=]\s*['\"]?" + WEAK + r"['\"]?\s*(?:$|[,;)}#])", re.I | re.M),
    re.compile(r"PASSWORD['\"]?\s*,\s*['\"]" + WEAK + r"['\"]", re.I),
    re.compile(r"else\s*\{\s*['\"]" + WEAK + r"['\"]\s*\}", re.I),
    re.compile(r"PASSWORD\w*:-" + WEAK + r"\}", re.I),
]
_SCAN_ROOTS = ("backend", "scripts", "deploy", "infra", "docker", ".github", "frontend/src", "config")
_TOP_FILES = (".env.example", "docker-compose.yml", "render.yaml", "aisop.ps1", "alembic.ini", "pyproject.toml")
_SUFFIXES = {".py", ".ps1", ".psm1", ".sh", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".json", ".example", ".ts", ".tsx", ".js", ".conf"}
_SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build", ".claude", ".refact", "tests", "evaluation_results"}
_SECRET_NAMES = {".env", ".refact", "viva-credentials.txt", "opencode.json"}
_ALLOWED = {"backend/app/core/config.py"}


def _is_secret(p: Path) -> bool:
    n = p.name.lower()
    return n in _SECRET_NAMES or (n.startswith(".env") and n != ".env.example") or "credential" in n or "secret" in n


def _candidates() -> list[Path]:
    out = [ROOT / f for f in _TOP_FILES if (ROOT / f).is_file()]
    for root in _SCAN_ROOTS:
        base = ROOT / root
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            rel_parts = p.relative_to(ROOT).parts
            if any(part in _SKIP_DIRS for part in rel_parts[:-1]) or not p.is_file():
                continue
            if p.suffix.lower() in _SUFFIXES or p.name.lower().endswith(".env.example") or p.name == "Dockerfile":
                out.append(p)
    return [p for p in out if not _is_secret(p)]


def _hits(text: str) -> list[str]:
    return [m.group(0) for rx in _PATTERNS for m in rx.finditer(text)]


def test_patterns_match_password_positions_only():
    bad = ["postgresql+psycopg://aisop:" + WEAK + "@localhost:5433/aisop_dev", 'os.environ.get("POSTGRES_PASSWORD", "' + WEAK + '")',
           '$pw = if ($env:POSTGRES_PASSWORD) { $env:POSTGRES_PASSWORD } else { "' + WEAK + '" }', "POSTGRES_PASSWORD=" + WEAK,
           "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-" + WEAK + "}"]
    good = ["POSTGRES_USER: ${POSTGRES_USER:-aisop}", "postgresql+psycopg://aisop:CHANGE_ME_generate_a_random_password@localhost/aisop_dev",
            "psql -U aisop -d postgres", 'PROTECTED = {"aisop_demo", "aisop"}', "POSTGRES_DB=aisop_dev", "APP_NAME=AISOP",
            "postgresql+psycopg://aisop_app:{pw}@127.0.0.1:5433/aisop"]
    assert all(_hits(b) for b in bad)
    assert not any(_hits(g) for g in good)


def test_no_weak_default_password_in_code_scripts_or_templates():
    files = _candidates()
    assert any(p.name == "pg_verify.ps1" for p in files) and any(p.name == ".env.example" for p in files)
    offenders = []
    for p in files:
        rel = p.relative_to(ROOT).as_posix()
        if rel in _ALLOWED:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        offenders += [f"{rel}: {h}" for h in _hits(text)]
    assert offenders == [], offenders


def test_scripts_require_postgres_password_from_the_environment():
    for rel in ("backend/scripts/bench_investigation.py", "backend/scripts/profile_verdict_lookup.py"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert 'os.environ.get("POSTGRES_PASSWORD")' in text and "POSTGRES_PASSWORD is not set" in text, rel
    ps = (ROOT / "scripts" / "pg_verify.ps1").read_text(encoding="utf-8")
    assert "if (-not $env:POSTGRES_PASSWORD) { throw" in ps
    assert ps.index("if (-not $env:POSTGRES_PASSWORD)") < ps.index("docker inspect")  # fails before touching Docker
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "CHANGE_ME_generate_a_random_password" in example
