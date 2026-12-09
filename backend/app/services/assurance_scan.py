"""
Static "no automated response" scan of ``backend/app`` for the read-only Assurance API.

The checks are the same as proof P15 in ``scripts/panel_proof.py`` (left unchanged): process/shell execution calls, response-action
function names (block / isolate / quarantine / contain / disable / kill / deploy), state-changing API routes with such names, which
modules import an HTTP client (each must be on the allow-list below), and whether ``knowledge_base/playbooks`` holds anything other
than documents. Source text is only read, never imported or executed. The result is computed once per process.

Some patterns are written in two pieces so this module's own source does not match them (it is itself part of the scanned tree).
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent
APP_DIR = BACKEND_DIR / "app"
PLAYBOOKS_DIR = REPO_ROOT / "knowledge_base" / "playbooks"

_SHELL = re.compile(r"\b(" + "sub" + r"process|os\.system|os\.popen|Popen\(|pty\.spawn|asyncio\.create_" + "sub" + r"process)")
_ACTION = re.compile(r"def\s+(block_|isolate_|quarantine_|contain_|disable_(user|account|host|device)|kill_process|deploy_rule|push_rule)", re.I)
_ROUTE = re.compile(r"@router\.(post|put|patch|delete)\(\s*[\"'][^\"']*(block|isolat|quarantin|contain|disable|deploy)", re.I)
_HTTP = re.compile(r"^\s*(import httpx|from httpx|import aiohttp|import requests|from urllib\.request|import urllib\.request)", re.M)

#: Every module allowed to open an outbound connection, and why (same list as P15). Paths relative to backend/app.
OUTBOUND_ALLOWED: dict[str, str] = {
    "modules/ai/providers": "LLM provider (local Ollama by default)",
    "modules/ai/embeddings": "embedding provider",
    "modules/threatintel": "TI lookups (external TI off by default)",
    "core/security_alerts.py": "owner notification webhook (opt-in)",
    "core/errors.py": "error-text sanitiser (names httpx, no client)",
    "middleware/rate_limit.py": "no client (text match only)",
}
DOC_SUFFIXES = (".md", ".txt")


def scan_no_automation(app_dir: Path = APP_DIR, playbooks_dir: Path = PLAYBOOKS_DIR) -> dict[str, Any]:
    """Run the scan. Paths in the result are relative to ``backend/`` (``app/...``) or to the repository root."""
    py = [p for p in app_dir.rglob("*.py") if "__pycache__" not in p.parts]
    shell_hits: list[str] = []
    action_hits: list[str] = []
    route_hits: list[str] = []
    http_files: list[str] = []
    for p in py:
        text = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(app_dir).as_posix()
        shell_hits += [rel for _ in _SHELL.finditer(text)]
        action_hits += [f"{rel}:{m.group(0)}" for m in _ACTION.finditer(text)]
        route_hits += [f"{rel}:{m.group(0)}" for m in _ROUTE.finditer(text)]
        if _HTTP.search(text):
            http_files.append(rel)
    unexpected = [f for f in http_files if not any(f.startswith(a) for a in OUTBOUND_ALLOWED)]
    pb_files = [p for p in playbooks_dir.rglob("*") if p.is_file()] if playbooks_dir.is_dir() else []
    pb_exec = sorted(p.name for p in pb_files if p.suffix.lower() not in DOC_SUFFIXES)
    return {
        "modules_scanned": len(py),
        "shell_calls": len(shell_hits),
        "action_functions": len(action_hits),
        "action_routes": len(route_hits),
        "outbound_http_modules": sorted(f"app/{f}" for f in http_files),
        "outbound_http_unexpected": sorted(f"app/{f}" for f in unexpected),
        "outbound_http_allowlist": {f"app/{k}": v for k, v in OUTBOUND_ALLOWED.items()},
        "playbooks_markdown": len(pb_files) - len(pb_exec),
        "playbooks_executable": len(pb_exec),
        "hits": {"shell": shell_hits[:10], "action_functions": action_hits[:10], "action_routes": route_hits[:10],
                 "playbook_non_documents": pb_exec[:10]},
        "playbooks_dir": "knowledge_base/playbooks",
        "method": "static text scan of backend/app (same checks as panel proof P15); proves absence of these code patterns, not of every possible action",
    }


@lru_cache(maxsize=1)
def cached_no_automation_scan() -> dict[str, Any]:
    """Per-process cache: the source tree does not change while the server runs."""
    return scan_no_automation()
