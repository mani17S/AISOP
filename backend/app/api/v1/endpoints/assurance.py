"""
Assurance API: read-only facts about the running system, for showing (not telling) how AISOP is built and what it has measured.

GET /assurance             gate rule version and reason codes, LLM status, live security controls, role permissions computed by the
                           RBAC functions, the audit-chain verdict (security admin only), a static no-automation scan, committed
                           evaluation results read from their files, and the documented limits.
GET /assurance/gate-check  runs the real sufficiency gate on fixed, synthetic, in-memory scenarios and returns each verdict.

Authenticated human roles only (analyst_tier_1, analyst_tier_2, security_admin); an ingest key or a legacy machine key gets 403.
Nothing here writes to the database or reads any case content. No setting value that is a secret, key, hash, database URL or
internal host name is returned, and the LLM probe's free-text detail is never echoed.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status

import app.modules.ai.guardrails.sufficiency_gate as gate_module
from app.api.v1.endpoints.health import probe_llm_provider
from app.core.auth import AuthenticatedClient, verify_api_key
from app.core.config import Settings, get_settings
from app.core.rbac import (
    AuthenticatedAnalyst,
    CaseRole,
    GlobalRole,
    can_access_global_event_triage,
    can_access_unscoped_event_detail,
    can_close_or_archive_case,
    can_create_case,
    can_ingest_telemetry,
    can_manage_case_assignments,
    can_update_case_metadata,
    can_view_security_monitoring,
)
from app.db.session import get_db_session
from app.middleware.body_limit import DEFAULT_BODY_LIMIT, LIMITS
from app.modules.ai.context_builder.hasher import compute_context_sha256
from app.modules.ai.guardrails.sufficiency_gate import evaluate_sufficiency
from app.modules.correlation.correlator import MAX_LINKS_PER_RUN
from app.modules.correlation.workflow import analyze
from app.modules.evidence_domains.scenarios import env
from app.modules.evidence_domains.ti import IndicatorMatch, StaticIndicatorSet
from app.schemas.investigation import (
    BudgetMetrics,
    ContextEventItem,
    InvestigationContext,
    InvestigationScopeType,
    ReproducibilityRecord,
)
from app.schemas.sufficiency import SUFFICIENCY_RULE_VERSION, EvidenceSufficiencyAssessment, ReasonCode
from app.services.assurance_scan import cached_no_automation_scan
from app.services.audit_chain import audit_chain_report
from app.services.multisource_investigation_service import SelfApprovalRefused, _separation_of_duties

router = APIRouter(prefix="/assurance", tags=["Assurance"])

REPO_ROOT = Path(__file__).resolve().parents[5]

# ── gate reason codes: one plain sentence each. test_assurance_api fails if the gate gains a code without a meaning. ──────────────
REASON_MEANINGS: dict[str, str] = {
    "NO_EVIDENCE": "There is no evidence at all, so no investigation can be supported.",
    "NO_RELEVANT_EVIDENCE": "Evidence exists, but none of it concerns the question being investigated.",
    "EVIDENCE_TRUNCATED": "Some evidence was left out to fit the size budget, so the picture may be incomplete.",
    "ROOT_ABSENT": "The key event the question is about is not among the evidence provided.",
    "ROOT_PROVENANCE_MISSING": "The key event has no valid SHA-256 of its raw record, so its origin cannot be checked.",
    "PROVENANCE_UNVERIFIED_ALL": "None of the relevant records has a valid SHA-256 of its raw record.",
    "PROVENANCE_PARTIAL": "Some relevant records have no valid SHA-256 of their raw record; this is disclosed.",
    "UNCORROBORATED_QUESTION": "No second, independent record confirms the key event through a specific shared artefact.",
    "TEMPORAL_ANOMALY": "A record is dated outside the investigation window or in the future, so it is set aside.",
    "CONTRADICTORY_EVIDENCE": "Records disagree about the same fact (for example success versus failure of one sign-in).",
    "MISSING_REQUIRED_FIELD": "The key event lacks a detail its event type needs (for example the process of a process event).",
    "DUPLICATE_EVIDENCE_COLLAPSED": "Copies and near-copies of one record were merged and count as one piece of evidence.",
    "WEAK_LINK_ONLY": "Records share only a host, user, process name or internal IP, which is context and not corroboration.",
    "REPEATED_OBSERVATION_ONLY": "The only support is the same sensor reporting the same kind of event again, not a second source.",
    "SAME_VANTAGE_ONLY": "Every supporting record was seen from the same vantage point (one source type on one host).",
    "SAME_SUBMITTER_ONLY": "Every supporting record was submitted with the same API key, so it may be one source under several names (ADR-028).",
    "IRRELEVANT_EVIDENCE_EXCLUDED": "Records unrelated to the question were set aside; this is disclosed.",
    "GATE_EVALUATION_ERROR": "The gate could not evaluate the input, so it failed closed and refused AI assistance.",
}

LIMITS_LIST: list[dict[str, str]] = [
    {"text": "The development labels were written by one annotator (the project owner); there is no human second reviewer.",
     "doc": "docs/06_AI/Limitations.md"},
    {"text": "The held-out split is unlabelled and has never been run.", "doc": "docs/10_Research/Evaluation.md"},
    {"text": "The evaluation cases are synthetic and author-built; the author also wrote the rules and the labels.",
     "doc": "docs/10_Research/Evaluation.md"},
    {"text": "Not established: held-out performance, human inter-reviewer agreement and any real-world accuracy.",
     "doc": "docs/10_Research/Evaluation.md"},
    {"text": "Lab only: a single process with in-memory rate limits, no queue, no metrics, no SSO, no retention policy and no restore drill.",
     "doc": "docs/06_AI/Limitations.md"},
    {"text": "TOTP step-up (ADR-015 option 1) is implemented for approval, release and lead hand-over only; it is not phishing-resistant. "
             "There is no login, no session lifecycle and no SSO/OIDC (proposed); API keys remain long-lived bearer secrets.",
     "doc": "docs/07_Security/MFA_Step_Up.md"},
    {"text": "No encryption at rest beyond what the database host provides; AISOP encrypts only the stored TOTP secrets.",
     "doc": "docs/07_Security/Data_Privacy.md"},
    {"text": "Not penetration-tested: the OWASP-mapped probes are a test suite, not an independent assessment.",
     "doc": "docs/06_AI/Limitations.md"},
    {"text": "An ATT&CK mapping states that a rule fired on independent evidence, not that an attack occurred; no false-positive rate exists.",
     "doc": "docs/06_AI/Limitations.md"},
]

_PERMISSION_CONDITIONS: dict[str, str] = {
    "approve_report": "Only while assigned as lead of that case, and never for a run the same analyst started (ADR-026; a security "
                      "admin may self-approve only with a recorded break-glass reason).",
    "close_case": "Only while assigned as lead of that case.",
    "manage_case_assignments": "Only while assigned as lead of that case.",
}


def _require_human_role(client: AuthenticatedClient) -> AuthenticatedAnalyst:
    """403 for a legacy machine key (no analyst behind it) and for the ingest role, with the same shape as the case endpoints."""
    analyst = client.analyst
    if analyst is None or not can_access_global_event_triage(analyst.global_role):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient global role permissions.")
    return analyst


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── gate ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _gate_imports_an_llm() -> bool:
    """Code truth for ``llm_required``: does the gate module import any LLM provider or client package?"""
    tree = ast.parse(Path(gate_module.__file__).read_text(encoding="utf-8"))
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.append(node.module or "")
        elif isinstance(node, ast.Import):
            names.extend(a.name for a in node.names)
    return any(n.startswith(("app.modules.ai.llm", "app.modules.ai.providers", "httpx", "ollama")) for n in names)


def _gate_section() -> dict[str, Any]:
    return {
        "rule_version": SUFFICIENCY_RULE_VERSION,
        "llm_required": _gate_imports_an_llm(),
        "reason_codes": [{"code": c.value, "meaning": REASON_MEANINGS.get(c.value, "")} for c in ReasonCode],
        "source": "backend/app/modules/ai/guardrails/sufficiency_gate.py",
    }


# ── LLM ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
_MODEL_SETTING = {"ollama": "OLLAMA_MODEL", "cloudflare_workers_ai": "CLOUDFLARE_AI_MODEL", "openai_compatible": "OPENAI_COMPATIBLE_MODEL"}


async def _llm_section(settings: Settings) -> dict[str, Any]:
    probe = await probe_llm_provider(settings)  # the readiness probe; bounded by the provider's own health timeout
    state = str(probe.get("status"))
    reachable: Optional[bool] = True if state in ("healthy", "degraded") else False if state == "unavailable" else None
    setting = _MODEL_SETTING.get(settings.LLM_PROVIDER)
    model = getattr(settings, setting, None) if setting else None
    return {
        "provider": settings.LLM_PROVIDER,
        "model": model or None,
        "enabled": bool(settings.LLM_ENABLED),
        "reachable": reachable,
        "probe_status": state,  # healthy | degraded | unavailable | disabled | error; the probe's free-text detail is never returned
        "fallback": "deterministic",
        "fallback_source": "backend/app/modules/ai/guardrails/gated_generation.py",
    }


# ── controls ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _self_approval_refused() -> bool:
    """Executes the ADR-026 rule on a synthetic run started by the approver (no database): True if the approval is refused."""
    me = AuthenticatedAnalyst(analyst_id=uuid.UUID(int=1), username="assurance-check", global_role=GlobalRole.ANALYST_TIER_2)
    run = SimpleNamespace(actor_analyst_id=me.analyst_id, actor_username=me.username)
    try:
        _separation_of_duties(me, run, "approved", None)  # type: ignore[arg-type]
    except SelfApprovalRefused:
        return True
    return False


def _control(cid: str, name: str, value: str, raw: Any, source: str, check: str) -> dict[str, Any]:
    return {"id": cid, "name": name, "value": value, "raw": raw, "source": source, "check": check}


def _controls_section(settings: Settings, request: Request) -> list[dict[str, Any]]:
    throttle = getattr(request.app.state, "auth_throttle", None)
    if throttle is not None:
        lockout = (f"{throttle.max_per_ip} rejected keys per address within {int(throttle.window)} s, then a "
                   f"{int(throttle.lockout)} s lockout that doubles on repeat")
        lockout_raw: Any = {"max_failures_per_ip": throttle.max_per_ip, "window_seconds": throttle.window, "lockout_seconds": throttle.lockout}
    else:
        lockout, lockout_raw = "off", None
    largest = max(limit for _p, limit in LIMITS)
    refused = _self_approval_refused()
    external = bool(settings.LLM_ALLOW_EXTERNAL_PROVIDER)
    ack_given = (settings.LLM_EXTERNAL_DATA_ACK or "").strip() == "synthetic_only"
    return [
        _control("auth_required", "API key required on every route", "on" if settings.API_AUTH_ENABLED else "off",
                 bool(settings.API_AUTH_ENABLED), "backend/app/core/auth.py", "setting"),
        _control("legacy_keys", "Legacy static keys from configuration", "allowed" if settings.API_AUTH_ALLOW_LEGACY_KEYS else "refused",
                 bool(settings.API_AUTH_ALLOW_LEGACY_KEYS), "backend/app/core/auth.py", "setting"),
        _control("auth_lockout", "Lockout after repeated rejected keys", lockout, lockout_raw, "backend/app/core/auth_throttle.py",
                 "running instance"),
        _control("body_limit", "Request body limit (default, before authentication)", f"{DEFAULT_BODY_LIMIT} bytes", DEFAULT_BODY_LIMIT,
                 "backend/app/middleware/body_limit.py", "code constant"),
        _control("body_limit_max", "Largest per-route body limit (bulk ingest)", f"{largest} bytes", largest,
                 "backend/app/middleware/body_limit.py", "code constant"),
        _control("rate_limit", "Requests per minute per credential", f"{settings.RATE_LIMIT_REQUESTS_PER_MINUTE}" if settings.RATE_LIMIT_ENABLED
                 else "off", settings.RATE_LIMIT_REQUESTS_PER_MINUTE if settings.RATE_LIMIT_ENABLED else None,
                 "backend/app/middleware/rate_limit.py", "setting"),
        _control("case_create_per_hour", "Cases one account may create per hour", str(settings.CASE_CREATE_MAX_PER_HOUR),
                 settings.CASE_CREATE_MAX_PER_HOUR, "backend/app/api/v1/endpoints/cases.py", "setting"),
        _control("self_approval_refused", "The analyst who started a run cannot approve it (ADR-026)", "on" if refused else "off", refused,
                 "backend/app/services/multisource_investigation_service.py", "executed"),
        _control("export_requires_approval", "Report export needs an approved, unchanged result (ADR-026)", "on", True,
                 "backend/app/services/multisource_investigation_service.py", "code path"),
        _control("link_budget", "Most correlation links one run may build; above it the run is refused (ADR-029)", str(MAX_LINKS_PER_RUN),
                 MAX_LINKS_PER_RUN, "backend/app/modules/correlation/correlator.py", "code constant"),
        _control("hosted_llm_ack", "Hosted (third-party) AI needs explicit opt-in and acknowledgement (ADR-016)",
                 "allowed (synthetic data acknowledged)" if external and ack_given else "refused", {"opt_in": external, "acknowledged": ack_given},
                 "backend/app/modules/ai/llm/locality.py", "setting"),
    ]


# ── roles ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _roles_section() -> list[dict[str, Any]]:
    out = []
    for role in GlobalRole:
        out.append({
            "role": role.value,
            "permissions": {
                "create_case": can_create_case(role),
                "approve_report": can_update_case_metadata(role, CaseRole.LEAD),
                "view_security": can_view_security_monitoring(role),
                "ingest_alerts": can_ingest_telemetry(role),
                "global_triage": can_access_global_event_triage(role),
                "unscoped_event_detail": can_access_unscoped_event_detail(role),
                "close_case": can_close_or_archive_case(role, CaseRole.LEAD),
                "manage_case_assignments": can_manage_case_assignments(role, CaseRole.LEAD),
            },
            "conditions": _PERMISSION_CONDITIONS,
        })
    return out


# ── evaluation (committed result files, read at request time) ────────────────────────────────────────────────────────────────
_GATE_VS_BASELINES = "datasets/sufficiency_eval/results/plain_llm_baseline_2026-12-09/summary.json"
_ANNOTATIONS = "datasets/sufficiency_eval/results/annotation_comparison_2026-12-09/summary.json"
_ARMS = ("AISOP gate", "B0", "B1", "qwen2.5:1.5b run1", "llama3.2:3b run1")


def _read_result(rel: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    path = REPO_ROOT / rel
    try:
        data = path.read_bytes()
        parsed = json.loads(data.decode("utf-8"))
    except (OSError, ValueError):
        return None, None
    return (parsed if isinstance(parsed, dict) else None), hashlib.sha256(data).hexdigest()


def _date_in(rel: str) -> Optional[str]:
    m = re.search(r"(\d{4}-\d{2}-\d{2})", rel)
    return m.group(1) if m else None


def _unavailable(eid: str, title: str, rel: str, columns: list[str]) -> dict[str, Any]:
    return {"id": eid, "title": title, "status": "unavailable", "source_file": rel, "sha256": None, "date": _date_in(rel),
            "columns": columns, "rows": [], "note": "The result file is missing or unreadable on this server."}


def _pct(x: Any) -> str:
    return f"{float(x) * 100:.1f}%"


def _gate_vs_baselines() -> dict[str, Any]:
    title = "Evidence-sufficiency gate vs naive baselines vs plain LLM (development split)"
    columns = ["Method", "False SUFFICIENT", "Accuracy"]
    data, digest = _read_result(_GATE_VS_BASELINES)
    arms = data.get("arms") if data else None
    if not isinstance(arms, dict):
        return _unavailable("gate_vs_baselines", title, _GATE_VS_BASELINES, columns)
    rows = []
    for name in _ARMS:
        a = arms.get(name)
        if not isinstance(a, dict):
            continue
        fs, den = int(a["false_sufficient"]), int(a["false_sufficient_denominator"])
        # Percentages from the stored counts (the stored rates are already rounded to 4 places).
        acc = int(a["correct"]) / int(a["n"]) if a.get("correct") is not None and a.get("n") else a["accuracy"]
        rows.append([name, f"{fs}/{den} ({_pct(fs / den if den else 0)})", _pct(acc)])
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    n = meta.get("cases")
    return {
        "id": "gate_vs_baselines", "title": title, "status": "measured", "source_file": _GATE_VS_BASELINES, "sha256": digest,
        "date": meta.get("date") or _date_in(_GATE_VS_BASELINES), "columns": columns, "rows": rows,
        "arm_descriptions": {
            "AISOP gate": "the deterministic sufficiency gate (no LLM)",
            "B0": "naive correlation: any two records sharing an entity corroborate each other",
            "B1": "B0 plus exact-duplicate removal (same raw SHA-256 counts once)",
            "qwen2.5:1.5b run1": "plain local LLM asked for the label, no gate",
            "llama3.2:3b run1": "plain local LLM asked for the label, no gate",
        },
        "note": (f"{n} development cases ({meta.get('split', 'dev')} split). False SUFFICIENT = predicted SUFFICIENT where the label is "
                 "LIMITED or INSUFFICIENT. Labels were written by one annotator (the project owner). The held-out split has not been run."),
    }


def _annotation_comparison() -> dict[str, Any]:
    title = "Label agreement: owner, gate and AI-generated annotations (exploratory)"
    columns = ["Pair", "n", "Agree", "Cohen's kappa"]
    data, digest = _read_result(_ANNOTATIONS)
    pairs = data.get("pairs") if data else None
    if not isinstance(pairs, dict):
        return _unavailable("annotation_comparison", title, _ANNOTATIONS, columns)
    rows = [[name, p.get("n"), p.get("agree"), p.get("cohen_kappa")] for name, p in pairs.items() if isinstance(p, dict)]
    return {
        "id": "annotation_comparison", "title": title, "status": "exploratory", "source_file": _ANNOTATIONS, "sha256": digest,
        "date": _date_in(_ANNOTATIONS), "columns": columns, "rows": rows,
        "note": "AI-generated annotations (Claude 17, GPT-6 67). Not human inter-rater reliability.",
    }


def _evaluation_section() -> list[dict[str, Any]]:
    return [_gate_vs_baselines(), _annotation_comparison()]


# ── GET /assurance ──────────────────────────────────────────────────────────────────────────────────────────────────────────
@router.get("", summary="Read-only facts about the running system: gate, AI, controls, roles, audit chain, scans, results, limits")
async def assurance_overview(
    request: Request,
    session: Any = Depends(get_db_session),
    client: AuthenticatedClient = Depends(verify_api_key),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    analyst = _require_human_role(client)
    audit: dict[str, Any] = {"visible": False, "status": None, "chained_rows": None, "pre_chain_rows": None, "first_break": None}
    if can_view_security_monitoring(analyst.global_role):
        report = await audit_chain_report(session)  # the same read-only verifier as GET /security/audit-chain
        audit = {"visible": True, "status": report.status, "chained_rows": report.chained, "pre_chain_rows": report.pre_chain,
                 "first_break": report.first_break, "head_seq": report.head_seq}
    return {
        "generated_at": _now_iso(),
        "gate": _gate_section(),
        "llm": await _llm_section(settings),
        "controls": _controls_section(settings, request),
        "roles": _roles_section(),
        "audit_chain": audit,
        "no_automation": copy.deepcopy(cached_no_automation_scan()),
        "evaluation": _evaluation_section(),
        "limits": copy.deepcopy(LIMITS_LIST),
    }


# ── GET /assurance/gate-check: fixed synthetic scenarios through the real gate ──────────────────────────────────────────────────
#: Synthetic values only: invented *.test / *.example names, a SHA-256 of a fixed made-up string, and the routable stand-in address of
#: evidence_domains/scenarios.py (documentation ranges such as 203.0.113.0/24 are not global, so the gate rightly treats them as weak links).
_SHA = hashlib.sha256(b"aisop-assurance-synthetic-invoice-dropper").hexdigest()
_IP = "91.240.118.172"
_SENSOR = f"id:{uuid.UUID(int=0xA55)}"   # synthetic submitter keys (ADR-028): the sensor key and the analyst key
_ANALYST = f"id:{uuid.UUID(int=0xA56)}"


def _independent_records() -> list[dict[str, Any]]:
    return [
        env("email.message", "mailgw-assurance", {"message_id": "<inv-1@invoice-portal.test>", "from": "billing@invoice-portal.test",
                                                  "to": ["bob@corp.example"], "subject": "Overdue invoice",
                                                  "attachments": [{"name": "invoice.exe", "sha256": _SHA}]}, t="2026-11-05T08:00:00Z"),
        env("forensic.file", "dfir-assurance", {"host": "ws-hr-02", "path": "C:\\Users\\bob\\Downloads\\invoice.exe", "sha256": _SHA},
            t="2026-11-05T08:21:00Z", method="triage_collection"),
    ]


def _relayed_records() -> list[dict[str, Any]]:
    up, data = "idp-event-assurance-1", {"user": "carol@corp.example", "ip": _IP, "result": "success"}
    base = env("identity.signin", "idp-assurance", dict(data), t="2026-11-06T09:00:00Z", eid="evt-assurance-1", upstream_id=up)
    copies = [env("identity.signin", f"siem-relay-{i}", dict(data), t="2026-11-06T09:00:00Z", eid=f"evt-assurance-1-fwd{i}",
                  method="forwarded", upstream_id=up) for i in range(1, 4)]
    return [base, *copies]


def _contradiction_records(with_conflict: bool) -> list[dict[str, Any]]:
    user = "dan@corp.example"
    recs = [
        env("identity.signin", "idp-assurance", {"user": user, "ip": _IP, "session_id": "sess-a1", "result": "success"}, t="2026-11-07T09:07:00Z"),
        env("cloud.api_call", "cloudaudit-assurance", {"actor": user, "action": "CreateUser", "resource": "user/svc-backup2",
                                                      "account": "acct-synthetic-01", "source_ip": _IP}, t="2026-11-07T09:12:00Z"),
    ]
    if with_conflict:
        recs.append(env("identity.signin", "idp2-assurance", {"user": user, "ip": _IP, "session_id": "sess-a1", "result": "failure"},
                        t="2026-11-07T09:07:00Z"))
    return recs


def _analyst_note_records() -> list[dict[str, Any]]:
    return [
        env("identity.signin", "idp-assurance", {"user": "dave@corp.example", "ip": _IP, "result": "success"}, t="2026-11-06T10:00:00Z"),
        env("analyst.observation", "analyst-notes", {"analyst": "tier1.example", "statement": "This address is hostile.",
                                                     "entities": [{"type": "ip", "value": _IP}]}, t="2026-11-06T10:05:00Z",
            category="analyst", method="analyst_entry"),
    ]


def _ti() -> StaticIndicatorSet:
    s = StaticIndicatorSet()
    s.add("file_hash", _SHA, IndicatorMatch(source="synthetic-feed", description="Synthetic listing for the assurance check", reference="syn-a1"))
    return s


def _no_relevant_context() -> InvestigationContext:
    """Case-synthesis shape (target hosts and window): one attested logon on another host than the one the question names."""
    ns = uuid.uuid5(uuid.NAMESPACE_URL, "aisop:assurance:no-relevant-evidence")
    t0 = datetime(2026, 11, 8, 10, 0, tzinfo=timezone.utc)
    t1, assembled = t0 + timedelta(hours=1), t0 + timedelta(hours=2)
    ev = ContextEventItem(event_uuid=uuid.uuid5(ns, "e1"), raw_evidence_sha256=hashlib.sha256(b"aisop-assurance-logon").hexdigest(),
                          event_id="4624", event_type="authentication", timestamp_utc=t0 + timedelta(minutes=1), action="logon",
                          outcome="success", severity="informational", source_identifier="ws-other-09.corp.example",
                          summary="Synthetic logon", attributes={})

    def make(sha: str) -> InvestigationContext:
        return InvestigationContext(
            investigation_id=ns, scope_type=InvestigationScopeType.SINGLE_EVENT, time_window_start=t0, time_window_end=t1,
            target_hosts=["ws-target-01.corp.example"], events=[ev], entities=[],
            budget_metrics=BudgetMetrics(total_events_in_scope=1, events_included=1, events_omitted_count=0),
            reproducibility=ReproducibilityRecord(time_window_start=t0, time_window_end=t1, selected_event_uuids=[ev.event_uuid],
                                                  context_sha256=sha, created_at_utc=assembled),
            assembled_at=assembled,
        )

    return make(compute_context_sha256(make("a" * 64)))


def _first(records: list[dict[str, Any]], submitters: Optional[list[str]] = None, indicators: Any = None) -> tuple[EvidenceSufficiencyAssessment, Any]:
    """The real multi-source workflow (normalise, correlate, then the single gate). Returns the first incident's assessment, or the
    batch assessment when no incident formed."""
    res = analyze(records, submitters=submitters, indicators=indicators)
    if res.incidents:
        return res.incidents[0].assessment, res.incidents[0]
    return res.batch_assessment, None


def _scenario(sid: str, title: str, setup: str, a: EvidenceSufficiencyAssessment, expected: str, expected_codes: list[str],
              shows: str, **extra: Any) -> dict[str, Any]:
    verdict = a.verdict.value.upper()
    codes = list(a.reason_codes)
    ok = verdict == expected and set(expected_codes) <= set(codes) and extra.pop("_also", True)
    return {"id": sid, "title": title, "setup": setup, "verdict": verdict, "reason_codes": codes, "expected_verdict": expected,
            "expected_reason_codes": expected_codes, "matches_expected": ok, "what_it_shows": shows,
            "counts": {"records": a.total_events, "evidence_units": a.effective_events, "corroborating": a.corroborating_events},
            **extra}


def run_gate_scenarios() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    indep, _ = _first(_independent_records(), [_SENSOR, _ANALYST])
    out.append(_scenario(
        "independent_sources", "Two independent sources",
        "A mail-gateway record (via the sensor key) and an endpoint forensic file record (via the analyst key) share one file SHA-256.",
        indep, "SUFFICIENT", [], "Two different submitters and vantages joined by a specific artefact corroborate each other."))

    relayed, _ = _first(_relayed_records(), [_ANALYST] * 4)
    out.append(_scenario(
        "relayed_copies", "One event plus three relayed copies",
        "One sign-in record and three forwarded copies that declare the same upstream event id, each with its own raw SHA-256.",
        relayed, "LIMITED", ["DUPLICATE_EVIDENCE_COLLAPSED", "UNCORROBORATED_QUESTION"],
        "Copies collapse into one piece of evidence; four records are not four witnesses."))

    same, _ = _first(_independent_records(), [_ANALYST, _ANALYST])
    out.append(_scenario(
        "same_submitter", "Same chain, one submitter",
        "The independent-sources records, but both submitted with the same API key.",
        same, "LIMITED", ["SAME_SUBMITTER_ONLY"],
        "One key can claim several source names, so it counts as one source (ADR-028).", compared_with="independent_sources",
        compared_verdict=indep.verdict.value.upper()))

    base, _ = _first(_contradiction_records(False), [_ANALYST, _SENSOR])
    contra, _ = _first(_contradiction_records(True), [_ANALYST, _SENSOR, _ANALYST])
    out.append(_scenario(
        "contradiction", "Independent sources disagree on the outcome",
        "A sign-in (identity provider) and a cloud API call share a public IP; a second identity system reports the same sign-in as failed.",
        contra, "LIMITED", ["CONTRADICTORY_EVIDENCE:outcome"],
        "A material contradiction caps evidence that is otherwise SUFFICIENT.", compared_with="contradiction_without_conflict",
        compared_verdict=base.verdict.value.upper(), _also=base.verdict.value == "sufficient"))

    ti_a, ti_inc = _first(_independent_records(), [_SENSOR, _ANALYST], indicators=_ti())
    enrichments = len(ti_inc.enrichments) if ti_inc is not None else 0
    identical = ti_a.assessment_sha256 == indep.assessment_sha256
    out.append(_scenario(
        "threat_intel_only", "Threat intelligence added",
        "The independent-sources records plus a synthetic threat-intelligence listing for the shared file hash.",
        ti_a, indep.verdict.value.upper(), list(indep.reason_codes),
        "Threat intelligence is shown as context and never changes the verdict.", compared_with="independent_sources",
        compared_verdict=indep.verdict.value.upper(), ti_enrichments=enrichments, identical_assessment=identical,
        _also=identical and enrichments > 0))

    note, _ = _first(_analyst_note_records(), [_ANALYST, _ANALYST])
    out.append(_scenario(
        "analyst_note_only", "One technical event plus an analyst note",
        "One sign-in record and an analyst statement naming the same IP address.",
        note, "LIMITED", ["UNCORROBORATED_QUESTION"],
        "An analyst statement is context, never corroboration."))

    nr = evaluate_sufficiency(_no_relevant_context())
    out.append(_scenario(
        "no_relevant_evidence", "No evidence about the question",
        "The question targets host ws-target-01; the only record is a logon on a different host.",
        nr, "INSUFFICIENT", ["NO_RELEVANT_EVIDENCE"],
        "With nothing relevant, the gate abstains and no AI assistance is allowed."))
    return out


@router.get("/gate-check", summary="Run the real sufficiency gate on fixed synthetic scenarios (no database, no LLM)")
async def assurance_gate_check(client: AuthenticatedClient = Depends(verify_api_key)) -> dict[str, Any]:
    _require_human_role(client)
    ran_at = _now_iso()
    start = time.perf_counter()
    scenarios = run_gate_scenarios()
    return {"rule_version": SUFFICIENCY_RULE_VERSION, "ran_at": ran_at, "duration_ms": round((time.perf_counter() - start) * 1000.0, 2),
            "scenarios": scenarios}
