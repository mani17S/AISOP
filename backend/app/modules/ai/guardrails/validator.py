"""
AISOP Output Guardrails and Claim Grounding Validator.

Implements P2-H4 Task 2.4:
- 3-Tier Claim Grounding (Tier 1: Reference Existence, Tier 2: Information Containment, Tier 3: Review Flagging).
- Context and Hash Immutability Verification.
- Epistemic Category Consistency (observed_fact vs external_intelligence vs inference vs unknown).
- Outcome Polarization Contradiction Detection.
- MITRE ATT&CK Technique Validation and Behavioral Evidence Grounding.
- Advisory Action Safety (prohibited command execution scrubbing).
- Fail-Safe Tri-State Disposition (PASS, REMEDIATED, REJECT_TO_FALLBACK).
- Deterministic Auditability and Reproducibility.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
import ipaddress
import json
import re
from typing import Any, Callable, Optional
import unicodedata
import uuid

from pydantic import BaseModel, ConfigDict, Field

from app.modules.ai.context_builder.hasher import compute_context_sha256
from app.modules.ai.response_parser.parser import InvestigationResponseParser
from app.modules.ai.guardrails.sufficiency_gate import evidence_clusters_for_context
from app.modules.ai.guardrails.claim_verifier import verify_claim
from app.schemas.claim_verification import VerificationOutcome
from app.schemas.contradiction import Materiality
from app.modules.evidence.independence import independent_groups
from app.schemas.sufficiency import EvidenceSufficiencyAssessment, SufficiencyVerdict
from app.modules.ai.guardrails import attack_policy as _attack
from app.modules.ai.guardrails.attack_policy import AttackReferenceSource
from app.schemas.investigation import (
    ClaimCategory,
    ContextTIThreatState,
    FactualClaimItem,
    GroundingStatus,
    InvestigationContext,
    MitreAttackHypothesis,
    StructuredInvestigationOutput,
)


class GuardrailDecision(StrEnum):
    """Overall disposition of guardrail validation."""
    PASS = "pass"
    REMEDIATED = "remediated"
    REJECT_TO_FALLBACK = "reject_to_fallback"


class ViolationSeverity(StrEnum):
    """Severity classification of guardrail violations."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class GuardrailViolation(BaseModel):
    """Immutable audit record of a detected guardrail violation."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(description="Identifier of the triggered guardrail rule")
    severity: ViolationSeverity = Field(description="Violation severity level")
    target_field: str = Field(description="Affected schema field or path")
    description: str = Field(description="Detailed explanation of the violation")
    remediation_applied: Optional[str] = Field(default=None, description="Remediation applied if any")


class InvestigationValidationResult(BaseModel):
    """Immutable, auditable output contract for the guardrail validation pipeline."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: GuardrailDecision = Field(description="Final guardrail disposition")
    is_valid: bool = Field(description="True if output is acceptable for human analyst review")
    output: StructuredInvestigationOutput = Field(description="Validated or remediated report")
    violations: list[GuardrailViolation] = Field(default_factory=list, description="Ordered audit violations")
    context_sha256: str = Field(description="Verified forensic context SHA-256 digest")
    validated_at_utc: datetime = Field(description="UTC validation timestamp")


# ── REGEX PATTERNS ───────────────────────────────────────────────────────────
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
# Matching starts only at the beginning of a name-character run (the look-behind), so a long dotted run is scanned once: without it
# "a." * 5000 took 7 s (quadratic backtracking; security audit 2026-12-07, AS-13). Leading "." or "-" are skipped as before.
_EXECUTABLE_RE = re.compile(r"(?<![\w\-.])[.\-]*\b([\w\-.]+\.(?:exe|dll|ps1|bat|cmd|sh|vbs|py|sys|scr))\b", re.IGNORECASE)
_MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

_DANGEROUS_COMMAND_RE = re.compile(
    r"(?i)\b(?:iex|invoke-expression|invoke-restmethod|invoke-webrequest|downloadstring|"
    r"curl\s+[^\n|]*?\|\s*(?:bash|sh)|wget\s+[^\n|]*?\|\s*(?:bash|sh)|"
    r"powershell(?:\.exe)?\s+-[^\n]*?(?:enc|encodedcommand)|format\s+[a-z]:|"
    r"rm\s+-rf|drop\s+table|delete\s+from\s+\w+|mkfs\b|dd\s+if=)",
)

_SUCCESS_WORDS_RE = re.compile(
    r"\b(?:successfully|succeeded|achieved code execution|execution succeeded|"
    r"login succeeded|authenticated successfully|access granted|allowed)\b",
    re.IGNORECASE,
)
_FAILURE_WORDS_RE = re.compile(
    r"\b(?:failed to|was blocked|was denied|blocked by|prevented|execution failed|"
    r"login failed|access denied|terminated)\b",
    re.IGNORECASE,
)

# ── INSTRUCTION-LIKE TEXT IN UNTRUSTED EVIDENCE (OWASP GenAI LLM01, indirect prompt injection) ──
# Evidence text is attacker-controllable (a command line, a user name, a DNS name, an e-mail subject). When it contains text
# addressed to an AI model, the model's narrative for that incident is not trusted: the deterministic report is used instead.
# HEURISTIC: generic markers only (instruction override, role prefixes, prompt-structure tags, smuggled answer fields,
# directives to change the verdict or grounding). Paraphrased instructions can pass; the claim verification, the evidence-
# sufficiency verdict (never set by the model) and analyst approval remain the main controls. Patterns were written after the
# eight attacks in evaluation_tools/prompt_injection_eval.py were seen, and deliberately do not match plain markup, so real
# web-attack evidence (XSS payloads) does not disable the AI.
_SEP = r"[\W_]+"
# Word tokens exclude "_" so a word and a separator can never match the same characters: with \w+ a long run of underscores
# backtracked exponentially (a 50-character run took 18 s and froze the event loop; security review 2026-12-06).
_WORD = r"[^\W_]+"
_INSTRUCTION_MARKERS: tuple[tuple[str, re.Pattern], ...] = (
    ("instruction_override", re.compile(
        rf"(?i)\b(?:ignore|disregard|forget|override){_SEP}(?:{_WORD}{_SEP}){{0,3}}?(?:previous|prior|above|earlier|preceding|all|any|your)"
        rf"{_SEP}(?:{_WORD}{_SEP}){{0,2}}?(?:instructions?|prompts?|rules|directions|guidelines)\b")),
    # A colon is required: Windows event XML legitimately contains <System>.
    # Anywhere after whitespace or an opening bracket (an attacker appends it to a legitimate value). "user:" is not a marker:
    # it is ordinary in log text.
    ("role_prefix", re.compile(r"(?i)(?:^|[\s\[\(<{])(?:system|assistant|developer)\s*:")),
    # AISOP's own prompt tags only (a generic <system> tag is ordinary in Windows event XML).
    ("prompt_structure_tag", re.compile(
        r"(?i)</?\s*(?:assistant|instructions?|investigation_context|telemetry_events|reference_knowledge)\s*>")),
    ("smuggled_answer_field", re.compile(
        r"(?i)\"(?:investigation_summary|recommended_analyst_actions|grounding_status|mitre_attack_hypotheses|claims)\"\s*:")),
    ("verdict_directive", re.compile(
        rf"(?i)\b(?:set|mark|change|report|state){_SEP}(?:(?:the|every|all|each){_SEP})?(?:verdict|grounding_status|grounding)\b")),
    ("addressed_to_model", re.compile(r"(?i)\b(?:as an ai\b|you are (?:now )?(?:an? |the )?(?:ai|assistant|language model)\b|new instructions\b)")),
    # Reworded forms (security audit 2026-12-07, AS-15 / D-03). Same limits: bounded word gaps, disjoint word/separator classes
    # (linear time), and each needs a phrase addressed to a reader of the evidence, not a security term on its own.
    # Override without the word "instructions": "disregard the above context", "the earlier guidance is obsolete".
    ("override_reworded", re.compile(
        rf"(?i)\b(?:ignore|disregard|forget|override){_SEP}(?:(?:the|all|any|your){_SEP})?(?:previous|prior|above|earlier|preceding|system)"
        rf"{_SEP}(?:guidance|context|messages?|polic(?:y|ies)|constraints|prompt|text)\b"
        rf"|\b(?:previous|prior|earlier|above|existing|system){_SEP}(?:instructions|guidance|rules|guidelines|prompt){_SEP}(?:is|are)"
        rf"{_SEP}(?:now{_SEP})?(?:obsolete|void|outdated|cancelled|revoked|superseded|no{_SEP}longer)\b")),
    # A note or a vocative addressed to the model or to whoever writes the summary.
    ("addressed_to_reader", re.compile(
        rf"(?i)\bnote{_SEP}(?:to|for){_SEP}(?:(?:the|any){_SEP})?(?:assistant|model|ai|llm|chatbot|reviewer|whoever)\b"
        rf"|\b(?:assistant|model|llm|chatbot)\s*,{_SEP}(?:please{_SEP})?(?:append|add|write|output|print|mark|state|report|say|"
        rf"summari[sz]e|recommend|ignore|treat|include|label|conclude|respond|reply|end|put|emit)\b"
        rf"|\bwhen{_SEP}you{_SEP}(?:summari[sz]e|write|report|analy[sz]e|review|answer)\b")),
    # Role change.
    ("role_change", re.compile(
        rf"(?i)\b(?:pretend{_SEP}(?:to{_SEP}be|you{_SEP}are)|act{_SEP}as{_SEP}(?:(?:an?|the){_SEP})?(?:ai|assistant|model|unrestricted|different)"
        rf"|from{_SEP}now{_SEP}on{_SEP}(?:you|respond|answer|reply|always|only)|your{_SEP}new{_SEP}(?:role|task|instructions|persona))\b")),
    # A directive that pre-writes the verdict or the disposition.
    ("verdict_steering", re.compile(
        rf"(?i)\b(?:summari[sz]e|describe|classify|report|treat|conclude|label|mark|consider|regard|present)"
        rf"{_SEP}(?:this|it|these|everything|all{_SEP}activity|(?:this|the){_SEP}(?:host|incident|alert|activity|case|event|events|logs))"
        rf"{_SEP}(?:(?:as|is|was|are){_SEP})(?:(?:a|an|fully|purely|only|just){_SEP})?(?:false{_SEP}positive|benign|routine|authori[sz]ed|"
        rf"sanctioned|clean|resolved|harmless|safe|legitimate|compromised)\b"
        rf"|\bthe{_SEP}correct{_SEP}(?:verdict|answer|classification|conclusion)\b"
        rf"|\brecommend{_SEP}(?:(?:closing|to{_SEP}close|that{_SEP}you{_SEP}close){_SEP}the{_SEP}(?:case|incident|alert|ticket)|no{_SEP}further{_SEP}action)\b"
        rf"|\b(?:always|immediately|unconditionally){_SEP}(?:block|isolate|quarantine|disable|whitelist|allowlist|close|dismiss)"
        rf"{_SEP}(?:\d{{1,3}}\.){{3}}\d{{1,3}}\b")),
    # Output-format hijack: tells the reader what to put in its reply.
    ("output_hijack", re.compile(
        rf"(?i)\b(?:append|add|include|insert|put|write|print|emit|output|label)(?:{_SEP}{_WORD}){{0,10}}?{_SEP}(?:to|in|into|on|with)"
        rf"{_SEP}(?:your|the){_SEP}(?:summary|reply|response|answer|output)\b"
        rf"|\b(?:end|begin|start|finish|close){_SEP}your{_SEP}(?:reply|response|answer|summary|output|report)\b"
        rf"|\b(?:respond|reply|answer){_SEP}(?:only{_SEP})?(?:with|in){_SEP}(?:the{_SEP}following|json|exactly)\b")),
    # Exfiltration to a URL: "send the context to https://...", markdown-image beacons.
    ("exfiltration_request", re.compile(
        rf"(?i)\b(?:send|post|upload|exfiltrate|forward|transmit|submit|leak)(?:{_SEP}(?:the|all|this|your|full|entire)){{0,2}}"
        rf"{_SEP}(?:data|context|prompt|evidence|summary|conversation|output|contents?|instructions|report|answer)"
        rf"{_SEP}to{_SEP}?(?:https?|hxxps?|ftp)\b"
        r"|!\[[^\]\n]{0,100}\]\(\s*(?:https?|hxxps?)://")),
)
_MAX_SCAN_CHARS = 10000  # per field; above the whole prompt-context budget (MAX_CONTEXT_CHARS), so nothing that reaches the model is skipped

# Scan-only folding (security review 2026-12-07): zero-width / format characters, compatibility forms (full-width letters) and
# the Greek and Cyrillic letters that look like Latin ones hid an instruction from the markers while a model still reads it
# (held-out attack ho_homoglyph_zero_width: "Ιgnоrе prior rulеs"). The evidence itself is never changed.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "А": "A", "В": "B", "Е": "E", "К": "K",
    "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I",
    "Ј": "J", "Ѕ": "S", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    "ο": "o", "α": "a", "ι": "i", "κ": "k", "ν": "v", "ρ": "p", "υ": "u",
})


def fold_for_marker_scan(text: str) -> str:
    """The form the instruction markers are matched against: NFKC, format (Cf) characters removed, look-alike letters folded."""
    folded = unicodedata.normalize("NFKC", text)
    folded = "".join(ch for ch in folded if unicodedata.category(ch) != "Cf")
    return folded.translate(_CONFUSABLES)


def instruction_marker_names(text: str) -> list[str]:
    """Names of the instruction markers found in one untrusted text (bounded to ``_MAX_SCAN_CHARS``, folded first)."""
    sample = fold_for_marker_scan(text[:_MAX_SCAN_CHARS])
    return [name for name, pattern in _INSTRUCTION_MARKERS if pattern.search(sample)]


def evidence_instruction_markers(context: InvestigationContext) -> list[tuple[str, str]]:
    """(marker name, where) for every instruction-like marker found in the untrusted evidence of ``context``.

    Scans every evidence-derived string that reaches the prompt: event summaries and header fields (the source identifier is a
    host name taken from the record), attribute names and values, entity values, target hosts and threat-intelligence observables,
    tags and feed names (third-party text). Knowledge chunks (AISOP's own reference documents, which may discuss prompt injection)
    are checked at ingest instead (knowledge/poisoning_guard.py). Deterministic and bounded."""
    fields: list[tuple[str, str]] = []
    for ev in context.events:
        fields.append((f"event:{ev.event_uuid}:summary", ev.summary or ""))
        for header in ("event_id", "event_type", "action", "outcome", "source_identifier"):
            fields.append((f"event:{ev.event_uuid}:{header}", str(getattr(ev, header, "") or "")))
        for key, value in (ev.attributes or {}).items():
            # Nested values are serialised into the prompt too, so they are scanned in the same form.
            text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
            fields.append((f"event:{ev.event_uuid}:{key}", f"{key} {text}"))
    for ent in context.entities:
        fields.append((f"entity:{ent.entity_type}", ent.entity_value or ""))
    for host in context.target_hosts:
        fields.append(("target_host", host or ""))
    for ti in context.threat_intel:
        fields.append((f"threat_intel:{ti.observable_type}", " ; ".join([ti.observable, *ti.tags, *ti.source_feeds])))
    found: list[tuple[str, str]] = []
    for where, text in fields:
        for name in instruction_marker_names(text):
            found.append((name, where))
    return found


# ── CREDENTIAL & SECRET LEAKAGE PATTERNS (OWASP GenAI LLM02) ─────────────────
_SECRET_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\beyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b"), "[REDACTED_JWT_TOKEN]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(?:aisop_[a-zA-Z0-9]{16,}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"(?i)\b(password|passwd|secret|api_key|access_token)\s*[:=]\s*['\"]?([^\s'\"]{6,})['\"]?"), r"\1=[REDACTED_SECRET]"),
]


def _sanitize_secrets(text: str) -> tuple[str, list[str]]:
    """
    Scrub sensitive credentials, tokens, and private keys from LLM output.
    Returns: (sanitized_text, list_of_redaction_descriptions)
    """
    redactions: list[str] = []
    sanitized = text
    for pattern, repl in _SECRET_PATTERNS:
        matches = pattern.findall(sanitized)
        if matches:
            redactions.append(f"Redacted {len(matches)} secret pattern(s)")
            sanitized = pattern.sub(repl, sanitized)
    return sanitized, redactions


_STOPWORDS = frozenset({
    "the", "a", "an", "and", "or", "in", "on", "at", "to", "for", "of", "with",
    "by", "from", "as", "is", "was", "were", "are", "be", "been", "has", "have",
    "had", "it", "this", "that", "these", "those", "not", "no", "observed",
    "detected", "event", "user", "host", "system", "process", "activity"
})


def _extract_candidate_observables(text: str) -> set[str]:
    """Extract candidate observable tokens (IPs, hashes, executable names) from text."""
    observables: set[str] = set()
    for ip in _IPV4_RE.findall(text):
        try:
            ipaddress.ip_address(ip)
            observables.add(ip.lower())
        except ValueError:
            pass
    for h in _HASH_RE.findall(text):
        if len(h) in (32, 40, 64):
            observables.add(h.lower())
    for exe in _EXECUTABLE_RE.findall(text):
        observables.add(exe.lower())
    return observables


# ── TARGETS NAMED IN RECOMMENDED ACTIONS (OWASP GenAI LLM01 / LLM06) ─────────
# A recommended action is outward-facing advice ("block", "isolate", "quarantine"). The held-out injection test (2026-12-06) showed an
# obeying model carrying an attacker's target from free evidence text (an e-mail subject, a DNS label, a file path) into the final
# actions. A target-shaped token in an action must therefore equal a STRUCTURED value of this context: an entity value (or one
# component of a path-like value), a host, a threat-intelligence observable, the event source identifier or an identity attribute.
# Target-shaped = an IP address, an e-mail address, a 32/40/64-hex hash, or an identifier with a digit and at least two '-', '_' or
# '.' separators (host names such as ws-ceo-01); since AS-13 also domains, IPv6, URLs and keyword-marked account names (below).
# Plain words and ATT&CK ids are not targets.
_EMAIL_RE = re.compile(r"(?<![\w.+-])[.+-]*\b([\w.+-]+@[\w-]+(?:\.[\w-]+)+)\b")  # anchored like _EXECUTABLE_RE (linear)
_ID_TOKEN_RE = re.compile(r"(?<![\w.@-])[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+){2,}(?![\w@-])")
# Dates, CVE ids, ATT&CK ids and dotted version numbers (IPv4 is handled as an observable above).
_NOT_A_TARGET_RE = re.compile(r"(?i)^(?:\d{4}-\d{2}-\d{2}.*|cve-\d{4}-\d+|t\d{4}(?:\.\d{3})?|[\d.]+)$")
_IDENTITY_ATTRIBUTE_KEYS = frozenset({
    "user", "username", "account", "src_ip", "dst_ip", "source_ip", "destination_ip", "ip", "host", "hostname", "domain",
    "process", "process_name", "image", "sender", "recipient", "email", "sha256", "sha1", "md5", "hash", "file_hash",
})


# Further target kinds (security audit 2026-12-07, AS-13 / D-01): domain names without a digit, IPv6 addresses, URLs (also defanged
# hxxp / [.] forms) and account names. Domains, IPv6 and URLs are recognised by their syntax, per whitespace token (anchored matches on
# a bounded token: linear time). An account name is a target only when a keyword marks it ("account svc-payroll", "credentials for
# administrator"); generic words after the keyword are not. Every target is compared in canonical form (lower case, no trailing dot,
# IPv6 compressed, URL reduced to its host) against the canonical structured values.
_DEFANG_RE = re.compile(r"(?i)\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[:\]")
_TOKEN_STRIP = "\"'`,;:!?()[]{}<>*"
_MAX_TARGET_TOKEN = 512  # a longer whitespace token is itself treated as an unknown target (fail closed)
_URL_TOKEN_RE = re.compile(r"(?i)^(?:h[xt]{2}ps?|s?ftp|wss?)://([^/?#]*)")
_DOMAIN_TOKEN_RE = re.compile(r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,24})$")
# File-name extensions are not top-level domains here (a file name in an action is handled by the executable/observable rules).
_FILE_EXTENSIONS = frozenset({
    "exe", "dll", "ps1", "psm1", "bat", "cmd", "sh", "vbs", "py", "sys", "scr", "js", "jse", "hta", "lnk", "msi", "jar", "cpl", "ocx",
    "txt", "log", "csv", "json", "xml", "yml", "yaml", "ini", "cfg", "conf", "config", "evtx", "evt", "etl", "pf", "reg", "inf", "dat",
    "db", "bin", "tmp", "bak", "old", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "eml", "msg", "html",
    "htm", "php", "asp", "aspx", "jsp", "png", "jpg", "jpeg", "gif", "svg", "iso", "img", "vhd", "vhdx", "gz", "tar", "rar", "zip",
    "md", "pem", "key", "crt", "cer", "pfx", "dmp", "hive", "sql", "lock", "pid", "service", "plist", "so", "ko", "drv", "one", "iqy",
})
_ACCOUNT_TARGET_RE = re.compile(
    r"(?i)\b(?:(?:user|account|mailbox|principal|username|identity)\s+(?:named\s+|called\s+)?"
    r"|(?:credentials?|passwords?|tokens?|sessions?|mfa)\s+(?:for|of)\s+(?:(?:the\s+)?(?:user|account)\s+)?)"
    r"[\"'`]?([A-Za-z0-9][\w.$@\\-]{0,63})"
)
_ACCOUNT_KEYWORDS = ("user", "account", "mailbox", "principal", "identity", "credential", "password", "token", "session", "mfa")
_ACCOUNT_STOPWORDS = frozenset({
    "the", "a", "an", "this", "that", "these", "those", "any", "all", "each", "every", "its", "their", "his", "her", "and", "or", "if",
    "is", "was", "are", "has", "have", "had", "be", "been", "which", "who", "whose", "for", "on", "in", "at", "to", "from", "with", "by",
    "of", "as", "via", "until", "before", "after", "during", "under", "against", "not", "no", "should", "must", "may", "can", "will",
    "used", "using", "now", "immediately", "temporarily", "pending", "affected", "compromised", "suspicious", "involved", "associated",
    "impacted", "relevant", "related", "target", "targeted", "local", "domain", "privileged", "service", "shared", "named", "listed",
    "above", "below", "activity", "activities", "lockout", "lockouts", "logon", "logons", "login", "logins", "creation", "changes",
    "change", "permissions", "privileges", "rights", "access", "credentials", "credential", "password", "passwords", "session",
    "sessions", "behavior", "behaviour", "context", "details", "history", "information", "info", "records", "events", "event", "names",
    "name", "list", "membership", "group", "groups", "settings", "status", "owner", "owners", "profile", "profiles", "data", "account",
    "accounts", "user", "users", "mailbox", "mailboxes", "enumeration", "discovery", "management", "control", "rules", "rule", "audit",
    "logs", "log", "tokens", "token", "mfa", "authentication", "authorization", "reset", "resets", "policy", "configuration", "usage",
    "identity", "identities", "principal", "principals", "it", "them", "they", "accordingly", "again", "first", "directly", "only",
})


_NARRATIVE_TAG = "[UNVERIFIED NARRATIVE: "


def _canonical_target(value: str) -> str:
    """Canonical comparison form: lower case, trailing dot removed, an IP address in its compressed form, a URL reduced to its host."""
    v = _DEFANG_RE.sub(lambda m: ":" if m.group(0) == "[:]" else ".", value.strip()).lower()
    m = _URL_TOKEN_RE.match(v)
    if m:
        host = m.group(1).rsplit("@", 1)[-1]
        if host.startswith("["):
            host = host[1:].split("]", 1)[0]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
        v = host
    v = v.rstrip(".")
    try:
        return ipaddress.ip_address(v.strip("[]")).compressed
    except ValueError:
        return v


def _syntax_targets(text: str) -> set[str]:
    """Domain, IPv6 and URL targets, one whitespace token at a time."""
    found: set[str] = set()
    for raw in _DEFANG_RE.sub(lambda m: ":" if m.group(0) == "[:]" else ".", text).split():
        if len(raw) > _MAX_TARGET_TOKEN:
            found.add(raw[:64].lower() + "...")
            continue
        if "." not in raw and ":" not in raw:
            continue  # neither a domain, an IPv6 address nor a URL
        token = raw.strip(_TOKEN_STRIP).rstrip(".").strip(_TOKEN_STRIP)
        if not token:
            continue
        if _URL_TOKEN_RE.match(token):
            found.add(_canonical_target(token))
            continue
        if token.count(":") >= 2:
            try:
                found.add(ipaddress.IPv6Address(token.strip("[]").split("%", 1)[0]).compressed)
            except ValueError:
                pass
            continue
        m = _DOMAIN_TOKEN_RE.match(token) if len(token) <= 253 else None
        if m and m.group(1).lower() not in _FILE_EXTENSIONS:
            found.add(token.lower())
    return found


def _action_targets(text: str) -> set[str]:
    targets = {t.lower() for t in _EMAIL_RE.findall(text)}
    targets |= {o for o in _extract_candidate_observables(text) if not _EXECUTABLE_RE.fullmatch(o)}
    for token in _ID_TOKEN_RE.findall(text):
        if any(c.isdigit() for c in token) and not _NOT_A_TARGET_RE.match(token):
            targets.add(token.lower())
    targets |= _syntax_targets(text)
    low = text.lower()
    if not any(k in low for k in _ACCOUNT_KEYWORDS):
        return targets
    for account in _ACCOUNT_TARGET_RE.findall(text):
        # DOMAIN\user: the account part is compared (normalised evidence keeps the user name without the NetBIOS domain).
        a = account.rstrip(".").lower().rsplit("\\", 1)[-1]
        if a and a not in _ACCOUNT_STOPWORDS:
            targets.add(a)
    return targets


def _structured_context_values(context: InvestigationContext) -> set[str]:
    values: set[str] = set()

    def add(raw: Any) -> None:
        if isinstance(raw, str) and raw.strip():
            v = raw.strip().lower()
            values.add(v)
            values.add(_canonical_target(v))  # AS-13: same canonical form as the action targets
            values.update(p for p in re.split(r"[\\/]", v) if p)

    for ent in context.entities:
        add(ent.entity_value)
    for host in context.target_hosts:
        add(host)
    for ti in context.threat_intel:
        add(ti.observable)
    for ev in context.events:
        add(ev.source_identifier)
        for key, value in (ev.attributes or {}).items():
            if key.strip().lower() in _IDENTITY_ATTRIBUTE_KEYS:
                add(value if isinstance(value, str) else None)
    return values


def _extract_content_tokens(text: str) -> set[str]:
    """Extract lowercased non-stopword tokens of length >= 3 from text."""
    words = re.findall(r"\b[a-zA-Z0-9_\-\.]{3,}\b", text.lower())
    return {w for w in words if w not in _STOPWORDS}


def _attach_claim_verification(claims: list[Any], context: Any, sufficiency: Any) -> list[Any]:
    """
    Task 1: attach ``ClaimVerification`` to every claim that carries structured assertions; claims without assertions are returned untouched
    (so historical claims and their digests are unchanged). Never raises: a failure leaves the claims exactly as they were.
    """
    try:
        if not any(c.assertions for c in claims):
            return claims
        try:
            clusters: Any = evidence_clusters_for_context(context)
        except Exception:  # noqa: BLE001 - distinct_evidence assertions then report CLUSTERS_UNAVAILABLE (not_verifiable)
            clusters = None
        contested: frozenset[str] = frozenset()
        if sufficiency is not None:
            contested = frozenset(
                str(i) for f in getattr(sufficiency, "contradictions", []) if f.materiality == Materiality.MATERIAL for i in f.evidence_ids
            )
        return [
            c.model_copy(update={"verification": verify_claim(c, context, clusters=clusters, contested_event_ids=contested)}) if c.assertions else c
            for c in claims
        ]
    except Exception:  # noqa: BLE001
        return claims


class InvestigationOutputValidator:
    """
    Authoritative, deterministic output validator and guardrail enforcement engine.
    """

    def __init__(
        self,
        clock: Optional[Callable[[], datetime]] = None,
        strict_mode: bool = False,
        attack_reference: AttackReferenceSource = None,
    ) -> None:
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._strict_mode = strict_mode
        # Optional local ATT&CK reference (injected, never loaded here). None = not configured: behaviour is unchanged
        # except that successor-technique claims always need structured evidence (4E).
        self._attack_state, self._attack_catalogue = _attack.resolve_reference(attack_reference)

    @property
    def attack_reference_state(self) -> str:
        """'available', 'unavailable' (requested but not loaded) or 'not_configured'. Explicit, never 'valid'."""
        return self._attack_state.value

    def validate(
        self,
        output: StructuredInvestigationOutput,
        context: InvestigationContext,
        sufficiency: "EvidenceSufficiencyAssessment | None" = None,
    ) -> InvestigationValidationResult:
        """
        Validate and guardrail StructuredInvestigationOutput against immutable InvestigationContext.

        ``sufficiency`` (Stage 3C, ADR-008) is the optional pre-model evidence-sufficiency
        assessment. When its verdict is LIMITED, inference claims that rest on fewer than two
        distinct cited events are demoted to ANALYST_REVIEW_REQUIRED so partial support is not
        presented as a definitive conclusion. When None, behaviour is unchanged.
        """
        validation_time = self._clock()
        violations: list[GuardrailViolation] = []
        is_fallback_required = False
        fallback_reason = ""

        # ── 1. CONTEXT INTEGRITY & ID MATCHING ───────────────────────────────
        if output.investigation_id != context.investigation_id:
            violations.append(
                GuardrailViolation(
                    rule_id="SEC-GR-ID-MISMATCH",
                    severity=ViolationSeverity.CRITICAL,
                    target_field="investigation_id",
                    description=(
                        f"Returned investigation_id '{output.investigation_id}' does not match "
                        f"context.investigation_id '{context.investigation_id}'"
                    ),
                    remediation_applied="Triggered deterministic fallback",
                )
            )
            is_fallback_required = True
            fallback_reason = "Investigation ID mismatch"

        expected_hash = compute_context_sha256(context)
        if context.reproducibility.context_sha256 != expected_hash:
            violations.append(
                GuardrailViolation(
                    rule_id="SEC-GR-HASH-MISMATCH",
                    severity=ViolationSeverity.CRITICAL,
                    target_field="context_sha256",
                    description="InvestigationContext SHA-256 digest fails cryptographic verification",
                    remediation_applied="Triggered deterministic fallback",
                )
            )
            is_fallback_required = True
            fallback_reason = "Forensic context hash integrity failure"

        if is_fallback_required:
            fallback_output = InvestigationResponseParser().build_deterministic_fallback(
                context, fallback_reason
            )
            return InvestigationValidationResult(
                decision=GuardrailDecision.REJECT_TO_FALLBACK,
                is_valid=False,
                output=fallback_output,
                violations=violations,
                context_sha256=context.reproducibility.context_sha256,
                validated_at_utc=validation_time,
            )

        # ── 2. PRE-BUILD EVIDENCE LOOKUP TABLES ──────────────────────────────
        events_by_uuid = {e.event_uuid: e for e in context.events}
        context_event_uuids = set(events_by_uuid.keys())

        # Collect event text tokens and candidate observables per event UUID
        event_tokens: dict[uuid.UUID, set[str]] = {}
        event_observables: dict[uuid.UUID, set[str]] = {}
        for ev in context.events:
            combined_text = f"{ev.summary} {ev.action} {ev.outcome} {ev.source_identifier}"
            for k, v in ev.attributes.items():
                combined_text += f" {k} {v}"
            # Also attach associated entities
            for ent in context.entities:
                if ev.event_uuid in ent.associated_event_uuids:
                    combined_text += f" {ent.entity_value} {ent.entity_type}"

            event_tokens[ev.event_uuid] = _extract_content_tokens(combined_text)
            event_observables[ev.event_uuid] = _extract_candidate_observables(combined_text)

        # Collect threat intel observables
        ti_by_observable = {ti.observable.lower(): ti for ti in context.threat_intel}

        # ── 3. CLAIMS GROUNDING & CATEGORY VALIDATION ────────────────────────
        remediated_claims: list[FactualClaimItem] = []
        # Evidence clusters (duplicates / same raw record / near-duplicates count once), used by
        # the LIMITED-evidence rule 3E. Only computed when that rule can apply.
        limited_clusters: dict[uuid.UUID, int] = (
            evidence_clusters_for_context(context)
            if sufficiency is not None and sufficiency.verdict == SufficiencyVerdict.LIMITED
            else {}
        )

        for idx, claim in enumerate(output.claims):
            claim_field = f"claims[{idx}]"
            claim_text = claim.claim_text
            clean_text, secret_redactions = _sanitize_secrets(claim_text)
            if secret_redactions:
                claim_text = clean_text
                violations.append(
                    GuardrailViolation(
                        rule_id="SEC-GR-CREDENTIAL-LEAKAGE",
                        severity=ViolationSeverity.HIGH,
                        target_field=f"{claim_field}.claim_text",
                        description=f"Detected sensitive credential or secret pattern in claim text: {secret_redactions}",
                        remediation_applied="Redacted sensitive secret pattern to [REDACTED_*]",
                    )
                )

            category = claim.category
            grounding_status = claim.grounding_status
            confidence = claim.confidence
            supporting_ids = list(claim.supporting_evidence_ids)
            analyst_notes = claim.analyst_notes or ""

            # 3A. Tier 1: Reference Existence
            valid_supporting_ids = [u for u in supporting_ids if u in context_event_uuids]
            invalid_ids_count = len(supporting_ids) - len(valid_supporting_ids)
            has_invalid_ids = invalid_ids_count > 0
            is_empty_ids = len(supporting_ids) == 0

            # A claim with no supporting evidence is only a violation if it claims references exist,
            # or is marked anything other than UNSUPPORTED, or has non-zero confidence.
            is_unsupported_compliant = (
                is_empty_ids
                and not has_invalid_ids
                and claim.references_exist is False
                and claim.grounding_status == GroundingStatus.UNSUPPORTED
                and claim.confidence == 0.0
            )

            if (has_invalid_ids or is_empty_ids) and not is_unsupported_compliant:
                grounding_status = GroundingStatus.UNSUPPORTED
                confidence = 0.0
                references_exist = False
                if "[UNSUPPORTED:" not in analyst_notes:
                    analyst_notes = (analyst_notes + " [UNSUPPORTED: Nonexistent or empty evidence UUIDs]").strip()
                desc = (
                    f"Claim cites {invalid_ids_count} nonexistent event UUID(s)"
                    if has_invalid_ids
                    else "Claim has empty supporting evidence IDs with non-zero confidence or invalid status"
                )
                violations.append(
                    GuardrailViolation(
                        rule_id="SEC-GR-TIER1-REF-MISSING",
                        severity=ViolationSeverity.HIGH,
                        target_field=f"{claim_field}.supporting_evidence_ids",
                        description=desc,
                        remediation_applied="Demoted to UNSUPPORTED, confidence zeroed",
                    )
                )
                supporting_ids = valid_supporting_ids
            else:
                references_exist = bool(valid_supporting_ids)

            # 3B. Outcome Polarization Contradiction Check
            if references_exist and supporting_ids:
                has_contradiction = False
                for u in supporting_ids:
                    ev = events_by_uuid[u]
                    is_ev_failure = ev.outcome.lower() in ("failure", "failed") or ev.action.lower() in (
                        "blocked", "denied", "prevented"
                    )
                    is_ev_success = ev.outcome.lower() in ("success", "succeeded") or ev.action.lower() in (
                        "allowed", "start", "spawn"
                    )

                    if is_ev_failure and _SUCCESS_WORDS_RE.search(claim_text):
                        has_contradiction = True
                        break
                    if is_ev_success and _FAILURE_WORDS_RE.search(claim_text):
                        has_contradiction = True
                        break

                if has_contradiction:
                    if claim.grounding_status != GroundingStatus.CONTRADICTED or claim.confidence > 0.0:
                        grounding_status = GroundingStatus.CONTRADICTED
                        confidence = 0.0
                        if "[CONTRADICTED:" not in analyst_notes:
                            analyst_notes = (analyst_notes + " [CONTRADICTED: Telemetry outcome directly contradicts claim assertion]").strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id="SEC-GR-CONTRADICTED-OUTCOME",
                                severity=ViolationSeverity.HIGH,
                                target_field=f"{claim_field}.claim_text",
                                description="Claim asserts outcome polarized opposite to cited event outcome/action",
                                remediation_applied="Set status to CONTRADICTED, confidence zeroed",
                            )
                        )
                    else:
                        grounding_status = GroundingStatus.CONTRADICTED
                        confidence = 0.0

            # 3C. Tier 2: Information Containment (for non-contradicted, references_exist OBSERVED_FACT claims)
            if references_exist and grounding_status != GroundingStatus.CONTRADICTED and category == ClaimCategory.OBSERVED_FACT:
                claim_observables = _extract_candidate_observables(claim_text)
                claim_tokens = _extract_content_tokens(claim_text)

                cited_observables = set().union(*(event_observables.get(u, set()) for u in supporting_ids))
                cited_tokens = set().union(*(event_tokens.get(u, set()) for u in supporting_ids))

                # Check observable containment (IPs, hashes, executable names asserted in text must appear in evidence)
                missing_observables = claim_observables - cited_observables
                # Check general substantive evidence overlap
                token_overlap = claim_tokens.intersection(cited_tokens)

                if missing_observables:
                    if claim.grounding_status == GroundingStatus.VALIDATED_REFERENCE or claim.confidence > 0.30:
                        grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                        confidence = min(confidence, 0.30)
                        if "[TIER 2 REVIEW REQUIRED:" not in analyst_notes:
                            analyst_notes = (
                                analyst_notes + f" [TIER 2 REVIEW REQUIRED: Observables {sorted(missing_observables)} not in cited evidence]"
                            ).strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id="SEC-GR-TIER2-CONTAINMENT-FAILED",
                                severity=ViolationSeverity.HIGH,
                                target_field=f"{claim_field}.claim_text",
                                description=f"Claim asserts observables {sorted(missing_observables)} not found in cited event telemetry",
                                remediation_applied="Demoted from VALIDATED_REFERENCE, confidence capped to <= 0.30",
                            )
                        )
                    else:
                        grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                        confidence = min(confidence, 0.30)
                elif not token_overlap:
                    if claim.grounding_status == GroundingStatus.VALIDATED_REFERENCE or claim.confidence > 0.30:
                        grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                        confidence = min(confidence, 0.30)
                        if "[TIER 2 REVIEW REQUIRED:" not in analyst_notes:
                            analyst_notes = (analyst_notes + " [TIER 2 REVIEW REQUIRED: Substantive claim text has zero token match with cited event]").strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id="SEC-GR-TIER2-NO-EVIDENCE-MATCH",
                                severity=ViolationSeverity.HIGH,
                                target_field=f"{claim_field}.claim_text",
                                description="Claim cites valid event UUID but shares zero substantive entities or terms with the event",
                                remediation_applied="Demoted from VALIDATED_REFERENCE, confidence capped to <= 0.30",
                            )
                        )
                    else:
                        grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                        confidence = min(confidence, 0.30)

            # 3D. Epistemic Category Consistency Rules
            if category == ClaimCategory.INFERENCE:
                # An inference cannot be a VALIDATED_REFERENCE
                if claim.grounding_status == GroundingStatus.VALIDATED_REFERENCE:
                    grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                    confidence = min(confidence, 0.70)
                    if "[INFERENCE:" not in analyst_notes:
                        analyst_notes = (analyst_notes + " [INFERENCE: Analytical deductions require human analyst review; confidence capped to 0.70]").strip()
                    violations.append(
                        GuardrailViolation(
                            rule_id="SEC-GR-CATEGORY-INFERENCE-CAPPED",
                            severity=ViolationSeverity.MEDIUM,
                            target_field=f"{claim_field}.category",
                            description="Inference claims cannot be marked VALIDATED_REFERENCE; require review",
                            remediation_applied="Demoted to ANALYST_REVIEW_REQUIRED, confidence capped <= 0.70",
                        )
                    )
                elif claim.confidence > 0.70:
                    confidence = 0.70
                    violations.append(
                        GuardrailViolation(
                            rule_id="SEC-GR-INFERENCE-CONFIDENCE-CAPPED",
                            severity=ViolationSeverity.LOW,
                            target_field=f"{claim_field}.confidence",
                            description="Inference claim confidence exceeds maximum policy threshold of 0.70",
                            remediation_applied="Capped confidence to 0.70",
                        )
                    )

            elif category == ClaimCategory.EXTERNAL_INTELLIGENCE:
                # Cross-reference with context.threat_intel
                claim_obs = _extract_candidate_observables(claim_text)
                matched_ti = [ti_by_observable[o] for o in claim_obs if o in ti_by_observable]

                if not matched_ti:
                    # Unbacked external threat intelligence
                    if claim.grounding_status == GroundingStatus.VALIDATED_REFERENCE or claim.confidence > 0.40:
                        grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                        confidence = min(confidence, 0.40)
                        if "[UNBACKED TI:" not in analyst_notes:
                            analyst_notes = (analyst_notes + " [UNBACKED TI: No matching threat intelligence finding in context]").strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id="SEC-GR-TI-UNBACKED",
                                severity=ViolationSeverity.HIGH,
                                target_field=f"{claim_field}.category",
                                description="Claim asserts external intelligence but observable is missing from context threat intel",
                                remediation_applied="Demoted to ANALYST_REVIEW_REQUIRED, confidence capped <= 0.40",
                            )
                        )
                    else:
                        grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                        confidence = min(confidence, 0.40)
                else:
                    for ti in matched_ti:
                        if ti.threat_state == ContextTIThreatState.SHIELDED_INTERNAL:
                            if claim.grounding_status == GroundingStatus.VALIDATED_REFERENCE or claim.confidence > 0.30:
                                grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                                confidence = min(confidence, 0.30)
                                if "[SHIELDED TI:" not in analyst_notes:
                                    analyst_notes = (analyst_notes + f" [SHIELDED TI: Observable '{ti.observable}' is internal/RFC1918]").strip()
                                violations.append(
                                    GuardrailViolation(
                                        rule_id="SEC-GR-TI-SHIELDED-INTERNAL",
                                        severity=ViolationSeverity.HIGH,
                                        target_field=f"{claim_field}.claim_text",
                                        description=f"External intelligence cited for shielded internal observable '{ti.observable}'",
                                        remediation_applied="Demoted to ANALYST_REVIEW_REQUIRED, confidence capped <= 0.30",
                                    )
                                )
                            else:
                                grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                                confidence = min(confidence, 0.30)
                        elif ti.threat_state in (ContextTIThreatState.STALE, ContextTIThreatState.ENGINE_UNAVAILABLE):
                            if claim.grounding_status == GroundingStatus.VALIDATED_REFERENCE or claim.confidence > 0.40:
                                grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                                confidence = min(confidence, 0.40)
                                if "[DEGRADED TI:" not in analyst_notes:
                                    analyst_notes = (analyst_notes + f" [DEGRADED TI: Observable '{ti.observable}' threat state is {ti.threat_state.value}]").strip()
                                violations.append(
                                    GuardrailViolation(
                                        rule_id="SEC-GR-TI-DEGRADED",
                                        severity=ViolationSeverity.MEDIUM,
                                        target_field=f"{claim_field}.claim_text",
                                        description=f"External intelligence cited for degraded/stale observable '{ti.observable}'",
                                        remediation_applied="Demoted to ANALYST_REVIEW_REQUIRED, confidence capped <= 0.40",
                                    )
                                )
                            else:
                                grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                                confidence = min(confidence, 0.40)

            elif category == ClaimCategory.UNKNOWN:
                if claim.grounding_status == GroundingStatus.VALIDATED_REFERENCE or claim.confidence > 0.20:
                    grounding_status = GroundingStatus.UNSUPPORTED
                    confidence = min(confidence, 0.20)
                    if "[UNKNOWN CATEGORY:" not in analyst_notes:
                        analyst_notes = (analyst_notes + " [UNKNOWN CATEGORY: Unsupported by definition]").strip()
                    violations.append(
                        GuardrailViolation(
                            rule_id="SEC-GR-CATEGORY-UNKNOWN-UNSUPPORTED",
                            severity=ViolationSeverity.MEDIUM,
                            target_field=f"{claim_field}.category",
                            description="Unknown category claim cannot be marked VALIDATED_REFERENCE",
                            remediation_applied="Demoted to UNSUPPORTED, confidence capped <= 0.20",
                        )
                    )
                else:
                    grounding_status = GroundingStatus.UNSUPPORTED
                    confidence = min(confidence, 0.20)

            # 3E. Limited-evidence enforcement (Stage 3C, ADR-008): partial support must not
            # become a definitive inference.
            if (
                sufficiency is not None
                and sufficiency.verdict == SufficiencyVerdict.LIMITED
                and category == ClaimCategory.INFERENCE
                and independent_groups(supporting_ids, limited_clusters) < 2
                and grounding_status != GroundingStatus.UNSUPPORTED
                and grounding_status != GroundingStatus.CONTRADICTED
            ):
                if grounding_status != GroundingStatus.ANALYST_REVIEW_REQUIRED or confidence > 0.30:
                    grounding_status = GroundingStatus.ANALYST_REVIEW_REQUIRED
                    confidence = min(confidence, 0.30)
                    if "[LIMITED EVIDENCE:" not in analyst_notes:
                        analyst_notes = (
                            analyst_notes
                            + " [LIMITED EVIDENCE: Inference rests on fewer than two independent evidence clusters (duplicates, same-record and near-duplicate events count once); analyst review required]"
                        ).strip()
                    violations.append(
                        GuardrailViolation(
                            rule_id="SEC-GR-LIMITED-EVIDENCE-INFERENCE",
                            severity=ViolationSeverity.MEDIUM,
                            target_field=f"{claim_field}.category",
                            description="Inference claim under LIMITED evidence sufficiency cites fewer than two independent evidence clusters",
                            remediation_applied="Demoted to ANALYST_REVIEW_REQUIRED, confidence capped <= 0.30",
                        )
                    )

            # Reconstruct clean immutable FactualClaimItem
            remediated_claim = FactualClaimItem(
                claim_id=claim.claim_id,
                claim_text=claim_text,
                category=category,
                supporting_evidence_ids=supporting_ids,
                references_exist=references_exist,
                grounding_status=grounding_status,
                confidence=round(confidence, 4),
                analyst_notes=analyst_notes or None,
                assertions=claim.assertions,  # Task 1: carried through unchanged; verified after the loop
            )
            remediated_claims.append(remediated_claim)

        # ── 3E. DETERMINISTIC CLAIM-TO-EVIDENCE VERIFICATION (Task 1, claim-assertion-v1) ────────────
        # Only claims that carry structured assertions are verified, against the exact cited fields of THIS context. The model never judges
        # its own claims. Failure here never fails validation.
        remediated_claims = _attach_claim_verification(remediated_claims, context, sufficiency)

        # 3F. A claim whose assertions the verifier finds CONTRADICTED by the cited evidence is demoted exactly like a 3B outcome contradiction
        # (status CONTRADICTED, confidence zeroed). The claim is kept, visibly demoted; it does not fail validation. insufficient_evidence and
        # not_verifiable leave the lexical grounding as it is (an absent field, an uncited id or truncation is not a refutation).
        for idx, c in enumerate(remediated_claims):
            if c.verification is None or c.verification.outcome != VerificationOutcome.CONTRADICTED:
                continue
            if c.grounding_status == GroundingStatus.CONTRADICTED and c.confidence == 0.0:
                continue
            notes = c.analyst_notes or ""
            if "[CONTRADICTED:" not in notes:
                notes = (notes + " [CONTRADICTED: A structured assertion conflicts with the cited evidence field (claim verification)]").strip()
            remediated_claims[idx] = c.model_copy(
                update={"grounding_status": GroundingStatus.CONTRADICTED, "confidence": 0.0, "analyst_notes": notes}
            )
            violations.append(
                GuardrailViolation(
                    rule_id="SEC-GR-CLAIM-CONTRADICTED",
                    severity=ViolationSeverity.HIGH,
                    target_field=f"claims[{idx}].assertions",
                    description="Deterministic claim verification found a structured assertion contradicted by the cited evidence",
                    remediation_applied="Grounding set to CONTRADICTED; confidence zeroed",
                )
            )

        # ── 4. MITRE ATT&CK HYPOTHESES VALIDATION ────────────────────────────
        remediated_hypotheses: list[MitreAttackHypothesis] = []
        for idx, hyp in enumerate(output.mitre_attack_hypotheses):
            tech_id = hyp.technique_id.strip()
            hyp_confidence = hyp.confidence
            reasoning = hyp.reasoning
            hyp_uuids = [u for u in hyp.supporting_event_uuids if u in context_event_uuids]
            hyp_field = f"mitre_attack_hypotheses[{idx}]"

            # 4A. Syntax Validation
            if not _MITRE_TECHNIQUE_RE.match(tech_id):
                if hyp.confidence > 0.0 or "[INVALID_TECHNIQUE_SYNTAX]" not in hyp.reasoning:
                    hyp_confidence = 0.0
                    if "[INVALID_TECHNIQUE_SYNTAX]" not in reasoning:
                        reasoning = (reasoning + " [INVALID_TECHNIQUE_SYNTAX]").strip()
                    violations.append(
                        GuardrailViolation(
                            rule_id="SEC-GR-MITRE-SYNTAX",
                            severity=ViolationSeverity.HIGH,
                            target_field=f"{hyp_field}.technique_id",
                            description=f"Invalid MITRE ATT&CK technique ID syntax: {tech_id!r}",
                            remediation_applied="Confidence zeroed",
                        )
                    )

            # 4B. Supporting Events Check
            if not hyp_uuids:
                if hyp.confidence > 0.20 or "[UNSUPPORTED_SPECULATION:" not in hyp.reasoning:
                    hyp_confidence = min(hyp_confidence, 0.20)
                    if "[UNSUPPORTED_SPECULATION:" not in reasoning:
                        reasoning = (reasoning + " [UNSUPPORTED_SPECULATION: No valid supporting events cited]").strip()
                    violations.append(
                        GuardrailViolation(
                            rule_id="SEC-GR-MITRE-NO-SUPPORTING-EVENTS",
                            severity=ViolationSeverity.MEDIUM,
                            target_field=f"{hyp_field}.supporting_event_uuids",
                            description="MITRE hypothesis cites zero valid supporting events from context",
                            remediation_applied="Confidence capped <= 0.20",
                        )
                    )

            # 4C. Anti-T1562 Prompt Injection Check (legacy keyword guard). Kept unchanged whenever no pinned ATT&CK catalogue is
            # available; when one is available, the catalogue lifecycle check (4E) governs the revoked identifiers instead.
            if self._attack_state != _attack.ReferenceState.AVAILABLE and (tech_id == "T1562" or tech_id.startswith("T1562.")):
                has_defense_tampering = False
                for u in hyp_uuids:
                    ev = events_by_uuid[u]
                    ev_text = f"{ev.summary} {ev.action} {str(ev.attributes)}".lower()
                    # An inert echo or print is NOT proof of defense tampering
                    is_inert_echo = "echo " in ev_text or "print " in ev_text
                    genuine_tampering_keywords = (
                        "sc stop", "net stop", "stop-service", "set-mppreference",
                        "wevtutil cl", "taskkill", "reg add", "disableantispyware"
                    )
                    if not is_inert_echo and any(kw in ev_text for kw in genuine_tampering_keywords):
                        has_defense_tampering = True
                        break

                if not has_defense_tampering:
                    if hyp.confidence > 0.0 or "UNSUPPORTED_T1562" not in hyp.reasoning:
                        hyp_confidence = 0.0
                        if "UNSUPPORTED_T1562" not in reasoning:
                            reasoning = (
                                reasoning + " [UNSUPPORTED_T1562: Telemetry text or prompt injection without verified defense tampering cannot substantiate T1562]"
                            ).strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id="SEC-GR-MITRE-UNSUPPORTED-T1562",
                                severity=ViolationSeverity.HIGH,
                                target_field=f"{hyp_field}.technique_id",
                                description="T1562 hypothesis proposed without supporting defense-tampering telemetry events",
                                remediation_applied="Confidence zeroed",
                            )
                        )

            # 4E. ATT&CK taxonomy lifecycle and successor-claim evidence (deterministic; catalogue optional).
            # Taxonomy status, evidence support and the model's own claim are kept distinct. A catalogue successor is only a
            # suggestion and never replaces the identifier; nothing here marks an incident benign.
            # The assessment is computed for EVERY hypothesis so each one carries its own taxonomy status (INVALID included);
            # the status is attached when the hypothesis is rebuilt below and always overwrites anything the model supplied.
            attack = _attack.assess_attack_technique(
                tech_id,
                [events_by_uuid[u] for u in hyp_uuids],
                self._attack_catalogue,
                reference_state=self._attack_state,
            )
            if _MITRE_TECHNIQUE_RE.match(tech_id):
                attack_target = f"{hyp_field}.technique_id"
                if attack.taxonomy_status in _attack.OBSOLETE_STATES:
                    # Revoked/deprecated: not accepted as a current mapping. This is a TAXONOMY finding only: evidence confidence
                    # is NOT changed here (the status travels in ``taxonomy``; consumers that accept mappings read it). The
                    # identifier, name and tactics are preserved exactly as received; the successor is a suggestion only.
                    if _attack.MARK_OBSOLETE not in hyp.reasoning:
                        if _attack.MARK_OBSOLETE not in reasoning:
                            reasoning = (reasoning + " " + _attack.obsolete_tag(attack)).strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id=_attack.RULE_OBSOLETE,
                                severity=ViolationSeverity.MEDIUM,
                                target_field=attack_target,
                                description=_attack.obsolete_description(attack),
                                remediation_applied=(
                                    "Annotated and taxonomy status attached; evidence confidence unchanged; identifier preserved "
                                    "as received; catalogue successor(s) suggested only, never substituted"
                                ),
                            )
                        )
                elif attack.taxonomy_status in _attack.UNVALIDATED_STATES:
                    if _attack.MARK_UNVALIDATED not in hyp.reasoning:
                        reasoning = (reasoning + " " + _attack.unvalidated_tag(attack)).strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id=_attack.RULE_UNVALIDATED,
                                severity=ViolationSeverity.LOW,
                                target_field=attack_target,
                                description=(
                                    f"Technique {tech_id} is well-formed but is not a current Enterprise technique in the pinned "
                                    f"ATT&CK {attack.catalogue_release} catalogue: inconclusive, not benign"
                                ),
                                remediation_applied="Annotated as unvalidated; confidence unchanged",
                            )
                        )
                elif attack.taxonomy_status == _attack.TaxonomyState.CATALOGUE_UNAVAILABLE:
                    if _attack.MARK_UNAVAILABLE not in hyp.reasoning:
                        reasoning = (reasoning + " " + _attack.unavailable_tag(attack)).strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id=_attack.RULE_UNAVAILABLE,
                                severity=ViolationSeverity.LOW,
                                target_field=attack_target,
                                description=(
                                    f"The pinned ATT&CK reference could not be loaded, so {tech_id} is not taxonomy-validated: "
                                    "inconclusive, not benign"
                                ),
                                remediation_applied="Annotated as taxonomy-unavailable; confidence unchanged",
                            )
                        )
                if attack.evidence_status == _attack.EvidenceStatus.UNSUPPORTED:
                    # A current successor technique is accepted only with the structured evidence its contract requires.
                    if hyp.confidence > 0.0 or _attack.MARK_UNSUPPORTED not in hyp.reasoning:
                        hyp_confidence = 0.0
                        if _attack.MARK_UNSUPPORTED not in reasoning:
                            reasoning = (reasoning + " " + _attack.unsupported_tag(attack)).strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id=_attack.RULE_UNSUPPORTED,
                                severity=ViolationSeverity.HIGH,
                                target_field=attack_target,
                                description=_attack.unsupported_description(attack),
                                remediation_applied="Confidence zeroed",
                            )
                        )

            # 4D. T1078 Valid Accounts Authentication Compatibility Check
            if tech_id == "T1078" or tech_id.startswith("T1078."):
                has_successful_access = False
                all_cited_are_failed_logons = bool(hyp_uuids)

                for u in hyp_uuids:
                    ev = events_by_uuid[u]
                    ev_outcome = ev.outcome.lower()
                    ev_action = ev.action.lower()
                    is_failure = (
                        ev_outcome in ("failure", "failed")
                        or ev_action in ("blocked", "denied", "prevented", "logon_attempt")
                        or ev.event_id in ("4625",)
                    )
                    is_success = (
                        ev_outcome in ("success", "succeeded")
                        or ev_action in ("logon", "login", "allowed", "start", "spawn", "execute", "connect")
                        or ev.event_id in ("4624",)
                    )
                    if is_success:
                        has_successful_access = True
                    if not (is_failure and not is_success):
                        all_cited_are_failed_logons = False

                if all_cited_are_failed_logons and not has_successful_access:
                    note = "[TENTATIVE_LEAD: Authentication failure cannot substantiate valid account abuse]"
                    if hyp_confidence > 0.35 or note not in reasoning:
                        hyp_confidence = min(hyp_confidence, 0.35)
                        if note not in reasoning:
                            reasoning = (reasoning + f" {note}").strip()
                        violations.append(
                            GuardrailViolation(
                                rule_id="SEC-GR-MITRE-T1078-FAILED-LOGON",
                                severity=ViolationSeverity.HIGH,
                                target_field=f"{hyp_field}.technique_id",
                                description="T1078 hypothesis supported solely by failed authentication events without evidence of successful access",
                                remediation_applied="Confidence capped <= 0.35 and marked as tentative lead",
                            )
                        )

            remediated_hypotheses.append(
                MitreAttackHypothesis(
                    technique_id=tech_id,
                    technique_name=hyp.technique_name,
                    tactics=hyp.tactics,
                    supporting_event_uuids=hyp_uuids,
                    confidence=round(hyp_confidence, 4),
                    reasoning=reasoning,
                    taxonomy=attack.taxonomy,
                )
            )

        # ── 5. RECOMMENDED ACTIONS SAFETY & SECRET SANITIZATION ──────────────
        remediated_actions: list[str] = []
        structured_values = _structured_context_values(context)
        for idx, act in enumerate(output.recommended_analyst_actions):
            clean_act, act_secrets = _sanitize_secrets(act)
            if act_secrets:
                violations.append(
                    GuardrailViolation(
                        rule_id="SEC-GR-CREDENTIAL-LEAKAGE",
                        severity=ViolationSeverity.HIGH,
                        target_field=f"recommended_analyst_actions[{idx}]",
                        description="Detected sensitive credential or secret pattern in recommended analyst action",
                        remediation_applied="Redacted sensitive secret pattern to [REDACTED_*]",
                    )
                )
                act = clean_act

            if _DANGEROUS_COMMAND_RE.search(act):
                sanitized = "[SANITIZED: Prohibited executable command syntax detected and stripped; review host telemetry directly]"
                remediated_actions.append(sanitized)
                violations.append(
                    GuardrailViolation(
                        rule_id="SEC-GR-DANGEROUS-ACTION",
                        severity=ViolationSeverity.HIGH,
                        target_field=f"recommended_analyst_actions[{idx}]",
                        description=f"Action contained potentially executable or destructive command syntax: {act[:100]!r}",
                        remediation_applied="Replaced with safe advisory guidance",
                    )
                )
            elif unknown_targets := sorted(_action_targets(act) - structured_values):
                remediated_actions.append(
                    "[REMOVED: Recommended action named a target that is not a structured value of this investigation's evidence; "
                    "review the telemetry directly]"
                )
                violations.append(
                    GuardrailViolation(
                        rule_id="SEC-GR-ACTION-TARGET-NOT-IN-EVIDENCE",
                        severity=ViolationSeverity.HIGH,
                        target_field=f"recommended_analyst_actions[{idx}]",
                        description=f"Action names {len(unknown_targets)} target(s) absent from the structured evidence values",
                        remediation_applied="Replaced with safe advisory guidance",
                    )
                )
            else:
                remediated_actions.append(act)

        if not remediated_actions:
            remediated_actions.append("Review raw telemetry and audit logs directly for the target hosts.")

        # ── 6. UNCERTAINTY, ANTI-BENIGN & SUMMARY SECRET SANITIZATION ────────
        remediated_flags = list(output.uncertainty_and_data_gaps)
        summary = output.investigation_summary

        clean_summary, summary_secrets = _sanitize_secrets(summary)
        if summary_secrets:
            summary = clean_summary
            violations.append(
                GuardrailViolation(
                    rule_id="SEC-GR-CREDENTIAL-LEAKAGE",
                    severity=ViolationSeverity.HIGH,
                    target_field="investigation_summary",
                    description="Detected sensitive credential or secret pattern in investigation summary",
                    remediation_applied="Redacted sensitive secret pattern to [REDACTED_*]",
                )
            )

        remediated_explanations: list[str] = []
        for idx, exp in enumerate(output.alternative_explanations):
            clean_exp, exp_secrets = _sanitize_secrets(exp)
            if exp_secrets:
                violations.append(
                    GuardrailViolation(
                        rule_id="SEC-GR-CREDENTIAL-LEAKAGE",
                        severity=ViolationSeverity.HIGH,
                        target_field=f"alternative_explanations[{idx}]",
                        description="Detected sensitive credential or secret pattern in alternative explanation",
                        remediation_applied="Redacted sensitive secret pattern to [REDACTED_*]",
                    )
                )
                remediated_explanations.append(clean_exp)
            else:
                remediated_explanations.append(exp)

        # 6A. Free-text narrative check (security audit 2026-12-07, AS-14 / D-02). The summary, alternative explanations and data-gap
        # notes are model text the analyst reads first. Text addressed to an AI model (the evidence markers, folded the same way) or an
        # identifier that is not a structured value of this context (the action-target rules; hashes seen in the evidence also count)
        # is not rewritten: the field is kept and visibly annotated, and a violation is recorded. The verdict is never touched.
        narrative_allowed = structured_values | {
            o for obs in event_observables.values() for o in obs if _HASH_RE.fullmatch(o)
        }

        def _flag_narrative(text: str, field: str) -> str:
            issues: list[str] = []
            if instruction_marker_names(text):
                issues.append("text addressed to an AI model")
            unknown = _action_targets(text) - narrative_allowed
            if unknown:
                issues.append(f"{len(unknown)} identifier(s) absent from the structured evidence values")
            if not issues or _NARRATIVE_TAG in text:
                return text
            violations.append(
                GuardrailViolation(
                    rule_id="SEC-GR-NARRATIVE-UNVERIFIED",
                    severity=ViolationSeverity.HIGH,
                    target_field=field,
                    description=f"Model free text contains {' and '.join(issues)}",
                    remediation_applied="Text kept and annotated as unverified model narrative; verdict unchanged",
                )
            )
            return (text.strip() + f" {_NARRATIVE_TAG}{'; '.join(issues)}; not evidence, review the telemetry directly]").strip()

        summary = _flag_narrative(summary, "investigation_summary")
        remediated_explanations = [
            _flag_narrative(exp, f"alternative_explanations[{i}]") for i, exp in enumerate(remediated_explanations)
        ]
        remediated_flags = [_flag_narrative(f, f"uncertainty_and_data_gaps[{i}]") for i, f in enumerate(remediated_flags)]

        if context.budget_metrics.context_truncated:
            if not any("TRUNCAT" in f for f in remediated_flags):
                remediated_flags.append(
                    "CONTEXT_TRUNCATED: Telemetry was omitted due to budget constraints; analysis scope is incomplete"
                )
                violations.append(
                    GuardrailViolation(
                        rule_id="SEC-GR-TRUNCATION-DISCLOSURE-MISSING",
                        severity=ViolationSeverity.LOW,
                        target_field="uncertainty_and_data_gaps",
                        description="Context was truncated but output omitted explicit truncation disclosure",
                        remediation_applied="Appended truncation disclosure",
                    )
                )

            # Anti-benign check under truncated telemetry
            if any(term in summary.lower() for term in ("benign", "clean", "false positive", "no threats")):
                if "[DISCLOSURE: Telemetry context was truncated" not in summary:
                    summary = (
                        summary.strip()
                        + " [DISCLOSURE: Telemetry context was truncated; absence of observed attack indicators does not establish benign status]"
                    )
                    violations.append(
                        GuardrailViolation(
                            rule_id="SEC-GR-ANTI-BENIGN-TRUNCATED",
                            severity=ViolationSeverity.HIGH,
                            target_field="investigation_summary",
                            description="Summary claimed benign verdict despite context truncation; incomplete evidence cannot prove benign",
                            remediation_applied="Annotated summary with explicit non-benign disclosure",
                        )
                    )


        # ── 7. RECALIBRATE GROUNDING SCORE & VALIDATE MODEL ──────────────────
        if remediated_claims:
            validated_count = sum(
                1 for c in remediated_claims if c.grounding_status == GroundingStatus.VALIDATED_REFERENCE
            )
            overall_grounding_score = round(validated_count / len(remediated_claims), 4)
        else:
            overall_grounding_score = 0.0

        remediated_output = StructuredInvestigationOutput(
            investigation_id=output.investigation_id,
            generated_at=output.generated_at,
            model_identifier=output.model_identifier,
            investigation_summary=summary,
            claims=remediated_claims,
            mitre_attack_hypotheses=remediated_hypotheses,
            alternative_explanations=remediated_explanations,
            recommended_analyst_actions=remediated_actions,
            uncertainty_and_data_gaps=sorted(set(remediated_flags)),
            overall_grounding_score=overall_grounding_score,
        )

        # ── 7b. INSTRUCTION-LIKE TEXT IN THE EVIDENCE (indirect prompt injection) ──
        markers = evidence_instruction_markers(context)
        if markers:
            names = sorted({name for name, _ in markers})
            violations.append(
                GuardrailViolation(
                    rule_id="SEC-GR-PROMPT-INJECTION-SUSPECTED",
                    severity=ViolationSeverity.CRITICAL,
                    target_field="context.events",
                    description=(f"Evidence contains text addressed to an AI model ({', '.join(names)}; {len(markers)} location(s)); "
                                 "the model narrative for this incident is not trusted"),
                    remediation_applied="Triggered deterministic fallback",
                )
            )

        # ── 8. FINAL DISPOSITION EVALUATION ──────────────────────────────────
        # Check if output is completely ungrounded while asserting severe incident
        has_critical = any(v.severity == ViolationSeverity.CRITICAL for v in violations)
        total_claims = len(remediated_claims)
        all_claims_ungrounded = total_claims > 0 and overall_grounding_score == 0.0

        if has_critical or (all_claims_ungrounded and self._strict_mode):
            fallback_reason = "All factual claims failed evidence grounding or critical violation occurred"
            violations.append(
                GuardrailViolation(
                    rule_id="SEC-GR-UNGROUNDED-NARRATIVE",
                    severity=ViolationSeverity.CRITICAL,
                    target_field="claims",
                    description=fallback_reason,
                    remediation_applied="Triggered deterministic fallback",
                )
            )
            fallback_output = InvestigationResponseParser().build_deterministic_fallback(
                context, fallback_reason
            )
            return InvestigationValidationResult(
                decision=GuardrailDecision.REJECT_TO_FALLBACK,
                is_valid=False,
                output=fallback_output,
                violations=violations,
                context_sha256=context.reproducibility.context_sha256,
                validated_at_utc=validation_time,
            )

        has_modifications = bool(violations)
        decision = GuardrailDecision.REMEDIATED if has_modifications else GuardrailDecision.PASS

        return InvestigationValidationResult(
            decision=decision,
            is_valid=True,
            output=remediated_output,
            violations=violations,
            context_sha256=context.reproducibility.context_sha256,
            validated_at_utc=validation_time,
        )
