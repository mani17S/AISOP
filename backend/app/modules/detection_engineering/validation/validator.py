"""
In-house validator and matcher for the documented Sigma subset (ADR-012, owner decision 2026-12-02: no pySigma).

Subset: selections are maps of ``field`` or ``field|contains|startswith|endswith`` to a string or a list of strings
(a list means any of them; several fields in one selection must all hold). Condition grammar: selection names joined by
``and``, ``or``, ``not`` and parentheses, plus ``1 of x*`` and ``all of x*``. No regex, no aggregation, no ``near``.
Matching is case-insensitive, as in Sigma. Everything here is deterministic and bounded; nothing is executed.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

ALLOWED_TOP_LEVEL = frozenset({"title", "id", "status", "description", "references", "author", "date", "logsource",
                               "detection", "falsepositives", "level", "tags", "fields"})
LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
STATUSES = frozenset({"experimental", "test", "stable"})
MODIFIERS = frozenset({"contains", "startswith", "endswith"})
MAX_CONDITION_CHARS = 200
MAX_VALUE_CHARS = 512
_FIELD_RE = re.compile(r"^[A-Za-z0-9_.]{1,64}(\|(contains|startswith|endswith))?$")
_TAG_RE = re.compile(r"^attack\.(t\d{4}(\.\d{3})?|[a-z][a-z-]{1,40})$")
_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")

# Log sources AISOP knows, and the fields a rule may use for each. A field outside this catalogue is reported as
# UNSUPPORTED_TELEMETRY_FIELD and blocks validation (never silently dropped). Key: (category, product, service).
LOGSOURCE_FIELDS: dict[tuple[str, str, str], frozenset[str]] = {
    ("registry_set", "windows", ""): frozenset({"TargetObject", "Details", "Image", "EventType"}),
    ("registry_add", "windows", ""): frozenset({"TargetObject", "Image", "EventType"}),
    ("file_event", "windows", ""): frozenset({"TargetFilename", "Image"}),
    ("dns", "", ""): frozenset({"query", "answer", "record_type"}),
    ("process_creation", "windows", ""): frozenset({"Image", "ParentImage", "CommandLine", "ParentCommandLine", "OriginalFileName", "User"}),
    ("", "windows", "security"): frozenset({"EventID", "SubjectUserName", "Properties", "TaskName"}),
    ("", "aws", "cloudtrail"): frozenset({"eventSource", "eventName", "errorCode", "sourceIPAddress", "userIdentity.arn", "userIdentity.type",
                                          "requestParameters.policyArn", "requestParameters.userName", "requestParameters.roleName",
                                          "requestParameters.groupName"}),
}


def _logsource_key(logsource: Any) -> tuple[str, str, str]:
    if not isinstance(logsource, dict):
        return ("", "", "")
    return (str(logsource.get("category", "")), str(logsource.get("product", "")), str(logsource.get("service", "")))


def _parse_condition(condition: str, selections: set[str]) -> Any:
    """Parse into a small tree: ('sel', name) | ('not', x) | ('and'|'or', a, b) | ('of', 'one'|'all', prefix)."""
    tokens = _TOKEN_RE.findall(condition)
    if "".join(tokens).replace(" ", "") != condition.replace(" ", ""):
        raise ValueError("condition contains unsupported characters")
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("condition ends unexpectedly")
        pos += 1
        return tokens[pos - 1]

    def atom() -> Any:
        t = take()
        if t == "(":
            node = expr()
            if take() != ")":
                raise ValueError("unbalanced parentheses")
            return node
        if t == "not":
            return ("not", atom())
        if t in ("1", "all"):
            if take() != "of":
                raise ValueError(f"expected 'of' after {t!r}")
            prefix = take()
            if not prefix.endswith("*"):
                raise ValueError("'of' needs a name ending in *")
            if not any(s.startswith(prefix[:-1]) for s in selections):
                raise ValueError(f"no selection matches {prefix!r}")
            return ("of", "one" if t == "1" else "all", prefix[:-1])
        if t in ("and", "or", ")"):
            raise ValueError(f"unexpected {t!r}")
        if t not in selections:
            raise ValueError(f"condition names an undefined selection {t!r}")
        return ("sel", t)

    def conj() -> Any:
        node = atom()
        while peek() == "and":
            take()
            node = ("and", node, atom())
        return node

    def expr() -> Any:
        node = conj()
        while peek() == "or":
            take()
            node = ("or", node, conj())
        return node

    tree = expr()
    if pos != len(tokens):
        raise ValueError("unexpected text after the condition")
    return tree


def validate_rule(rule: Any) -> dict[str, Any]:
    """Structural validation plus log-source field compatibility. Returns {passed, errors, unsupported_fields}."""
    errors: list[str] = []
    unsupported: list[str] = []
    if not isinstance(rule, dict):
        return {"passed": False, "errors": ["rule is not a mapping"], "unsupported_fields": []}
    for key in sorted(set(rule) - ALLOWED_TOP_LEVEL):
        errors.append(f"unknown top-level key {key!r}")
    if not isinstance(rule.get("title"), str) or not rule["title"].strip() or len(rule["title"]) > 256:
        errors.append("title must be a non-empty string of at most 256 characters")
    try:
        uuid.UUID(str(rule.get("id")))
    except ValueError:
        errors.append("id must be a UUID")
    if rule.get("status") not in STATUSES:
        errors.append("status must be experimental, test or stable")
    if rule.get("level") not in LEVELS:
        errors.append("level is not a Sigma level")
    tags = rule.get("tags", [])
    if not isinstance(tags, list) or any(not isinstance(t, str) or not _TAG_RE.match(t) for t in tags):
        errors.append("tags must be attack.tNNNN[.NNN] or attack.<tactic>")
    if not isinstance(rule.get("falsepositives", []), list):
        errors.append("falsepositives must be a list")
    catalogue = LOGSOURCE_FIELDS.get(_logsource_key(rule.get("logsource")))
    if catalogue is None:
        errors.append("logsource is not in the AISOP catalogue")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or not isinstance(detection.get("condition"), str):
        errors.append("detection must be a mapping with a condition")
        return {"passed": False, "errors": errors, "unsupported_fields": unsupported}
    condition = detection["condition"]
    selections = {k: v for k, v in detection.items() if k != "condition"}
    if not selections:
        errors.append("detection has no selection")
    if len(condition) > MAX_CONDITION_CHARS:
        errors.append("condition is too long")
        return {"passed": False, "errors": errors, "unsupported_fields": unsupported}
    for name, sel in selections.items():
        if not isinstance(sel, dict) or not sel:
            errors.append(f"selection {name!r} must be a non-empty mapping")
            continue
        for field, values in sel.items():
            if not isinstance(field, str) or not _FIELD_RE.match(field):
                errors.append(f"selection {name!r} has an unsupported field or modifier {field!r}")
                continue
            base = field.split("|", 1)[0]
            if catalogue is not None and base not in catalogue and base not in unsupported:
                unsupported.append(base)
            vals = values if isinstance(values, list) else [values]
            if not vals or any(not isinstance(v, str) or not v or len(v) > MAX_VALUE_CHARS for v in vals):
                errors.append(f"selection {name!r} field {field!r} needs non-empty string values")
    try:
        _parse_condition(condition, set(selections))
    except (ValueError, RecursionError) as exc:
        errors.append(f"condition: {exc}")
    for field in unsupported:
        errors.append(f"UNSUPPORTED_TELEMETRY_FIELD: {field}")
    return {"passed": not errors, "errors": errors, "unsupported_fields": unsupported}


def _field_matches(event: dict[str, Any], field: str, values: Any) -> bool:
    base, _, modifier = field.partition("|")
    actual = event.get(base)
    if actual is None:
        return False
    text = str(actual).lower()
    for v in values if isinstance(values, list) else [values]:
        want = str(v).lower()
        if (modifier == "contains" and want in text) or (modifier == "startswith" and text.startswith(want)) or \
                (modifier == "endswith" and text.endswith(want)) or (not modifier and text == want):
            return True
    return False


def rule_matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a validated rule against one event (a flat field map)."""
    detection = rule["detection"]
    selections = {k: v for k, v in detection.items() if k != "condition"}

    def sel_ok(name: str) -> bool:
        return all(_field_matches(event, f, v) for f, v in selections[name].items())

    def ev(node: Any) -> bool:
        kind = node[0]
        if kind == "sel":
            return sel_ok(node[1])
        if kind == "not":
            return not ev(node[1])
        if kind == "and":
            return ev(node[1]) and ev(node[2])
        if kind == "or":
            return ev(node[1]) or ev(node[2])
        names = [s for s in selections if s.startswith(node[2])]
        return any(sel_ok(n) for n in names) if node[1] == "one" else all(sel_ok(n) for n in names)

    return ev(_parse_condition(detection["condition"], set(selections)))
