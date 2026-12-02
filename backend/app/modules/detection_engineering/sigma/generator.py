"""
Deterministic Sigma candidate generation from rule-matched case evidence (ADR-012, DE-1 to DE-4 for the behaviour
classes already expressible from existing observations).

Each ATT&CK rule match either becomes a candidate rule, built from a fixed template with values taken from the
evidence (never invented), or an abstention with a reason code. Every candidate is validated, tested against
positives derived from the evidence plus fixed variants and benign negatives, and given a heuristic false-positive
assessment. Nothing is stored, approved or deployed here; level is never inferred and defaults to informational.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any, Optional

import yaml

from app.modules.detection_engineering.validation.validator import rule_matches, validate_rule

GENERATOR_VERSION = "de-templates-v2"
_NAMESPACE = uuid.UUID("6f4b1b9e-2d8a-4f0e-9c1a-0a15e0de0012")
NOT_EFFECTIVENESS = ("Tested only against the examples shown. A valid, passing rule is not a proven one: "
                     "this is not a measured false-positive or detection rate.")
_DOMAIN_RE = re.compile(r"^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+$")  # no wildcard, escape or other Sigma metacharacter
# Shared or public hosting: an indicator rule on these would match routine traffic of many unrelated owners.
SHARED_HOSTING = ("google.com", "googleusercontent.com", "amazonaws.com", "cloudfront.net", "azurewebsites.net", "windows.net",
                  "sharepoint.com", "onedrive.live.com", "dropbox.com", "github.io", "githubusercontent.com", "blogspot.com",
                  "wordpress.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev", "herokuapp.com", "firebaseapp.com",
                  "web.app", "appspot.com", "notion.site", "box.com", "wetransfer.com")
_PUBLIC_SUFFIX_PAIRS = frozenset({"co.uk", "com.au", "co.in", "co.jp", "com.br", "org.uk", "ac.uk", "gov.uk", "co.nz", "co.za"})

USER_WRITABLE = ("\\downloads\\", "\\appdata\\local\\temp\\", "\\appdata\\roaming\\", "\\users\\public\\", "\\desktop\\")

ABSTAIN_TEXT = {
    "INSUFFICIENT_EVIDENCE": "The incident's evidence verdict is insufficient, so no rule is offered.",
    "CONTRADICTORY_EVIDENCE": "The evidence disagrees and the conflict is unresolved, so no rule is offered.",
    "IOC_HASH_ONLY": "Only a single file hash links the records. A hash belongs in an EDR blocklist, not a behaviour rule.",
    "TOOL_ASSERTED_ONLY": "The finding rests only on a forensic tool's interpretation, which AISOP cannot verify.",
    "AGGREGATION_NOT_SUPPORTED": "Detecting this needs counting events over time, which this version of the rule subset does not support.",
    "LOGSOURCE_NOT_CATALOGUED": "The log format for this finding is not yet in the AISOP field catalogue.",
    "NO_PORTABLE_DISCRIMINATOR": "Nothing in the evidence separates this from routine activity except one-off values unique to this machine.",
    "NO_TEMPLATE": "No rule template exists for this finding yet.",
    "SHARED_HOSTING_DOMAIN": "The domain is on shared or public hosting used by many unrelated owners, so an indicator rule would match routine traffic.",
}
_ABSTAIN_BY_RULE = {
    "MAP-T1566.001-ATTACHMENT-ON-HOST": "IOC_HASH_ONLY",
    "MAP-T1055-TOOL-ASSERTED-INJECTION": "TOOL_ASSERTED_ONLY",
    "MAP-T1621-MFA-PUSH-BURST": "AGGREGATION_NOT_SUPPORTED",
    "MAP-T1098.003-CLOUD-ROLE-ASSIGNED": "LOGSOURCE_NOT_CATALOGUED",
    "MAP-T1136.003-CLOUD-ACCOUNT-CREATED": "LOGSOURCE_NOT_CATALOGUED",
}


def serialize(rule: dict[str, Any]) -> str:
    """Stable Sigma YAML (safe_dump escapes any evidence value; key order is the template's)."""
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=False, default_flow_style=False, width=200)


def _rule(case_id: str, mapping: Any, title: str, description: str, logsource: dict[str, str],
          detection: dict[str, Any], falsepositives: list[str]) -> dict[str, Any]:
    seed = f"{case_id}|{mapping.rule_id}|{yaml.safe_dump(detection, sort_keys=True)}"
    tags = [f"attack.{t}" for t in mapping.tactics] + [f"attack.{mapping.technique_id.lower()}"]
    return {
        "title": title,
        "id": str(uuid.uuid5(_NAMESPACE, seed)),
        "status": "experimental",
        "description": description,
        "author": "AISOP candidate (not reviewed)",
        "logsource": logsource,
        "detection": detection,
        "falsepositives": falsepositives,
        "level": "informational",
        "tags": tags,
    }


def _registry_candidate(case_id: str, mapping: Any, evidence: list[Any], incident_obs: list[Any],
                        events: tuple[Any, ...] = ()) -> tuple[Optional[dict[str, Any]], Any]:
    reg = next((o for o in evidence if o.evidence_type == "forensic.registry"), None)
    if reg is None:
        return None, "NO_TEMPLATE"
    host = str(reg.attributes.get("host", "")).lower()
    process = str(reg.attributes.get("process", "")).lower()
    image = next((o for o in incident_obs if o.evidence_type == "forensic.file" and str(o.attributes.get("host", "")).lower() == host
                  and process and str(o.attributes.get("path", "")).lower().endswith("\\" + process)), None)
    path = str(image.attributes.get("path", "")) if image else ""
    folder = next((f for f in USER_WRITABLE if f in path.lower()), None)
    if folder is None:
        return None, "NO_PORTABLE_DISCRIMINATOR"
    folder_shown = "\\" + "\\".join(p.capitalize() if p in ("downloads", "desktop") else p for p in folder.strip("\\").split("\\")) + "\\"
    rule = _rule(
        case_id, mapping,
        title="Run Key Written by a Program in a User-Writable Folder",
        description="Candidate from case evidence: a program running from a user-writable folder set a Run/RunOnce key, "
                    "so it starts at every logon. Requires analyst review.",
        logsource={"category": "registry_set", "product": "windows"},
        detection={
            "selection_key": {"TargetObject|contains": ["\\CurrentVersion\\Run\\", "\\CurrentVersion\\RunOnce\\"]},
            "selection_image": {"Image|contains": folder_shown},
            "condition": "selection_key and selection_image",
        },
        falsepositives=[f"Legitimate installers or updaters started from {folder_shown.strip(chr(92))} that register themselves at logon"],
    )
    tests = [
        {"name": "Observed in this case", "kind": "positive", "from_evidence": True,
         "event": {"TargetObject": str(reg.attributes.get("key", "")), "Image": path}},
        {"name": "Same behaviour, another user and program", "kind": "positive", "from_evidence": False,
         "event": {"TargetObject": "HKU\\S-1-5-21-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Helper",
                   "Image": "C:\\Users\\alice" + folder_shown + "helper.exe"}},
        {"name": "Installed software adding a Run key", "kind": "negative", "from_evidence": False,
         "event": {"TargetObject": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\VendorUpdate",
                   "Image": "C:\\Program Files\\Vendor\\update.exe"}},
        {"name": "Same folder, ordinary settings key", "kind": "negative", "from_evidence": False,
         "event": {"TargetObject": "HKCU\\Software\\Vendor\\Settings\\LastOpened", "Image": "C:\\Users\\alice" + folder_shown + "setup.exe"}},
    ]
    return {"rule": rule, "tests": tests, "behaviour": "registry_persistence", "indicator": False,
            "evidence": [reg, image], "victim_values": [host, process, str(reg.attributes.get("key", "")).lower(), path.lower()]}, None


def _domain_candidate(case_id: str, mapping: Any, evidence: list[Any], incident_obs: list[Any],
                      events: tuple[Any, ...] = ()) -> tuple[Optional[dict[str, Any]], Any]:
    dns = next((o for o in evidence if o.evidence_type == "network.dns" and o.attributes.get("query")), None)
    if dns is None:
        return None, "NO_TEMPLATE"
    domain = str(dns.attributes["query"]).strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(domain) or domain in _PUBLIC_SUFFIX_PAIRS:
        return None, "NO_PORTABLE_DISCRIMINATOR"
    if any(domain == h or domain.endswith("." + h) for h in SHARED_HOSTING):
        return None, "SHARED_HOSTING_DOMAIN"
    rule = _rule(
        case_id, mapping,
        title=f"DNS Lookup of Phishing Domain {domain}",
        description="Indicator candidate from case evidence: a domain from a phishing e-mail was looked up after delivery. "
                    "An indicator rule matches only this domain and goes stale; review and retire it. Requires analyst review.",
        logsource={"category": "dns"},
        detection={
            "selection_exact": {"query": domain},
            "selection_subdomain": {"query|endswith": "." + domain},
            "condition": "selection_exact or selection_subdomain",
        },
        falsepositives=["Security staff researching the domain", "The domain is later reused by a legitimate owner"],
    )
    tests = [
        {"name": "Observed in this case", "kind": "positive", "from_evidence": True, "event": {"query": str(dns.attributes["query"])}},
        {"name": "Subdomain of the same domain", "kind": "positive", "from_evidence": False, "event": {"query": "cdn." + domain}},
        {"name": "Unrelated popular domain", "kind": "negative", "from_evidence": False, "event": {"query": "www.microsoft.com"}},
        {"name": "Look-alike that only ends the same way", "kind": "negative", "from_evidence": False, "event": {"query": "not" + domain}},
        {"name": "Sibling under the same parent domain", "kind": "negative", "from_evidence": False,
         "event": {"query": "other-site." + domain.split(".", 1)[1] if domain.count(".") >= 2 else "other-site." + domain.rsplit(".", 1)[-1]}},
    ]
    return {"rule": rule, "tests": tests, "behaviour": "domain_indicator", "indicator": True, "evidence": [dns], "victim_values": []}, None


# The interpreters EP-T1047-WMI-PROVIDER-SPAWN matches (correlation/mitre_endpoint.py _wmi_spawn); kept in step with that rule.
WMI_CHILDREN = ("\\cmd.exe", "\\powershell.exe", "\\pwsh.exe", "\\wscript.exe", "\\cscript.exe", "\\mshta.exe", "\\rundll32.exe",
                "\\regsvr32.exe")


def _source_field(event: Any, name: str) -> str:
    return next((v for k, v in getattr(event, "source_fields", ()) if k == name), "")


def _wmi_spawn_candidate(case_id: str, mapping: Any, evidence: list[Any], incident_obs: list[Any],
                         events: tuple[Any, ...] = ()) -> tuple[Optional[dict[str, Any]], Any]:
    """Process lineage (DE-0): a script interpreter whose parent is the WMI provider host. Parent and child image only."""
    keys = set(mapping.evidence_keys)
    ev = next((e for e in events if e.event_key in keys and e.process_name
               and _source_field(e, "ParentImage").lower().endswith("\\wmiprvse.exe")), None)
    if ev is None:
        return None, "NO_TEMPLATE"
    parent = _source_field(ev, "ParentImage")
    child = str(ev.process_name)
    rule = _rule(
        case_id, mapping,
        title="Script Interpreter Started by the WMI Provider Host",
        description="Candidate from case evidence: a command or script interpreter was started by WmiPrvSE.exe, which is how "
                    "WMI-based remote execution and WMI event subscriptions run code. Requires analyst review.",
        logsource={"category": "process_creation", "product": "windows"},
        detection={
            "selection_parent": {"ParentImage|endswith": "\\WmiPrvSE.exe"},
            "selection_child": {"Image|endswith": list(WMI_CHILDREN)},
            "condition": "selection_parent and selection_child",
        },
        falsepositives=["Configuration management, inventory or monitoring software that runs scripts through WMI"],
    )
    tests = [
        {"name": "Observed in this case (parent and process name from the record)", "kind": "positive", "from_evidence": True,
         "event": {"ParentImage": parent, "Image": "C:\\Windows\\System32\\" + child}},
        {"name": "Another interpreter started the same way", "kind": "positive", "from_evidence": False,
         "event": {"ParentImage": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", "Image": "C:\\Windows\\System32\\mshta.exe"}},
        {"name": "The same interpreter started by a user from Explorer", "kind": "negative", "from_evidence": False,
         "event": {"ParentImage": "C:\\Windows\\explorer.exe", "Image": "C:\\Windows\\System32\\" + child}},
        {"name": "WMI starting an ordinary program", "kind": "negative", "from_evidence": False,
         "event": {"ParentImage": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", "Image": "C:\\Program Files\\Vendor\\agent.exe"}},
        {"name": "Parent whose name only ends the same way", "kind": "negative", "from_evidence": False,
         "event": {"ParentImage": "C:\\Tools\\NotWmiPrvSE.exe", "Image": "C:\\Windows\\System32\\" + child}},
    ]
    victim = [str(ev.host or "").lower(), str(ev.user or "").lower(), str(ev.command_line or "").lower()]
    return {"rule": rule, "tests": tests, "behaviour": "process_lineage", "indicator": False, "evidence": [ev], "victim_values": victim}, None


def _certutil_download_candidate(case_id: str, mapping: Any, evidence: list[Any], incident_obs: list[Any],
                                 events: tuple[Any, ...] = ()) -> tuple[Optional[dict[str, Any]], Any]:
    """certutil asked to fetch a URL (its URL-cache or CTL verification switch). The URL itself stays out of the rule."""
    keys = set(mapping.evidence_keys)
    ev = next((e for e in events if e.event_key in keys and str(e.process_name or "").lower() == "certutil.exe" and e.command_line), None)
    if ev is None:
        return None, "NO_TEMPLATE"
    rule = _rule(
        case_id, mapping,
        title="Certutil Fetching a File from a URL",
        description="Candidate from case evidence: certutil.exe was given its URL-cache or CTL-verification switch together with "
                    "a URL, a known way to download tools with a signed system binary. Requires analyst review.",
        logsource={"category": "process_creation", "product": "windows"},
        detection={
            "selection_image": {"Image|endswith": "\\certutil.exe"},
            "selection_switch": {"CommandLine|contains": ["urlcache", "verifyctl"]},
            "selection_url": {"CommandLine|contains": ["http://", "https://"]},
            "condition": "selection_image and selection_switch and selection_url",
        },
        falsepositives=["Administrators testing certificate revocation or CRL download with certutil",
                        "A renamed copy of certutil is not matched (the rule reads the image name)"],
    )
    tests = [
        {"name": "Observed in this case (command line from the record)", "kind": "positive", "from_evidence": True,
         "event": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": str(ev.command_line)}},
        {"name": "The CTL-verification switch with an HTTPS address", "kind": "positive", "from_evidence": False,
         "event": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil -verifyctl -f -split https://files.example.net/tool.bin"}},
        {"name": "Clearing the URL cache, no address", "kind": "negative", "from_evidence": False,
         "event": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil -urlcache * delete"}},
        {"name": "Ordinary certificate dump", "kind": "negative", "from_evidence": False,
         "event": {"Image": "C:\\Windows\\System32\\certutil.exe", "CommandLine": "certutil -dump C:\\certs\\server.cer"}},
        {"name": "Another program downloading", "kind": "negative", "from_evidence": False,
         "event": {"Image": "C:\\Program Files\\Vendor\\updater.exe", "CommandLine": "updater.exe --urlcache https://updates.example.com/x"}},
    ]
    victim = [str(ev.host or "").lower(), str(ev.user or "").lower(), str(ev.command_line or "").lower()]
    return {"rule": rule, "tests": tests, "behaviour": "signed_binary_download", "indicator": False, "evidence": [ev], "victim_values": victim}, None


_TEMPLATES = {
    "MAP-T1547.001-REGISTRY-RUN-KEY": _registry_candidate,
    "MAP-T1566.002-LINK-THEN-DNS": _domain_candidate,
    "EP-T1047-WMI-PROVIDER-SPAWN": _wmi_spawn_candidate,
    "EP-T1105-CERTUTIL-DOWNLOAD": _certutil_download_candidate,
}


def eligibility(verdict: str, reason_codes: list[str]) -> Optional[str]:
    """Owner decision 2026-12-02: insufficient or contradictory evidence gets no rule."""
    if verdict == "insufficient":
        return "INSUFFICIENT_EVIDENCE"
    if any(c.startswith("CONTRADICTORY_EVIDENCE") for c in reason_codes):
        return "CONTRADICTORY_EVIDENCE"
    return None


def _fp_assessment(rule: dict[str, Any], tests: list[dict[str, Any]], victim_values: list[str], indicator: bool) -> dict[str, Any]:
    values = [str(v).lower() for sel in rule["detection"].values() if isinstance(sel, dict)
              for vs in sel.values() for v in (vs if isinstance(vs, list) else [vs])]
    risks = list(rule["falsepositives"])
    constants = sorted({v for v in victim_values if v and any(v in val for val in values)})  # a victim value inside a rule value
    if constants:
        risks.append("Contains values unique to this machine or user; it may not catch the same behaviour elsewhere.")
    short = [v for v in values if len(v.strip("\\. ")) < 4]
    if short:
        risks.append("Very short match values can match far more than intended.")
    negatives = [t for t in tests if t["kind"] == "negative"]
    if indicator:
        band = "UNKNOWN"
        risks.append("Indicator rule: it matches only this value and should be reviewed and retired when stale.")
    elif constants or short:
        band = "HIGH_RISK"
    else:
        band = "LOWER_RISK_UNMEASURED"
    return {"band": band, "risks": risks, "benign_examples_tried": len(negatives),
            "benign_examples_matched": sum(1 for t in negatives if t["matched"]), "statement": NOT_EFFECTIVENESS}


def _evidence_ref(o: Any) -> dict[str, Any]:
    """Reference to the preserved record behind a canonical observation or a SIEM/Sysmon event."""
    if hasattr(o, "event_key"):
        return {"evidence_id": str(o.event_key), "evidence_type": o.evidence_type or f"{o.source_type} event {o.source_event_id}",
                "source_system": o.source_type, "raw_sha256": o.raw_sha256}
    return {"evidence_id": str(o.key), "evidence_type": o.evidence_type, "source_system": o.source_system, "raw_sha256": o.raw_sha256}


def detection_candidates(case_id: str, result: Any) -> dict[str, Any]:
    """Candidates and abstentions for every rule-matched finding of a deterministic investigation result."""
    candidates: list[dict[str, Any]] = []
    abstentions: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    seen_abstentions: set[tuple[str, str]] = set()
    for index, analysis in enumerate(result.incidents):
        verdict = analysis.assessment.verdict.value
        reasons = list(analysis.assessment.reason_codes)
        by_key = {o.key: o for o in analysis.observations}
        for mapping in analysis.mitre:
            finding = {"incident": index + 1, "technique_id": mapping.technique_id, "technique_name": mapping.technique_name,
                       "rule_id": mapping.rule_id, "verdict": verdict}
            code = eligibility(verdict, reasons) or _ABSTAIN_BY_RULE.get(mapping.rule_id)
            built = None
            if code is None:
                template = _TEMPLATES.get(mapping.rule_id)
                if template is None:
                    code = "NO_TEMPLATE"
                else:
                    evidence = [by_key[k] for k in mapping.evidence_keys if k in by_key]
                    built, code = template(case_id, mapping, evidence, list(analysis.observations), tuple(analysis.events))
            if built is None:
                if (mapping.rule_id, code) not in seen_abstentions:
                    seen_abstentions.add((mapping.rule_id, code))
                    abstentions.append({**finding, "reason_code": code, "explanation": ABSTAIN_TEXT[code]})
                continue
            rule = built["rule"]
            text = serialize(rule)
            if text in seen_rules:
                continue
            seen_rules.add(text)
            validation = validate_rule(yaml.safe_load(text))
            tests = []
            for t in built["tests"]:
                matched = validation["passed"] and rule_matches(rule, t["event"])
                tests.append({**t, "matched": matched, "passed": matched == (t["kind"] == "positive")})
            fp = _fp_assessment(rule, tests, built["victim_values"], built["indicator"])
            ok = validation["passed"] and all(t["passed"] for t in tests)
            candidates.append({
                **finding,
                "behaviour": built["behaviour"],
                "indicator_rule": built["indicator"],
                "state": "VALIDATED" if ok else "DRAFT",
                "rule": rule,
                "sigma_yaml": text,
                "rule_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "validation": validation,
                "tests": tests,
                "false_positive_assessment": fp,
                "evidence": [_evidence_ref(o) for o in built["evidence"] if o is not None],
                "limitation": mapping.limitation,
            })
    return {"schema": "detection-candidates-v1", "generator": GENERATOR_VERSION, "candidates": candidates,
            "abstentions": abstentions, "statement": NOT_EFFECTIVENESS}
