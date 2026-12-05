"""
ADR-021: the Windows PowerShell event-log adapter (4103, 4104, 800 only) and its acceptance conditions:
script text is bounded and inert, no process or time is invented, and a PowerShell channel shares Sysmon's vantage on the same
host so it cannot add an independent witness by itself.
"""

from __future__ import annotations

import pytest

from app.modules.alerts.adapter_protocol import AlertTimestampError, get_default_registry
from app.modules.alerts.adapters.powershell_adapter import MAX_SCRIPT_CHARS, PowerShellEventLogAdapter
from app.modules.correlation.normalize import normalize_records
from app.modules.correlation.workflow import analyze

OP = "Microsoft-Windows-PowerShell/Operational"


def _ps(event_id: str, text_field: str | None = None, text: str = "Get-Process", **over):
    rec = {"Channel": OP if event_id in ("4103", "4104", "4105") else "Windows PowerShell", "SourceName": "Microsoft-Windows-PowerShell",
           "EventID": event_id, "Hostname": "WS1.lab.local", "host": "collector.example", "@timestamp": "2026-01-02T03:04:05.123Z",
           "EventTime": "2026-01-01 22:04:05", "AccountName": "alice", "Domain": "LAB", "RecordNumber": 77, "ExecutionProcessID": 4242}
    field = text_field or {"4104": "ScriptBlockText", "4103": "Payload", "800": "Message"}.get(event_id)
    if field:
        rec[field] = text
    rec.update(over)
    return rec


def test_only_the_three_pipeline_and_script_events_are_claimed():
    a = PowerShellEventLogAdapter()
    assert all(a.can_adapt(_ps(e)) for e in ("4103", "4104", "800"))
    assert not any(a.can_adapt(_ps(e)) for e in ("4105", "4106", "400", "600", "403"))
    assert not a.can_adapt({"Channel": "Security", "EventID": "4104"})
    assert not a.can_adapt({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "1"})
    assert not a.can_adapt("not json") and not a.can_adapt(["list"])  # type: ignore[arg-type]
    reg = get_default_registry()
    assert reg.find_matching_adapter(_ps("4104")).adapter_name() == "powershell"
    assert reg.find_matching_adapter(_ps("600")) is None  # lifecycle events stay unread


def test_host_and_time_come_from_the_record_never_the_collector_or_local_time():
    alert = PowerShellEventLogAdapter().adapt(_ps("4104"))
    assert alert.host.hostname == "WS1.lab.local"
    assert alert.timestamp.isoformat() == "2026-01-02T03:04:05.123000+00:00"
    assert alert.user.username == "alice" and alert.source_type == "powershell"
    no_zone = _ps("4104")
    del no_zone["@timestamp"]  # only the forwarder's local EventTime remains
    with pytest.raises(AlertTimestampError):
        PowerShellEventLogAdapter().adapt(no_zone)
    unnamed = _ps("4104")
    del unnamed["Hostname"]
    assert PowerShellEventLogAdapter().adapt(unnamed).host is None  # no host invented from the collector field


def test_script_text_with_markup_rules_and_length_is_bounded_and_inert():
    hostile = "<script>alert(1)</script> [x](javascript:alert(1)) title: fake rule\ndetection:\n  condition: selection " + "A" * 5000
    alert = PowerShellEventLogAdapter().adapt(_ps("4104", text=hostile))
    obs = [o for o in alert.observables if o.type == "powershell_script"]
    assert len(obs) == 1 and obs[0].relevance == "context"
    assert len(obs[0].value) < MAX_SCRIPT_CHARS + 100 and obs[0].value.endswith("more characters in the raw record]")
    assert alert.process is None and alert.mitre_attack == []  # never a process, a command line or a technique
    assert alert.custom_fields["original_event"]["ScriptBlockText"] == hostile  # the full text stays in the raw record only

    norm = normalize_records([_ps("4104", text=hostile)])
    assert not norm.rejected
    ev = norm.events[0]
    assert ev.source_type == "powershell" and ev.process_name is None and ev.command_line is None
    fields = dict(ev.source_fields)
    assert "ScriptTextSha256" in fields and len(fields["ScriptTextSha256"]) == 64
    assert all("<script>" not in v and "javascript:" not in v for v in fields.values())


def test_script_text_nested_in_a_top_level_eventdata_is_found_like_normalisation_finds_it():
    rec = _ps("4104", text_field="unused")
    del rec["unused"]
    rec["EventData"] = {"ScriptBlockText": "Get-Service", "ScriptBlockId": "abc"}
    obs = [o for o in PowerShellEventLogAdapter().adapt(rec).observables if o.type == "powershell_script"]
    assert [o.value for o in obs] == ["Get-Service"]
    assert "ScriptTextSha256" in dict(normalize_records([rec]).events[0].source_fields)


def test_two_distinct_scripts_in_one_millisecond_are_two_records_for_the_contradiction_check():
    a, b = normalize_records([_ps("4103", text="Start-Sleep 5"), _ps("4103", text="Get-ChildItem C:\\")]).events
    assert a.timestamp == b.timestamp and dict(a.source_fields) != dict(b.source_fields)


def test_powershell_shares_sysmon_vantage_on_the_same_host_and_adds_no_witness():
    sysmon = {"SourceName": "Microsoft-Windows-Sysmon", "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "WS1.lab.local",
              "EventID": "1", "UtcTime": "2026-01-02 03:04:05.000", "ProcessGuid": "{00000000-0000-0000-0000-000000000001}",
              "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "CommandLine": "powershell.exe -nop",
              "ParentImage": "C:\\Windows\\explorer.exe", "User": "LAB\\alice"}
    result = analyze([sysmon, _ps("4104")])
    items = [e for inc in result.incidents for e in inc.context.events]
    ps = [e for e in items if e.attributes.get("source_type") == "powershell"]
    sy = [e for e in items if e.attributes.get("source_type") == "sysmon"]
    assert ps and sy
    # The gate derives the vantage as source_type@source_identifier, with powershell read as sysmon (ADR-021 option A); the
    # end-to-end verdict effect is tested in test_vantage_independence.py. Here: both sit at the same source identifier.
    assert {e.source_identifier.lower() for e in ps} == {sy[0].source_identifier.lower()}
    assert all("vantage" not in e.attributes for e in ps + sy)
