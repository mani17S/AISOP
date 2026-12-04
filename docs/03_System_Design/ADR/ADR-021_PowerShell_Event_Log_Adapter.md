# ADR-021: A reader for the Windows PowerShell event-log channels

| Field | Value |
|---|---|
| **ID** | ADR-021 |
| **Status** | **PROPOSED 2026-12-04.** Not implemented. |
| **Date** | 2026-12-04 |
| **Relates to** | ADR-007 (vendor-neutral ingestion), ADR-011 (evidence domains), ADR-017 (vantage independence), `docs/10_Research/Real_Format_Ingestion_Result.md` |
| **Would change** | A new adapter, one new source type, and (unless handled, see below) how many vantage points a host appears to have. |

## Context
Ingesting 80 third-party attack captures accepted 495,763 of 538,326 records (92.1%). The rejected 42,561 records with no adapter are almost all PowerShell event-log channels: "Windows PowerShell" events 800 (pipeline execution details), 600 and 400 and 403 (lifecycle), and "Microsoft-Windows-PowerShell/Operational" events 4103 (pipeline execution, with the command and its parameter bindings), 4104 (script block text), 4105 and 4106. Event 4103 and 800 and 4104 are 38,776 of the 41,000 PowerShell records. Counting them, the accepted share would be about 99.7%.

## The risks, stated before any code
1. **Attacker-controlled text.** A script block record carries whatever script ran. It must be treated like every other untrusted field: bounded, never executed, never rendered as markup, never copied into a rule.
2. **Vantage inflation.** ADR-017 counts a source type at a host as one vantage. A PowerShell channel from the same forwarder as Sysmon would add a second vantage on one machine, which could let the gate call an incident "corroborated by two sources" when both came through one host's event log. Sysmon and Windows Security already behave this way, and the ADR discloses that vantage is coarse; a third one makes the effect larger.
3. **Volume.** 17,000 or more 4103 events per capture would become evidence units. Correlation handled 30,000 Sysmon records per capture in the earlier runs, but this has not been measured with PowerShell channels, and the near-duplicate rule may merge many of them.
4. **No process identity.** These records do not name the process image. The adapter must not invent one; the existing ATT&CK rules that need a PowerShell process name would not fire on them, and rules that match any command line (such as `sekurlsa::`) would only fire if the script text were placed in the command-line field, which it should not be.

## Options
1. **Do nothing and disclose** the 7.9% (already done in `Real_Format_Ingestion_Result.md`).
2. **Add a narrow adapter** for 4103, 4104 and 800 only, with a new source type, the script text held as a bounded observable and not as a command line, and a rule that records from the same host and the same event-log forwarder share one vantage with Sysmon (so they cannot add corroboration by themselves).
3. **Add the full set**, including lifecycle events. Larger, little evidential value, more noise.

Recommended: option 2, after the owner decides the vantage rule.

## Acceptance conditions
No change to the locked development cases; a test that a script block containing markup, long text or an embedded rule-like string is bounded and inert; a test that PowerShell and Sysmon records from one host do not by themselves lift a verdict; the before and after accepted share and timing on the 80 captures; a fresh Opus review.

## Decision
Pending the owner.
