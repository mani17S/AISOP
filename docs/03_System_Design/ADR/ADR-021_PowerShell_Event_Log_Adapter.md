# ADR-021: A reader for the Windows PowerShell event-log channels

| Field | Value |
|---|---|
| **ID** | ADR-021 |
| **Status** | **APPROVED 2026-12-05 (owner: "do one after the other and go ahead", after option A of the vantage rule was recommended); implemented as option 2 with vantage option A.** See Implementation. |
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
Option 2 (a narrow adapter for 4103, 4104 and 800), with vantage option A: a PowerShell channel shares Sysmon's vantage on the same host. Approved by the owner on 2026-12-05.

## Implementation and measurement (2026-12-05)
- **Adapter:** `backend/app/modules/alerts/adapters/powershell_adapter.py`, source type `powershell`, registered after Windows Security. It claims only Operational 4103 and 4104 and Windows PowerShell 800; lifecycle and other PowerShell events stay rejected as `NO_ADAPTER`.
- **Untrusted text (risk 1):** the script or pipeline text is kept only as a bounded observable (`powershell_script`, 2,000 characters, relevance "context"). It is never a command line, a process or a technique. The full text stays in the raw record with its SHA-256.
- **No invented process or time (risk 4):** no process is created, so process-based ATT&CK rules do not fire. Time comes from `System/TimeCreated/@SystemTime`, `@timestamp` or `timestamp`, never from the forwarder's local `EventTime`; a record with only `EventTime` is rejected. A value without a zone is accepted and flagged `time_assumed_utc` (PowerShell is not a documented-UTC source), so the assumption is disclosed, not hidden. The host is `Hostname` or `System/Computer`, never the collector's `host` field.
- **Vantage (risk 2):** the gate's vantage derivation (ADR-017, `sufficiency_gate.py`) reads source type `powershell` as `sysmon`, so a PowerShell record and a Sysmon record at the same source are one witness on both the incident and the case path. This can only merge vantages, so it can only lower a verdict. Tested end to end on the 11 locked SUFFICIENT development cases: with the corroborating records labelled PowerShell they fall to LIMITED with `SAME_VANTAGE_ONLY`; labelled Windows Security they stay SUFFICIENT (`test_vantage_independence.py`).
  *Correction after review (2026-12-05):* the first implementation set an explicit vantage only on the incident path and this ADR claimed the case path did not need one. An independent review showed the case path derives `powershell@<source>` from the stored payload, which would have counted as a second vantage. The rule was moved into the gate and the incident-path attribute removed.
- **Contradiction check (ADR-020):** the typed fields of a PowerShell record are its identifiers plus a SHA-256 of the script text. Two distinct scripts in one millisecond are two records, and the attacker-controlled text never enters these fields.
- **Tests:** `backend/tests/unit/test_powershell_adapter.py` (claims, host and time, bounded inert hostile text, distinct scripts, shared vantage). PowerShell was added to the adapter fixture set that every adapter must pass (own adapter, raw digest kept, missing time rejected, no global identity invented). The 10 pinned analysis outputs are unchanged.

**80 public captures, before and after**

| | Before (HEAD with ADR-020) | After |
|---|---|---|
| Records accepted | 495,763 of 538,326 (92.1%) | 534,539 (99.3%) |
| Records rejected | 42,563 | 3,787 (3,785 no adapter, 2 missing timestamp) |
| Remaining PowerShell rejections | 41,000 or more | 2,209 (event IDs deliberately not read) |
| Contradiction findings | 748 | 756 |
| Captures with a contradiction finding | 80 of 80 | 80 of 80 |
| Full analysis time for all 80 captures | 380 s (the pre-ADR-020 tree, run at the same time) | 387 s |

The proposal estimated about 99.7%; it counted all PowerShell events, while option 2 reads three. The rise in contradiction findings is small (8) because distinct scripts have distinct identities. The two timing runs ran concurrently on one CPU, so they compare with each other but are not absolute figures.

**Independent review (2026-12-05, read-only agent):** the case-path vantage defect above (fixed). Confirmed clean: script text never reaches process, command line, entities, ATT&CK rules or the rule generator, is bounded in the observable, and the frontend renders it as text. Minor items, not changed:
- vantage is coarse: a Sysmon record that falls back to the collector name, or a short versus fully qualified host name, gives two vantages for one machine; two hosts that both lack a name share one (this direction only lowers verdicts);
- (fixed 2026-12-05) for a flat record that nests its fields in `EventData`, the adapter found no script text while normalisation hashed it; the adapter now reads `EventData` in the same order as normalisation;
- a record whose `EventData` contains `ProcessGuid` or `UtcTime` is claimed by the Sysmon adapter first (contrived);
- host names are not length-bounded in the description (same as other adapters).

No ATT&CK rule reads script text yet; that would be a separate decision, because the text is attacker-controlled.
