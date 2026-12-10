# SIEM Integration Guide

How a SOC connects the tools it already runs (Splunk, Microsoft Sentinel, Wazuh, Suricata, syslog) to AISOP on an internal server.

**Verification status, stated once and meant everywhere below.** The connectors in this guide are configuration examples. Each example request body was checked against AISOP's own adapters: it is stored as a JSON fixture under `backend/tests/fixtures/siem_examples/`, and `backend/tests/unit/test_siem_integration_examples.py` posts it through the real FastAPI application with an `ingest`-role key and checks which adapter parsed it. The Wazuh forwarder's mapping is unit-tested the same way. **None of this was tested against a live Splunk, Sentinel, Wazuh, Suricata or rsyslog instance.** The vendor-side settings (SPL, Logic App fields, `ossec.conf`, rsyslog parameters) follow each vendor's documented conventions as we understand them; confirm them against your product version before relying on them.

## 1. Model: push only, read-only towards the SIEM

AISOP receives alerts. It does not log in to your SIEM, query it, change its rules, close its incidents or call any of its APIs. Your tools push alerts to one endpoint, `POST /api/v1/alerts/ingest`, over HTTPS to the AISOP server's internal hostname, behind the reverse proxy described in [TLS_Reverse_Proxy_Guide.md](TLS_Reverse_Proxy_Guide.md) (`deploy/nginx/nginx.conf`).

```mermaid
flowchart LR
    subgraph SOC["Existing SOC tooling (unchanged)"]
        SPL["Splunk ES<br/>custom alert action"]
        SEN["Microsoft Sentinel<br/>Logic App HTTP action"]
        WAZ["Wazuh manager<br/>custom integration +<br/>wazuh_aisop_forwarder.py"]
        SUR["Suricata EVE<br/>(alert records)"]
        SYS["rsyslog relay<br/>omhttp, JSON template"]
    end

    subgraph AISOP_HOST["AISOP server (internal network)"]
        NGX["nginx reverse proxy<br/>TLS, internal CA cert<br/>aisop.secops.internal:443"]
        API["AISOP API<br/>POST /api/v1/alerts/ingest<br/>ingest-role key per sensor"]
        DB[("PostgreSQL<br/>raw payload + SHA-256<br/>+ submitter")]
    end

    SPL -- "HTTPS push" --> NGX
    SEN -- "HTTPS push (private connectivity)" --> NGX
    WAZ -- "HTTPS push" --> NGX
    SUR -- "HTTPS push via shipper" --> NGX
    SYS -- "HTTPS push" --> NGX
    NGX --> API --> DB
    API -. "no connection back to any SIEM" .-x SOC
```

Microsoft Sentinel runs in Azure. A Logic App can reach an internal-only hostname only through private connectivity you already operate (for example VNet integration with a VPN or ExpressRoute path, or an internal relay). AISOP does not provide that path and does not poll Sentinel.

## 2. One `ingest`-role key per sensor

Every sender gets its own database-backed key whose analyst account has the global role `ingest`. An `ingest` key can call the ingest endpoint and nothing analyst-facing: it cannot list alerts, open cases or read evidence (`can_ingest_telemetry` in `backend/app/core/rbac.py`; the alert triage endpoints refuse machine and ingest credentials with 403). An analyst key (`analyst_tier_1`, `analyst_tier_2`, `security_admin`) is refused on the ingest endpoint with 403.

Why one key per sensor, not one shared key:

- **Submitter provenance (ADR-028).** AISOP stores, with every raw record, the key that submitted it (`submitted_by_client_id`, `submitted_by_label`, `submission_path = alert_ingest`). This comes from the authenticated key, never from the payload, so a sender cannot claim to be another sender.
- **Independence.** When AISOP decides whether two pieces of evidence corroborate each other, it counts distinct (submitter, source) pairs. Two sources sent through one shared key count as **one** submitter, and the sufficiency gate caps such evidence (reason code `SAME_SUBMITTER_ONLY`). Separate keys let genuinely separate sensors count as separate; a shared key quietly weakens every verdict.
- **Containment.** A leaked key can be revoked for one sensor without stopping the others, and the Security page shows which key was used from where.

A key is an `analysts` row with `global_role = ingest` plus an `analyst_api_clients` row holding the token prefix and the SHA-256 of the token (the plaintext is shown once and never stored). Create one per integration with the command below; the demo scripts (`backend/scripts/provision_demo_identities.py`, `provision_role_demo_keys.py`) create fixed demo identities only.

### One key per integration

`backend/scripts/provision_ingest_key.py` creates, rotates or revokes ONE `ingest` identity for a named integration. Run it from the repository root against the deployment's own database (it uses the backend's normal `DATABASE_URL`):

```powershell
# Check first: read-only, writes nothing and generates no key
.venv\Scripts\python.exe backend\scripts\provision_ingest_key.py --name splunk-prod --dry-run
# Create (asks for "yes"; key valid 90 days by default, --expires-in-days 0 = never)
.venv\Scripts\python.exe backend\scripts\provision_ingest_key.py --name splunk-prod --expires-in-days 90
# New key for the same integration; the old key stops working at once, IDs and history are kept
.venv\Scripts\python.exe backend\scripts\provision_ingest_key.py --name splunk-prod --rotate
# Disable the integration's key (no record is deleted)
.venv\Scripts\python.exe backend\scripts\provision_ingest_key.py --name splunk-prod --revoke
```

- The name is 2 to 48 characters: lower-case letters, digits and inner hyphens. It becomes the client name (`splunk-prod`, shown as the submitter) and the account `ingest-splunk-prod`.
- The key is generated with Python's `secrets` module in the canonical format `aisop_live_<16 hex>_<64 hex>` and printed **exactly once**. Only its prefix and SHA-256 are stored; it cannot be recovered later. Copy it straight into the integration's secret store.
- An existing name is refused, also after revocation: rotate it, or pick a new name. `--rotate` and `--revoke` change only an identity with the `ingest` role whose key belongs to it; they never touch an analyst account.
- Every write needs an interactive `yes` unless `--yes` is given; each operation is one transaction.

Configured static keys (`API_AUTH_KEYS` with `API_AUTH_ALLOW_LEGACY_KEYS=true`) also work and are recorded as `config:<name>`, but they have no role, no expiry and no revocation without a restart; use them only if you cannot create database keys.

Keep each key in the sender's own secret store (Splunk storage/passwords, Azure Key Vault, a root-owned file on the Wazuh manager). Every example below reads the key from an environment variable or a file. **Never paste a key into a configuration file that is checked in, shared or printed.**

## 3. Request format

```
POST https://aisop.secops.internal/api/v1/alerts/ingest
Authorization: Bearer <ingest key>          (or X-API-Key: <ingest key>)
Content-Type: application/json
```

Body (`AlertIngestRequest`, `backend/app/schemas/alert_ingest.py`):

| Field | Type | Rule |
|---|---|---|
| `source_type` | string | Adapter to try first: `generic_siem`, `firewall_ids`, `linux_auth`, `sysmon`, `windows_security`, `edr_malware`, `cloud_audit`, `email_phishing`, `powershell`. 1-50 chars, `[a-zA-Z0-9_.-]`. Default `generic_siem`. If the named adapter cannot parse a record, AISOP detects one; if none fits, the record is rejected (there is no silent fallback). |
| `source_identifier` | string | The sender, for example `splunk-es-prod`. 1-255 chars. Stored with every record. |
| `alerts` | array of objects | 0 to 1000 alert records, each at most 128 KiB as JSON. |

**Every alert must carry its own event time.** AISOP never substitutes the time it received the alert (`require_event_time`, `backend/app/modules/alerts/adapter_protocol.py`). An alert without a parseable ISO 8601 time is rejected with `ALERT_TIMESTAMP_MISSING_OR_INVALID` and nothing is stored. Include a zone (`Z`, `+00:00` or `+0000`); a zone-less time is stored as given and flagged later as assumed. Which field holds the time depends on the adapter: `generic_siem` reads `timestamp`, `@timestamp`, `created_at` or `time`; `firewall_ids` and `linux_auth` read `timestamp` or `@timestamp`.

The `generic_siem` adapter also reads (all optional): `rule_id` / `alert_id` / `incident_id` / `id`; `rule_name` / `alert_name` / `title` / `name`; `description` / `summary`; `provider` / `siem` / `source`; `severity` / `urgency` / `priority`; `category` / `tactic`; `mitre_techniques`, `mitre_tactics` (or `techniques`, `tactics`); `host` / `hostname` / `dest_host`; `user` / `username` / `src_user`; `src_ip` / `source_ip`; `dest_ip` / `destination_ip`; `sha256` / `file_hash`; `entities`. A record is recognised as `generic_siem` when it has `rule_name`, `rule_id`, `incident_id`, `search_name` or `notable`. A missing or unrecognised severity is stored as `unknown`, never defaulted.

## 4. Examples by source family

Each JSON block below is the exact content of the named fixture; a test fails if the two differ.

### 4.1 Splunk (custom alert action)

Splunk's built-in **Webhook** alert action cannot be used as is: it cannot add an `Authorization` header, and its fixed body has no top-level event time (the time is `result._time`, epoch seconds). Section 4.6 shows that AISOP rejects that body. Use a custom alert action (`alert_actions.conf`, `payload_format = json`) whose script reads the key from Splunk's credential store and posts each result row as one alert. AISOP does not ship that script; the Wazuh forwarder in 4.3 shows the pattern (bounded input, key from a secret, HTTPS only, no shell).

Make the search produce the fields AISOP reads, including an ISO 8601 time:

```
... your correlation search ...
| eval timestamp=strftime(_time, "%Y-%m-%dT%H:%M:%S%:z"), rule_name="Excessive Failed Logins",
       rule_id="splunk-es-access-0042", provider="Splunk Enterprise Security"
| rename src AS src_ip, dest AS dest_ip
| table timestamp search_name rule_name rule_id provider urgency host user src_ip dest_ip description
```

Resulting request (parsed by `generic_siem`):

<!-- fixture: splunk_custom_alert_action.json -->
```json
{
  "source_type": "generic_siem",
  "source_identifier": "splunk-es-prod",
  "alerts": [
    {
      "search_name": "Access - Excessive Failed Logins - Rule",
      "rule_name": "Excessive Failed Logins",
      "rule_id": "splunk-es-access-0042",
      "provider": "Splunk Enterprise Security",
      "urgency": "high",
      "timestamp": "2026-12-08T09:14:22+00:00",
      "host": "fin-ws-017",
      "user": "j.doe",
      "src_ip": "203.0.113.45",
      "dest_ip": "10.20.4.17",
      "description": "57 failed logons for j.doe from 203.0.113.45 within 10 minutes"
    }
  ]
}
```

### 4.2 Microsoft Sentinel (automation rule -> Logic App -> HTTP action)

Automation rule "When incident is created" runs a Logic App. The Logic App gets the key from Azure Key Vault ("Get secret", secure outputs on) and posts with an HTTP action. Field paths below follow the Sentinel incident trigger; check them in your Logic App designer.

```json
{
  "type": "Http",
  "inputs": {
    "method": "POST",
    "uri": "https://aisop.secops.internal/api/v1/alerts/ingest",
    "headers": {
      "Content-Type": "application/json",
      "Authorization": "Bearer @{body('Get_secret')?['value']}"
    },
    "body": {
      "source_type": "generic_siem",
      "source_identifier": "sentinel-logicapp-prod",
      "alerts": [{
        "incident_id": "@{triggerBody()?['object']?['name']}",
        "title": "@{triggerBody()?['object']?['properties']?['title']}",
        "provider": "Microsoft Sentinel",
        "severity": "@{triggerBody()?['object']?['properties']?['severity']}",
        "created_at": "@{triggerBody()?['object']?['properties']?['createdTimeUtc']}",
        "description": "@{triggerBody()?['object']?['properties']?['description']}"
      }]
    }
  },
  "runtimeConfiguration": { "secureData": { "properties": ["inputs"] } }
}
```

Add `user`, `src_ip`, `host` and `tactics` from the incident's entities and tactics if you need them. Resulting request (parsed by `generic_siem`):

<!-- fixture: sentinel_logic_app.json -->
```json
{
  "source_type": "generic_siem",
  "source_identifier": "sentinel-logicapp-prod",
  "alerts": [
    {
      "incident_id": "4f6b2c1e-8d3a-4b7e-9c21-5a0d7e3f9b42",
      "title": "Suspicious sign-in followed by mailbox rule creation",
      "provider": "Microsoft Sentinel",
      "severity": "High",
      "created_at": "2026-12-08T10:02:41.517Z",
      "tactics": ["InitialAccess", "Persistence"],
      "user": "a.kumar@corp.example",
      "src_ip": "198.51.100.23",
      "description": "Sentinel incident 1187: sign-in from an unfamiliar location, then an inbox forwarding rule was created."
    }
  ]
}
```

### 4.3 Wazuh (custom integration + forwarder script)

`deploy/integrations/wazuh_aisop_forwarder.py` (standard library only) reads the alert file Wazuh passes as the first argument, maps it to a `generic_siem` record, and posts it. The original Wazuh alert is kept unchanged inside the record (`wazuh_alert`); a missing timestamp is not filled in (AISOP then rejects the alert); the input is capped at 64 KiB and refused, not truncated, if larger; the timeout is 10 s; only `https://` URLs are accepted; the key is never printed.

Mapping: `rule.id` -> `rule_id`, `rule.description` -> `rule_name`, `timestamp` unchanged, `agent.name` -> `host`, `data.dstuser` or `data.srcuser` -> `user`, `data.srcip` -> `src_ip`, `data.dstip` -> `dest_ip`, `rule.mitre.id` -> `mitre_techniques`. Tactics are not forwarded as fields because Wazuh's tactic list is not index-aligned with its technique list; they stay in `wazuh_alert`. `rule.level` becomes `severity` with this example's bands (0-6 low, 7-11 medium, 12-14 high, 15 critical; edit `SEVERITY_BANDS`); the original level stays in `wazuh_alert.rule.level`.

On the Wazuh manager:

```xml
<!-- /var/ossec/etc/ossec.conf: no <api_key> element; the key is read from a file instead -->
<integration>
  <name>custom-aisop</name>
  <hook_url>https://aisop.secops.internal/api/v1/alerts/ingest</hook_url>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```

1. Install the script under `/var/ossec/integrations/` using your Wazuh version's convention for custom integrations named `custom-*` (the bundled integrations use a small launcher that runs the `.py` file with Wazuh's embedded Python). Owner `root:wazuh`, mode `0750`. The launcher convention differs between Wazuh versions and was not verified here.
2. Put the key in `/var/ossec/etc/aisop_ingest.key` (owner `root:wazuh`, mode `0640`), or point `AISOP_INGEST_KEY_FILE` at another file. `AISOP_SOURCE_IDENTIFIER` (default `wazuh-manager`) names the sender.
3. Make sure the manager trusts your internal CA (system CA store), then restart the manager. Failures are written to stderr, which Wazuh records in `integrations.log`.

Wazuh input used in the tests (`wazuh_alert_sample.json`, a sample alert, not a request body):

<!-- fixture: wazuh_alert_sample.json -->
```json
{
  "timestamp": "2026-12-08T13:21:09.442+0000",
  "rule": {
    "level": 10,
    "description": "sshd: brute force trying to get access to the system. Non existent user.",
    "id": "5712",
    "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
    "frequency": 8,
    "firedtimes": 1,
    "groups": ["syslog", "sshd", "authentication_failures"]
  },
  "agent": {"id": "003", "name": "web-02", "ip": "10.20.8.12"},
  "manager": {"name": "wazuh-manager-01"},
  "id": "1765200069.1184533",
  "full_log": "Dec  8 13:21:09 web-02 sshd[20431]: Invalid user oracle from 203.0.113.91 port 40112",
  "decoder": {"parent": "sshd", "name": "sshd"},
  "data": {"srcip": "203.0.113.91", "srcport": "40112", "srcuser": "oracle"},
  "location": "/var/log/auth.log"
}
```

The forwarder turns it into a `generic_siem` record with `severity: medium`, `host: web-02`, `user: oracle`, `src_ip: 203.0.113.91`; the test posts that body and checks it is stored with provider `Wazuh`.

### 4.4 Suricata EVE

**Live push.** Suricata EVE `alert` records are accepted unchanged by the `firewall_ids` adapter. Ship `eve.json` lines with `event_type: alert` using a log shipper you already run, batched into the envelope below. The provider is taken from the record (`provider`, `vendor`, `product` or `sensor`) and is otherwise the neutral label `firewall_ids`; add `"sensor": "suricata-dmz-01"` to each record if you want it named. Severity: Suricata 1 -> critical, 2 -> high, 3 -> medium.

<!-- fixture: suricata_eve_alert.json -->
```json
{
  "source_type": "firewall_ids",
  "source_identifier": "suricata-dmz-01",
  "alerts": [
    {
      "timestamp": "2026-12-08T11:47:03.214512+0000",
      "flow_id": 1290387461523311,
      "in_iface": "eth1",
      "event_type": "alert",
      "src_ip": "10.20.4.17",
      "src_port": 49822,
      "dest_ip": "198.51.100.77",
      "dest_port": 443,
      "proto": "TCP",
      "app_proto": "tls",
      "alert": {
        "action": "allowed",
        "gid": 1,
        "signature_id": 2027757,
        "rev": 3,
        "signature": "ET MALWARE Observed Cobalt Strike Beacon TLS Certificate",
        "category": "A Network Trojan was detected",
        "severity": 1,
        "metadata": {"mitre_technique_id": ["T1071"]}
      }
    }
  ]
}
```

**Offline file path (case evidence, not the alert queue).** For an EVE file collected during an investigation (alerts and other event types), convert it locally and import it into a case:

```powershell
.venv\Scripts\python.exe backend\scripts\eve_to_envelopes.py --eve D:\evidence\eve.json --sensor suricata-dmz-01 --out D:\evidence\envelopes.json
```

The script reads the file only, makes no network call and prints counts (read, converted, skipped, rejected). The output is posted by an investigator or lead to `POST /api/v1/cases/{case_id}/evidence/domain` (8 MiB cap). That route takes an analyst key with case access, not an `ingest` key.

### 4.5 Generic syslog to JSON (rsyslog `omhttp`)

For Linux authentication logs, an rsyslog relay can post each message as one `linux_auth` record. Sketch (rsyslog 8 with the `omhttp` module; check parameter names against your rsyslog version):

```
module(load="omhttp")
template(name="aisop_linux_auth" type="string"
  string="{\"source_type\":\"linux_auth\",\"source_identifier\":\"rsyslog-relay-01\",\"alerts\":[{\"timestamp\":\"%timereported:::date-rfc3339%\",\"host\":\"%hostname:::json%\",\"program\":\"%programname:::json%\",\"message\":\"%msg:2:$:json%\"}]}")

if $programname == 'sshd' or $programname == 'sudo' then {
  action(type="omhttp" server="aisop.secops.internal" serverport="443" usehttps="on"
         restpath="api/v1/alerts/ingest" template="aisop_linux_auth" batch="off"
         httpheaderkey="Authorization" httpheadervalue=`cat /etc/rsyslog.d/aisop_ingest_header`
         queue.type="LinkedList" queue.filename="aisop_fwd" queue.saveonshutdown="on"
         action.resumeRetryCount="-1")
}
```

`/etc/rsyslog.d/aisop_ingest_header` holds the single line `Bearer <ingest key>` (root-only, mode `0600`). `timereported` is the time in the syslog message; classic RFC 3164 messages carry no year or zone and rsyslog fills them in from the relay's clock, so prefer RFC 5424 senders. Resulting request (parsed by `linux_auth`):

<!-- fixture: syslog_linux_auth.json -->
```json
{
  "source_type": "linux_auth",
  "source_identifier": "rsyslog-relay-01",
  "alerts": [
    {
      "timestamp": "2026-12-08T12:05:51+05:30",
      "host": "bastion-01",
      "program": "sshd",
      "message": "Failed password for invalid user admin from 203.0.113.77 port 52144 ssh2"
    }
  ]
}
```

### 4.6 What a rejected alert looks like (no event time)

Splunk's built-in webhook body, sent unchanged. `generic_siem` recognises it (`search_name`) but finds no top-level event time, so it is rejected and nothing is stored:

<!-- fixture: splunk_webhook_without_timestamp.json -->
```json
{
  "source_type": "generic_siem",
  "source_identifier": "splunk-es-prod",
  "alerts": [
    {
      "sid": "scheduler__admin__search__RMD5a1b2c3d4_at_1765185262_1234",
      "search_name": "Access - Excessive Failed Logins - Rule",
      "app": "SplunkEnterpriseSecuritySuite",
      "owner": "admin",
      "results_link": "https://splunk.corp.example/app/search/search?q=%7Cloadjob%20scheduler__admin",
      "result": {
        "_time": "1765185262",
        "src": "203.0.113.45",
        "user": "j.doe",
        "count": "57"
      }
    }
  ]
}
```

## 5. Sending a test alert by hand

The key is read from an environment variable set in the current shell only; it is never written on the command line.

Bash / curl:

```bash
read -rs AISOP_INGEST_KEY && export AISOP_INGEST_KEY     # paste the key; not echoed, not in shell history
curl --fail-with-body --cacert /etc/pki/corp-internal-ca.pem \
  -H "Authorization: Bearer ${AISOP_INGEST_KEY}" -H "Content-Type: application/json" \
  --data-binary @backend/tests/fixtures/siem_examples/splunk_custom_alert_action.json \
  https://aisop.secops.internal/api/v1/alerts/ingest
```

PowerShell 7:

```powershell
$env:AISOP_INGEST_KEY = Read-Host -MaskInput "AISOP ingest key"
$body = Get-Content -Raw backend\tests\fixtures\siem_examples\splunk_custom_alert_action.json
Invoke-RestMethod -Method Post -Uri "https://aisop.secops.internal/api/v1/alerts/ingest" `
  -Headers @{ Authorization = "Bearer $env:AISOP_INGEST_KEY" } -ContentType "application/json" -Body $body
Remove-Item Env:AISOP_INGEST_KEY
```

On Windows the internal CA must be in the machine's trusted root store; with curl, `--cacert` names it.

## 6. Responses

A valid request answers **HTTP 200** even when some records are rejected; look at the counters.

```json
{
  "batch_id": "6f1c...",
  "source_type": "generic_siem",
  "total_received": 1,
  "total_normalized": 1,
  "total_entities_extracted": 5,
  "total_skipped_duplicates": 0,
  "existing_evidence_ids": [],
  "alert_ids": ["3b9e..."],
  "errors": []
}
```

| Outcome | How it shows |
|---|---|
| Accepted | Counted in `total_normalized`; its id is in `alert_ids`. |
| Duplicate | Counted in `total_skipped_duplicates`; the id of the evidence already stored is in `existing_evidence_ids`. Not stored again. |
| Rejected record | An entry in `errors` with `alert_index` and `error`. Nothing stored for that record; the rest of the batch is processed. |

Per-record rejection reasons (`errors[].error`):

| Text contains | Meaning | Fix |
|---|---|---|
| `ALERT_TIMESTAMP_MISSING_OR_INVALID` | No parseable event time in the field the adapter reads. | Send an ISO 8601 time with a zone (section 3). |
| `No suitable alert adapter found for source_type=...` | No adapter recognises the record. | Match one of the shapes in section 4. |
| `The alert has an unexpected structure...` | A field had a type an adapter could not inspect. | Send JSON objects/strings as in the examples. |
| `DOMAIN_ENVELOPE_NOT_ACCEPTED_ON_THIS_ROUTE` | An `aisop.evidence/` envelope was sent to the alert route. | Use the case evidence import (4.4). |

Request-level refusals use the stable envelope `{"detail": ..., "error": {"code": ..., "message": ...}}`:

| HTTP | `error.code` | Cause |
|---|---|---|
| 401 | `AUTHENTICATION_REQUIRED` | Missing, malformed, unknown, expired or revoked key. |
| 403 | `PERMISSION_DENIED` | The key is valid but its role is not `ingest`. |
| 413 | `PAYLOAD_TOO_LARGE` | Body over 16 MiB (refused before authentication). |
| 422 | `VALIDATION_FAILED` | Over 1000 alerts, an alert over 128 KiB, an invalid `source_type`, or a body that is not the envelope. |
| 429 | `RATE_LIMITED` | Rate limit exceeded, or the address is locked out after repeated bad keys. Honour `Retry-After`. |

**Duplicates.** Each alert record is hashed (SHA-256 over its JSON with keys sorted, `backend/app/modules/evidence/hasher.py`). The same record sent again, by the same or by another sender, is recognised and the existing evidence is reused: a duplicate is one piece of evidence, never independent corroboration. Key order and whitespace do not matter; any changed value does. So a forwarder must not add per-send fields (send time, retry counter, random id) to the record, or every retry becomes a "new" alert. Retries of an unchanged record are safe.

## 7. Limits

| Limit | Value | Where |
|---|---|---|
| Request body | 16 MiB (nginx template allows 50 MiB, so AISOP's cap applies) | `backend/app/middleware/body_limit.py`, `deploy/nginx/nginx.conf` |
| Alerts per request | 1000 | `MAX_ALERT_BATCH_SIZE` |
| Size of one alert | 128 KiB as JSON | `MAX_ALERT_PAYLOAD_BYTES` |
| Requests per key | 120 per minute, burst 60 (defaults) | `RATE_LIMIT_REQUESTS_PER_MINUTE`, `RATE_LIMIT_BURST_CAPACITY` |
| Requests per source address (all keys) | 4x the per-key allowance | `IP_AGGREGATE_MULTIPLIER` in `backend/app/middleware/rate_limit.py` |
| nginx per address | 30 requests/s, burst 60 | `limit_req_zone` in `deploy/nginx/nginx.conf` |
| Bad-key lockout | 20 rejected keys per address in 5 minutes, then 429 for 60 s, doubling up to 15 min | `AUTH_FAILURE_MAX_PER_IP`, `AUTH_LOCKOUT_SECONDS` |

Batch alerts rather than sending one request per alert when volume is high. With nginx in front, AISOP must list the proxy address in `RATE_LIMIT_TRUSTED_PROXIES` so limits apply per real sender (TLS guide, section 5).

## 8. What AISOP stores

For each accepted record: the raw alert exactly as received (`raw_evidence.raw_payload`), its SHA-256, `source_type` and `source_identifier` from the request, the submitting key (`submitted_by_client_id`, `submitted_by_label`) and `submission_path = alert_ingest` (ADR-028), plus the normalised alert and the entities extracted from it. The submitter is metadata outside the hash, so it does not change duplicate detection. Raw evidence and normalised events are append-only for the application database role (ADR-025 step 1).

Retention: AISOP has **no** retention period or automatic deletion for raw evidence, normalised events, cases or reports. The operator's retention statement and the manual procedure for deletion requests are in `docs/07_Security/Data_Privacy.md` section 5 (ADR-023, Option A). Forward only the alerts you are prepared to keep under that statement; filter at the source (Wazuh `<level>`, the Splunk search, the rsyslog condition).

## 9. TLS with your internal CA

Expose AISOP only through the nginx template, with a server certificate issued by your company's internal CA for the internal hostname (for example `aisop.secops.internal`). Certificate requirements, placeholders and activation steps: [TLS_Reverse_Proxy_Guide.md](TLS_Reverse_Proxy_Guide.md) sections 6 and 7. Every sender must trust that CA (system store, `--cacert`, or the Logic App's trust configuration) and must verify the certificate; never disable verification to "make it work". Plain HTTP is not supported for ingestion; the Wazuh forwarder refuses non-`https://` URLs.

## 10. Failure isolation

AISOP sits beside the SIEM, not in its path. If AISOP is down, slow or refusing requests, your SIEM keeps collecting, detecting and alerting exactly as before; only the copy to AISOP is delayed or lost.

- Use the sender's own retry and queue: Splunk alert action retry, Logic App retry policy (exponential), an rsyslog disk-assisted action queue (as in 4.5), or a shipper's persistent queue. Retry on connection errors, 429 (after `Retry-After`) and 5xx; do not retry 401, 403, 413 or 422 unchanged.
- The Wazuh forwarder does not retry; Wazuh keeps the alert in its own `alerts.json`, from which it can be re-sent. Re-sending an unchanged alert is reported as a duplicate, so replay is safe.
- Keep timeouts short (the forwarder uses 10 s) so a stalled AISOP never blocks the sender.

## 11. What AISOP will never do

> **AISOP will never:**
> - connect to, query, log in to or write to your SIEM, EDR, firewall or mail gateway;
> - close, update or comment on incidents in the source system, or change its rules;
> - block, isolate, quarantine or otherwise act on hosts, users or network traffic;
> - deploy a detection rule anywhere (rule candidates need human approval and are never auto-deployed);
> - invent a missing timestamp, source, relationship or confidence, or count a duplicate as corroboration;
> - send your alerts outside the server in the default configuration (no external AI or API call unless the operator explicitly enables one; `docs/07_Security/Data_Privacy.md`).

## 12. Verification record

| Item | Status |
|---|---|
| Each example body accepted and parsed by the stated adapter through the real API with an `ingest` key | TESTED (`test_siem_integration_examples.py`, in-process app, SQLite) |
| Timestamp-less example rejected with `ALERT_TIMESTAMP_MISSING_OR_INVALID`, nothing stored | TESTED |
| Re-posting reported as duplicate, existing evidence id returned | TESTED |
| 401, 403, 413, 422 responses | TESTED; 429 documented from code, covered by existing rate-limit tests |
| Wazuh forwarder mapping, key-from-file, HTTPS-only, oversize refusal | TESTED (no network; HTTP call replaced) |
| Splunk custom alert action, Sentinel Logic App, Wazuh integration launcher, rsyslog `omhttp`, Suricata shipper on live products | NOT TESTED |
| Per-sensor key provisioning command | PROPOSED, not implemented |
