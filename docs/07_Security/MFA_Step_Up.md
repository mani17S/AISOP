# Two-step verification for sensitive actions (TOTP step-up)

| Field | Value |
|---|---|
| **Decision** | ADR-015 option 1, approved by the owner on 2026-12-11 |
| **Status** | IMPLEMENTED and unit-tested offline (2026-12-11). Migration `0010_analyst_totp` is written but must be applied before this code is deployed (see "Deploying"). The PostgreSQL grants are checked only by `backend/tests/integration/test_postgres_analyst_totp.py` (postgres-marked) |
| **Code** | `backend/app/core/totp.py`, `backend/app/services/mfa_service.py`, `backend/app/api/v1/endpoints/mfa.py`, `require_step_up` in `backend/app/api/dependencies.py`, `backend/app/models/mfa.py`, `backend/scripts/reset_mfa.py`; web app `frontend/src/components/TwoStepPanel.tsx` and `StepUp.tsx` |
| **Tests** | `backend/tests/unit/test_mfa_step_up.py`, `frontend/tests/two_step.test.tsx` |

## What it does
Analysts still authenticate with their API key. An analyst can add a second factor: a 6-digit, time-based code (RFC 6238) from an authenticator app on their phone. When enforcement applies, these actions need a current code in the request header `X-AISOP-TOTP`:

| Action | Route |
|---|---|
| Approve or reject a multi-source result | `POST /api/v1/cases/{id}/investigations/multisource/review` |
| Release the approved multi-source report | `GET /api/v1/cases/{id}/investigations/multisource/export` |
| Approve or reject a candidate detection rule | `POST /api/v1/cases/{id}/detections/review` |
| Release an approved detection rule | `GET /api/v1/cases/{id}/detections/{sha256}/export` |
| Hand a case to another lead | `POST /api/v1/cases/{id}/lead` |

Logging in, reading, investigating and every other action are unchanged. Closing a case and issuing or revoking keys (listed in ADR-015) are not covered: closing was not in the approved scope, and keys have no HTTP endpoint.

## Enforcement (`MFA_STEP_UP_ENFORCEMENT`)
- `off`: no code is asked for.
- `enrolled` (default): an analyst who turned two-step verification on must send a code; everybody else is unaffected. With nobody enrolled, behaviour is exactly as before.
- `required`: every human analyst must have it on (otherwise 403 `MFA_ENROLMENT_REQUIRED`) and send a code.

## Order of checks and responses
Authentication (401), then role and case access (403 or the usual anti-enumeration 404; an `ingest` key never reaches the check), then the code, then the business rules. A valid code does not lift any rule: a lead who started the run still gets 409 `SELF_APPROVAL_REFUSED`, and the code is used up by that request.

| Situation | Status and code |
|---|---|
| Code needed, header missing | 401 `MFA_CODE_REQUIRED` |
| Wrong, expired or already-used code | 401 `MFA_CODE_INVALID` |
| `required` mode, not enrolled | 403 `MFA_ENROLMENT_REQUIRED` |
| 5 wrong codes within 5 minutes for one analyst | 429 `MFA_TOO_MANY_ATTEMPTS` with `Retry-After` (5 minutes; even a correct code is refused meanwhile) |
| Key not set or malformed, and a code must be created or checked | 503 `MFA_NOT_CONFIGURED` |

A 401 here is counted on the Security page like other 401s; a wrong code is not an API-key failure and does not feed the API-key lockout.

The action's audit row records `"mfa": "totp"` when a code was verified. The code itself is never stored or logged; a refusal is logged as one warning line with the account and the action only.

## Enrolment endpoints (`/api/v1/mfa`, human roles only; ingest 403, no key 401)
- `GET /status`: `enrolled`, `enabled`, `enforcement`, `required_for` (the actions above, when this caller needs a code) and `server_configured`.
- `POST /enrol/start`: creates or replaces an unconfirmed secret and returns it (base32 and an `otpauth://totp/AISOP:<username>?...` URI). 409 `MFA_ALREADY_ENABLED` once it is on. The secret is never returned again after confirmation.
- `POST /enrol/confirm` `{code}`: a valid code turns it on.
- `POST /turn-off` `{code}`: a valid current code turns it off and clears the stored secret.

In the web app: the role strip at the top, "What this role can do", "Two-step verification". The setup key is shown in groups of four with a copy button (authenticator apps accept manual entry: "Enter a setup key"); there is no QR code. The sensitive buttons ask for the code in a dialog when it is needed.

## How it works
- Codes: 6 digits, 30-second period, HMAC-SHA1 (the authenticator-app default), one step of clock drift either side. Every step in the window is compared in constant time.
- Replay: the accepted step is written with one conditional `UPDATE ... WHERE last_used_step IS NULL OR last_used_step < :step`, so a code works once even under concurrent requests, and it is committed before the action runs.
- Secret storage: 20 random bytes, encrypted with AES-GCM (package `cryptography`, approved 2026-12-11) under `TOTP_ENCRYPTION_KEY`, a fresh 96-bit nonce per encryption and the analyst id as associated data (a ciphertext copied to another analyst's row does not decrypt). Table `analyst_totp` (migration 0010): one row per analyst, never deleted; the runtime role `aisop_app` holds SELECT, INSERT and UPDATE only.
- The throttle is in memory, per process (like the API-key lockout): a restart clears it, and several processes would each count separately.

## Threat model
- **Stops:** a stolen API key alone can no longer approve, reject, release a report or rule, or hand a case over for an analyst who turned it on (or for everyone, in `required` mode). Guessing is limited to 5 codes per 5 minutes per analyst.
- **Does not stop:** a phishing relay (the victim types a code into a fake page, the attacker uses it within the 30-second window); malware or a remote-access tool on the analyst's computer, which can read or drive the session; theft of the phone or its authenticator backup together with the key; a database copy together with the encryption key.
- **Not phishing-resistant.** WebAuthn or passkeys would be (ADR-015, still PROPOSED). SSO/OIDC (ADR-015 option 3) and a full human login (option 2) remain PROPOSED and not built. There is still no session lifecycle: the API key remains a long-lived bearer secret.
- Enrolment itself is protected only by the API key: whoever holds a key of an analyst who has not enrolled can enrol their own phone. In `required` mode, enrol each account promptly.

## Recovery
An analyst who lost their phone asks an operator, who confirms the person out of band and runs:

```
.venv\Scripts\python.exe backend\scripts\reset_mfa.py --username <name> --dry-run
.venv\Scripts\python.exe backend\scripts\reset_mfa.py --username <name>        (asks to type the username)
```

The stored secret is cleared and the analyst can enrol again. The script prints nothing secret. There are no recovery codes.

## Deploying
1. Apply migration `0010_analyst_totp` **before** running this code: with the default `enrolled` mode the five actions read `analyst_totp`, and without the table they fail with 500.
2. Generate the key once and set it only in the host's environment (never in the repository):
   `python -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode())"`
3. Back the key up separately from the database backups. A database dump alone does not reveal secrets; losing the key means every analyst must re-enrol (reset with `reset_mfa.py`). Changing the key has the same effect.
