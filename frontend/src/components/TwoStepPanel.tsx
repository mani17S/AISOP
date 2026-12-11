/**
 * Two-step verification for the signed-in analyst (TOTP step-up, ADR-015 option 1). Shown inside the role strip, only for an
 * identity the server confirmed. Loads its state when opened.
 *
 * Set-up: Start shows the setup key (in groups of 4) and the otpauth URI as text with copy buttons. No QR library: authenticator
 * apps accept manual entry ("Enter a setup key"). A 6-digit code confirms it. Turning it off needs a current code.
 * The setup key is shown only until the code is confirmed; the server never returns it again.
 */

import React, { useId, useRef, useState } from 'react';
import { api } from '../services/api';
import { MfaEnrolment, MfaStatus } from '../types';
import { isCompleteCode, normaliseCode, setCachedMfaStatus } from './StepUp';

export const groupKey = (secret: string): string => (secret.match(/.{1,4}/g) ?? []).join(' ');

const ENFORCEMENT_TEXT: Record<MfaStatus['enforcement'], string> = {
  off: 'This server does not ask for codes at the moment.',
  enrolled: 'Once it is on, approving, rejecting, releasing reports and rules, and handing a case over ask for a code.',
  required: 'This server requires it: approving, rejecting, releasing reports and rules, and handing a case over need a code.',
};

const CopyButton: React.FC<{ text: string; label: string }> = ({ text, label }) => {
  const [done, setDone] = useState<string | null>(null);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setDone('Copied');
    } catch {
      setDone('Copy failed. Select the text and copy it.');
    }
  };
  return (
    <>
      <button type="button" className="btn btn-secondary" onClick={() => void copy()}>{label}</button>
      <span className="two-step-copied" role="status">{done ?? ''}</span>
    </>
  );
};

export const TwoStepPanel: React.FC<{
  /** Test seams: start from these instead of fetching. */
  initialStatus?: MfaStatus;
  initialEnrolment?: MfaEnrolment;
}> = ({ initialStatus, initialEnrolment }) => {
  const id = useId();
  const [status, setStatus] = useState<MfaStatus | null>(initialStatus ?? null);
  const [enrolment, setEnrolment] = useState<MfaEnrolment | null>(initialEnrolment ?? null);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const requested = useRef(initialStatus !== undefined);
  const codeRef = useRef<HTMLInputElement>(null);

  const load = async () => {
    if (requested.current) return;
    requested.current = true;
    try {
      const s = await api.getMfaStatus();
      setStatus(s);
      setCachedMfaStatus(s);
    } catch (e) {
      requested.current = false;
      setError(e instanceof Error ? e.message : 'The two-step verification state could not be loaded.');
    }
  };

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await work();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The request could not be completed.');
      codeRef.current?.focus();
    } finally {
      setBusy(false);
    }
  };

  const start = () => run(async () => {
    setEnrolment(await api.startMfaEnrolment());
    setStatus((s) => (s ? { ...s, enrolled: true, enabled: false } : s));
    setCode('');
    setTimeout(() => codeRef.current?.focus(), 0);
  });

  const confirm = (e: React.FormEvent) => {
    e.preventDefault();
    if (!isCompleteCode(code)) {
      setError('Enter all 6 digits of the code.');
      codeRef.current?.focus();
      return;
    }
    void run(async () => {
      const s = await api.confirmMfaEnrolment(code);
      setStatus(s);
      setCachedMfaStatus(s);
      setEnrolment(null);  // the setup key is not shown again
      setCode('');
      setNotice('Two-step verification is on. Sensitive actions will ask for a code.');
    });
  };

  const disable = (e: React.FormEvent) => {
    e.preventDefault();
    if (!isCompleteCode(code)) {
      setError('Enter all 6 digits of the code.');
      codeRef.current?.focus();
      return;
    }
    void run(async () => {
      const s = await api.disableMfa(code);
      setStatus(s);
      setCachedMfaStatus(s);
      setCode('');
      setNotice('Two-step verification is off.');
    });
  };

  const codeField = (purpose: string) => (
    <>
      <label className="field-label" htmlFor={`${id}-code`}>Code from your authenticator</label>
      <input
        ref={codeRef}
        id={`${id}-code`}
        className="input-field two-step-code"
        type="text"
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="[0-9]{6}"
        maxLength={6}
        spellCheck={false}
        value={code}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
        onChange={(e) => { setCode(normaliseCode(e.target.value)); setError(null); }}
      />
      <button type="submit" className="btn btn-primary" disabled={busy}>{busy ? 'Checking' : purpose}</button>
    </>
  );

  const stateText = !status
    ? 'Loading'
    : status.enabled ? 'On' : status.enrolled ? 'Set-up started, not confirmed' : 'Off';

  return (
    <details className="two-step" onToggle={(e) => { if ((e.currentTarget as HTMLDetailsElement).open) void load(); }}>
      <summary>Two-step verification: <strong>{stateText}</strong></summary>
      <div className="two-step-body">
        {status && <p className="two-step-help">{ENFORCEMENT_TEXT[status.enforcement]}</p>}
        {status && !status.server_configured && !status.enabled && (
          <p className="two-step-help">Set-up is not available on this server yet. Ask the operator.</p>
        )}

        {status && !status.enabled && !enrolment && status.server_configured && (
          <div>
            <p className="two-step-help">
              {status.enrolled
                ? 'A set-up was started but not confirmed. Start again to get a new setup key.'
                : 'Add AISOP to an authenticator app on your phone, then confirm with a code.'}
            </p>
            <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => void start()}>
              {busy ? 'Starting' : status.enrolled ? 'Start again' : 'Set up'}
            </button>
          </div>
        )}

        {enrolment && status && !status.enabled && (
          <form onSubmit={confirm} noValidate className="two-step-form">
            <p className="two-step-help">
              In your authenticator app choose Enter a setup key (or add an account manually), name it AISOP and enter this key.
              The app must use time-based codes. The key is shown only until you confirm.
            </p>
            <p className="field-label" id={`${id}-key-label`}>Setup key</p>
            <p className="two-step-secret font-mono" aria-labelledby={`${id}-key-label`}>{groupKey(enrolment.secret)}</p>
            <div className="two-step-actions"><CopyButton text={enrolment.secret} label="Copy setup key" /></div>
            <details className="two-step-uri">
              <summary>Setup link for apps that accept one</summary>
              <p className="two-step-secret font-mono">{enrolment.otpauth_uri}</p>
              <div className="two-step-actions"><CopyButton text={enrolment.otpauth_uri} label="Copy setup link" /></div>
            </details>
            {codeField('Confirm and turn on')}
          </form>
        )}

        {status?.enabled && (
          <form onSubmit={disable} noValidate className="two-step-form">
            <p className="two-step-help">
              To turn it off, enter a current code. If you lost your phone, ask an operator to reset it.
            </p>
            {codeField('Turn off')}
          </form>
        )}

        {error && <p id={`${id}-error`} className="two-step-error" role="alert">{error}</p>}
        {notice && <p className="two-step-help" role="status">{notice}</p>}
      </div>
    </details>
  );
};
