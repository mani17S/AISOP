/**
 * Two-step verification code prompt for sensitive actions (TOTP step-up, ADR-015 option 1).
 *
 * `withStepUp(action, call)` runs `call(code?)`:
 * - when GET /mfa/status says this account needs a code for the action, the code is asked for first;
 * - otherwise the call is made without one, and if the server answers MFA_CODE_REQUIRED the code is asked for and the call repeated;
 * - a code the server refuses (MFA_CODE_INVALID) keeps the prompt open with the reason, until the analyst cancels.
 * The code is sent once in the X-AISOP-TOTP header and never stored. The server decides; this only collects the code.
 *
 * `StepUpHost` (mounted once in the app shell) renders the prompt as an accessible dialog: a labelled numeric field
 * (inputmode numeric, autocomplete one-time-code, 6 characters), focus moved into it, errors announced.
 */

import React, { useEffect, useId, useState } from 'react';
import { api } from '../services/api';
import { ApiError } from '../services/errors';
import { MfaStatus, StepUpAction } from '../types';
import { Dialog } from './Dialog';

export const ACTION_LABELS: Record<StepUpAction, string> = {
  multisource_review: 'Record your review of this result',
  multisource_export: 'Release the approved report',
  detection_review: 'Record your decision on this rule',
  detection_export: 'Release the approved rule',
  lead_transfer: 'Hand this case to another lead',
};

export const CANCELLED_MESSAGE = 'Verification cancelled. Nothing was changed.';

/** Thrown when the analyst closes the code prompt. Its message is safe to show as is. */
export class StepUpCancelled extends Error {
  constructor() {
    super(CANCELLED_MESSAGE);
    this.name = 'StepUpCancelled';
  }
}

export const normaliseCode = (raw: string): string => raw.replace(/\D/g, '').slice(0, 6);
export const isCompleteCode = (code: string): boolean => /^\d{6}$/.test(code);

// ── status cache (per API key; refreshed after any change on the Two-step verification panel) ─────────────────────────────
let cached: { key: string; status: Promise<MfaStatus | null> } | null = null;

export function cachedMfaStatus(): Promise<MfaStatus | null> {
  const key = api.getApiKey();
  if (!cached || cached.key !== key) {
    cached = { key, status: api.getMfaStatus().catch(() => null) };  // unknown: the server's answer decides instead
  }
  return cached.status;
}

export function setCachedMfaStatus(status: MfaStatus | null): void {
  cached = status ? { key: api.getApiKey(), status: Promise.resolve(status) } : null;
}

// ── prompt plumbing ─────────────────────────────────────────────────────────────────────────────────────────────────────────
export interface PromptRequest {
  action: StepUpAction;
  error: string | null;
  resolve: (code: string | null) => void;
}

type Listener = (req: PromptRequest | null) => void;
let listener: Listener | null = null;

/** Ask the mounted StepUpHost for a code. Resolves null when cancelled, or when no host is mounted. */
export function promptForCode(action: StepUpAction, error: string | null): Promise<string | null> {
  return new Promise((resolve) => {
    if (!listener) {
      resolve(null);
      return;
    }
    const current = listener;
    current({ action, error, resolve: (code) => { current(null); resolve(code); } });
  });
}

export interface StepUpDeps {
  status: () => Promise<MfaStatus | null>;
  prompt: (action: StepUpAction, error: string | null) => Promise<string | null>;
}

const codeOf = (e: unknown): string | undefined => (e instanceof ApiError ? e.code : undefined);

export async function withStepUp<T>(action: StepUpAction, call: (code?: string) => Promise<T>,
                                    deps: StepUpDeps = { status: cachedMfaStatus, prompt: promptForCode }): Promise<T> {
  const status = await deps.status();
  let error: string | null = null;
  if (!status || !status.required_for.includes(action)) {
    try {
      return await call(undefined);
    } catch (e) {
      if (codeOf(e) !== 'MFA_CODE_REQUIRED') throw e;
      // the server knows better than the cached status: ask for the code
    }
  }
  for (;;) {
    const code = await deps.prompt(action, error);
    if (code === null) throw new StepUpCancelled();
    try {
      return await call(code);
    } catch (e) {
      const c = codeOf(e);
      if (c !== 'MFA_CODE_INVALID' && c !== 'MFA_CODE_REQUIRED') throw e;
      error = e instanceof Error ? e.message : 'That code was not accepted.';
    }
  }
}

// ── the dialog ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
export const StepUpCodeDialog: React.FC<{
  action: StepUpAction;
  error: string | null;
  onSubmit: (code: string) => void;
  onCancel: () => void;
}> = ({ action, error, onSubmit, onCancel }) => {
  const id = useId();
  const [code, setCode] = useState('');
  const [hint, setHint] = useState<string | null>(null);
  const message = hint ?? error;
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!isCompleteCode(code)) {
      setHint('Enter all 6 digits of the code.');
      return;
    }
    onSubmit(code);
  };
  return (
    <Dialog onClose={onCancel} labelledBy={`${id}-title`} describedBy={`${id}-desc`} className="modal-dialog step-up-dialog">
      <form onSubmit={submit} noValidate>
        <div className="modal-header">
          <h3 className="modal-title" id={`${id}-title`}>Confirm with your authenticator</h3>
        </div>
        <div className="modal-body">
          <p id={`${id}-desc`} className="step-up-text">
            {ACTION_LABELS[action]}. Enter the 6-digit code your authenticator app shows for AISOP.
          </p>
          <label className="field-label" htmlFor={`${id}-code`}>Verification code</label>
          <input
            id={`${id}-code`}
            className="input-field step-up-code"
            data-autofocus
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            spellCheck={false}
            value={code}
            aria-invalid={message ? true : undefined}
            aria-describedby={message ? `${id}-error` : undefined}
            onChange={(e) => { setCode(normaliseCode(e.target.value)); setHint(null); }}
          />
          {message && <p id={`${id}-error`} className="step-up-error" role="alert">{message}</p>}
        </div>
        <div className="modal-footer">
          <button type="button" className="btn btn-secondary" onClick={onCancel}>Cancel</button>
          <button type="submit" className="btn btn-primary">Confirm</button>
        </div>
      </form>
    </Dialog>
  );
};

/** Mount once in the app shell. Shows the code prompt whenever `withStepUp` asks for a code. */
export const StepUpHost: React.FC = () => {
  const [request, setRequest] = useState<PromptRequest | null>(null);
  useEffect(() => {
    listener = setRequest;
    return () => {
      if (listener === setRequest) listener = null;
    };
  }, []);
  if (!request) return null;
  return (
    <StepUpCodeDialog
      key={`${request.action}-${request.error ?? ''}`}
      action={request.action}
      error={request.error}
      onSubmit={(code) => request.resolve(code)}
      onCancel={() => request.resolve(null)}
    />
  );
};
