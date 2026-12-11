/**
 * Hand a case to another lead (POST /cases/{id}/lead), shown to the current case lead only.
 *
 * Candidates come from GET /cases/{id}/lead-candidates, which the server limits to the current lead and to analysts the
 * transfer itself accepts; the server decides again on the transfer. Names and roles from the server are rendered as text.
 * Two steps: choose and give a reason, then confirm. The hand-over is audited server-side with the reason.
 */
import React, { useId, useRef, useState } from 'react';
import { api } from '../services/api';
import { CaseResponse, LeadCandidate } from '../types';
import { withStepUp } from './StepUp';

/** Same bounds as the backend LeadTransferRequest.reason (min_length 5, max_length 500). */
export const HANDOVER_REASON_MIN = 5;
export const HANDOVER_REASON_MAX = 500;

/** The id of the disclosure, so the self-approval hint can open it and move focus to it. */
export const LEAD_HANDOVER_ID = 'lead-handover';

const ROLE_LABELS: Record<string, string> = {
  analyst_tier_2: 'Tier-2 analyst',
  security_admin: 'Security admin',
};

export const candidateRoleLabel = (role: string): string => ROLE_LABELS[role] ?? role;

/** Open the hand-over disclosure and move keyboard focus onto it. */
export const focusLeadHandover = (): void => {
  const details = document.getElementById(LEAD_HANDOVER_ID) as HTMLDetailsElement | null;
  if (!details) return;
  details.open = true;
  details.querySelector('summary')?.focus();
};

type Step = 'choose' | 'confirm';

export const LeadHandover: React.FC<{
  caseId: string;
  /** Called with the updated case after the server accepted the hand-over. */
  onHandedOver: (updated: CaseResponse, newLead: LeadCandidate) => void;
  /** Test seam: start with these candidates instead of fetching them. */
  initialCandidates?: LeadCandidate[];
}> = ({ caseId, onHandedOver, initialCandidates }) => {
  const fieldId = useId();
  const [candidates, setCandidates] = useState<LeadCandidate[] | null>(initialCandidates ?? null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [target, setTarget] = useState('');
  const [reason, setReason] = useState('');
  const [fieldErrors, setFieldErrors] = useState<{ target?: string; reason?: string }>({});
  const [step, setStep] = useState<Step>('choose');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const requested = useRef(initialCandidates !== undefined);

  const load = async () => {
    if (requested.current) return;
    requested.current = true;
    setLoading(true);
    setLoadError(null);
    try {
      setCandidates(await api.getLeadCandidates(caseId));
    } catch (e) {
      requested.current = false;
      setLoadError(e instanceof Error ? e.message : 'The list of leads could not be loaded.');
    } finally {
      setLoading(false);
    }
  };

  const chosen = candidates?.find((c) => c.analyst_id === target) ?? null;

  const next = (e: React.FormEvent) => {
    e.preventDefault();
    const errors: { target?: string; reason?: string } = {};
    if (!chosen) errors.target = 'Choose who takes over the case.';
    if (reason.trim().length < HANDOVER_REASON_MIN) errors.reason = `Give a reason of at least ${HANDOVER_REASON_MIN} characters.`;
    setFieldErrors(errors);
    setError(null);
    if (errors.target || errors.reason) {
      // Move focus to the first invalid field; its error is read with it (aria-describedby) and also announced (role="alert").
      document.getElementById(`${fieldId}-${errors.target ? 'target' : 'reason'}`)?.focus();
      return;
    }
    setStep('confirm');
    setTimeout(() => confirmRef.current?.focus(), 0);
  };

  const confirm = async () => {
    if (!chosen) return;
    setBusy(true);
    setError(null);
    try {
      const updated = await withStepUp('lead_transfer', (code) => api.transferCaseLead(caseId, chosen.analyst_id, reason.trim(), code));
      onHandedOver(updated, chosen);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The case could not be handed over.');
      setStep('choose');
    } finally {
      setBusy(false);
    }
  };

  const reasonHelpId = `${fieldId}-reason-help`;
  const reasonErrorId = `${fieldId}-reason-error`;
  const targetErrorId = `${fieldId}-target-error`;

  return (
    <details id={LEAD_HANDOVER_ID} className="lead-handover" onToggle={(e) => { if ((e.currentTarget as HTMLDetailsElement).open) void load(); }}>
      <summary>Hand this case to another lead</summary>
      <div className="lead-handover-body">
        <p className="lead-handover-note">
          The new lead can approve results and release reports. You stay on the case as an investigator. The hand-over and its reason are recorded in the case activity.
        </p>
        {loading && <p role="status">Loading the leads you can hand over to</p>}
        {loadError && (
          <p role="alert">
            {loadError}{' '}
            <button type="button" className="btn btn-secondary" onClick={() => void load()}>Try again</button>
          </p>
        )}
        {candidates && candidates.length === 0 && (
          <p>No other active Tier-2 analyst or security admin can take this case.</p>
        )}
        {candidates && candidates.length > 0 && step === 'choose' && (
          <form onSubmit={next} noValidate>
            <label className="field-label" htmlFor={`${fieldId}-target`}>New lead</label>
            <select
              id={`${fieldId}-target`}
              className="select-input"
              value={target}
              aria-invalid={fieldErrors.target ? true : undefined}
              aria-describedby={fieldErrors.target ? targetErrorId : undefined}
              onChange={(e) => setTarget(e.target.value)}
            >
              <option value="">Choose an analyst</option>
              {candidates.map((c) => (
                <option key={c.analyst_id} value={c.analyst_id}>{`${c.username} (${candidateRoleLabel(c.global_role)})`}</option>
              ))}
            </select>
            {fieldErrors.target && <p id={targetErrorId} className="lead-handover-error" role="alert">{fieldErrors.target}</p>}

            <label className="field-label" htmlFor={`${fieldId}-reason`}>Reason</label>
            <textarea
              id={`${fieldId}-reason`}
              className="input-field"
              rows={2}
              required
              minLength={HANDOVER_REASON_MIN}
              maxLength={HANDOVER_REASON_MAX}
              value={reason}
              aria-invalid={fieldErrors.reason ? true : undefined}
              aria-describedby={fieldErrors.reason ? `${reasonErrorId} ${reasonHelpId}` : reasonHelpId}
              onChange={(e) => setReason(e.target.value)}
            />
            <p id={reasonHelpId} className="lead-handover-help">
              Required, {HANDOVER_REASON_MIN} to {HANDOVER_REASON_MAX} characters. {reason.length} of {HANDOVER_REASON_MAX} used.
            </p>
            {fieldErrors.reason && <p id={reasonErrorId} className="lead-handover-error" role="alert">{fieldErrors.reason}</p>}
            <button type="submit" className="btn btn-secondary">Continue</button>
          </form>
        )}
        {chosen && step === 'confirm' && (
          <div role="group" aria-label="Confirm the hand-over">
            <p>
              Hand this case to <strong>{chosen.username}</strong> ({candidateRoleLabel(chosen.global_role)})? You will no longer be able to approve results or hand the case over.
            </p>
            <div className="lead-handover-actions">
              <button ref={confirmRef} type="button" className="btn btn-primary" disabled={busy} onClick={() => void confirm()}>
                {busy ? 'Handing over' : 'Confirm hand-over'}
              </button>
              <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => setStep('choose')}>Back</button>
            </div>
          </div>
        )}
        {error && <p role="alert">{error}</p>}
      </div>
    </details>
  );
};
