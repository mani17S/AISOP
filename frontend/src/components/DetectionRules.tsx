/**
 * Detection rules for a case (ADR-012). Started by the analyst. Each rule-matched finding becomes either a candidate Sigma
 * rule (validated and tested against the case's own records plus benign examples) or a reasoned refusal. Candidates are not
 * stored, approved or deployed here. All text is shown escaped by React; the rule is shown as plain text.
 */
import React, { useState } from 'react';
import { api } from '../services/api';
import { DetectionCandidate, DetectionCandidates, DetectionReview } from '../types';
import { withStepUp } from './StepUp';

const BAND_TEXT: Record<string, string> = {
  LOWER_RISK_UNMEASURED: 'Lower risk (not measured)',
  UNKNOWN: 'Unknown',
  HIGH_RISK: 'High risk',
};

const REVIEW_TEXT: Record<string, string> = {
  not_reviewed: 'Not reviewed. Only the case lead can approve a rule, and only an approved rule can be downloaded.',
  approved: 'Approved by the case lead for the current evidence.',
  rejected: 'Rejected by the case lead.',
  stale: 'The investigation or its evidence changed after this decision, so it no longer applies. Review the rule again.',
};

export interface ReviewedRun { investigation_id: string; evidence_fingerprint: string }

export const RuleReview: React.FC<{
  caseId: string; c: DetectionCandidate; canReview: boolean; run: ReviewedRun; onReviewed?: (r: DetectionReview) => void;
}> = ({ caseId, c, canReview, run, onReviewed }) => {
  const [review, setReview] = useState<DetectionReview | undefined>(c.review);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const state = review?.state ?? 'not_reviewed';

  const submit = async (decision: 'approved' | 'rejected') => {
    setBusy(true);
    setError(null);
    try {
      const updated = await withStepUp('detection_review', (code) =>
        api.reviewDetectionRule(caseId, { rule_sha256: c.rule_sha256, decision, note: note.trim() || undefined, ...run }, code));
      setReview(updated);
      onReviewed?.(updated);
      setNote('');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The decision could not be recorded.');
    } finally {
      setBusy(false);
    }
  };

  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      const out = await withStepUp('detection_export', (code) => api.exportDetectionRule(caseId, c.rule_sha256, code));
      const url = URL.createObjectURL(new Blob([out.sigma_yaml], { type: 'application/x-yaml' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = out.filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The rule could not be released.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rule-review" role="region" aria-label="Lead review of this rule">
      <p role="status" className="case-verdict-meta">
        <strong>Lead review:</strong> {REVIEW_TEXT[state]}
        {review?.reviewed_by ? ` ${review.reviewed_by}` : ''}
      </p>
      {review?.note && <p className="case-verdict-meta">Note: {review.note}</p>}
      {canReview && c.state === 'VALIDATED' && state !== 'approved' && (
        <div className="rule-review-actions">
          <label className="case-verdict-meta">
            Note (optional)
            <input className="input-field" value={note} maxLength={1000} onChange={(e) => setNote(e.target.value)} />
          </label>
          <button className="btn btn-primary" disabled={busy} onClick={() => void submit('approved')}>Approve this rule</button>
          <button className="btn btn-secondary" disabled={busy} onClick={() => void submit('rejected')}>Reject</button>
        </div>
      )}
      {state === 'approved' && (
        <button className="btn btn-secondary" disabled={busy} onClick={() => void download()}>Download approved rule</button>
      )}
      {error && <div className="alert-box alert-error" role="alert">{error}</div>}
    </div>
  );
};

const Candidate: React.FC<{ c: DetectionCandidate; caseId: string; canReview: boolean; run: ReviewedRun }> = ({ c, caseId, canReview, run }) => {
  const [reviewState, setReviewState] = useState(c.review?.state);
  return (
  <article className="case-verdict" aria-label={`Candidate rule for ${c.technique_id}`}>
    <div className="case-verdict-head">
      <span className={`verdict-badge verdict-badge--${c.state === 'VALIDATED' ? 'sufficient' : 'insufficient'}`}>
        <span className="verdict-glyph" aria-hidden="true" />
        {c.state !== 'VALIDATED' ? 'Draft: failed a check' : reviewState === 'approved' ? 'Validated and approved' : 'Validated, not approved'}
      </span>
      <strong>{c.rule.title}</strong>
    </div>
    <p className="case-verdict-meta">
      From finding <span className="mono">{c.technique_id}</span> {c.technique_name} (incident {c.incident}, verdict {c.verdict}).
      {c.also_in_incidents && c.also_in_incidents.length > 0 && ` The same behaviour was found in incident ${c.also_in_incidents.join(', ')}; its evidence is listed too.`}
      {c.indicator_rule ? ' Indicator rule: matches only this value.' : ''}
    </p>
    <pre className="detection-yaml" aria-label="Sigma rule">{c.sigma_yaml}</pre>
    {c.validation.errors.length > 0 && (
      <ul className="case-verdict-reasons" aria-label="Validation errors">
        {c.validation.errors.map((e) => <li key={e}>{e}</li>)}
      </ul>
    )}
    <table className="data-table table-stack">
      <thead>
        <tr><th>Test</th><th>Expected</th><th>Result</th></tr>
      </thead>
      <tbody>
        {c.tests.map((t) => (
          <tr key={t.name}>
            <td data-label="Test">{t.name}{t.from_evidence ? ' (from the case records)' : ''}</td>
            <td data-label="Expected">{t.kind === 'positive' ? 'Should match' : 'Should not match'}</td>
            <td data-label="Result">{t.passed ? 'Pass' : 'Fail'}{t.matched ? ', matched' : ', not matched'}</td>
          </tr>
        ))}
      </tbody>
    </table>
    <p className="case-verdict-meta">
      <strong>False-positive risk:</strong> {BAND_TEXT[c.false_positive_assessment.band] ?? c.false_positive_assessment.band}.{' '}
      {c.false_positive_assessment.risks.map((r) => (r.endsWith('.') ? r : `${r}.`)).join(' ')}
    </p>
    <p className="case-verdict-meta">
      Built from {c.evidence.length} record{c.evidence.length === 1 ? '' : 's'}: {c.evidence.map((e) => `${e.evidence_type} (${e.source_system})`).join(', ')}.
      Rule limitation: {c.limitation}
    </p>
    <RuleReview caseId={caseId} c={c} canReview={canReview} run={run} onReviewed={(r) => setReviewState(r.state)} />
  </article>
  );
};

/** ``isCaseLead``: the signed-in analyst leads this case. The server checks it again on every decision. */
export const DetectionRules: React.FC<{ caseId: string; initial?: DetectionCandidates; isCaseLead?: boolean }> = ({ caseId, initial, isCaseLead = false }) => {
  const [data, setData] = useState<DetectionCandidates | null>(initial ?? null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setData(await api.getDetectionCandidates(caseId));
    } catch (e) {
      setData(null);
      setError(e instanceof Error ? e.message : 'Candidate rules could not be generated.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-labelledby="detections-title">
      <h3 id="detections-title">Detection rules from this case</h3>
      <p style={{ color: 'var(--text-secondary)', margin: '4px 0 12px' }}>
        Turns each detection-rule finding into a candidate Sigma rule, tested against this case&apos;s records and benign examples,
        or explains why no reliable rule can be written. Uses the current multi-source investigation. No language model; nothing is
        stored or deployed.
      </p>
      <button className="btn btn-secondary" disabled={busy} onClick={() => void run()}>
        {busy ? 'Generating...' : data ? 'Generate again' : 'Generate candidate rules'}
      </button>
      {error && <div className="alert-box alert-error" role="alert">{error}</div>}
      {data && (
        <div role="status" style={{ marginTop: '16px' }}>
          {data.candidates.length === 0 && data.abstentions.length > 0 && <p>No candidate rule could be written for this case. The reasons are below.</p>}
          {data.candidates.length === 0 && data.abstentions.length === 0 && (
            <p>This case has no detection-rule findings, so there is nothing to turn into a rule.</p>
          )}
          {data.candidates.map((c) => (
            <Candidate key={c.rule.id} c={c} caseId={caseId} canReview={isCaseLead}
              run={{ investigation_id: data.investigation_id, evidence_fingerprint: data.evidence_fingerprint }} />
          ))}
          {data.abstentions.length > 0 && (
            <section className="case-verdict" aria-labelledby="abstentions-title">
              <h3 id="abstentions-title">No rule written</h3>
              <ul className="case-verdict-list">
                {data.abstentions.map((a) => (
                  <li key={a.rule_id}>
                    <strong className="mono">{a.technique_id}</strong> {a.technique_name}: {a.explanation}
                  </li>
                ))}
              </ul>
            </section>
          )}
          <p className="case-verdict-meta">{data.statement}</p>
        </div>
      )}
    </section>
  );
};
