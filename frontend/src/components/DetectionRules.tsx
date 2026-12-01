/**
 * Detection rules for a case (ADR-012). Started by the analyst. Each rule-matched finding becomes either a candidate Sigma
 * rule (validated and tested against the case's own records plus benign examples) or a reasoned refusal. Candidates are not
 * stored, approved or deployed here. All text is shown escaped by React; the rule is shown as plain text.
 */
import React, { useState } from 'react';
import { api } from '../services/api';
import { DetectionCandidate, DetectionCandidates } from '../types';

const BAND_TEXT: Record<string, string> = {
  LOWER_RISK_UNMEASURED: 'Lower risk (not measured)',
  UNKNOWN: 'Unknown',
  HIGH_RISK: 'High risk',
};

const Candidate: React.FC<{ c: DetectionCandidate }> = ({ c }) => (
  <article className="case-verdict" aria-label={`Candidate rule for ${c.technique_id}`}>
    <div className="case-verdict-head">
      <span className={`verdict-badge verdict-badge--${c.state === 'VALIDATED' ? 'sufficient' : 'insufficient'}`}>
        <span className="verdict-glyph" aria-hidden="true" />
        {c.state === 'VALIDATED' ? 'Validated, not approved' : 'Draft: failed a check'}
      </span>
      <strong>{c.rule.title}</strong>
    </div>
    <p className="case-verdict-meta">
      From finding <span className="mono">{c.technique_id}</span> {c.technique_name} (incident {c.incident}, verdict {c.verdict}).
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
  </article>
);

export const DetectionRules: React.FC<{ caseId: string; initial?: DetectionCandidates }> = ({ caseId, initial }) => {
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
          {data.candidates.map((c) => <Candidate key={c.rule.id} c={c} />)}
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
