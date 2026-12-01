/**
 * Case verdict at a glance, shown first in the multi-source result so the conclusion is not buried under the tables.
 * It only restates what the server returned for the stored investigation (the single sufficiency gate): verdict, the
 * plain meaning of its reasons, the rule findings, and what evidence would change a limited or insufficient verdict.
 * The full reasoning stays in the analysis below.
 */
import React from 'react';
import { MultiSourceInvestigation, MultiSourceSufficiency } from '../types';
import { whatWouldRaiseVerdict } from '../utils/explain';

const LABEL: Record<string, string> = { sufficient: 'Sufficient', limited: 'Limited', insufficient: 'Insufficient' };
const MAX_REASONS = 3;

const Line: React.FC<{ s: MultiSourceSufficiency; heading: string; findings?: string[] }> = ({ s, heading, findings }) => {
  const label = LABEL[s.verdict] ?? 'Insufficient';
  const raise = s.verdict === 'sufficient' ? [] : whatWouldRaiseVerdict(s.reason_codes);
  return (
    <li className="case-verdict-line">
      <div className="case-verdict-head">
        <span className={`verdict-badge verdict-badge--${LABEL[s.verdict] ? s.verdict : 'insufficient'}`}>
          <span className="verdict-glyph" aria-hidden="true" />
          {label}
        </span>
        <span className="case-verdict-what">{heading}</span>
      </div>
      <p className="case-verdict-meta">
        Rests on {s.counts.evidence_units} independent evidence unit{s.counts.evidence_units === 1 ? '' : 's'} from {s.counts.events} event
        {s.counts.events === 1 ? '' : 's'}; {s.counts.corroborating} corroborating. Duplicates and copies count once.
      </p>
      {s.reasons.length > 0 && (
        <ul className="case-verdict-reasons" aria-label={s.verdict === 'sufficient' ? 'Limitations' : 'Reasons'}>
          {s.reasons.slice(0, MAX_REASONS).map((r) => (
            <li key={r.code}>{r.meaning}</li>
          ))}
        </ul>
      )}
      {findings && findings.length > 0 && (
        <p className="case-verdict-meta">Detection rule findings: {findings.join(', ')}</p>
      )}
      {raise.length > 0 && (
        <p className="case-verdict-meta">
          <strong>What would change it:</strong> {raise.join(' ')}
        </p>
      )}
    </li>
  );
};

export const CaseVerdictSummary: React.FC<{ data: MultiSourceInvestigation; stale?: boolean }> = ({ data, stale }) => {
  const incidents = data.incidents ?? [];
  if (!incidents.length && !data.batch_sufficiency) return null;
  return (
    <section className="case-verdict" aria-labelledby="case-verdict-title">
      <h3 id="case-verdict-title">Case verdict</h3>
      {stale && <p className="case-verdict-meta">Evidence has changed since this run. Re-run to update the verdict.</p>}
      <ul className="case-verdict-list">
        {incidents.map((inc, i) => (
          <Line
            key={inc.incident_id}
            s={inc.sufficiency}
            heading={`Incident ${i + 1}: ${inc.event_count} event${inc.event_count === 1 ? '' : 's'}${inc.hosts.length ? ` on ${inc.hosts.slice(0, 3).join(', ')}` : ''}`}
            findings={(inc.mitre ?? []).map((m) => m.technique_id)}
          />
        ))}
        {!incidents.length && data.batch_sufficiency && <Line s={data.batch_sufficiency} heading="No incident could be formed from this evidence" />}
      </ul>
      <p className="case-verdict-meta">Decided by rules from the preserved evidence. No language model is involved. Full reasoning is below.</p>
    </section>
  );
};
