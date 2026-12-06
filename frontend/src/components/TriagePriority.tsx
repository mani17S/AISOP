/**
 * ADR-024: triage priority for a single queue alert, before any investigation (extends ADR-022).
 * Shown next to the severity the source reported, never replacing it. Band and score are text (not colour alone).
 * It orders the queue; it is not the incident priority, not a verdict, and it never hides or closes an alert.
 */

import React from 'react';
import { TriagePriority } from '../types';

const FACTOR_LABEL: Record<string, string> = {
  upstream_severity: 'Severity reported by the source',
  attack_tactic: 'ATT&CK tactic (evidence-backed rules on this alert alone)',
  threat_intel: 'Threat-intelligence context (not evidence)',
  sufficiency_verdict: 'Evidence sufficiency verdict',
  independent_sources: 'Independent sources',
  contradictions: 'Contradictions',
  asset_criticality: 'Asset criticality',
};

const accessibleName = (p: TriagePriority): string =>
  `Triage priority before investigation: ${p.band}, score ${p.score} of ${p.max_score}`;

/** Compact table cell: band and score. */
export const TriagePriorityBadge: React.FC<{ p?: TriagePriority | null }> = ({ p }) => {
  if (!p) {
    return (
      <span style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
        <span className="visually-hidden">Triage priority not available</span>
        <span aria-hidden="true">-</span>
      </span>
    );
  }
  return (
    <span title={`${p.label}. Open the alert to see why.`} style={{ whiteSpace: 'nowrap' }}>
      <span className="visually-hidden">{accessibleName(p)}</span>
      <span aria-hidden="true">
        <span className="font-mono" style={{ border: '1px solid var(--border-color)', borderRadius: '4px', padding: '1px 6px', fontWeight: 600 }}>
          {p.band}
        </span>{' '}
        <span style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>{p.score}/{p.max_score}</span>
      </span>
    </span>
  );
};

/** Detail view: band, score and an expandable list of the factors with their contributions. */
export const TriagePrioritySection: React.FC<{ p?: TriagePriority | null }> = ({ p }) => {
  if (!p) {
    return <p style={{ fontSize: '12px', color: 'var(--text-muted)', margin: 0 }}>Triage priority is not available for this alert.</p>;
  }
  return (
    <div role="group" aria-label="Triage priority (before investigation)">
      <span className="font-mono" style={{ border: '1px solid var(--border-color)', borderRadius: '4px', padding: '1px 6px', fontWeight: 600 }}>
        {p.band}
      </span>{' '}
      <span>score {p.score} of {p.max_score}</span>
      <details style={{ marginTop: '4px' }}>
        <summary style={{ cursor: 'pointer' }}>Why this triage priority?</summary>
        <ol style={{ margin: '8px 0 0 20px' }}>
          {p.factors.map((f) => (
            <li key={f.factor}>
              {FACTOR_LABEL[f.factor] ?? f.factor}: +{f.contribution}. {f.detail}{' '}
              <span className="font-mono" style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>({f.source})</span>
            </li>
          ))}
        </ol>
        {p.ti_band_cap_applied && (
          <p style={{ margin: '8px 0 0' }}>Threat-intelligence context added points, but it may not change the band on its own, so the band is unchanged.</p>
        )}
        <p style={{ margin: '8px 0 0', color: 'var(--text-secondary)' }}>
          {p.statement} P1 needs an investigation: the highest score before investigation is {p.max_score}. Rule version{' '}
          <span className="font-mono">{p.priority_version}</span>.
        </p>
      </details>
    </div>
  );
};
