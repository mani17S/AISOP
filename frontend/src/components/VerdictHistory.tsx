/**
 * How the case evidence verdict moved between investigation runs, and why. Each line is a plain difference between two
 * stored runs (records, sources, reasons, rule findings) as returned by the server; nothing is inferred here.
 * Shown only when the case has been investigated more than once.
 */
import React, { useEffect, useState } from 'react';
import { api } from '../services/api';
import { VerdictHistoryRun } from '../types';
import { formatInstant } from '../utils/time';
import { useTimeZone } from '../contexts/TimeZoneContext';

const LABEL: Record<string, string> = { sufficient: 'Sufficient', limited: 'Limited', insufficient: 'Insufficient' };

/** CONTRADICTORY_EVIDENCE:outcome -> "contradictory evidence (outcome)". */
const plainCode = (code: string): string => {
  const [head, detail] = code.split(':');
  const text = (head ?? '').toLowerCase().replace(/_/g, ' ');
  return detail ? `${text} (${detail})` : text;
};

const n = (count: number, word: string): string => `${count} ${word}${count === 1 ? '' : 's'}`;

export const explainChange = (run: VerdictHistoryRun, previousVerdict: string | null): string => {
  const c = run.change;
  if (!run.digest) return 'This run could not be read, so it is not compared.';
  if (!c) return `First run: ${n(run.digest.records, 'record')} from ${n(Object.keys(run.digest.sources).length, 'source')}.`;
  const parts: string[] = [];
  const from = previousVerdict ? LABEL[previousVerdict] : 'unknown';
  if (c.verdict === 'same') parts.push(`Verdict unchanged (${LABEL[run.digest.verdict]}).`);
  else parts.push(`Verdict ${c.verdict === 'higher' ? 'rose' : 'fell'} from ${from} to ${LABEL[run.digest.verdict]}.`);
  if (c.records_added) parts.push(`${n(c.records_added, 'record')} added.`);
  if (c.records_removed) parts.push(`${n(c.records_removed, 'record')} removed.`);
  if (c.sources_added.length) parts.push(`New source: ${c.sources_added.join(', ')}.`);
  if (c.sources_removed.length) parts.push(`Source gone: ${c.sources_removed.join(', ')}.`);
  if (c.reasons_added.length) parts.push(`Newly noted: ${c.reasons_added.map(plainCode).join('; ')}.`);
  if (c.reasons_resolved.length) parts.push(`Resolved: ${c.reasons_resolved.map(plainCode).join('; ')}.`);
  if (c.techniques_added.length) parts.push(`New rule findings: ${c.techniques_added.join(', ')}.`);
  if (c.techniques_removed.length) parts.push(`Findings no longer matched: ${c.techniques_removed.join(', ')}.`);
  if (parts.length === 1 && c.verdict === 'same') parts.push('Same evidence as the run before.');
  return parts.join(' ');
};

export const VerdictHistory: React.FC<{ caseId: string; refreshKey?: string; initialRuns?: VerdictHistoryRun[] }> = ({ caseId, refreshKey, initialRuns }) => {
  const { zone } = useTimeZone();
  const [runs, setRuns] = useState<VerdictHistoryRun[] | null>(initialRuns ?? null);

  useEffect(() => {
    if (initialRuns) return;
    let live = true;
    api.getVerdictHistory(caseId).then((h) => { if (live) setRuns(h.runs); }).catch(() => { if (live) setRuns(null); });
    return () => { live = false; };
  }, [caseId, refreshKey, initialRuns]);

  if (!runs || runs.length < 2) return null;
  return (
    <section className="case-verdict" aria-labelledby="verdict-history-title">
      <h3 id="verdict-history-title">How the verdict changed</h3>
      <ol className="verdict-history">
        {runs.map((run, i) => {
          const previous = runs.slice(i + 1).find((r) => r.digest)?.verdict ?? null;
          const verdict = run.verdict ?? 'none';
          return (
            <li key={run.investigation_id}>
              <span className={`verdict-badge verdict-badge--${verdict}`}>
                <span className="verdict-glyph" aria-hidden="true" />
                {run.verdict ? LABEL[run.verdict] : 'Unknown'}
              </span>
              <span className="case-verdict-meta">
                {formatInstant(run.created_at, zone)}{run.actor ? `, run by ${run.actor}` : ''}
              </span>
              <p>{explainChange(run, previous)}</p>
            </li>
          );
        })}
      </ol>
      <p className="case-verdict-meta">Each line compares stored runs: records, sources, reasons and rule findings. Nothing here is inferred.</p>
    </section>
  );
};
