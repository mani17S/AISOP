/**
 * Conclusion stress test: which findings and verdict survive losing evidence sources.
 * Started by the analyst, deterministic, nothing stored. All values come from the server.
 */
import React, { useState } from 'react';
import { api } from '../services/api';
import { StressTestResult } from '../types';

const verdictWord = (v: string | null): string => (v ? v.charAt(0).toUpperCase() + v.slice(1) : 'No verdict');
const plural = (n: number, word: string): string => `${n} ${word}${n === 1 ? '' : 's'}`;

const lostWithout = (f: StressTestResult['findings'][number], pairsTested: boolean): string => {
  if (f.depends_on.length === 1) return f.depends_on.join('');
  if (f.depends_on.length) return `Any one of: ${f.depends_on.join(', ')}`;
  if (f.lost_with_pairs.length) return `Only two together: ${f.lost_with_pairs.map((p) => p.join(' and ')).join('; ')}`;
  return pairsTested ? 'Survives losing any one or two sources' : 'Survives losing any single source';
};

export const StressTest: React.FC<{ caseId: string; initialResult?: StressTestResult }> = ({ caseId, initialResult }) => {
  const [result, setResult] = useState<StressTestResult | null>(initialResult ?? null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.stressTestCase(caseId));
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The stress test could not be completed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <section aria-labelledby="stress-title" style={{ margin: '24px 0' }}>
      <h3 id="stress-title">Stress test the findings</h3>
      <p style={{ color: 'var(--text-secondary)', margin: '4px 0 12px' }}>
        Removes evidence sources, one and then two at a time, and applies the same rules again. No language model is used and nothing is saved.
      </p>
      <button className="btn btn-secondary" disabled={busy} onClick={() => void run()}>
        {busy ? 'Testing...' : result ? 'Run the stress test again' : 'Run stress test'}
      </button>
      {error && <div className="alert-box alert-error" role="alert">{error}</div>}
      {result && result.without.length === 0 && <p role="status">This case has no usable evidence to test.</p>}
      {result && result.without.length > 0 && (
        <div role="status">
          <p style={{ margin: '12px 0' }}>
            With every source included ({result.without.length}), the verdict is <strong>{verdictWord(result.baseline.verdict)}</strong>.
            {result.records_not_tested > 0 &&
              ` ${plural(result.records_not_tested, 'record')} (analyst notes, undated or rejected) stayed in every run and ${result.records_not_tested === 1 ? 'was' : 'were'} not tested.`}
          </p>
          {result.findings.length === 0 ? (
            <p>No detection rule matched, so there is no finding to test.</p>
          ) : (
            <table className="data-table table-stack">
              <thead>
                <tr><th>Finding</th><th>Supported by</th><th>Lost without</th></tr>
              </thead>
              <tbody>
                {result.findings.map((f) => (
                  <tr key={f.technique_id}>
                    <td data-label="Finding"><span className="mono">{f.technique_id}</span> {f.technique_name}</td>
                    <td data-label="Supported by">{plural(f.support.records, 'record')} from {plural(f.support.sources.length, 'source')}</td>
                    <td data-label="Lost without">{lostWithout(f, result.pairs.tested)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <table className="data-table table-stack" style={{ marginTop: '16px' }}>
            <thead>
              <tr><th>Source removed</th><th>Records</th><th>Verdict without it</th><th>Incidents</th><th>Findings lost</th></tr>
            </thead>
            <tbody>
              {result.without.map((w) => (
                <tr key={w.source}>
                  <td data-label="Source removed" className="mono">{w.source}</td>
                  <td data-label="Records">{w.records_removed}</td>
                  <td data-label="Verdict without it">
                    {verdictWord(w.verdict)}
                    {w.change === 'higher' && ' (higher only because limiting or conflicting evidence was removed, not stronger support)'}
                  </td>
                  <td data-label="Incidents">{w.incidents}</td>
                  <td data-label="Findings lost">{w.lost.length ? w.lost.join(', ') : 'None'}{w.gained.length > 0 && `. Appears: ${w.gained.join(', ')}`}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p style={{ color: 'var(--text-muted)', fontSize: '12px', marginTop: '8px' }}>
            {result.pairs.reason ? `Pairs not tested. ${result.pairs.reason} ` : ''}{result.limitation}
          </p>
        </div>
      )}
    </section>
  );
};
