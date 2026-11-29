/**
 * Conclusion stress test: which findings and verdict survive losing one evidence source.
 * Started by the analyst, deterministic, nothing stored. All values come from the server.
 */
import React, { useState } from 'react';
import { api } from '../services/api';
import { StressTestResult } from '../types';

const verdictWord = (v: string | null): string => (v ? v.charAt(0).toUpperCase() + v.slice(1) : 'No verdict');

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
        Removes one evidence source at a time and applies the same rules again. No language model is used and nothing is saved.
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
          </p>
          {result.findings.length === 0 ? (
            <p>No detection rule matched, so there is no finding to test.</p>
          ) : (
            <table className="data-table table-stack">
              <thead>
                <tr><th>Finding</th><th>Lost without</th></tr>
              </thead>
              <tbody>
                {result.findings.map((f) => (
                  <tr key={f.technique_id}>
                    <td data-label="Finding"><span className="mono">{f.technique_id}</span> {f.technique_name}</td>
                    <td data-label="Lost without">{f.depends_on.length ? f.depends_on.join(', ') : 'Survives losing any single source'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <table className="data-table table-stack" style={{ marginTop: '16px' }}>
            <thead>
              <tr><th>Source removed</th><th>Records</th><th>Verdict without it</th><th>Findings lost</th></tr>
            </thead>
            <tbody>
              {result.without.map((w) => (
                <tr key={w.source}>
                  <td data-label="Source removed" className="mono">{w.source}</td>
                  <td data-label="Records">{w.records_removed}</td>
                  <td data-label="Verdict without it">{verdictWord(w.verdict)}</td>
                  <td data-label="Findings lost">{w.lost.length ? w.lost.join(', ') : 'None'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p style={{ color: 'var(--text-muted)', fontSize: '12px', marginTop: '8px' }}>{result.limitation}</p>
        </div>
      )}
    </section>
  );
};
