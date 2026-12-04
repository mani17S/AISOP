/**
 * Evidence integrity check for a case: re-hash every preserved raw record and compare with the digest recorded at
 * ingestion. Shows unchanged / changed / missing counts, the exhibit reference of any failing record, and the past
 * checks (each is in the case audit log). Raw content is never shown or returned.
 */
import React, { useEffect, useState } from 'react';
import { api } from '../services/api';
import { IntegrityCheck, IntegrityHistoryItem } from '../types';
import { useTimeZone } from '../contexts/TimeZoneContext';
import { formatInstant } from '../utils/time';

const RecordList: React.FC<{ ids: string[] }> = ({ ids }) => (
  <>
    {ids.map((id, i) => (
      <React.Fragment key={id}>
        {i > 0 ? ', ' : ''}<span className="mono" title={id}>{id.slice(0, 8)}</span>
      </React.Fragment>
    ))}
  </>
);

const ANCHOR_TEXT: Record<string, string> = {
  matches: 'Matches the evidence fingerprint the last investigation stored in the audit log, so no record and digest were rewritten since then.',
  differs: 'Differs from the evidence fingerprint the last investigation stored in the audit log. Either evidence was added or removed since that investigation, or a record and its digest were rewritten. Re-run the investigation only if you know the evidence changed.',
  no_investigation: 'No investigation has been run yet, so there is no audit-log fingerprint to compare with.',
  not_checked_truncated: 'Not compared: only the first 5,000 records were checked.',
};

export const EvidenceIntegrity: React.FC<{ caseId: string; initialResult?: IntegrityCheck; initialHistory?: IntegrityHistoryItem[] }> = ({ caseId, initialResult, initialHistory }) => {
  const { zone } = useTimeZone();
  const [result, setResult] = useState<IntegrityCheck | null>(initialResult ?? null);
  const [history, setHistory] = useState<IntegrityHistoryItem[]>(initialHistory ?? []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialHistory) return;
    let live = true;
    api.getIntegrityHistory(caseId).then((h) => { if (live) setHistory(h.checks); }).catch(() => undefined);
    return () => { live = false; };
  }, [caseId, initialHistory]);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const out = await api.checkEvidenceIntegrity(caseId);
      setResult(out);
      setHistory((await api.getIntegrityHistory(caseId)).checks);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The integrity check could not be completed.');
    } finally {
      setBusy(false);
    }
  };

  const failing = result ? result.changed.length + result.missing.length : 0;
  const anchorBad = result?.anchor?.status === 'differs';
  const badge = !result ? '' : failing ? `${failing} record${failing === 1 ? '' : 's'} failed`
    : result.truncated ? 'First 5,000 unchanged, the rest not checked'
    : anchorBad ? 'Records unchanged, fingerprint differs' : 'All records unchanged';
  return (
    <section className="case-verdict" aria-labelledby="integrity-title">
      <div className="case-verdict-head" style={{ justifyContent: 'space-between' }}>
        <h3 id="integrity-title" style={{ margin: 0 }}>Evidence integrity</h3>
        <button className="btn btn-secondary" disabled={busy} onClick={() => void run()}>
          {busy ? 'Checking...' : 'Verify evidence integrity'}
        </button>
      </div>
      <p className="case-verdict-meta">
        Recomputes the SHA-256 of every stored raw record in this case and compares it with the value recorded when it arrived.
      </p>
      {error && <div className="alert-box alert-error" role="alert">{error}</div>}
      {result && (
        <div role="status">
          <p className="case-verdict-head">
            <span className={`verdict-badge verdict-badge--${failing ? 'insufficient' : result.truncated || anchorBad ? 'limited' : 'sufficient'}`}>
              <span className="verdict-glyph" aria-hidden="true" />
              {badge}
            </span>
            <span className="case-verdict-what">
              {result.unchanged} of {result.records} unchanged since ingestion{result.truncated ? ' (first 5,000 checked)' : ''}
            </span>
          </p>
          {result.changed.length > 0 && (
            <p className="case-verdict-meta"><strong>Changed after ingestion:</strong> <RecordList ids={result.changed} /></p>
          )}
          {result.missing.length > 0 && (
            <p className="case-verdict-meta"><strong>Raw record or digest missing:</strong> <RecordList ids={result.missing} /></p>
          )}
          {result.anchor && <p className="case-verdict-meta"><strong>Audit-log fingerprint:</strong> {ANCHOR_TEXT[result.anchor.status]}
            {result.anchor.analysis_version_changed ? ' The analysis rules have been updated since that investigation, so it is out of date; the evidence itself is unchanged. Re-run the investigation to refresh it.' : ''}</p>}
          <p className="case-verdict-meta">{result.limitation}</p>
        </div>
      )}
      {history.length > 0 && (
        <details>
          <summary className="case-verdict-meta">Previous checks ({history.length})</summary>
          <ul className="case-verdict-reasons">
            {history.map((h, i) => (
              <li key={`${h.checked_at}-${i}`}>
                {h.checked_at ? formatInstant(h.checked_at, zone) : 'Unknown time'}{h.checked_by ? `, by ${h.checked_by}` : ''}:{' '}
                {h.unchanged} of {h.records} unchanged{h.changed ? `, ${h.changed} changed` : ''}{h.missing ? `, ${h.missing} missing` : ''}
                {h.truncated ? ' (first 5,000 only)' : ''}{h.anchor === 'differs' ? '; fingerprint differed' : h.anchor === 'matches' ? '; fingerprint matched' : ''}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
};
