/**
 * Security: what this server observed being done to it (rejected keys, lockouts, probes of paths that do not exist, oversized
 * or malformed requests, role refusals), counted per source address. Security admin only: the server refuses everyone else.
 *
 * This page shows what ONE server process saw. It is not a firewall log and a quiet page does not prove nothing happened; the
 * page says so in plain words rather than implying coverage it does not have.
 */

import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import { api } from '../services/api';
import { SecurityAlert, SecurityOverview } from '../types';
import { SetupNotice, isAuthMessage } from '../components/SetupNotice';
import { useTimeZone } from '../contexts/TimeZoneContext';
import { formatInstant } from '../utils/time';

export const KIND_LABELS: Record<string, string> = {
  auth_failed: 'Rejected API key',
  auth_locked_out: 'Locked out after repeated bad keys',
  rate_limited: 'Rate limited',
  forbidden: 'Refused: role not allowed',
  unknown_path: 'Probe of a path that does not exist',
  method_not_allowed: 'Wrong HTTP method',
  payload_too_large: 'Request too large',
  unsupported_media_type: 'Unsupported content type',
  malformed_request: 'Malformed request',
};

export const kindLabel = (kind: string): string => KIND_LABELS[kind] ?? kind;

const WINDOWS: { hours: number; label: string }[] = [
  { hours: 1, label: 'Last hour' },
  { hours: 24, label: 'Last 24 hours' },
  { hours: 168, label: 'Last 7 days' },
];

interface SecurityProps {
  /** Tests render the page with data already loaded, as the other pages do. */
  initialOverview?: SecurityOverview | null;
  initialError?: string | null;
}

/** One bar per hour. Accessible name states the total and the peak; the same numbers are available as a table below. */
const HourlyBars: React.FC<{ data: SecurityOverview['timeline'] }> = ({ data }) => {
  const { zone } = useTimeZone();
  const max = Math.max(1, ...data.map((d) => d.count));
  const first = data[0];
  const last = data[data.length - 1];
  const peak = data.reduce((best, d) => (d.count > best.count ? d : best), first ?? { hour: '', count: 0 });
  const total = data.reduce((sum, d) => sum + d.count, 0);
  const W = 720;
  const H = 120;
  const gap = data.length > 60 ? 1 : 3;
  const bar = Math.max(1, (W - gap * (data.length - 1)) / Math.max(1, data.length));
  const summary =
    total === 0
      ? 'No suspicious requests in this window.'
      : `${total} suspicious requests over ${data.length} hours. The busiest hour started ${formatInstant(peak.hour, zone)} with ${peak.count}.`;
  return (
    <figure className="sec-chart">
      <svg viewBox={`0 0 ${W} ${H + 4}`} role="img" aria-label={summary} preserveAspectRatio="none">
        <line x1="0" y1={H} x2={W} y2={H} className="sec-chart-axis" />
        <line x1="0" y1={H / 2} x2={W} y2={H / 2} className="sec-chart-grid" />
        {data.map((d, i) => {
          const h = d.count === 0 ? 0 : Math.max(2, (d.count / max) * (H - 4));
          return <rect key={d.hour} x={i * (bar + gap)} y={H - h} width={bar} height={h} className="sec-chart-bar" />;
        })}
      </svg>
      <figcaption className="sec-chart-caption">
        <span>{first ? formatInstant(first.hour, zone) : ''}</span>
        <span>Peak {peak.count} per hour</span>
        <span>{last ? formatInstant(last.hour, zone) : ''}</span>
      </figcaption>
    </figure>
  );
};

const SEVERITY_LABEL: Record<SecurityAlert['severity'], string> = { critical: 'Critical', high: 'High', medium: 'Medium' };

/** Same bounds as the backend AlertAcknowledgeRequest.reason (trimmed, 5 to 500 characters). */
export const ACK_REASON_MIN = 5;
export const ACK_REASON_MAX = 500;

/**
 * Acknowledge one alert: a button that reveals a required reason, then Confirm or Cancel. The server checks the role, the alert
 * and the reason again; its refusal is shown and announced.
 */
const AcknowledgeControl: React.FC<{ alert: SecurityAlert; onAcknowledged: () => void }> = ({ alert, onAcknowledged }) => {
  const fieldId = useId();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const startRef = useRef<HTMLButtonElement>(null);
  const reasonRef = useRef<HTMLTextAreaElement>(null);

  const start = () => {
    setOpen(true);
    setError(null);
    setTimeout(() => reasonRef.current?.focus(), 0);
  };

  const cancel = () => {
    setOpen(false);
    setReason('');
    setFieldError(null);
    setError(null);
    setTimeout(() => startRef.current?.focus(), 0);
  };

  const confirm = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = reason.trim();
    setError(null);
    if (trimmed.length < ACK_REASON_MIN) {
      setFieldError(`Give a reason of at least ${ACK_REASON_MIN} characters.`);
      reasonRef.current?.focus();
      return;
    }
    setFieldError(null);
    setBusy(true);
    try {
      await api.acknowledgeSecurityAlert(alert.id, trimmed);
      onAcknowledged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The alert could not be acknowledged.');
      setBusy(false);
    }
  };

  const helpId = `${fieldId}-help`;
  const errorId = `${fieldId}-error`;

  if (!open) {
    return (
      <div className="sec-ack">
        <button ref={startRef} type="button" className="btn btn-secondary" onClick={start} aria-label={`Acknowledge: ${alert.title}`}>
          Acknowledge
        </button>
        {error && <p className="sec-ack-error" role="alert">{error}</p>}
      </div>
    );
  }

  return (
    <form className="sec-ack" onSubmit={(e) => void confirm(e)} noValidate>
      <label className="field-label" htmlFor={`${fieldId}-reason`}>
        Reason for acknowledging
      </label>
      <textarea
        id={`${fieldId}-reason`}
        ref={reasonRef}
        className="input-field"
        rows={2}
        required
        minLength={ACK_REASON_MIN}
        maxLength={ACK_REASON_MAX}
        value={reason}
        aria-invalid={fieldError ? true : undefined}
        aria-describedby={fieldError ? `${errorId} ${helpId}` : helpId}
        onChange={(e) => setReason(e.target.value)}
      />
      <p id={helpId} className="sec-ack-help">
        Required, {ACK_REASON_MIN} to {ACK_REASON_MAX} characters. {reason.length} of {ACK_REASON_MAX} used. New activity raises the alert again.
      </p>
      {fieldError && <p id={errorId} className="sec-ack-error" role="alert">{fieldError}</p>}
      {error && <p className="sec-ack-error" role="alert">{error}</p>}
      <div className="sec-ack-actions">
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? 'Acknowledging' : 'Confirm'}
        </button>
        <button type="button" className="btn btn-secondary" disabled={busy} onClick={cancel}>
          Cancel
        </button>
      </div>
    </form>
  );
};

/** One alert about AISOP itself: what happened, why it matters, what to do. The severity is always written, never only coloured. */
const AlertCard: React.FC<{ alert: SecurityAlert; onAcknowledged?: () => void }> = ({ alert, onAcknowledged }) => {
  const { zone } = useTimeZone();
  const ack = alert.acknowledged ?? null;
  return (
    <article className={`sec-alert sec-alert-${alert.severity}`} aria-label={`${SEVERITY_LABEL[alert.severity]}: ${alert.title}`}>
      <header className="sec-alert-head">
        <span className="sec-alert-sev">
          <span className="sec-alert-mark" aria-hidden="true" />
          {SEVERITY_LABEL[alert.severity]}
        </span>
        <h3 className="sec-alert-title">{alert.title}</h3>
      </header>
      <dl className="sec-alert-body">
        <dt>What happened</dt>
        <dd>{alert.what_happened}</dd>
        <dt>Why it matters</dt>
        <dd>{alert.why_it_matters}</dd>
        <dt>What to do</dt>
        <dd>{alert.recommended_action}</dd>
      </dl>
      <p className="sec-alert-meta">
        {formatInstant(alert.first_seen, zone)} to {formatInstant(alert.last_seen, zone)}. {alert.count} request{alert.count === 1 ? '' : 's'}.
      </p>
      {ack ? (
        <dl className="sec-alert-body sec-ack-record">
          <dt>Acknowledged by</dt>
          <dd>{ack.by}</dd>
          <dt>When</dt>
          <dd>{formatInstant(ack.at, zone)}</dd>
          <dt>Reason</dt>
          <dd className="sec-ack-reason">{ack.reason}</dd>
        </dl>
      ) : (
        onAcknowledged && <AcknowledgeControl alert={alert} onAcknowledged={onAcknowledged} />
      )}
    </article>
  );
};

export const Security: React.FC<SecurityProps> = ({ initialOverview, initialError }) => {
  const { zone } = useTimeZone();
  const [hours, setHours] = useState<number>(24);
  const [data, setData] = useState<SecurityOverview | null>(initialOverview ?? null);
  const [error, setError] = useState<string | null>(initialError ?? null);
  const [loading, setLoading] = useState<boolean>(initialOverview === undefined && initialError === undefined);
  const skipFirstLoad = useRef<boolean>(initialOverview !== undefined || initialError !== undefined);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.getSecurityOverview(hours));
    } catch (e) {
      setData(null);
      setError(e instanceof Error ? e.message : 'The security overview could not be loaded.');
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => {
    if (skipFirstLoad.current) {
      skipFirstLoad.current = false;
      return;
    }
    void load();
  }, [load]);

  const [announcement, setAnnouncement] = useState<string>('');
  const alertsHeadingRef = useRef<HTMLHeadingElement>(null);

  const acknowledged = async () => {
    await load();
    setAnnouncement('Alert acknowledged. It is listed under Acknowledged until new activity raises it again.');
    alertsHeadingRef.current?.focus();
  };

  const maxKind = Math.max(1, ...(data?.totals_by_kind ?? []).map((k) => k.count));
  const openAlerts = (data?.alerts ?? []).filter((a) => !a.acknowledged);
  const acknowledgedAlerts = (data?.alerts ?? []).filter((a) => a.acknowledged);

  return (
    <div className="security-page">
      <div className="page-header">
        <div>
          <h1>Security</h1>
          <p className="page-header-sub">What this server observed being done to it</p>
        </div>
        <div className="toolbar" style={{ margin: 0 }}>
          <label className="visually-hidden" htmlFor="security-window">
            Time window
          </label>
          <select id="security-window" className="select-input" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {WINDOWS.map((w) => (
              <option key={w.hours} value={w.hours}>
                {w.label}
              </option>
            ))}
          </select>
          <button className="btn btn-secondary" onClick={() => void load()} disabled={loading}>
            Refresh
          </button>
        </div>
      </div>

      <p className="visually-hidden" role="status" aria-live="polite">
        {announcement}
      </p>

      {error && (isAuthMessage(error) ?<SetupNotice message={error} /> : <div className="alert-box alert-error" role="alert">{error}</div>)}

      {loading && !data && <div className="sec-empty">Reading the security log...</div>}

      {data && (
        <>
          <section className="sec-block sec-alerts" aria-labelledby="sec-alerts-title">
            <h2 id="sec-alerts-title" className="sec-h2" ref={alertsHeadingRef} tabIndex={-1}>
              Platform security alerts {openAlerts.length > 0 && <span className="sec-count">({openAlerts.length})</span>}
            </h2>
            <p className="sec-alerts-note">{data.alerts_note}</p>
            {data.alerts.length === 0 ? (
              <div className="sec-empty sec-empty-small">
                No platform security alerts in this window. That is what this server saw; it does not prove nothing else happened.
              </div>
            ) : openAlerts.length === 0 ? (
              <div className="sec-empty sec-empty-small">Every alert in this window is acknowledged. New activity on any of them raises it again.</div>
            ) : (
              openAlerts.map((a) => <AlertCard key={a.id} alert={a} onAcknowledged={() => void acknowledged()} />)
            )}
            {acknowledgedAlerts.length > 0 && (
              <details className="sec-details sec-acknowledged">
                <summary>Acknowledged ({acknowledgedAlerts.length})</summary>
                <p className="sec-alerts-note">
                  These alerts were reviewed by a security admin. If the same activity continues after the acknowledgement, the alert
                  returns to the list above.
                </p>
                {acknowledgedAlerts.map((a) => (
                  <AlertCard key={a.id} alert={a} />
                ))}
              </details>
            )}
          </section>

          <section className="sec-summary" aria-label="Summary">
            <div>
              <div className="sec-total">{data.total_events}</div>
              <div className="sec-total-label">suspicious requests in the window</div>
            </div>
            <div className="sec-window">
              {formatInstant(data.window_start, zone)} to {formatInstant(data.window_end, zone)}
              <br />
              from {data.top_sources.length} source{data.top_sources.length === 1 ? '' : 's'} shown below
            </div>
          </section>

          {(data.truncated || data.not_recorded_since_start > 0) && (
            <div className="alert-box alert-info" role="status">
              {data.truncated && <div>This window held more records than the page reads, so the totals are a lower bound.</div>}
              {data.not_recorded_since_start > 0 && (
                <div>
                  {data.not_recorded_since_start} events were not recorded since the server started because the log was full. A flood
                  is under way or recent.
                </div>
              )}
            </div>
          )}

          {data.total_events === 0 ? (
            <div className="sec-empty">
              No suspicious requests were recorded in this window. That is what this server saw; it does not prove nothing else
              happened.
            </div>
          ) : (
            <>
              <section aria-labelledby="sec-timeline-title" className="sec-block">
                <h2 id="sec-timeline-title" className="sec-h2">Requests over time</h2>
                <HourlyBars data={data.timeline} />
                <details className="sec-details">
                  <summary>Show the hourly counts as a table</summary>
                  <table className="data-table sec-small-table">
                    <thead>
                      <tr>
                        <th>Hour starting</th>
                        <th style={{ textAlign: 'right' }}>Requests</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.timeline.map((t) => (
                        <tr key={t.hour}>
                          <td>{formatInstant(t.hour, zone)}</td>
                          <td style={{ textAlign: 'right' }}>{t.count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </details>
              </section>

              <section aria-labelledby="sec-kind-title" className="sec-block">
                <h2 id="sec-kind-title" className="sec-h2">What was attempted</h2>
                <ul className="sec-ranked">
                  {data.totals_by_kind.map((k) => (
                    <li key={k.kind}>
                      <span className="sec-ranked-label">{kindLabel(k.kind)}</span>
                      <span className="sec-ranked-track" aria-hidden="true">
                        <span className="sec-ranked-fill" style={{ width: `${Math.max(2, (k.count / maxKind) * 100)}%` }} />
                      </span>
                      <span className="sec-ranked-count">{k.count}</span>
                    </li>
                  ))}
                </ul>
              </section>

              <div className="sec-two">
                <section aria-labelledby="sec-sources-title" className="sec-block">
                  <h2 id="sec-sources-title" className="sec-h2">Busiest sources</h2>
                  <table className="data-table sec-small-table">
                    <thead>
                      <tr>
                        <th>Source address</th>
                        <th>Mostly</th>
                        <th style={{ textAlign: 'right' }}>Requests</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.top_sources.map((s) => (
                        <tr key={s.source_ip}>
                          <td className="font-mono">{s.source_ip}</td>
                          <td>{s.kinds.map((k) => kindLabel(k.kind)).join(', ')}</td>
                          <td style={{ textAlign: 'right' }}>{s.count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </section>

                <section aria-labelledby="sec-paths-title" className="sec-block">
                  <h2 id="sec-paths-title" className="sec-h2">Most requested paths</h2>
                  <table className="data-table sec-small-table">
                    <thead>
                      <tr>
                        <th>Path</th>
                        <th>Kind</th>
                        <th style={{ textAlign: 'right' }}>Requests</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.top_paths.map((p) => (
                        <tr key={`${p.kind}:${p.path}`}>
                          <td className="font-mono sec-path">{p.path}</td>
                          <td>{kindLabel(p.kind)}</td>
                          <td style={{ textAlign: 'right' }}>{p.count}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </section>
              </div>

              <section aria-labelledby="sec-recent-title" className="sec-block">
                <h2 id="sec-recent-title" className="sec-h2">Most recent</h2>
                <div className="table-container">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Minute</th>
                        <th>Kind</th>
                        <th>Request</th>
                        <th>Source</th>
                        <th style={{ textAlign: 'right' }}>Count</th>
                        <th>Client</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent.map((r, i) => (
                        <tr key={`${r.time}:${r.kind}:${r.source_ip}:${r.path}:${i}`}>
                          <td style={{ whiteSpace: 'nowrap' }}>{formatInstant(r.time, zone)}</td>
                          <td>{kindLabel(r.kind)}</td>
                          <td className="font-mono sec-path">
                            {r.method} {r.path} ({r.status_code})
                          </td>
                          <td className="font-mono">{r.source_ip}</td>
                          <td style={{ textAlign: 'right' }}>{r.count}</td>
                          <td className="sec-agent">{r.user_agent ?? ''}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </>
          )}

          <section className="sec-notes" aria-label="How to read this page">
            <h2 className="sec-h2">How to read this page</h2>
            <ul>
              {data.notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </section>
        </>
      )}
    </div>
  );
};
