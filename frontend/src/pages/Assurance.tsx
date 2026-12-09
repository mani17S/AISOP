/**
 * Assurance: how a verdict is decided, what the system is allowed to do, what was measured and what it does not do.
 *
 * Every value on this page comes from GET /api/v1/assurance or GET /api/v1/assurance/gate-check. Nothing is computed or
 * filled in here: a field the server did not send is written "Unavailable", never guessed. Every string from the server is
 * rendered as text. Section tags say whether a value was computed now ("Live") or read from a recorded evaluation file.
 */

import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import { api } from '../services/api';
import { ApiError } from '../services/errors';
import {
  AssuranceEvaluation,
  AssuranceOverview,
  GateCheckResult,
  GateCheckScenario,
} from '../types';
import { SetupNotice, isAuthMessage } from '../components/SetupNotice';
import { VerdictBadge } from '../components/VerdictBadge';
import { CheckIcon } from '../components/Icons';
import { useTimeZone } from '../contexts/TimeZoneContext';
import { formatInstant } from '../utils/time';

const UNAVAILABLE = 'Unavailable';

/** A server value as display text. Objects and arrays are never rendered raw (React would throw on an object). */
export const asText = (value: unknown, empty: string = UNAVAILABLE): string => {
  if (value === null || value === undefined) return empty;
  if (typeof value === 'string') return value.trim() === '' ? empty : value;
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : empty;
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  return empty;
};

const list = <T,>(value: T[] | null | undefined): T[] => (Array.isArray(value) ? value.filter((v) => v !== null && v !== undefined) : []);

const humanize = (key: string): string => {
  const words = key.replace(/_/g, ' ').trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : key;
};

/** Error state for a load or a gate run. A 403 is a role refusal, which is a fact about the key, not a fault. */
export interface PageError {
  message: string;
  forbidden: boolean;
}

export const toPageError = (e: unknown, fallback: string): PageError => {
  if (e instanceof ApiError) return { message: e.message, forbidden: e.kind === 'forbidden' };
  if (e instanceof Error) return { message: e.message || fallback, forbidden: false };
  if (typeof e === 'string') return { message: e, forbidden: false };
  return { message: fallback, forbidden: false };
};

const FORBIDDEN_TEXT = "The server refused this key's role for the Assurance page. Sensor (ingest) keys cannot read it.";

const ErrorNotice: React.FC<{ error: PageError }> = ({ error }) => {
  if (error.forbidden) {
    return (
      <div className="alert-box alert-info" role="status">
        {FORBIDDEN_TEXT}
      </div>
    );
  }
  if (isAuthMessage(error.message)) return <SetupNotice message={error.message} />;
  return (
    <div className="alert-box alert-error" role="alert">
      {error.message}
    </div>
  );
};

/** Section heading with its provenance: "Live" for values computed now, or the recorded file and date. */
const SectionHead: React.FC<{ id: string; title: string; provenance: string }> = ({ id, title, provenance }) => (
  <header className="asr-head">
    <h2 id={id} className="asr-h2">
      {title}
    </h2>
    <span className="asr-prov">{provenance}</span>
  </header>
);

// ── 1. Gate ─────────────────────────────────────────────────────────────────────────────────────────────────

const VERDICTS = ['sufficient', 'limited', 'insufficient'] as const;
type Verdict = (typeof VERDICTS)[number];
const toVerdict = (v: unknown): Verdict | null => {
  const lower = typeof v === 'string' ? v.trim().toLowerCase() : '';
  return (VERDICTS as readonly string[]).includes(lower) ? (lower as Verdict) : null;
};

const VERDICT_WORD: Record<Verdict, string> = { sufficient: 'Sufficient', limited: 'Limited', insufficient: 'Insufficient' };

const ScenarioVerdict: React.FC<{ verdict: unknown; ruleVersion: string | null | undefined }> = ({ verdict, ruleVersion }) => {
  const v = toVerdict(verdict);
  if (!v) return <span className="asr-muted">{asText(verdict)}</span>;
  return (
    <VerdictBadge
      item={{
        sufficiency_verdict: v,
        sufficiency_rule_version: ruleVersion ?? null,
        sufficiency_assessed_at: null,
        sufficiency_incidents_truncated: false,
      }}
      title={`Verdict of the gate on this fixed scenario${ruleVersion ? `, rule ${ruleVersion}` : ''}. Not a case result.`}
    />
  );
};

const ExpectedMark: React.FC<{ scenario: GateCheckScenario }> = ({ scenario }) => {
  const expected = toVerdict(scenario.expected_verdict);
  const expectedText = expected ? VERDICT_WORD[expected] : asText(scenario.expected_verdict);
  if (scenario.matches_expected === true) {
    return (
      <span className="asr-match">
        <CheckIcon />
        <span>Matches expected ({expectedText})</span>
      </span>
    );
  }
  if (scenario.matches_expected === false) {
    return <span className="asr-mismatch">Differs from expected ({expectedText})</span>;
  }
  return <span className="asr-muted">Expected {expectedText}; match not reported</span>;
};

const CONTRAST_IDS = ['independent_sources', 'relayed_copies', 'same_submitter'];

/** The three provenance scenarios side by side: one verdict each, as the server returned it. Shown only when present. */
const ProvenanceContrast: React.FC<{ scenarios: GateCheckScenario[]; ruleVersion: string | null | undefined }> = ({ scenarios, ruleVersion }) => {
  const picked = CONTRAST_IDS.map((id) => scenarios.find((s) => s.id === id)).filter((s): s is GateCheckScenario => Boolean(s));
  if (picked.length < 2 || !picked.some((s) => s.id === 'independent_sources')) return null;
  return (
    <section className="asr-contrast" aria-labelledby="asr-contrast-title">
      <h3 id="asr-contrast-title" className="asr-h3">
        Independent sources compared with copies of one source
      </h3>
      <ul className="asr-contrast-list">
        {picked.map((s, i) => (
          <li key={`${asText(s.id, '')}-${i}`} className="asr-contrast-item">
            <span className="asr-contrast-title">{asText(s.title ?? s.id)}</span>
            <ScenarioVerdict verdict={s.verdict} ruleVersion={ruleVersion} />
            <span className="asr-contrast-why">{asText(s.what_it_shows, '')}</span>
          </li>
        ))}
      </ul>
    </section>
  );
};

const GateCheckTable: React.FC<{ result: GateCheckResult }> = ({ result }) => {
  const scenarios = list(result.scenarios);
  const titleOf = (id: string | null | undefined): string => {
    const found = scenarios.find((s) => s.id === id);
    return asText(found?.title ?? id);
  };
  if (scenarios.length === 0) {
    return <p className="asr-empty">The server ran the gate but returned no scenarios.</p>;
  }
  return (
    <>
      <ProvenanceContrast scenarios={scenarios} ruleVersion={result.rule_version} />
      <div className="table-container asr-table-wrap">
        <table className="data-table asr-table asr-gate-table">
          <caption className="visually-hidden">Gate verdict for each fixed scenario, with the reason codes and the expected verdict</caption>
          <thead>
            <tr>
              <th scope="col">Scenario</th>
              <th scope="col">Verdict</th>
              <th scope="col">Reason codes</th>
              <th scope="col">Expected</th>
              <th scope="col">What it shows</th>
            </tr>
          </thead>
          <tbody>
            {scenarios.map((s, i) => (
              <tr key={`${asText(s.id, '')}-${i}`}>
                <th scope="row" data-label="Scenario" className="asr-scenario">
                  <span className="asr-scenario-title">{asText(s.title ?? s.id)}</span>
                  {s.setup && <span className="asr-scenario-setup">{asText(s.setup, '')}</span>}
                </th>
                <td data-label="Verdict">
                  <ScenarioVerdict verdict={s.verdict} ruleVersion={result.rule_version} />
                </td>
                <td data-label="Reason codes">
                  {list(s.reason_codes).length === 0 ? (
                    <span className="asr-muted">None reported</span>
                  ) : (
                    <ul className="asr-codes">
                      {list(s.reason_codes).map((c, j) => (
                        <li key={`${asText(c, '')}-${j}`} className="font-mono">
                          {asText(c)}
                        </li>
                      ))}
                    </ul>
                  )}
                </td>
                <td data-label="Expected">
                  <ExpectedMark scenario={s} />
                </td>
                <td data-label="What it shows" className="asr-shows">
                  {asText(s.what_it_shows, '')}
                  {s.compared_with && <span className="asr-compare">Compare with: {titleOf(s.compared_with)}</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
};

/** Plain sentence for the live region: how many scenarios, how many matched, how long it took. */
export const gateSummary = (result: GateCheckResult): string => {
  const scenarios = list(result.scenarios);
  const reported = scenarios.filter((s) => typeof s.matches_expected === 'boolean');
  const matched = reported.filter((s) => s.matches_expected === true).length;
  const duration = typeof result.duration_ms === 'number' && Number.isFinite(result.duration_ms) ? ` in ${result.duration_ms} ms` : '';
  const head = `The gate ran ${scenarios.length} scenario${scenarios.length === 1 ? '' : 's'}${duration}.`;
  const tail = reported.length > 0 ? ` ${matched} of ${reported.length} matched the expected verdict.` : '';
  return head + tail;
};

const GateSection: React.FC<{ data: AssuranceOverview; initialGateCheck?: GateCheckResult | null }> = ({ data, initialGateCheck }) => {
  const { zone } = useTimeZone();
  const [result, setResult] = useState<GateCheckResult | null>(initialGateCheck ?? null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<PageError | null>(null);
  const glossary = list(data.gate?.reason_codes);
  const llmRequired = data.gate?.llm_required;

  const run = async () => {
    setRunning(true);
    setError(null);
    try {
      setResult(await api.runAssuranceGateCheck());
    } catch (e) {
      setError(toPageError(e, 'The gate check could not be run.'));
    } finally {
      setRunning(false);
    }
  };

  return (
    <section className="asr-block asr-gate" aria-labelledby="asr-gate-title">
      <SectionHead id="asr-gate-title" title="How a verdict is decided" provenance="Live" />
      <dl className="asr-facts">
        <div>
          <dt>Rule version</dt>
          <dd className="font-mono">{asText(data.gate?.rule_version)}</dd>
        </div>
        <div>
          <dt>Model needed for a verdict</dt>
          <dd>
            {llmRequired === false
              ? 'No. The gate decides from the evidence alone.'
              : llmRequired === true
                ? 'Yes'
                : UNAVAILABLE}
          </dd>
        </div>
      </dl>
      <p className="asr-lede">
        The button runs the current rule on a fixed set of scenarios on the server and shows each verdict with its reason codes.
      </p>
      <div className="asr-run">
        <button type="button" className="btn btn-primary" onClick={() => void run()} disabled={running} aria-describedby="asr-run-status">
          {running ? 'Running the gate' : 'Run the gate now'}
        </button>
        <div id="asr-run-status" className="asr-run-status" aria-live="polite" aria-atomic="true">
          {running && 'Running the gate on the fixed scenarios.'}
          {!running && result && (
            <>
              {gateSummary(result)} Rule <span className="font-mono">{asText(result.rule_version)}</span>, ran at{' '}
              {formatInstant(result.ran_at ?? null, zone)}.
            </>
          )}
        </div>
      </div>
      {error && <ErrorNotice error={error} />}
      {result ? (
        <GateCheckTable result={result} />
      ) : (
        !running && !error && <p className="asr-empty">No run yet on this page. Press Run the gate now to see the current verdicts.</p>
      )}
      {glossary.length > 0 && (
        <details className="asr-details">
          <summary>Reason codes and what they mean ({glossary.length})</summary>
          <dl className="asr-glossary">
            {glossary.map((r, i) => (
              <div key={`${asText(r.code, '')}-${i}`}>
                <dt className="font-mono">{asText(r.code)}</dt>
                <dd>{asText(r.meaning)}</dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </section>
  );
};

// ── 2. Model ────────────────────────────────────────────────────────────────────────────────────────────────

const LlmSection: React.FC<{ data: AssuranceOverview }> = ({ data }) => {
  const llm = data.llm ?? {};
  const reachable = llm.reachable === true ? 'Reachable' : llm.reachable === false ? 'Not reachable' : 'Unknown';
  return (
    <section className="asr-block" aria-labelledby="asr-llm-title">
      <SectionHead id="asr-llm-title" title="AI model status" provenance="Live" />
      <dl className="asr-facts">
        <div>
          <dt>Provider</dt>
          <dd>{asText(llm.provider)}</dd>
        </div>
        <div>
          <dt>Model</dt>
          <dd className="font-mono">{asText(llm.model)}</dd>
        </div>
        <div>
          <dt>Status</dt>
          <dd>{reachable}</dd>
        </div>
        <div>
          <dt>Fallback</dt>
          <dd>{asText(llm.fallback)}</dd>
        </div>
      </dl>
      {llm.reachable === false && <p className="asr-statement">Running deterministic-only.</p>}
      {(data.gate?.llm_required === false || llm.fallback) && (
        <p className="asr-lede">
          {data.gate?.llm_required === false ? 'Verdicts do not use the model. ' : ''}
          {llm.fallback ? `When the model is not reachable, the report is produced by the ${asText(llm.fallback)} path.` : ''}
        </p>
      )}
    </section>
  );
};

// ── 3. Controls ─────────────────────────────────────────────────────────────────────────────────────────────

const Permission: React.FC<{ value: boolean | null | undefined }> = ({ value }) => {
  if (value === true)
    return (
      <span className="asr-perm asr-perm-yes">
        <CheckIcon />
        <span>Yes</span>
      </span>
    );
  if (value === false) return <span className="asr-perm asr-perm-no">No</span>;
  return <span className="asr-perm asr-muted">Unknown</span>;
};

const ControlsSection: React.FC<{ data: AssuranceOverview }> = ({ data }) => {
  const controls = list(data.controls);
  const roles = list(data.roles);
  const permKeys: string[] = [];
  for (const r of roles) {
    for (const k of Object.keys(r.permissions && typeof r.permissions === 'object' ? r.permissions : {})) {
      if (!permKeys.includes(k)) permKeys.push(k);
    }
  }
  return (
    <section className="asr-block" aria-labelledby="asr-controls-title">
      <SectionHead id="asr-controls-title" title="Controls in force" provenance="Live" />
      {controls.length === 0 ? (
        <p className="asr-empty">The server did not report any controls.</p>
      ) : (
        <div className="table-container asr-table-wrap">
          <table className="data-table asr-table">
            <caption className="visually-hidden">Security controls, their current value and the code that enforces them</caption>
            <thead>
              <tr>
                <th scope="col">Control</th>
                <th scope="col">Value</th>
                <th scope="col">Enforced in</th>
              </tr>
            </thead>
            <tbody>
              {controls.map((c, i) => (
                <tr key={`${asText(c.id, '')}-${i}`}>
                  <th scope="row">{asText(c.name ?? c.id)}</th>
                  <td className="font-mono">{asText(c.value)}</td>
                  <td className="font-mono asr-path">{asText(c.source)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h3 className="asr-h3">What each role may do</h3>
      {roles.length === 0 || permKeys.length === 0 ? (
        <p className="asr-empty">The server did not report the role permissions.</p>
      ) : (
        <div className="table-container asr-table-wrap">
          <table className="data-table asr-table asr-matrix">
            <caption className="visually-hidden">Permissions by role, as enforced by the server</caption>
            <thead>
              <tr>
                <th scope="col">Role</th>
                {permKeys.map((k) => (
                  <th scope="col" key={k}>
                    {humanize(k)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {roles.map((r, i) => (
                <tr key={`${asText(r.role, '')}-${i}`}>
                  <th scope="row" className="font-mono">
                    {asText(r.role)}
                  </th>
                  {permKeys.map((k) => (
                    <td key={k}>
                      <Permission value={r.permissions?.[k]} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};

// ── 4. What AISOP will not do ───────────────────────────────────────────────────────────────────────────────

const AuditChain: React.FC<{ data: AssuranceOverview }> = ({ data }) => {
  const chain = data.audit_chain;
  if (!chain || chain.visible !== true) {
    return <p className="asr-lede">Audit hash chain status: visible to the security admin.</p>;
  }
  return (
    <dl className="asr-facts">
      <div>
        <dt>Audit chain</dt>
        <dd>{asText(chain.status)}</dd>
      </div>
      <div>
        <dt>Chained rows</dt>
        <dd className="asr-num">{asText(chain.chained_rows)}</dd>
      </div>
      <div>
        <dt>Rows written before the chain</dt>
        <dd className="asr-num">{asText(chain.pre_chain_rows)}</dd>
      </div>
      <div>
        <dt>First break</dt>
        <dd className="font-mono">{asText(chain.first_break, 'None reported')}</dd>
      </div>
    </dl>
  );
};

const NoAutomationSection: React.FC<{ data: AssuranceOverview }> = ({ data }) => {
  const na = data.no_automation ?? {};
  const outbound = list(na.outbound_http_modules);
  const stats: { label: string; value: unknown }[] = [
    { label: 'Modules scanned', value: na.modules_scanned },
    { label: 'Shell calls', value: na.shell_calls },
    { label: 'Containment or deploy functions', value: na.action_functions },
    { label: 'Action routes', value: na.action_routes },
    { label: 'Executable playbooks', value: na.playbooks_executable },
  ];
  return (
    <section className="asr-block" aria-labelledby="asr-noauto-title">
      <SectionHead id="asr-noauto-title" title="What AISOP will not do" provenance="Live" />
      <p className="asr-statement">AISOP recommends; a person acts.</p>
      <dl className="asr-stats">
        {stats.map((s) => (
          <div key={s.label}>
            <dt>{s.label}</dt>
            <dd className="asr-num">{asText(s.value)}</dd>
          </div>
        ))}
      </dl>
      {na.playbooks_markdown !== undefined && na.playbooks_markdown !== null && (
        <p className="asr-lede">
          Playbooks kept as written guidance for a person to follow: {asText(na.playbooks_markdown)}.
        </p>
      )}
      <h3 className="asr-h3">Modules allowed to make outbound requests</h3>
      {outbound.length === 0 ? (
        <p className="asr-empty">{na.outbound_http_modules ? 'None.' : UNAVAILABLE}</p>
      ) : (
        <ul className="asr-paths">
          {outbound.map((m, i) => (
            <li key={`${asText(m, '')}-${i}`} className="font-mono">
              {asText(m)}
            </li>
          ))}
        </ul>
      )}
      <AuditChain data={data} />
    </section>
  );
};

// ── 5. What was measured ────────────────────────────────────────────────────────────────────────────────────

const STATUS_WORD: Record<string, string> = { measured: 'Measured', exploratory: 'Exploratory', unavailable: 'Unavailable' };

const EvaluationTable: React.FC<{ entry: AssuranceEvaluation; index: number }> = ({ entry, index }) => {
  const status = typeof entry.status === 'string' ? entry.status.trim().toLowerCase() : '';
  const statusWord = STATUS_WORD[status] ?? asText(entry.status, 'Status not reported');
  const statusClass = STATUS_WORD[status] ? status : 'unknown';
  const columns = list(entry.columns);
  const rows = list(entry.rows).filter((r) => Array.isArray(r));
  const sha = typeof entry.sha256 === 'string' ? entry.sha256 : '';
  const titleId = `asr-eval-${index}`;
  const provenance = `Recorded result · ${asText(entry.source_file, 'file not reported')} · ${asText(entry.date, 'date not reported')}`;
  return (
    <article className={`asr-eval asr-eval-${statusClass}`} aria-labelledby={titleId}>
      <header className="asr-head">
        <h3 id={titleId} className="asr-h3 asr-eval-title">
          {asText(entry.title ?? entry.id)}
        </h3>
        <span className={`asr-status asr-status-${statusClass}`}>
          <span className="asr-status-glyph" aria-hidden="true" />
          {statusWord}
        </span>
      </header>
      <p className="asr-prov">{provenance}</p>
      {status === 'exploratory' && (
        <p className="asr-eval-caveat">Exploratory: indicative only, not a measured result.</p>
      )}
      {columns.length > 0 && rows.length > 0 ? (
        <div className="table-container asr-table-wrap">
          <table className="data-table asr-table">
            <caption className="visually-hidden">
              {asText(entry.title ?? entry.id)} ({statusWord})
            </caption>
            <thead>
              <tr>
                {columns.map((c, i) => (
                  <th scope="col" key={`${asText(c, '')}-${i}`}>
                    {asText(c)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i}>
                  {columns.map((_, j) =>
                    j === 0 ? (
                      <th scope="row" key={j}>
                        {asText(r[j], '')}
                      </th>
                    ) : (
                      <td key={j} className="asr-num">
                        {asText(r[j], '')}
                      </td>
                    )
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="asr-empty">No recorded rows for this evaluation.</p>
      )}
      {entry.note && <p className="asr-note">{asText(entry.note, '')}</p>}
      {sha && (
        <p className="asr-hash">
          SHA-256{' '}
          <span className="font-mono" title={sha}>
            {sha.slice(0, 12)}
          </span>
          <span className="visually-hidden">. Full value: {sha}</span>
        </p>
      )}
    </article>
  );
};

const EvaluationSection: React.FC<{ data: AssuranceOverview }> = ({ data }) => {
  const entries = list(data.evaluation);
  return (
    <section className="asr-block" aria-labelledby="asr-eval-title">
      <SectionHead id="asr-eval-title" title="What was measured" provenance="Recorded results, read from files" />
      {entries.length === 0 ? (
        <p className="asr-empty">The server did not report any recorded evaluation.</p>
      ) : (
        entries.map((e, i) => <EvaluationTable key={`${asText(e.id, '')}-${i}`} entry={e} index={i} />)
      )}
    </section>
  );
};

// ── 6. Limits ───────────────────────────────────────────────────────────────────────────────────────────────

const LimitsSection: React.FC<{ data: AssuranceOverview }> = ({ data }) => {
  const limits = list(data.limits);
  return (
    <section className="asr-block" aria-labelledby="asr-limits-title">
      <SectionHead id="asr-limits-title" title="Known limits" provenance="Live" />
      {limits.length === 0 ? (
        <p className="asr-empty">The server did not report the known limits.</p>
      ) : (
        <ul className="asr-limits">
          {limits.map((l, i) => (
            <li key={i}>
              <span>{asText(l.text)}</span>
              {l.doc && <span className="font-mono asr-path">{asText(l.doc, '')}</span>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
};

// ── Page ────────────────────────────────────────────────────────────────────────────────────────────────────

interface AssuranceProps {
  /** Tests render the page with data already loaded, as the other pages do. */
  initialData?: AssuranceOverview | null;
  initialError?: unknown;
  initialGateCheck?: GateCheckResult | null;
}

export const Assurance: React.FC<AssuranceProps> = ({ initialData, initialError, initialGateCheck }) => {
  const { zone } = useTimeZone();
  const preset = initialData !== undefined || initialError !== undefined;
  const [data, setData] = useState<AssuranceOverview | null>(initialData ?? null);
  const [error, setError] = useState<PageError | null>(
    initialError !== undefined && initialError !== null ? toPageError(initialError, 'The assurance overview could not be loaded.') : null
  );
  const [loading, setLoading] = useState<boolean>(!preset);
  const skipFirstLoad = useRef<boolean>(preset);
  const headingId = useId();

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.getAssurance());
    } catch (e) {
      setData(null);
      setError(toPageError(e, 'The assurance overview could not be loaded.'));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (skipFirstLoad.current) {
      skipFirstLoad.current = false;
      return;
    }
    void load();
  }, [load]);

  const isObject = data !== null && typeof data === 'object';

  return (
    <div className="assurance-page">
      <div className="page-header">
        <div>
          <h1 id={headingId}>Assurance</h1>
          <p className="page-header-sub">How AISOP decides, what it is allowed to do, what was measured and what it does not do</p>
          {isObject && data.generated_at && (
            <p className="asr-generated">Generated by the server at {formatInstant(data.generated_at, zone)}</p>
          )}
        </div>
        <div className="toolbar" style={{ margin: 0 }}>
          <button type="button" className="btn btn-secondary" onClick={() => void load()} disabled={loading}>
            Refresh
          </button>
        </div>
      </div>

      {error && <ErrorNotice error={error} />}

      {loading && !data && (
        <p className="asr-empty" role="status">
          Loading the assurance overview...
        </p>
      )}

      {isObject && (
        <>
          <GateSection data={data} initialGateCheck={initialGateCheck} />
          <LlmSection data={data} />
          <ControlsSection data={data} />
          <NoAutomationSection data={data} />
          <EvaluationSection data={data} />
          <LimitsSection data={data} />
        </>
      )}
    </div>
  );
};
