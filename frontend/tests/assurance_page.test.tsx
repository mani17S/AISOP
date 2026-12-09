/**
 * Assurance page (jsdom, DOM-simulated): how a verdict is decided, AI model status, controls, what AISOP will not do,
 * what was measured and the known limits.
 *
 * Verifies that every value shown comes from the server response, that missing fields read "Unavailable" instead of being
 * invented, that the gate run announces its result in a live region, that a refused role and a missing key get their own
 * states, and that server text is escaped. No layout, CSS or real browser is involved.
 */
import { dom } from './dom_setup';
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import { describe, it, beforeEach, afterEach, after } from 'node:test';
import assert from 'node:assert';
import { Assurance, asText, gateSummary } from '../src/pages/Assurance';
import { Navbar } from '../src/components/Navbar';
import { AuthProvider } from '../src/contexts/AuthContext';
import { api } from '../src/services/api';
import { ApiError } from '../src/services/errors';
import { AssuranceOverview, GateCheckResult } from '../src/types';

after(() => {
  dom.window.close();
});

const realGetAssurance = api.getAssurance;
const realRunGate = api.runAssuranceGateCheck;
const realGetHealth = api.getHealth;

let container: HTMLElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
  api.getHealth = async () => ({ status: 'ok', app: 'AISOP', version: 'test' });
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  api.getAssurance = realGetAssurance;
  api.runAssuranceGateCheck = realRunGate;
  api.getHealth = realGetHealth;
});

const render = (el: React.ReactElement) => act(() => root.render(<AuthProvider initialIdentity={null}>{el}</AuthProvider>));
const text = () => container.textContent ?? '';
const flush = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });

const overview = (patch: Partial<AssuranceOverview> = {}): AssuranceOverview => ({
  generated_at: '2026-12-09T10:00:00Z',
  gate: {
    rule_version: 'suff-v7',
    llm_required: false,
    reason_codes: [
      { code: 'SAME_SUBMITTER_ONLY', meaning: 'Every record came from one submitter, so they do not corroborate each other.' },
      { code: 'INDEPENDENT_SOURCES', meaning: 'At least two independent sources agree.' },
    ],
  },
  llm: { provider: 'ollama', model: 'qwen2.5:1.5b', reachable: true, fallback: 'deterministic' },
  controls: [
    { id: 'auth_required', name: 'API key required on every route', value: 'on', source: 'backend/app/core/auth.py' },
    { id: 'rate_limit', name: 'Rate limit per key', value: 120, source: 'backend/app/core/rate_limit.py' },
  ],
  roles: [
    { role: 'analyst_tier_1', permissions: { create_case: true, approve_report: false, view_security: false, ingest_alerts: false } },
    { role: 'security_admin', permissions: { create_case: true, approve_report: true, view_security: true, ingest_alerts: false } },
  ],
  audit_chain: { visible: false, status: null, chained_rows: null, pre_chain_rows: null, first_break: null },
  no_automation: {
    modules_scanned: 250,
    shell_calls: 0,
    action_functions: 0,
    action_routes: 0,
    outbound_http_modules: ['app/modules/llm/ollama_client.py'],
    playbooks_markdown: 6,
    playbooks_executable: 0,
  },
  evaluation: [
    {
      id: 'gate_vs_baselines',
      title: 'Gate compared with simple baselines',
      status: 'measured',
      source_file: 'datasets/sufficiency_eval/results.json',
      sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
      date: '2026-12-09',
      columns: ['Method', 'False SUFFICIENT', 'Accuracy'],
      rows: [
        ['AISOP gate', '10/65 (15.4%)', '49.3%'],
        ['Count of records', '31/65 (47.7%)', '40.1%'],
      ],
      note: 'Labels were assigned by one annotator.',
    },
    {
      id: 'ai_annotations',
      title: 'AI-generated annotations compared with gate',
      status: 'exploratory',
      source_file: 'datasets/sufficiency_eval/ai_labels.json',
      sha256: 'ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100',
      date: '2026-12-08',
      columns: ['Agreement'],
      rows: [['61%']],
      note: 'AI labels are not ground truth.',
    },
  ],
  limits: [{ text: 'The gate has been evaluated on a small labelled set only.', doc: 'docs/06_AI/Limitations.md' }],
  ...patch,
});

const gateResult = (patch: Partial<GateCheckResult> = {}): GateCheckResult => ({
  rule_version: 'suff-v7',
  ran_at: '2026-12-09T10:05:00Z',
  duration_ms: 3.1,
  scenarios: [
    {
      id: 'independent_sources',
      title: 'Three independent sources',
      setup: 'EDR, firewall and proxy each report the same connection',
      verdict: 'SUFFICIENT',
      reason_codes: ['INDEPENDENT_SOURCES'],
      expected_verdict: 'SUFFICIENT',
      matches_expected: true,
      what_it_shows: 'Independent observations corroborate.',
    },
    {
      id: 'relayed_copies',
      title: 'Same alert relayed three times',
      setup: 'One alert forwarded through three collectors',
      verdict: 'LIMITED',
      reason_codes: ['DUPLICATES_COLLAPSED'],
      expected_verdict: 'LIMITED',
      matches_expected: true,
      what_it_shows: 'Copies count once.',
      compared_with: 'independent_sources',
    },
    {
      id: 'same_submitter',
      title: 'One submitter only',
      setup: 'Three records, all from one API key',
      verdict: 'INSUFFICIENT',
      reason_codes: ['SAME_SUBMITTER_ONLY'],
      expected_verdict: 'LIMITED',
      matches_expected: false,
      what_it_shows: 'One submitter is not corroboration.',
    },
  ],
  ...patch,
});

describe('Assurance page with full data', () => {
  it('shows the six sections in order with honest provenance tags', () => {
    render(<Assurance initialData={overview()} />);
    const headings = [...container.querySelectorAll('h2')].map((h) => h.textContent);
    assert.deepStrictEqual(headings, [
      'How a verdict is decided',
      'AI model status',
      'Controls in force',
      'What AISOP will not do',
      'What was measured',
      'Known limits',
    ]);
    assert.ok(container.querySelectorAll('.asr-prov').length >= 6);
    assert.match(text(), /Live/);
    assert.match(text(), /Recorded result · datasets\/sufficiency_eval\/results\.json · 2026-12-09/);
    assert.match(text(), /Generated by the server at 2026-12-09 10:00:00 UTC/);
  });

  it('states the rule version and that no model is needed for a verdict', () => {
    render(<Assurance initialData={overview()} />);
    assert.match(text(), /suff-v7/);
    assert.match(text(), /No\. The gate decides from the evidence alone\./);
    assert.match(text(), /Verdicts do not use the model\./);
  });

  it('lists the controls with the enforcing source path, and a role matrix written in words', () => {
    render(<Assurance initialData={overview()} />);
    assert.match(text(), /API key required on every route/);
    assert.match(text(), /backend\/app\/core\/auth\.py/);
    const matrix = container.querySelector('.asr-matrix') as HTMLTableElement;
    assert.ok(matrix, 'role matrix is a table');
    assert.ok(matrix.querySelector('caption'), 'matrix has a caption');
    const headers = [...matrix.querySelectorAll('thead th')].map((th) => th.textContent);
    assert.deepStrictEqual(headers, ['Role', 'Create case', 'Approve report', 'View security', 'Ingest alerts']);
    const tier1 = [...matrix.querySelectorAll('tbody tr')][0];
    assert.strictEqual(tier1.querySelector('th[scope="row"]')?.textContent, 'analyst_tier_1');
    assert.deepStrictEqual([...tier1.querySelectorAll('td')].map((td) => td.textContent), ['Yes', 'No', 'No', 'No']);
    for (const svg of matrix.querySelectorAll('svg')) assert.strictEqual(svg.getAttribute('aria-hidden'), 'true');
  });

  it('shows the no-automation figures, the outbound allow-list and the human-acts statement', () => {
    render(<Assurance initialData={overview()} />);
    assert.match(text(), /AISOP recommends; a person acts\./);
    const stats = [...container.querySelectorAll('.asr-stats > div')].map((d) => d.textContent);
    assert.deepStrictEqual(stats, [
      'Modules scanned250',
      'Shell calls0',
      'Containment or deploy functions0',
      'Action routes0',
      'Executable playbooks0',
    ]);
    assert.match(text(), /app\/modules\/llm\/ollama_client\.py/);
    assert.match(text(), /written guidance for a person to follow: 6/);
  });

  it('renders each evaluation as a table with status, note and a short hash', () => {
    render(<Assurance initialData={overview()} />);
    assert.match(text(), /AISOP gate/);
    assert.match(text(), /10\/65 \(15\.4%\)/);
    assert.match(text(), /Labels were assigned by one annotator\./);
    const measured = container.querySelector('.asr-eval-measured') as HTMLElement;
    assert.match(measured.textContent ?? '', /Measured/);
    const hash = measured.querySelector('.asr-hash .font-mono') as HTMLElement;
    assert.strictEqual(hash.textContent, 'a1b2c3d4e5f6');
    assert.strictEqual(hash.getAttribute('title'), overview().evaluation![0].sha256);
  });

  it('marks an exploratory result distinctly, in words, without an error tone', () => {
    render(<Assurance initialData={overview()} />);
    const exploratory = container.querySelector('.asr-eval-exploratory') as HTMLElement;
    assert.ok(exploratory);
    assert.match(exploratory.textContent ?? '', /Exploratory/);
    assert.match(exploratory.textContent ?? '', /indicative only, not a measured result/);
    assert.strictEqual(exploratory.querySelector('[role="alert"]'), null);
  });

  it('lists known limits with their document paths', () => {
    render(<Assurance initialData={overview()} />);
    assert.match(text(), /evaluated on a small labelled set only/);
    assert.match(text(), /docs\/06_AI\/Limitations\.md/);
  });

  it('collapses the reason-code glossary behind a keyboard-operable disclosure', () => {
    render(<Assurance initialData={overview()} />);
    const details = container.querySelector('details.asr-details') as HTMLDetailsElement;
    assert.ok(details);
    assert.strictEqual(details.open, false);
    assert.match(details.querySelector('summary')?.textContent ?? '', /Reason codes and what they mean \(2\)/);
    assert.match(details.textContent ?? '', /SAME_SUBMITTER_ONLY/);
  });

  it('follows the design constitution: no em dash, no emoji', () => {
    render(<Assurance initialData={overview()} initialGateCheck={gateResult()} />);
    assert.doesNotMatch(container.innerHTML, /—/);
    assert.doesNotMatch(container.innerHTML, /[\u{1F300}-\u{1FAFF}☀-➿]/u);
  });
});

describe('Assurance page partial states', () => {
  it('says the audit chain is visible to the security admin when it is hidden', () => {
    render(<Assurance initialData={overview()} />);
    assert.match(text(), /visible to the security admin/);
    assert.doesNotMatch(text(), /Chained rows/);
  });

  it('shows the audit chain status and rows when the server makes it visible', () => {
    render(<Assurance initialData={overview({ audit_chain: { visible: true, status: 'intact', chained_rows: 412, pre_chain_rows: 37, first_break: null } })} />);
    assert.match(text(), /Audit chainintact/);
    assert.match(text(), /Chained rows412/);
    assert.match(text(), /Rows written before the chain37/);
    assert.match(text(), /First breakNone reported/);
  });

  it('describes an unreachable model neutrally as deterministic-only, not as an error', () => {
    render(<Assurance initialData={overview({ llm: { provider: 'ollama', model: 'qwen2.5:1.5b', reachable: false, fallback: 'deterministic' } })} />);
    assert.match(text(), /StatusNot reachable/);
    assert.match(text(), /Running deterministic-only\./);
    assert.match(text(), /the report is produced by the deterministic path/);
    assert.strictEqual(container.querySelector('[role="alert"]'), null);
  });

  it('writes Unknown when reachability was not reported', () => {
    render(<Assurance initialData={overview({ llm: { provider: 'ollama', model: null, reachable: null, fallback: null } })} />);
    assert.match(text(), /StatusUnknown/);
    assert.match(text(), /ModelUnavailable/);
  });

  it('shows an unavailable evaluation entry with its status word and no invented rows', () => {
    render(
      <Assurance
        initialData={overview({
          evaluation: [{ id: 'plain_llm', title: 'Plain LLM baseline', status: 'unavailable', source_file: null, sha256: null, date: null, columns: null, rows: null, note: 'Not run on this machine.' }],
        })}
      />
    );
    const entry = container.querySelector('.asr-eval-unavailable') as HTMLElement;
    assert.ok(entry);
    assert.match(entry.textContent ?? '', /Unavailable/);
    assert.match(entry.textContent ?? '', /No recorded rows for this evaluation\./);
    assert.match(entry.textContent ?? '', /file not reported · date not reported/);
    assert.match(entry.textContent ?? '', /Not run on this machine\./);
    assert.strictEqual(entry.querySelector('table'), null);
    assert.strictEqual(entry.querySelector('.asr-hash'), null);
  });

  it('renders an empty response without crashing and labels every missing value', () => {
    render(<Assurance initialData={{}} />);
    assert.strictEqual(container.querySelectorAll('h2').length, 6);
    assert.match(text(), /Rule versionUnavailable/);
    assert.match(text(), /The server did not report any controls\./);
    assert.match(text(), /The server did not report the role permissions\./);
    assert.match(text(), /Modules scannedUnavailable/);
    assert.match(text(), /The server did not report any recorded evaluation\./);
    assert.match(text(), /The server did not report the known limits\./);
  });

  it('never renders an object sent where text was expected', () => {
    const odd: unknown = { name: { nested: true }, value: ['x'], source: 42 };
    render(<Assurance initialData={overview({ controls: [odd as never] })} />);
    assert.match(text(), /Unavailable/);
    assert.strictEqual(asText({ a: 1 }), 'Unavailable');
    assert.strictEqual(asText(Number.NaN), 'Unavailable');
  });

  it('escapes hostile server text everywhere it is shown', () => {
    const hostile = '<img src=x onerror=alert(1)>';
    render(
      <Assurance
        initialData={overview({
          controls: [{ id: hostile, name: hostile, value: hostile, source: hostile }],
          limits: [{ text: hostile, doc: hostile }],
          evaluation: [{ id: 'h', title: hostile, status: hostile, columns: [hostile], rows: [[hostile]], note: hostile, source_file: hostile, sha256: hostile, date: hostile }],
        })}
        initialGateCheck={gateResult({ scenarios: [{ id: hostile, title: hostile, setup: hostile, verdict: hostile, reason_codes: [hostile], what_it_shows: hostile }] })}
      />
    );
    assert.strictEqual(container.querySelector('img'), null);
    assert.doesNotMatch(container.innerHTML, /<img src=x/);
    assert.match(container.innerHTML, /&lt;img src=x onerror=alert\(1\)&gt;/);
  });
});

describe('Run the gate now', () => {
  it('calls the gate check, shows each verdict and announces the result in a live region', async () => {
    let calls = 0;
    api.runAssuranceGateCheck = async () => {
      calls += 1;
      return gateResult();
    };
    render(<Assurance initialData={overview()} />);
    const live = container.querySelector('#asr-run-status') as HTMLElement;
    assert.strictEqual(live.getAttribute('aria-live'), 'polite');
    assert.match(text(), /No run yet on this page/);

    const button = [...container.querySelectorAll('button')].find((b) => b.textContent === 'Run the gate now') as HTMLButtonElement;
    assert.ok(button, 'the run button exists');
    assert.strictEqual(button.type, 'button');
    await act(async () => {
      button.click();
    });
    await flush();

    assert.strictEqual(calls, 1);
    assert.match(live.textContent ?? '', /The gate ran 3 scenarios in 3\.1 ms\. 2 of 3 matched the expected verdict\./);
    assert.match(live.textContent ?? '', /2026-12-09 10:05:00 UTC/);

    const table = container.querySelector('.asr-gate-table') as HTMLTableElement;
    assert.ok(table.querySelector('caption'));
    const rows = [...table.querySelectorAll('tbody tr')];
    assert.strictEqual(rows.length, 3);
    assert.match(rows[0].textContent ?? '', /Three independent sources/);
    assert.match(rows[0].textContent ?? '', /Sufficient/);
    assert.match(rows[0].textContent ?? '', /Matches expected \(Sufficient\)/);
    assert.match(rows[1].textContent ?? '', /Limited/);
    assert.match(rows[1].textContent ?? '', /Compare with: Three independent sources/);
    assert.match(rows[2].textContent ?? '', /Insufficient/);
    assert.match(rows[2].textContent ?? '', /Differs from expected \(Limited\)/);
    assert.ok(rows[2].querySelector('.font-mono')?.textContent === 'SAME_SUBMITTER_ONLY');

    const badge = rows[0].querySelector('.verdict-badge') as HTMLElement;
    assert.strictEqual(badge.getAttribute('aria-label'), 'Evidence sufficiency: Sufficient');
    assert.match(badge.getAttribute('title') ?? '', /fixed scenario, rule suff-v7\. Not a case result\./);

    const contrast = container.querySelector('.asr-contrast') as HTMLElement;
    assert.ok(contrast, 'the provenance contrast is shown');
    assert.strictEqual(contrast.querySelectorAll('.asr-contrast-item').length, 3);
  });

  it('shows the error in place and lets the analyst try again when the run fails', async () => {
    api.runAssuranceGateCheck = async () => {
      throw new ApiError('server', 500, 'The server could not complete the request.');
    };
    render(<Assurance initialData={overview()} />);
    const button = [...container.querySelectorAll('button')].find((b) => b.textContent === 'Run the gate now') as HTMLButtonElement;
    await act(async () => {
      button.click();
    });
    await flush();
    assert.match(container.querySelector('[role="alert"]')?.textContent ?? '', /could not complete the request/);
    const again = [...container.querySelectorAll('button')].find((b) => b.textContent === 'Run the gate now') as HTMLButtonElement;
    assert.strictEqual(again.disabled, false);
  });

  it('summarises a result that did not report matches without inventing them', () => {
    assert.strictEqual(gateSummary({ scenarios: [{ id: 'a' }], duration_ms: null }), 'The gate ran 1 scenario.');
  });
});

describe('Assurance page load states', () => {
  it('shows a loading state while the overview is requested, then the data', async () => {
    let resolve: (v: AssuranceOverview) => void = () => {};
    api.getAssurance = () => new Promise<AssuranceOverview>((r) => { resolve = r; });
    render(<Assurance />);
    assert.match(text(), /Loading the assurance overview/);
    await act(async () => {
      resolve(overview());
    });
    await flush();
    assert.doesNotMatch(text(), /Loading the assurance overview/);
    assert.match(text(), /How a verdict is decided/);
  });

  it('shows a role refusal (403) as a neutral notice, not as an error, and no sections', () => {
    render(<Assurance initialData={null} initialError={new ApiError('forbidden', 403, 'Access forbidden. Your role has insufficient privileges.')} />);
    const notice = container.querySelector('[role="status"]') as HTMLElement;
    assert.match(notice.textContent ?? '', /refused this key's role for the Assurance page/);
    assert.match(notice.textContent ?? '', /Sensor \(ingest\) keys cannot read it/);
    assert.strictEqual(container.querySelector('[role="alert"]'), null);
    assert.strictEqual(container.querySelectorAll('h2').length, 0);
  });

  it('shows the API key setup notice for an authentication error', () => {
    render(<Assurance initialData={null} initialError={new ApiError('auth', 401, 'Authentication required. The server did not accept this API key.')} />);
    assert.match(text(), /An API key is needed to load data\./);
    assert.ok([...container.querySelectorAll('button')].some((b) => b.textContent === 'Set API key'));
  });

  it('shows any other failure as an alert', () => {
    render(<Assurance initialData={null} initialError="The server could not complete the request." />);
    assert.match(container.querySelector('[role="alert"]')?.textContent ?? '', /could not complete the request/);
  });
});

describe('navigation', () => {
  it('offers the Assurance page to an analyst role and marks it current when selected', async () => {
    await act(async () => {
      root.render(
        <AuthProvider initialRole="analyst_tier_1" initialIdentity={null}>
          <Navbar currentTab="assurance" onSelectTab={() => {}} />
        </AuthProvider>
      );
    });
    await flush();
    const item = [...container.querySelectorAll('.nav-item')].find((b) => b.textContent === 'Assurance') as HTMLElement;
    assert.ok(item, 'Assurance is in the primary navigation');
    assert.strictEqual(item.getAttribute('aria-current'), 'page');
  });
});
