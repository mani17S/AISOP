/**
 * Lead hand-over control in the case review panel (jsdom, DOM-simulated).
 *
 * Verifies: hidden for a non-lead, candidates listed as text (username and role), a reason is required, a confirm step comes
 * before the request, success reports the new lead politely and refreshes the case through the host, a server error is
 * announced, and a SELF_APPROVAL_REFUSED refusal points at the control. No layout, CSS or real browser is involved.
 */
import { dom } from './dom_setup';
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import { describe, it, beforeEach, afterEach, after } from 'node:test';
import assert from 'node:assert';
import { ReviewStep } from '../src/components/MultiSourcePanel';
import { HANDOVER_REASON_MAX } from '../src/components/LeadHandover';
import { AuthProvider } from '../src/contexts/AuthContext';
import { api } from '../src/services/api';
import { ApiError } from '../src/services/errors';
import { CaseResponse, LeadCandidate } from '../src/types';

after(() => {
  dom.window.close();
});

const realGetCandidates = api.getLeadCandidates;
const realTransfer = api.transferCaseLead;
const realReview = api.reviewMultiSourceInvestigation;
const realSection = api.getMultiSourceSection;

let container: HTMLElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  api.getLeadCandidates = realGetCandidates;
  api.transferCaseLead = realTransfer;
  api.reviewMultiSourceInvestigation = realReview;
  api.getMultiSourceSection = realSection;
});

const CANDIDATES: LeadCandidate[] = [
  { analyst_id: '11111111-1111-1111-1111-111111111111', username: 'second_lead', global_role: 'analyst_tier_2' },
  { analyst_id: '22222222-2222-2222-2222-222222222222', username: '<img src=x onerror=alert(1)>', global_role: 'security_admin' },
];

const UPDATED: CaseResponse = {
  id: 'c1', case_number: 'CASE-1', title: 't', description: null, severity: 'high', status: 'open',
  lead_analyst_id: CANDIDATES[0].analyst_id, created_at: '2026-12-10T00:00:00Z', updated_at: '2026-12-10T00:00:00Z', closed_at: null,
};

const flush = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
const text = () => container.textContent ?? '';
const q = <T extends Element>(sel: string) => container.querySelector(sel) as T | null;
const buttonByText = (label: string) =>
  Array.from(container.querySelectorAll('button')).find((b) => b.textContent === label) as HTMLButtonElement | undefined;

const setValue = (el: HTMLSelectElement | HTMLTextAreaElement, value: string, event: 'change' | 'input') => {
  const proto = el instanceof dom.window.HTMLSelectElement ? dom.window.HTMLSelectElement.prototype : dom.window.HTMLTextAreaElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value')!.set!.call(el, value);
  el.dispatchEvent(new dom.window.Event(event, { bubbles: true }));
};

const renderReview = (props: Partial<React.ComponentProps<typeof ReviewStep>> = {}) =>
  act(() => root.render(
    <AuthProvider initialIdentity={null}>
      <ReviewStep caseId="c1" fingerprint={'a'.repeat(64)} investigationId="run-1" canReview initialReview={null} {...props} />
    </AuthProvider>,
  ));

const openHandover = async () => {
  const details = q<HTMLDetailsElement>('details#lead-handover')!;
  // jsdom fires the toggle event itself (asynchronously) when `open` changes, as a browser does.
  await act(async () => { details.open = true; });
  await flush();
  await flush();
};

describe('Lead hand-over control', () => {
  it('is hidden for an analyst who is not the current lead, and for a closed case', () => {
    api.getLeadCandidates = async () => { throw new Error('must not be called'); };
    renderReview({ isCaseLead: false, onLeadChanged: () => undefined });
    assert.strictEqual(q('details#lead-handover'), null);
    assert.ok(!text().includes('Hand this case to another lead'));
    renderReview({ isCaseLead: true, caseClosed: true, onLeadChanged: () => undefined });
    assert.strictEqual(q('details#lead-handover'), null);
  });

  it('lists the candidates as text with their role, fetched only when opened', async () => {
    let calls = 0;
    api.getLeadCandidates = async (caseId) => { calls += 1; assert.strictEqual(caseId, 'c1'); return CANDIDATES; };
    renderReview({ isCaseLead: true, onLeadChanged: () => undefined });
    assert.strictEqual(calls, 0);
    assert.strictEqual(q('summary')!.textContent, 'Hand this case to another lead');
    await openHandover();
    assert.strictEqual(calls, 1);
    const options = Array.from(container.querySelectorAll('#lead-handover option')).map((o) => o.textContent);
    assert.deepStrictEqual(options, ['Choose an analyst', 'second_lead (Tier-2 analyst)', '<img src=x onerror=alert(1)> (Security admin)']);
    assert.strictEqual(container.querySelector('img'), null, 'server text is rendered as text');
    const select = q<HTMLSelectElement>('#lead-handover select')!;
    assert.ok(container.querySelector(`label[for="${select.id}"]`)?.textContent === 'New lead');
    const reason = q<HTMLTextAreaElement>('#lead-handover textarea')!;
    assert.strictEqual(reason.maxLength, HANDOVER_REASON_MAX);
    assert.ok(container.querySelector(`label[for="${reason.id}"]`)?.textContent === 'Reason');
  });

  it('requires a candidate and a reason before the confirm step, and sends nothing', async () => {
    let sent = 0;
    api.getLeadCandidates = async () => CANDIDATES;
    api.transferCaseLead = async () => { sent += 1; return UPDATED; };
    renderReview({ isCaseLead: true, onLeadChanged: () => undefined });
    await openHandover();
    await act(async () => { buttonByText('Continue')!.click(); });
    assert.ok(text().includes('Choose who takes over the case.'));
    assert.ok(text().includes('Give a reason of at least 5 characters.'));
    assert.strictEqual(q<HTMLSelectElement>('#lead-handover select')!.getAttribute('aria-invalid'), 'true');
    assert.strictEqual(document.activeElement, q('#lead-handover select'), 'focus moves to the first invalid field');
    await act(async () => { setValue(q<HTMLSelectElement>('#lead-handover select')!, CANDIDATES[0].analyst_id, 'change'); });
    await act(async () => { setValue(q<HTMLTextAreaElement>('#lead-handover textarea')!, '   ab  ', 'input'); });
    await act(async () => { buttonByText('Continue')!.click(); });
    assert.ok(text().includes('Give a reason of at least 5 characters.'), 'whitespace does not count');
    assert.strictEqual(buttonByText('Confirm hand-over'), undefined);
    assert.strictEqual(sent, 0);
  });

  it('confirms, sends the trimmed reason, refreshes through the host and announces the new lead politely', async () => {
    const sent: unknown[] = [];
    const changed: CaseResponse[] = [];
    api.getLeadCandidates = async () => CANDIDATES;
    api.transferCaseLead = async (caseId, target, reason) => { sent.push([caseId, target, reason]); return UPDATED; };
    renderReview({ isCaseLead: true, onLeadChanged: (c) => changed.push(c) });
    await openHandover();
    await act(async () => { setValue(q<HTMLSelectElement>('#lead-handover select')!, CANDIDATES[0].analyst_id, 'change'); });
    await act(async () => { setValue(q<HTMLTextAreaElement>('#lead-handover textarea')!, '  Second look before release  ', 'input'); });
    await act(async () => { buttonByText('Continue')!.click(); });
    await flush();
    assert.ok(text().includes('Hand this case to second_lead (Tier-2 analyst)?'));
    assert.strictEqual(document.activeElement, buttonByText('Confirm hand-over'), 'focus moves to the confirm button');
    assert.strictEqual(sent.length, 0, 'nothing is sent before confirmation');
    await act(async () => { buttonByText('Confirm hand-over')!.click(); });
    await flush();
    assert.deepStrictEqual(sent, [['c1', CANDIDATES[0].analyst_id, 'Second look before release']]);
    assert.deepStrictEqual(changed, [UPDATED]);
    const status = Array.from(container.querySelectorAll('[role="status"][aria-live="polite"]')).map((n) => n.textContent);
    assert.ok(status.includes('Case handed to second_lead. You are now an investigator on this case.'));
  });

  it('keeps the status message after the host removes the lead control', async () => {
    api.getLeadCandidates = async () => CANDIDATES;
    api.transferCaseLead = async () => UPDATED;
    let isLead = true;
    const view = () => renderReview({ isCaseLead: isLead, onLeadChanged: () => { isLead = false; } });
    view();
    await openHandover();
    await act(async () => { setValue(q<HTMLSelectElement>('#lead-handover select')!, CANDIDATES[0].analyst_id, 'change'); });
    await act(async () => { setValue(q<HTMLTextAreaElement>('#lead-handover textarea')!, 'Handing over for approval', 'input'); });
    await act(async () => { buttonByText('Continue')!.click(); });
    await act(async () => { buttonByText('Confirm hand-over')!.click(); });
    await flush();
    view();
    assert.strictEqual(q('details#lead-handover'), null);
    assert.ok(text().includes('Case handed to second_lead.'));
  });

  it('announces a server refusal as text and returns to the form', async () => {
    api.getLeadCandidates = async () => CANDIDATES;
    api.transferCaseLead = async () => { throw new ApiError('validation', 409, 'Cannot transfer leadership on terminal case <b>x</b>.', undefined, 'CASE_TERMINAL_STATE'); };
    const changed: CaseResponse[] = [];
    renderReview({ isCaseLead: true, onLeadChanged: (c) => changed.push(c) });
    await openHandover();
    await act(async () => { setValue(q<HTMLSelectElement>('#lead-handover select')!, CANDIDATES[1].analyst_id, 'change'); });
    await act(async () => { setValue(q<HTMLTextAreaElement>('#lead-handover textarea')!, 'Escalating to admin', 'input'); });
    await act(async () => { buttonByText('Continue')!.click(); });
    await act(async () => { buttonByText('Confirm hand-over')!.click(); });
    await flush();
    const alert = Array.from(container.querySelectorAll('[role="alert"]')).map((n) => n.textContent);
    assert.ok(alert.includes('Cannot transfer leadership on terminal case <b>x</b>.'));
    assert.strictEqual(container.querySelector('b'), null);
    assert.ok(buttonByText('Continue'), 'back on the form');
    assert.strictEqual(changed.length, 0);
  });

  it('announces a candidate-list failure and offers a retry', async () => {
    let calls = 0;
    api.getLeadCandidates = async () => { calls += 1; if (calls === 1) throw new ApiError('forbidden', 403, 'Access forbidden. Your role has insufficient privileges.'); return []; };
    renderReview({ isCaseLead: true, onLeadChanged: () => undefined });
    await openHandover();
    assert.ok(Array.from(container.querySelectorAll('[role="alert"]')).some((n) => n.textContent?.includes('Access forbidden.')));
    await act(async () => { buttonByText('Try again')!.click(); });
    await flush();
    assert.ok(text().includes('No other active Tier-2 analyst or security admin can take this case.'));
  });

  it('points at the control when approval is refused with SELF_APPROVAL_REFUSED', async () => {
    api.getLeadCandidates = async () => CANDIDATES;
    api.reviewMultiSourceInvestigation = async () => {
      throw new ApiError('validation', 409, 'You started this investigation run, so another case lead must approve it.', undefined, 'SELF_APPROVAL_REFUSED');
    };
    renderReview({ isCaseLead: true, onLeadChanged: () => undefined });
    await act(async () => { buttonByText('Approve this result')!.click(); });
    await flush();
    assert.ok(text().includes('Another lead has to approve this run.'));
    const hint = buttonByText('Hand this case to another lead')!;
    assert.ok(hint, 'hint button present');
    await act(async () => { hint.click(); });
    await flush();
    assert.strictEqual(q<HTMLDetailsElement>('details#lead-handover')!.open, true);
    assert.strictEqual(document.activeElement, q('summary'));
  });

  it('shows no hand-over hint for other review errors', async () => {
    api.reviewMultiSourceInvestigation = async () => { throw new ApiError('validation', 409, 'Evidence changed.', undefined, 'EVIDENCE_CHANGED'); };
    renderReview({ isCaseLead: true, onLeadChanged: () => undefined });
    await act(async () => { buttonByText('Approve this result')!.click(); });
    await flush();
    assert.ok(!text().includes('Another lead has to approve this run.'));
  });
});
