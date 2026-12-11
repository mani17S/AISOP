/**
 * Acknowledging a platform security alert on the Security page (POST /api/v1/security/alerts/{id}/acknowledge).
 *
 * jsdom: the control is only on open alerts, the reason is required (5 to 500 characters, whitespace does not count), a success
 * refreshes the overview and is announced politely, a refusal is shown and announced, and the Acknowledged section lists who,
 * when and why as text.
 */
import { dom } from './dom_setup';
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import { describe, it, beforeEach, afterEach, after } from 'node:test';
import assert from 'node:assert';
import { Security, ACK_REASON_MAX } from '../src/pages/Security';
import { AuthProvider } from '../src/contexts/AuthContext';
import { api } from '../src/services/api';
import { SecurityAlert, SecurityOverview } from '../src/types';

after(() => {
  dom.window.close();
});

const realAck = api.acknowledgeSecurityAlert;
const realOverview = api.getSecurityOverview;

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
  api.acknowledgeSecurityAlert = realAck;
  api.getSecurityOverview = realOverview;
});

const HOSTILE = '<img src=x onerror=alert(1)>';

const alert = (patch: Partial<SecurityAlert> = {}): SecurityAlert => ({
  id: 'a1b2c3d4e5f6', rule: 'key_guessing', severity: 'high', title: 'Repeated failed API key attempts from 203.0.113.9',
  what_happened: '12 requests presented a rejected key.', why_it_matters: 'Someone may be guessing keys.', recommended_action: 'Check the address.',
  subject: '203.0.113.9', first_seen: '2026-12-11T09:00:00Z', last_seen: '2026-12-11T09:30:00Z', count: 12, acknowledged: null, ...patch,
});

const overview = (alerts: SecurityAlert[]): SecurityOverview => ({
  alerts, acknowledged_count: alerts.filter((a) => a.acknowledged).length,
  alerts_note: 'These alerts are about AISOP itself.', window_hours: 24, window_start: '2026-12-10T10:00:00Z', window_end: '2026-12-11T10:00:00Z',
  total_events: 0, totals_by_kind: [], timeline: [], top_sources: [], top_paths: [], recent: [], rows_read: 0, truncated: false,
  not_recorded_since_start: 0, notes: ['This page shows what this server process observed.'],
});

const ACKED = alert({
  id: 'ffffffffffff', title: 'Probing for secrets from 198.51.100.4', severity: 'medium', rule: 'secret_probing',
  acknowledged: { by: 'sec_admin', at: '2026-12-11T09:45:00Z', reason: HOSTILE },
});

const flush = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
const text = () => container.textContent ?? '';
const q = <T extends Element>(sel: string) => container.querySelector(sel) as T | null;
const buttonByText = (label: string, scope: ParentNode = container) =>
  Array.from(scope.querySelectorAll('button')).find((b) => b.textContent === label) as HTMLButtonElement | undefined;
const setValue = (el: HTMLTextAreaElement, value: string) => {
  Object.getOwnPropertyDescriptor(dom.window.HTMLTextAreaElement.prototype, 'value')!.set!.call(el, value);
  el.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
};

const renderPage = (data: SecurityOverview) =>
  act(() => root.render(
    <AuthProvider initialIdentity={null}>
      <Security initialOverview={data} />
    </AuthProvider>,
  ));

describe('Acknowledging a platform security alert', () => {
  it('offers the control on open alerts only; the acknowledged section is collapsed and has no control', async () => {
    await renderPage(overview([alert(), ACKED]));
    const open = q<HTMLElement>('.sec-alerts > article')!;
    assert.ok(buttonByText('Acknowledge', open), 'the open alert has the control');
    const details = q<HTMLDetailsElement>('details.sec-acknowledged')!;
    assert.strictEqual(details.open, false, 'collapsed by default');
    assert.strictEqual(details.querySelector('summary')!.textContent, 'Acknowledged (1)');
    assert.strictEqual(buttonByText('Acknowledge', details), undefined, 'no control inside the acknowledged section');
    assert.match(q('#sec-alerts-title')!.textContent ?? '', /\(1\)/, 'the heading counts open alerts only');
  });

  it('lists who, when and the reason as text, and says new activity raises it again', async () => {
    await renderPage(overview([ACKED]));
    const details = q<HTMLDetailsElement>('details.sec-acknowledged')!;
    assert.ok(details.textContent!.includes('sec_admin'));
    assert.ok(details.textContent!.includes('2026-12-11 09:45:00 UTC'));
    assert.ok(details.textContent!.includes(HOSTILE), 'the reason is shown as text');
    assert.strictEqual(container.querySelector('img'), null, 'never interpreted as markup');
    assert.ok(details.textContent!.includes('returns to the list above'));
    assert.ok(text().includes('Every alert in this window is acknowledged'));
  });

  it('requires a reason of at least 5 characters (whitespace does not count) and sends nothing until then', async () => {
    let sent = 0;
    api.acknowledgeSecurityAlert = async () => { sent += 1; throw new Error('must not be called'); };
    await renderPage(overview([alert()]));
    await act(async () => { buttonByText('Acknowledge')!.click(); });
    await flush();
    const reason = q<HTMLTextAreaElement>('.sec-ack textarea')!;
    assert.strictEqual(document.activeElement, reason, 'focus moves to the reason');
    assert.strictEqual(reason.maxLength, ACK_REASON_MAX);
    assert.strictEqual(container.querySelector(`label[for="${reason.id}"]`)?.textContent, 'Reason for acknowledging');
    assert.ok(text().includes(`0 of ${ACK_REASON_MAX} used`));
    await act(async () => { setValue(reason, '   ab   '); });
    assert.ok(text().includes(`8 of ${ACK_REASON_MAX} used`), 'the counter follows the input');
    await act(async () => { buttonByText('Confirm')!.click(); });
    assert.ok(text().includes('Give a reason of at least 5 characters.'));
    assert.strictEqual(reason.getAttribute('aria-invalid'), 'true');
    assert.ok(q('.sec-ack [role="alert"]'), 'the error is announced');
    assert.strictEqual(sent, 0);
  });

  it('Cancel closes the form and returns focus to the control', async () => {
    await renderPage(overview([alert()]));
    await act(async () => { buttonByText('Acknowledge')!.click(); });
    await act(async () => { buttonByText('Cancel')!.click(); });
    await flush();
    assert.strictEqual(q('.sec-ack textarea'), null);
    assert.strictEqual(document.activeElement, buttonByText('Acknowledge'));
  });

  it('confirms with the trimmed reason, refreshes the overview and announces politely', async () => {
    const sent: unknown[] = [];
    let refreshed = 0;
    api.acknowledgeSecurityAlert = async (id, reason) => {
      sent.push([id, reason]);
      return { id: 'x', alert_id: id, rule: 'key_guessing', subject: '203.0.113.9', severity: 'high', alert_last_seen: '2026-12-11T09:30:00Z',
        alert_count: 12, reason, by: 'sec_admin', at: '2026-12-11T10:00:00Z' };
    };
    api.getSecurityOverview = async () => {
      refreshed += 1;
      return overview([alert({ acknowledged: { by: 'sec_admin', at: '2026-12-11T10:00:00Z', reason: 'Red team exercise' } })]);
    };
    await renderPage(overview([alert()]));
    await act(async () => { buttonByText('Acknowledge')!.click(); });
    await act(async () => { setValue(q<HTMLTextAreaElement>('.sec-ack textarea')!, '  Red team exercise  '); });
    await act(async () => { buttonByText('Confirm')!.click(); });
    await flush();
    await flush();
    assert.deepStrictEqual(sent, [['a1b2c3d4e5f6', 'Red team exercise']]);
    assert.strictEqual(refreshed, 1, 'the overview is loaded again');
    assert.strictEqual(buttonByText('Acknowledge'), undefined, 'the alert left the open list');
    assert.ok(q('details.sec-acknowledged')!.textContent!.includes('Red team exercise'));
    const status = q<HTMLElement>('[role="status"][aria-live="polite"]')!;
    assert.match(status.textContent ?? '', /Alert acknowledged/);
  });

  it('shows and announces the server refusal, and keeps the reason for another try', async () => {
    let refreshed = 0;
    api.acknowledgeSecurityAlert = async () => { throw new Error('No current alert with that id'); };
    api.getSecurityOverview = async () => { refreshed += 1; return overview([]); };
    await renderPage(overview([alert()]));
    await act(async () => { buttonByText('Acknowledge')!.click(); });
    await act(async () => { setValue(q<HTMLTextAreaElement>('.sec-ack textarea')!, 'Known scanner'); });
    await act(async () => { buttonByText('Confirm')!.click(); });
    await flush();
    const err = Array.from(container.querySelectorAll('.sec-ack [role="alert"]')).map((e) => e.textContent);
    assert.ok(err.includes('No current alert with that id'));
    assert.strictEqual(q<HTMLTextAreaElement>('.sec-ack textarea')!.value, 'Known scanner');
    assert.strictEqual(buttonByText('Confirm')!.disabled, false);
    assert.strictEqual(refreshed, 0);
  });
});
